"""Outages, logged by themselves: what went wrong in an environment's mesh, when, where and why, one entry each, kept
90 days. The admin page's part (admin.py runs incident_loop once a minute); Python's standard library only.

Two sources:
- every node's events from its journal (oy_node_stats.py Events: 8 days of them, to the millisecond), so an outage of
  seconds between two rounds is there too, and the last week after a first start (`detect`, pure);
- what each round sees: a node, the mesh or the public address not answering, lag, a service without an instance or
  leaving its triggers, a failed unit, a failed backup (`conditions`, pure), an incident once it lasts (DELAY_MS).

Ours (planned) are the hub's deliberate stops and starts, a rollout or a reboot: one "maintenance" entry for nodes
one after the other, no alarm, and the faults around them (a lost read, a new leader) are part of it. A hub not back
after STOPPED_MS, or a fault that goes on after it, is an incident all the same.

Kept in each environment's mesh (its synced rows, rows.py: `incident` and `seen`, MeshStore), so every node's page
shows the same; one page writes them (rows.writer). A hub of a release before: STATE_DIRECTORY/incidents.db (Store, one
table, every environment). Node names, unit and service names, reasons: no user's data."""
import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import closing

KEEP_MS = 90 * 86_400_000
GAP_MS = 60_000           # the mesh's faults closer than this are one incident
ROLLOUT_GAP_MS = 20 * 60_000  # restarts closer than this are one maintenance
AFTER_MS = 90_000         # how long after a hub's start its faults are the restart's
STOPPED_MS = 10 * 60_000  # a hub stopped for longer is an outage, whoever stopped it
SERVICES_MS = 60_000      # no service instance anywhere for longer: an outage (a restart takes seconds)
BARRIER_MS = 5_000        # a read is reported failed this long after it was asked (Murmur's read barrier)
DELAY_MS = 120_000        # a condition has to last this long


def join(names) -> str:
    names = list(names)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1] if names else ""


# --- from the nodes' events -----------------------------------------------------------------------------------------

def restarts(events: dict, now: int) -> list:
    """Every node's deliberate stops: [{"node", "start", "end" (its hub running again; None: not yet), "boot"}]."""
    out = []
    for node, list_ in events.items():
        open_ = None
        for at, kind, _, last in sorted(list_):
            if kind == "stop":
                if open_:
                    out.append(open_)
                open_ = {"node": node, "start": at, "end": None, "boot": False}
            elif open_ and kind == "boot":
                open_["boot"] = True
            elif open_ and kind == "start":
                if open_["end"] is None:
                    open_["end"] = last
        if open_:
            out.append(open_)
    return sorted(out, key=lambda r: r["start"])


def windows(stops: list, now: int) -> list:
    """[(from, until, node)]: when a fault is ours, a restart's."""
    return [(r["start"] - 10_000, min(now, r["start"] + STOPPED_MS) if r["end"] is None
             else min(r["end"], r["start"] + STOPPED_MS) + AFTER_MS, r["node"]) for r in stops]


def clusters(points: list, gap: int) -> list:
    out = []
    for p in sorted(points, key=lambda p: p["start"]):
        if out and p["start"] - max(x["end"] for x in out[-1]) <= gap:
            out[-1].append(p)
        else:
            out.append([p])
    return out


def detect(events: dict, now: int, services: bool = True, left: dict | None = None) -> list:
    """The incidents in the nodes' events ({node: [[ms, kind, detail, last ms]]}), as {kind, start, end (None: goes
    on), nodes, cause, planned}. `left`: {node: when it last wrote} of those removed from the mesh since: what they tell
    of their days stays, nothing of theirs goes on."""
    left = left or {}
    out = []
    stops = restarts(events, now)
    ours = windows(stops, now)
    planned = lambda at: any(a <= at <= b for a, b, _ in ours)  # noqa: E731
    done = [r for r in stops if r["end"] is not None]
    for group in clusters(done, ROLLOUT_GAP_MS):
        nodes, boots = list(dict.fromkeys(r["node"] for r in group)), [r["node"] for r in group if r["boot"]]
        out.append({"kind": "maintenance", "start": group[0]["start"], "end": max(r["end"] for r in group), "nodes": nodes,
                    "cause": (f"{join(dict.fromkeys(boots))} rebooted" if boots and set(boots) == set(nodes)
                              else f"The hub restarted on {join(nodes)}"), "planned": True})
    for r in stops:
        late = (r["end"] or now) - r["start"]
        if late > STOPPED_MS and not (r["end"] is None and r["node"] in left):
            out.append({"kind": "hub", "start": r["start"], "end": r["end"], "nodes": [r["node"]], "planned": False,
                        "cause": f"The hub on {r['node']} was stopped and not started again"})
    # A hub or tunnel that crashed, or a node that came back without having been stopped.
    # Only this node's own restart window suppresses its crashes/reboots, and only if it recovered within that window.
    for node, list_ in events.items():
        ordered = sorted(list_)
        node_ours = [(a, b) for a, b, who in ours if who == node]
        down, tdown, tstops = [], [], []
        for at, kind, detail, last in ordered:
            if kind == "tunnel-stop":
                back = next((s[3] for s in ordered if s[1] == "tunnel-start" and s[3] >= at), None)
                tstops.append((at - 5_000, (back if back is not None else at + 60_000) + 10_000))
        for at, kind, detail, last in ordered:
            if kind == "crash":
                back = next((s[3] for s in ordered if s[1] == "start" and s[3] >= last), None)
                win = [b for a, b in node_ours if a <= at <= b]
                if not win or back is None or back > max(win):
                    down.append({"start": at, "end": max(last, back) if back else max(last, left.get(node, now)), "open": back is None and node not in left,
                                 "cause": f"The hub on {node} failed ({detail}); systemd started it again"})
            elif kind == "boot" and not any(a <= at <= b for a, b in node_ours):
                down.append({"start": at, "end": at, "open": False, "cause": f"{node} restarted without a shutdown"})
            elif kind == "tunnel-crash":
                back = next((s[3] for s in ordered if s[1] == "tunnel-start" and s[3] >= last), None)
                win = [b for a, b in (*node_ours, *tstops) if a <= at <= b]
                if not win or back is None or back > max(win):
                    tdown.append({"start": at, "end": max(last, back) if back else max(last, left.get(node, now)), "open": back is None and node not in left,
                                  "cause": f"The tunnel on {node} failed ({detail}); systemd started it again"})
        for group in clusters(down, 5 * 60_000):
            out.append({"kind": "hub", "start": group[0]["start"], "end": None if group[-1]["open"] else max(d["end"] for d in group),
                        "nodes": [node], "cause": group[0]["cause"], "planned": False})
        for group in clusters(tdown, 5 * 60_000):
            out.append({"kind": "tunnel", "start": group[0]["start"], "end": None if group[-1]["open"] else max(d["end"] for d in group),
                        "nodes": [node], "cause": group[0]["cause"], "planned": False})
    # The mesh: reads without a majority, a leader that changed without giving on.
    points, handoffs = [], [(e[0], e[2]) for list_ in events.values() for e in list_ if e[1] == "handoff"]
    leader = None
    for at, node, kind, detail, last in sorted((e[0], node, *e[1:4]) for node, list_ in events.items() for e in list_):
        if kind == "leader":
            if detail != leader and leader and not planned(at) and not any(
                    -5_000 <= at - h <= 30_000 and (not target or target == detail) for h, target in handoffs):
                points.append({"start": at, "end": last, "node": node, "new": detail, "old": leader})
            else:  # a node hears of the leader: the end of a fault it was part of, none of its own
                points.append({"start": at, "end": last, "node": node, "heard": True})
            leader = detail
        elif kind == "noread":
            points.append({"start": at - BARRIER_MS, "end": last, "node": node, "named": node if detail == "self" else detail})
        elif kind == "behind":
            points.append({"start": at - BARRIER_MS, "end": last, "node": node, "behind": True})
    for group in clusters(points, GAP_MS):
        while group and group[0].get("heard"):
            group.pop(0)
        if not group:
            continue
        start, end = group[0]["start"], max(p["end"] for p in group)
        inside = [b for a, b, _ in ours if a <= start <= b]
        if inside and end <= max(inside) + 30_000:
            continue  # part of a restart of ours
        hit = list(dict.fromkeys(p["node"] for p in group if "new" not in p and "heard" not in p))
        change = next((p for p in group if "new" in p), None)
        named = next((p["named"] for p in group if p.get("named")), None)
        if change:
            cause = f"{change['old']}, the leader, lost the mesh; {[p for p in group if 'new' in p][-1]['new']} took over"
            nodes = [change["old"]]
            if hit:
                cause += f". Reads failed on {join(hit)}"
        elif all(p.get("behind") or p.get("heard") for p in group):
            cause, nodes = f"{join(hit)} was behind: reads waited in vain", hit
        else:
            cause = (f"{named}, the leader, did not answer in time" if named else "No majority answered") + f": reads failed on {join(hit)}"
            nodes = [named] if named else hit
        out.append({"kind": "mesh", "start": start, "end": None if now - end < GAP_MS else end, "nodes": nodes, "cause": cause,
                    "planned": False})
    if services:
        out += service_outages(events, ours, now, left)
    return sorted(out, key=lambda i: i["start"])


def service_outages(events: dict, ours: list, now: int, left: dict | None = None) -> list:
    """When a service ran on no node for longer than SERVICES_MS: one incident for services down together. A restart
    of ours takes seconds, so a longer one is an outage though a rollout brought it. Only one a restart left down, or
    the hub said it does not start: one switched off by hand is none (and `conditions` sees one that is gone)."""
    changes, why, names = [], [], set()
    for node, list_ in events.items():
        for at, kind, detail, last in list_:
            if kind in ("svc-down", "svc-up"):
                changes.append((at, node, detail, kind == "svc-up"))
                names.add(detail)
            elif kind == "svc-why":
                why.append((at, last, detail))
    down = []
    for name in names:
        # Only the nodes that have run it; before its first change a node's was the other way round.
        mine = sorted(c for c in changes if c[2] == name)
        up = {node: not next(c[3] for c in mine if c[1] == node) for node in {c[1] for c in mine}}
        since = None
        # A node that left the mesh ran it until then, and counts no more after (None).
        mine = sorted([*mine, *((at, node, name, None) for node, at in (left or {}).items() if node in up)], key=lambda c: c[:2])
        for at, node, _, state in mine:
            if state is None:
                del up[node]
            elif node in up:
                up[node] = state
            if any(up.values()) or not up:
                if since is not None and at - since > SERVICES_MS:
                    down.append({"start": since, "end": at, "name": name, "open": False})
                since = None
            elif since is None:
                since = at
        if since is not None and now - since > SERVICES_MS:
            down.append({"start": since, "end": now, "name": name, "open": True})
    out = []
    for group in clusters(down, GAP_MS):
        start, end = group[0]["start"], max(d["end"] for d in group)
        reason = next((w for a, b, w in sorted(why) if a <= end and b >= start), "")
        if not reason and not any(a <= start <= b for a, b, _ in ours):
            continue
        out.append({"kind": "service", "start": start, "end": None if any(d["open"] for d in group) else end, "nodes": sorted(events),
                    "cause": f"{join(sorted({d['name'] for d in group}))} ran on no node" + (f": {reason.partition(': ')[2]}" if reason else ""),
                    "planned": False})
    return out


# --- from what a round sees -----------------------------------------------------------------------------------------

BACKUP_KEYS = ("check:backup:", "check:offsite:")


def conditions(nodes: list, health: dict | None, ops: list, ours: list, now: int) -> dict:
    """What is wrong now, {key: {"kind", "nodes", "cause", "delay"}}: `nodes` the environment's node stats,
    `health` users.py's service_health (None: not known now), `ops` its ops_problems, `ours` the windows. A node without
    young figures that the mesh reaches all the same (`reachable`) serves, it is only busy: yellow on the card, no outage."""
    out = {}
    nodes = [n for n in nodes if not n.get("left")]  # (removed from the mesh: nothing to be wrong with)
    members = {n.get("id") or n.get("name") for n in nodes}
    busy = {node for a, b, node in ours if a <= now <= b}

    def add(key, kind, who, cause, delay=DELAY_MS):
        # Per-node faults are suppressed only while that node itself is restarting; mesh-wide ones while any node is.
        if kind == "backup":
            pass
        elif kind in ("node", "hub", "tunnel", "unit") or key.startswith(("lag:", "serving:", "peer:")):
            if any(w in busy for w in who):
                return
        elif busy:
            return
        out[key] = {"kind": kind, "nodes": sorted(who), "cause": cause, "delay": delay}
    edge, missing = [], {}
    for n in nodes:
        name = n.get("id") or n.get("name") or "?"
        if n.get("unreachable") or now - (n.get("at_ms") or 0) > 180_000:
            if n.get("reachable"):
                continue
            add(f"node:{name}", "node", [name], f"{name} does not report" + (f" ({n['unreachable']})" if n.get("unreachable") else ""))
            continue
        probe = n.get("probe") or {}
        last = probe.get("last") or {}
        if probe.get("url") and last.get("error"):
            edge.append((name, last["error"]))
        for peer, ms in (last.get("mesh") or {}).items():
            if ms is None and peer in members:
                missing.setdefault(peer, []).append(name)
        for i, (unit, u) in enumerate((n.get("units") or {}).items()):
            if not u.get("off") and (u.get("state") not in ("active", "activating", "reloading", None) or u.get("sub") == "auto-restart"):
                what = u.get("sub") if u.get("sub") == "auto-restart" else u.get("state")
                add(f"unit:{name}:{unit}", "hub" if i == 0 else "tunnel", [name], f"{unit} is {what} on {name}")
        if (n.get("lag") or 0) > 1000:
            add(f"lag:{name}", "mesh", [name], f"{name} is {n['lag']} entries behind")
        elif n.get("serving") is False:
            add(f"serving:{name}", "mesh", [name], f"{name} does not serve")
        for unit in n.get("failed") or []:
            add(f"failed:{name}:{unit}", "unit", [name], f"{unit} failed on {name}", 5 * 60_000)
    if edge:
        add("edge", "edge", [name for name, _ in edge], f"The public address did not answer from {join(n for n, _ in edge)}: {edge[0][1]}"[:160])
    for peer, seen_by in missing.items():
        add(f"peer:{peer}", "mesh", [peer], f"{join(seen_by)} could not reach {peer}")
    for s in (health or {}).get("services", []):
        gone = [n["node"] for n in s["nodes"] if n["state"] == "down"]
        if gone and len(gone) == len(s["nodes"]):
            add(f"service:{s['name']}", "service", gone, f"{s['name']} runs on no node")
        elif gone:
            add(f"service-node:{s['name']}", "service", gone, f"{s['name']} does not run on {join(sorted(gone))}", 5 * 60_000)
        missed = s["hours"][-1][1] if s.get("hours") else 0
        if missed >= 3 and now - (s.get("last_unanswered") or 0) < 15 * 60_000:
            add(f"unanswered:{s['name']}", "service", [], f"{s['name']} left triggers unanswered", 0)
    for p in ops or []:
        if p["kind"] in ("failed", "stale"):
            what = p.get("reason") or "failed" if p["kind"] == "failed" else "no success for too long"
            add(f"check:{p['check']}:{p['node']}", "backup", [p["node"]], f"{p['check']} on {p['node']}: {what}", 0)
    return out


# --- kept -----------------------------------------------------------------------------------------------------------

def state_path() -> str:
    return os.path.join(os.environ.get("STATE_DIRECTORY", "./state"), "incidents.db")


class Store:
    """The incidents kept (one SQLite file, opened per call: the page's threads and the loop both use it)."""

    def __init__(self, path: str | None = None):
        self.path, self.lock = path or state_path(), threading.Lock()
        self.pending = {}  # (env, key): when a condition was first seen, not yet an incident

    def db(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute("""CREATE TABLE IF NOT EXISTS incident (id INTEGER PRIMARY KEY, env TEXT NOT NULL, source TEXT NOT NULL,
            key TEXT NOT NULL, kind TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER, last INTEGER NOT NULL,
            nodes TEXT NOT NULL, cause TEXT NOT NULL, planned INTEGER NOT NULL, seen INTEGER NOT NULL DEFAULT 0)""")
        db.execute("CREATE INDEX IF NOT EXISTS incident_start ON incident (env, start)")
        return db

    def found(self, env: str, found: list, since: int | None, now: int) -> None:
        """What `detect` found, over what it found before: an incident kept is the one of its kind that overlaps it
        (its mark stays). With `since`, the ones from then on that it finds no more (a restart's after all) go."""
        with self.lock, closing(self.db()) as db, db:
            kept = db.execute("SELECT id, kind, start, coalesce(end, ?), source, nodes, end FROM incident WHERE env = ?", (now, env)).fetchall()
            matched = set()
            for i in found:
                end = i["end"] if i["end"] is not None else now
                per_node = i["kind"] in ("hub", "tunnel", "unit", "node")
                inodes = set(i["nodes"])
                # Never overwrite an ongoing round-based outage with a closed journal blip of the same kind.
                same = [k for k in kept if k[0] not in matched and k[1] == i["kind"]
                        and (k[4] == "journal" or k[6] is not None or i["end"] is None)
                        and k[2] <= end + GAP_MS and k[3] >= i["start"] - GAP_MS
                        and (not per_node or not inodes or not json.loads(k[5]) or (set(json.loads(k[5])) & inodes))]
                row = (i["start"], i["end"], now, json.dumps(i["nodes"]), i["cause"], int(i["planned"]))
                if same:
                    best = min(same, key=lambda k: abs(k[2] - i["start"]))[0]
                    matched.add(best)
                    db.execute("UPDATE incident SET source='journal', start=?, end=?, last=?, nodes=?, cause=?, planned=? WHERE id=?", (*row, best))
                else:
                    matched.add(db.execute("INSERT INTO incident(env,source,key,kind,start,end,last,nodes,cause,planned) "
                                           "VALUES(?,'journal','',?,?,?,?,?,?,?)", (env, i["kind"], *row)).lastrowid)
            if since is not None:
                for k in kept:
                    if k[4] == "journal" and k[0] not in matched:
                        if k[2] >= since:
                            db.execute("DELETE FROM incident WHERE id=?", (k[0],))
                        elif k[6] is None:
                            # Older than the journal window and no longer open on any node: close so it cannot stay red forever.
                            db.execute("UPDATE incident SET end=last WHERE id=?", (k[0],))

    def seen_now(self, env: str, now_wrong: dict, now: int, keep_open: tuple = (), over: tuple = ()) -> None:
        """What `conditions` says: a condition that lasted is an incident, open until it is gone for two rounds.
        Keys starting with `keep_open` are not closed when their source (e.g. a stale collector snapshot) was absent, but
        those starting with `over` are, at once: what they check is no more."""
        kept = lambda key: key.startswith(keep_open) and not key.startswith(over)  # noqa: E731
        with self.lock, closing(self.db()) as db, db:
            for pair in [p for p in self.pending if p[0] == env and p[1] not in now_wrong and not kept(p[1])]:
                del self.pending[pair]
            open_ = {k: (i, last) for i, k, last in db.execute(
                "SELECT id, key, last FROM incident WHERE env=? AND source='round' AND end IS NULL", (env,))}
            for key, c in now_wrong.items():
                if key in open_:
                    db.execute("UPDATE incident SET last=?, nodes=?, cause=? WHERE id=?", (now, json.dumps(c["nodes"]), c["cause"], open_[key][0]))
                    continue
                first = self.pending.setdefault((env, key), now)
                if now - first < c["delay"]:
                    continue
                # The journal has it already (or just had): the same one (for per-node kinds, only on the same node).
                jrows = db.execute("SELECT nodes FROM incident WHERE env=? AND source='journal' AND kind=? AND planned=0 AND (end IS NULL OR end > ?)",
                                   (env, c["kind"], first - 2 * GAP_MS)).fetchall()
                per_node = c["kind"] in ("hub", "tunnel", "unit", "node")
                cnodes = set(c["nodes"])
                if any(not per_node or not cnodes or not json.loads(r[0]) or (set(json.loads(r[0])) & cnodes) for r in jrows):
                    continue
                db.execute("INSERT INTO incident(env,source,key,kind,start,end,last,nodes,cause,planned) VALUES(?,'round',?,?,?,NULL,?,?,?,0)",
                           (env, key, c["kind"], first, now, json.dumps(c["nodes"]), c["cause"]))
            for key, (id_, last) in open_.items():
                if key not in now_wrong and not kept(key) and (now - last > 90_000 or key.startswith(over)):
                    db.execute("UPDATE incident SET end=last WHERE id=?", (id_,))

    def prune(self, now: int, env: str | None = None) -> None:
        with self.lock, closing(self.db()) as db, db:
            db.execute("DELETE FROM incident WHERE start < ?", (now - KEEP_MS,))

    def list(self, env: str) -> list:
        with closing(self.db()) as db:
            rows = db.execute("SELECT id, kind, start, end, nodes, cause, planned, seen FROM incident WHERE env=? ORDER BY start DESC LIMIT 1000",
                              (env,)).fetchall()
        return [{"id": i, "kind": kind, "start": start, "end": end, "nodes": json.loads(nodes), "cause": cause, "planned": bool(planned),
                 "seen": bool(seen)} for i, kind, start, end, nodes, cause, planned, seen in rows]

    def mark(self, env: str, id_: int, seen: bool) -> bool:
        with self.lock, closing(self.db()) as db, db:
            return db.execute("UPDATE incident SET seen=? WHERE id=? AND env=?", (int(seen), id_, env)).rowcount > 0


def same(a: dict, b: dict) -> bool:
    """Whether two incidents ({"kind", "start", "end", "nodes", "planned"}) are one, found twice: of one kind, on a node
    they share (or one names none), their times within GAP_MS of each other."""
    far = 1 << 62
    return (a["kind"] == b.get("kind") and bool(a.get("planned")) == bool(b.get("planned"))
            and (not a["nodes"] or not b.get("nodes") or bool(set(a["nodes"]) & set(b["nodes"])))
            and a["start"] <= (b.get("end") or far) + GAP_MS and (b.get("start") or 0) <= (a["end"] or far) + GAP_MS)


COLUMNS = ("source", "key", "kind", "start", "end", "last", "nodes", "cause", "planned")


class _Kept:
    """The mirror's connection as Store's methods use it (each closes it): open until the round is written back."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, *args):
        return self.conn.execute(*args)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self.conn.__exit__(*exc)


class MeshStore(Store):
    """The incidents in an environment's mesh (rows.py): each call reads them into a mirror in memory, runs Store's own
    logic on it and writes back what changed (a new incident gets a random id, below 2^53: the page's numbers). "Seen"
    is a row of its own (`seen`, key the incident's id), so the page's mark and the loop never write over each other.
    `hub_of(env)` is the environment's rows.Hub."""

    def __init__(self, hub_of):
        super().__init__(":memory:")
        self.hub_of = hub_of
        self._mirror = None
        self.mirror_lock = threading.Lock()  # one mirror at a time (Store's own methods take self.lock inside)

    def db(self):
        return _Kept(self._mirror)

    def _load(self, env: str):
        got = self.hub_of(env).rows(("incident", "seen"))
        conn = sqlite3.connect(":memory:")
        conn.execute("""CREATE TABLE incident (id INTEGER PRIMARY KEY, env TEXT NOT NULL, source TEXT NOT NULL,
            key TEXT NOT NULL, kind TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER, last INTEGER NOT NULL,
            nodes TEXT NOT NULL, cause TEXT NOT NULL, planned INTEGER NOT NULL, seen INTEGER NOT NULL DEFAULT 0)""")
        seen = {key for kind, key, _, _, _ in got["rows"] if kind == "seen"}
        before = {}
        for kind, key, _, _, body in got["rows"]:
            v = body.get("v") if isinstance(body, dict) else None
            if kind != "incident" or not key.isdigit() or not isinstance(v, dict):
                continue
            row = (v.get("source", "round"), v.get("key", ""), v.get("kind", "?"), int(v.get("start") or 0), v.get("end"),
                   int(v.get("last") or 0), json.dumps(v.get("nodes") or []), str(v.get("cause") or ""), int(bool(v.get("planned"))))
            conn.execute("INSERT INTO incident(id, env, source, key, kind, start, end, last, nodes, cause, planned, seen) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (int(key), env, *row, int(key in seen)))
            before[int(key)] = row
        return conn, before, seen

    def _rows(self, conn) -> dict:
        return {r[0]: tuple(r[1:]) for r in conn.execute(
            "SELECT id, source, key, kind, start, end, last, nodes, cause, planned FROM incident")}

    def _write(self, env: str, conn, before: dict, seen: set) -> None:
        after = self._rows(conn)
        put, delete = [], []
        last = COLUMNS.index("last")
        for id_, row in after.items():
            if before.get(id_) == row:
                continue
            # A closed one seen again by the journal (only its `last` moved): nothing to write each minute.
            old = before.get(id_)
            if old and row[COLUMNS.index("end")] is not None and old[:last] + old[last + 1:] == row[:last] + row[last + 1:]:
                continue
            key = id_
            if id_ not in before:  # new here: an id of its own in the mesh
                key = secrets.randbelow(2**53 - 2) + 1
                while key in before or key in after:
                    key = secrets.randbelow(2**53 - 2) + 1
            v = dict(zip(COLUMNS, row))
            v["nodes"] = json.loads(v["nodes"])
            v["planned"] = bool(v["planned"])
            put.append({"kind": "incident", "key": str(key), "body": {"v": v}})
        for id_ in before:
            if id_ not in after:
                delete.append({"kind": "incident", "key": str(id_)})
                if str(id_) in seen:
                    delete.append({"kind": "seen", "key": str(id_)})
        if put or delete:
            self.hub_of(env).change(put=put, delete=delete)

    def _mirrored(self, env: str, fn):
        with self.mirror_lock:
            conn, before, seen = self._load(env)
            self._mirror = conn
            try:
                result = fn()
                conn.commit()
                self._write(env, conn, before, seen)
                return result
            finally:
                self._mirror = None
                conn.close()

    def found(self, env, found, since, now):
        return self._mirrored(env, lambda: Store.found(self, env, found, since, now))

    def seen_now(self, env, now_wrong, now, keep_open=(), over=()):
        return self._mirrored(env, lambda: Store.seen_now(self, env, now_wrong, now, keep_open, over))

    def prune(self, now, env=None):
        if env is not None:
            self._mirrored(env, lambda: Store.prune(self, now))

    def list(self, env):
        with self.mirror_lock:
            conn, _, _ = self._load(env)
            self._mirror = conn
            try:
                return Store.list(self, env)
            finally:
                self._mirror = None
                conn.close()

    def mark(self, env, id_, seen):
        got = self.hub_of(env).rows(("incident",))
        if not any(key == str(id_) for _, key, _, _, _ in got["rows"]):
            return False
        if seen:
            self.hub_of(env).change(put=[{"kind": "seen", "key": str(id_), "body": {"v": 1}}])
        else:
            self.hub_of(env).change(delete=[{"kind": "seen", "key": str(id_)}])
        return True


def one_round(store: Store, env: str, nodes: list, data: dict | None, fresh: bool, kept_events: dict, now: int,
              backups: bool = True) -> None:
    """One environment's look: `nodes` its node stats, `data` its part of the collector's snapshot (`fresh`: of the
    last minutes), `kept_events` each node's events as last heard (a node that is down keeps its old ones). With `left` in
    `nodes`: one removed from the mesh (admin.py left_nodes). `backups` False: the environment has none (envs.backups)."""
    left = {n.get("id") or n.get("name"): n["left"] for n in nodes if n.get("left")}
    for n in nodes:
        if not n.get("unreachable") and isinstance(n.get("events"), list):
            kept_events[n.get("id") or n.get("name")] = n["events"]
    nodes = [n for n in nodes if not n.get("left")]
    heard = [n for n in nodes if not n.get("unreachable") and isinstance(n.get("events"), list)]
    health = (data or {}).get("service_health")
    if kept_events:
        # What was found before stands unless every node's events are here to say otherwise.
        # (The services' runner is the server's: its events count where the environment has services.)
        complete = len(heard) == len(nodes) and data is not None
        store.found(env, detect(kept_events, now, services=bool(health), left=left), now - 6 * 86_400_000 if complete else None, now)
    ours = windows(restarts(kept_events, now), now)
    # If all previously seen nodes went unreachable at once, admin._nodes() returns []: synthesize unreachable entries.
    seen_nodes = nodes or [{"id": n, "unreachable": "no node stats"} for n in sorted(kept_events) if n not in left]
    if seen_nodes or (fresh and data is not None):
        keep_open = () if fresh else ("service:", "service-node:", "unanswered:", "check:")
        wrong = conditions(seen_nodes, health if fresh else None, (data or {}).get("ops_problems") or [] if fresh else [], ours, now)
        over = () if backups else BACKUP_KEYS
        store.seen_now(env, {k: c for k, c in wrong.items() if not k.startswith(over)}, now, keep_open, over)
    store.prune(now, env)


def incident_loop(store, envs_now, log=print, backups=lambda env: True) -> None:
    """Once a minute, `envs_now()` -> [(environment, its node stats, its collected data or None, is that fresh)];
    `store` a Store, or a function of the environment giving its store (None: this page does not write it now)."""
    kept = {}
    store_of = store if callable(store) else (lambda env: store)
    while True:
        started = time.time()
        try:
            for env, nodes, data, fresh in envs_now():
                where = store_of(env)
                if where is None:
                    kept.pop(env, None)  # another page writes it: what it heard is its own
                    continue
                one_round(where, env, nodes, data, fresh, kept.setdefault(env, {}), int(time.time() * 1000), backups(env))
        except Exception as e:  # noqa: BLE001 -- one bad round must not end the loop
            log(f"incidents: {type(e).__name__}: {e}", flush=True)
        time.sleep(max(5.0, 60 - (time.time() - started)))
