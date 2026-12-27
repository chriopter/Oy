"""The admin page's rows in the mesh's synced database (Oy's `ops_row`, server/src/db/admin_rows.rs), through an
environment's hub's admin socket: every node's figures, the incidents and their marks, the histories and the
collector's slow figures, so every node's page shows the same. Python's standard library only.

A hub of a release before them answers 404 (`Unavailable`): the page then keeps its own files, as before.

One node's page at a time writes what is the mesh's (the incidents, the histories, the collector's slow figures):
the first by name of those whose page wrote its heartbeat (`NODE/admin`) in the last HEARTBEAT_FRESH_MS (`writer`).
If it goes, the next takes over within that time."""

import http.client
import json
import os
import socket
import time
from urllib.parse import urlencode

HEARTBEAT_FRESH_MS = 180_000
# A node's figures older than this are old (the node does not write: down, cut off, or of a release before).
NODE_FRESH_MS = 180_000


class Unavailable(Exception):
    """The hub's socket cannot be opened or did not answer (try again), or it has no such routes (Unsupported)."""


class Unsupported(Unavailable):
    """The hub has no such routes: a release before them (its node's page keeps its own files)."""


# The hub takes 65 KB a request (oyip limits::MAX_BODY, the same on every route; 413 beyond), so a change goes in calls
# of at most MOST_WRITE bytes, each one small entry of the mesh's log, and a row's body is at most MOST_BODY: a larger
# value goes in several rows (`store`).
MOST_WRITE = 60_000
MOST_BODY = 45_000
MOST_CHANGES = 400  # (the hub: 500)


class _Unix(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


class Hub:
    """An environment's hub's `/v1/admin/ops/*` routes over its admin socket."""

    def __init__(self, socket_path: str, timeout: float = 10):
        self.path, self.timeout = socket_path, timeout

    def usable(self) -> bool:
        return bool(self.path) and os.path.exists(self.path) and os.access(self.path, os.R_OK | os.W_OK)

    def _call(self, method: str, path: str, body: bytes | None = None):
        if not self.path:
            raise Unsupported("no admin socket configured")  # nothing of the mesh here: this node's files
        if not self.usable():
            raise Unavailable(f"no admin socket {self.path!r}")
        conn = _Unix(self.path, self.timeout)
        try:
            conn.request(method, path, body, {"Content-Type": "application/json"} if body is not None else {})
            r = conn.getresponse()
            data = r.read()
        except OSError as e:
            raise Unavailable(str(e)) from e
        finally:
            conn.close()
        if r.status == 404:
            raise Unsupported("the hub has no admin rows (a release before them)")
        if r.status >= 400:
            raise OSError(f"{method} {path}: HTTP {r.status} {data[:200]!r}")
        return json.loads(data) if data else None

    def rows(self, kinds, since: int = 0) -> dict:
        """{"node": this hub's node, "now": its clock, "rows": [[kind, key, at, weight, body], ...]}."""
        query = urlencode([("kind", k) for k in kinds] + ([("since", str(since))] if since else []))
        return self._call("GET", "/v1/admin/ops/rows?" + query)

    def change(self, put=(), delete=(), trim=()) -> None:
        """put: [{"kind", "key", "body", "mode", "weight"}]; delete: [{"kind", "key"}]; trim: [{"kind", "prefix",
        "before"}]. Sent in calls of at most MOST_WRITE bytes (each a write of its own, in the order given: the puts,
        the deletes, the trims). A row too large for one call is refused here, before anything is sent."""
        for body in batches(put, delete, trim):
            self._call("POST", "/v1/admin/ops/rows", body)

    def minutes(self, since: int) -> list:
        """Every node's live-strip minutes after `since`: [[node, minute, kind, n], ...]."""
        return self._call("GET", f"/v1/admin/ops/minutes?since={int(since)}")


def batches(put=(), delete=(), trim=()) -> list[bytes]:
    """The calls' bodies of a change (Hub.change)."""
    empty = '{"put":[],"delete":[],"trim":[]}'
    out, batch, size = [], {"put": [], "delete": [], "trim": []}, len(empty)
    changes = [("put", p) for p in put] + [("delete", d) for d in delete] + [("trim", t) for t in trim]
    for what, item in changes:
        n = len(json.dumps(item, separators=(",", ":"))) + 1
        if len(empty) + n > MOST_WRITE:
            raise ValueError(f"a row of {n} bytes: {item.get('kind')} {item.get('key')}")
        if size + n > MOST_WRITE or sum(map(len, batch.values())) >= MOST_CHANGES:
            out.append(json.dumps(batch, separators=(",", ":")).encode())
            batch, size = {"put": [], "delete": [], "trim": []}, len(empty)
        batch[what].append(item)
        size += n
    if size > len(empty):
        out.append(json.dumps(batch, separators=(",", ":")).encode())
    return out


def writer(heartbeats: dict, me: str, now_ms: int) -> bool:
    """Whether `me` writes what is the mesh's: the first by name of the nodes whose page's heartbeat ({node: ms}) is
    fresh. With none fresh but its own, it does."""
    fresh = sorted(n for n, at in heartbeats.items() if now_ms - (at or 0) < HEARTBEAT_FRESH_MS)
    return bool(fresh) and fresh[0] == me


def heartbeats(rows) -> dict:
    """{node: when its page last wrote its heartbeat} of a list of node rows."""
    return {key[:-len("/admin")]: at for kind, key, at, _, _ in rows if kind == "node" and key.endswith("/admin")}


def node_parts(rows) -> dict:
    """{node: {part: (at, body)}} of a list of node rows (key NODE/PART)."""
    out = {}
    for kind, key, at, _, body in rows:
        if kind == "node" and "/" in key:
            node, _, part = key.rpartition("/")
            out.setdefault(node, {})[part] = (at, body)
    return out


def now_ms() -> int:
    return int(time.time() * 1000)


PACK_OVER = 4_000  # a value whose JSON is longer goes compressed (gzip, base64): {"gz": "..."}


def pack(value):
    """A value as a row's body: as it is, or a long one compressed."""
    import base64
    import gzip
    text = json.dumps(value, separators=(",", ":"))
    if len(text) <= PACK_OVER:
        return {"v": value}
    return {"gz": base64.b64encode(gzip.compress(text.encode(), 6, mtime=0)).decode()}


def unpack(body):
    """`pack`'s value again (None for a body that is neither)."""
    import base64
    import gzip
    if isinstance(body, dict) and "v" in body:
        return body["v"]
    if isinstance(body, dict) and isinstance(body.get("gz"), str):
        try:
            return json.loads(gzip.decompress(base64.b64decode(body["gz"])))
        except (ValueError, OSError):
            return None
    return None


# --- A value of any size ----------------------------------------------------------------------------------------------
# In one row (`pack`) while its body is at most MOST_BODY, else in pieces, rows of their own named by what they hold
# (NAME@HASH/I), which a reference {"h": HASH, "n": PIECES} names. The pieces go in before the row that names them, so a
# reader (one look at its copy of the mesh) finds the old value or the new one whole, never a mix, though they come in
# several writes; pieces the mesh's reference names already are not written again. Those of before stay one write longer
# (`piece_changes`): two pages may write at a handover.

def split(kind: str, name: str, value) -> tuple[dict, list]:
    """The value's reference and the rows of its pieces."""
    import base64
    import gzip
    import hashlib
    text = json.dumps(value, separators=(",", ":")).encode()
    data = base64.b64encode(gzip.compress(text, 6, mtime=0)).decode()
    pieces = [data[i:i + MOST_BODY - 100] for i in range(0, len(data), MOST_BODY - 100)]
    ref = {"h": hashlib.sha256(text).hexdigest()[:16], "n": len(pieces)}
    return ref, [{"kind": kind, "key": f"{name}@{ref['h']}/{i}", "body": {"p": p}} for i, p in enumerate(pieces)]


def join(bodies: dict, name: str, ref):
    """The value `ref` names, of `bodies` ({key: body} of its kind); KeyError while a piece is not there."""
    import base64
    import gzip
    if not isinstance(ref, dict) or not isinstance(ref.get("n"), int):
        raise KeyError(name)
    data = "".join(bodies[f"{name}@{ref.get('h')}/{i}"]["p"] for i in range(ref["n"]))
    return json.loads(gzip.decompress(base64.b64decode(data)))


def piece_keys(name: str, ref) -> set:
    return {f"{name}@{ref.get('h')}/{i}" for i in range(ref.get("n") or 0)} if isinstance(ref, dict) else set()


def piece_changes(kind: str, pieces: list, there: dict, named: set) -> tuple[list, list]:
    """(put, trim) for the new `pieces`, `there` the pieces in the mesh ({key: when written}) and `named` those its
    reference names now. Left out of the puts: a piece there and named. Trimmed: one neither named now nor new, and
    only as it was seen (`before`): one another page wrote again meanwhile stays."""
    new = {p["key"] for p in pieces}
    return ([p for p in pieces if p["key"] not in there or p["key"] not in named],
            [{"kind": kind, "prefix": k, "before": at + 1} for k, at in sorted(there.items()) if k not in named and k not in new])


def store(kind: str, name: str, value, rows_) -> tuple[list, list]:
    """The changes (put, trim) that make `value` the row NAME's; `rows_` the kind's rows in the mesh now."""
    body, pieces = pack(value), []
    if len(json.dumps(body, separators=(",", ":"))) > MOST_BODY:
        ref, pieces = split(kind, name, value)
        body = {"ref": ref}
    there = {key: at for k, key, at, _, _ in rows_ if k == kind and key.startswith(name + "@")}
    put, trim = piece_changes(kind, pieces, there, piece_keys(name, (bodies(rows_, kind).get(name) or {}).get("ref")))
    return put + [{"kind": kind, "key": name, "body": body}], trim


def load(bodies: dict, name: str):
    """`store`'s value again; None without it (or while a piece is missing)."""
    body = bodies.get(name)
    if isinstance(body, dict) and "ref" in body:
        try:
            return join(bodies, name, body["ref"])
        except (KeyError, TypeError, ValueError, OSError):
            return None
    return unpack(body)


def bodies(rows_, kind: str) -> dict:
    """{key: body} of a kind, of a list of rows."""
    return {key: body for k, key, _, _, body in rows_ if k == kind}


# --- Envelopes in append.db ----------------------------------------------------------------------------------------
# A node with `oy yo-store on` keeps the envelopes that wait (`message`) in append.db beside stray.db: tables row_N with the
# rows, end_N with what ended them, by the row's number (deleted, gone to stray.db, or let go of), `place` with the nodes they are
# for. By the number, never the id: one put again after its delete waits. A row on its way from one table to another is in
# both for a moment. While the node changes over, some lie in append.db and some in stray.db.
# An oy 0.10.0 or 0.10.1 has the same in yo.db, its tables of rows named yo_N. That one first: a later oy removes it before it starts,
# while those two leave an append.db alone that ended before the way back to it.
APPENDED = (("yo.db", "yo_"), ("append.db", "row_"))


def yo_attach(db, data: str, schema: str = "y") -> list[str]:
    """Attaches that file of the node to `db`, read only: the names of its tables of rows; none where it has none."""
    import os
    import sqlite3
    from urllib.parse import quote
    for name, prefix in APPENDED:
        path = os.path.join(data, name)
        if not os.path.isfile(path):
            continue
        try:
            db.execute(f"ATTACH ? AS {schema}", (f"file:{quote(path)}?mode=ro",))
            names = [r[0] for r in db.execute(f"SELECT name FROM {schema}.sqlite_master WHERE type = 'table'")]
        except sqlite3.OperationalError:
            if os.path.isfile(path):
                raise
            return []  # gone meanwhile: all of it is in stray.db again
        return sorted(n for n in names if n.startswith(prefix) and f"end_{n[len(prefix):]}" in names)
    return []


def yo_living(tables: list[str], schema: str = "y") -> str:
    """SQL: the rows that wait there, as (seq, id, device, from_node, to_node, received_at), ids as stray.db has them."""
    ends = " UNION ALL ".join(f"SELECT seq FROM {schema}.end_{n.split('_')[1]}" for n in tables)
    rows = " UNION ALL ".join(f"SELECT seq, id, device, place, received_at FROM {schema}.{n}" for n in tables)
    return (f"SELECT r.seq, CAST(r.id AS TEXT) AS id, lower(hex(r.device)) AS device, json_extract(p.place, '$.from') AS from_node,"
            f" json_extract(p.place, '$.to') AS to_node, r.received_at FROM ({rows}) r LEFT JOIN {schema}.place p ON p.n = r.place"
            f" WHERE r.seq NOT IN (SELECT seq FROM ({ends})) GROUP BY r.seq")


# --- A node's stray rows as sums --------------------------------------------------------------------------------------
# oy_node_stats.py `stray` names each row of nodes that left ("orphan") by a hash, so two holders' are counted once: a
# list that grows with the rows (15 Dec: 11,000 of a node that left, 100 KB packed; after the nodes got other names all
# of them), and a hash does not compress. Into the mesh go their sums: each orphan lives on two nodes (Murmur's parity),
# so each holder's count for half. The devices: the DEVICES with the most envelopes (the push backlog counts those over
# 50); the newest REPORTS. A node's "stray" row is a few KB then, whatever the node holds.
DEVICES, REPORTS = 400, 100
QUEUE_BANDS = (3_600_000, 6 * 3_600_000, 24 * 3_600_000, 7 * 24 * 3_600_000)


def stray_sums(part: dict) -> dict:
    """A node's stray rows with its orphans as sums, its devices' counts with half of them (as it is if it was)."""
    orphans = part.get("orphans") or {}
    if isinstance(orphans.get("messages"), dict):
        return part
    ages, devices, oldest = [0] * (len(QUEUE_BANDS) + 1), dict(part["messages"]["devices"]), None
    for _, device, received in orphans["messages"]:
        age = part["at_ms"] - (received or part["at_ms"])
        ages[next((i for i, edge in enumerate(QUEUE_BANDS) if age < edge), len(QUEUE_BANDS))] += 1
        devices[device] = devices.get(device, 0) + 0.5
        if received is not None and (oldest is None or received < oldest):
            oldest = received
    most = sorted(devices.items(), key=lambda kv: (-kv[1], kv[0]))[:DEVICES]
    return {**part, "messages": {**part["messages"], "devices": dict(most)},
            "orphans": {"messages": {"n": len(orphans["messages"]), "oldest": oldest, "ages": ages},
                        "blobs": {"n": len(orphans["blobs"]), "bytes": sum(size or 0 for _, size in orphans["blobs"])}},
            "reports": sorted(part["reports"], key=lambda r: -(r[4] or 0))[:REPORTS]}


def hour_sums(hours: dict) -> dict:
    """A node's rows at each hour's end ([its own (8), the orphans it holds (8)], oy_node_stats.py StrayHours) as 8
    numbers an hour, the orphans for half: 30 days of them stay within a row."""
    return {h: v if len(v) == 8 else [round(a + b / 2, 1) if b % 2 else a + b // 2 for a, b in zip(v[:8], v[8:])]
            for h, v in hours.items() if len(v) in (8, 16)}
