"""The admin page on every node: its rows in the mesh (rows.py) as the hub keeps them, who writes the mesh's own, the
incidents and their marks there (MeshStore), a node's figures into it (oy_node_stats Publish) and out again
(admin.mesh_nodes), the other nodes' Yos from the mesh's minutes, and the collector's slow figures computed by one
node and read by the others (users.py)."""
import json
import os
import random
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import incidents  # noqa: E402
import rows  # noqa: E402
from testing import write_config  # noqa: E402


def load_admin():
    """admin.py as the page runs it, with a configuration of its own (its secrets made up)."""
    import importlib.util
    state = tempfile.mkdtemp()
    with patch.dict(os.environ, {"ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00",
                                 "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test", "STATE_DIRECTORY": state,
                                 "ADMIN_CONFIG": write_config(state)}):
        spec = importlib.util.spec_from_file_location("admin_under_test", Path(__file__).with_name("admin.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

T = 1_780_308_960_000


def rust(path: str, name: str) -> int:
    """A constant of the hub's source ("64 * 1024 + 1024")."""
    text = (Path(__file__).resolve().parents[2] / path).read_text()
    value = re.search(rf"pub const {name}: usize = ([0-9_ *+]+);", text)[1]
    return eval(value)  # noqa: S307 -- digits, * and + of our own source


HUB_BODY = rust("protocol/net/limits.rs", "MAX_BODY")  # every route's limit: 413 beyond
HUB_ROW, HUB_ROWS = rust("server/src/db/admin_rows.rs", "MOST_BODY"), rust("server/src/db/admin_rows.rs", "MOST_ROWS")


class FakeHub:
    """An environment's hub's rows as Oy keeps them (db/admin_rows.rs): set, new, max; delete; trim; its limits too."""

    def __init__(self, node="hub-1", clock=lambda: T):
        self.node, self.clock, self.table, self.calls, self.put_keys = node, clock, {}, 0, []

    def usable(self):
        return True

    def rows(self, kinds, since=0):
        return {"node": self.node, "now": self.clock(),
                "rows": [[k, key, at, w, json.loads(body)] for (k, key), (at, w, body) in sorted(self.table.items())
                         if k in kinds and at >= since]}

    def change(self, put=(), delete=(), trim=()):
        for body in rows.batches(put, delete, trim):
            if len(body) > HUB_BODY:
                raise OSError("HTTP 413")
            self.one_call(**json.loads(body))

    def one_call(self, put, delete, trim):
        self.calls += 1
        if len(put) + len(delete) + len(trim) > HUB_ROWS or any(
                len(json.dumps(p["body"], separators=(",", ":"))) > HUB_ROW for p in put):
            raise OSError("HTTP 413")
        for p in put:
            if p["kind"] == "node" and not p["key"].startswith(self.node + "/"):
                raise OSError("HTTP 403")
            key, mode, w = (p["kind"], p["key"]), p.get("mode", "set"), p.get("weight", 0)
            self.put_keys.append(key)
            if mode == "new" and key in self.table or mode == "max" and key in self.table and self.table[key][1] >= w:
                continue
            self.table[key] = (self.clock(), w, json.dumps(p["body"]))
        for d in delete:
            self.table.pop((d["kind"], d["key"]), None)
        for t in trim:
            for key in [k for k, v in self.table.items() if k[0] == t["kind"] and k[1].startswith(t.get("prefix", ""))
                        and v[0] < t["before"]]:
                del self.table[key]

    def minutes(self, since):
        return []


class RowsTests(unittest.TestCase):
    def test_the_first_fresh_page_by_name_writes_and_the_next_takes_over(self):
        beats = {"hub-9": T - 10_000, "hub-2": T - 20_000, "hub-1": T - rows.HEARTBEAT_FRESH_MS - 1}
        self.assertTrue(rows.writer(beats, "hub-2", T))
        self.assertFalse(rows.writer(beats, "hub-9", T))
        self.assertFalse(rows.writer(beats, "hub-1", T), "its own heartbeat is old: not it")
        self.assertFalse(rows.writer({}, "hub-1", T))

    def test_a_long_value_goes_compressed_and_comes_back_the_same(self):
        small, big = {"a": [1, 2]}, {"x": ["y" * 50] * 2000}
        self.assertEqual(rows.pack(small), {"v": small})
        self.assertIn("gz", rows.pack(big))
        self.assertLess(len(json.dumps(rows.pack(big))), 10_000)
        self.assertEqual(rows.unpack(rows.pack(big)), big)
        self.assertIsNone(rows.unpack({"gz": "not base64!"}))

    def test_every_call_is_within_the_hubs_limits_and_in_order(self):
        put = [{"kind": "level", "key": str(i), "body": {"p": "x" * (i * 97 % 9000)}} for i in range(900)]
        calls = rows.batches(put, [{"kind": "seen", "key": str(i)} for i in range(900)])
        self.assertLessEqual(max(map(len, calls)), rows.MOST_WRITE)
        self.assertLess(rows.MOST_WRITE, HUB_BODY)
        self.assertLess(rows.MOST_BODY, HUB_ROW)
        self.assertLess(rows.MOST_CHANGES, HUB_ROWS)
        parsed = [json.loads(c) for c in calls]
        self.assertEqual([p for c in parsed for p in c["put"]], put)
        self.assertLessEqual(max(len(c["put"]) + len(c["delete"]) for c in parsed), rows.MOST_CHANGES)
        self.assertRaises(ValueError, rows.batches, [put[0], {"kind": "x", "key": "y", "body": "z" * rows.MOST_WRITE}])

    def test_a_value_of_any_size_goes_in_pieces_and_is_never_a_mix(self):
        hub, rnd = FakeHub(), random.Random(1)
        big = {"days": {str(i): rnd.randbytes(40).hex() for i in range(4000)}}
        other = {"days": {str(i): rnd.randbytes(40).hex() for i in range(3000)}}
        here = lambda: rows.bodies(hub.rows(("version",))["rows"], "version")  # noqa: E731

        def put(value):
            put, trim = rows.store("version", "history", value, hub.rows(("version",))["rows"])
            hub.change(put=put, trim=trim)
            return put, trim
        put(big)
        self.assertGreater(len(here()), 3, "several rows")
        self.assertEqual(rows.load(here(), "history"), big)
        self.assertEqual(len(put(big)[0]), 1, "the pieces there already: not written again")
        # A write that fails half way: the value of before, whole.
        fails = patch.object(hub, "one_call", side_effect=[None, OSError("HTTP 503")])
        with fails, self.assertRaises(OSError):
            put(other)
        self.assertEqual(rows.load(here(), "history"), big)
        put(other)
        self.assertEqual(rows.load(here(), "history"), other)
        put({"days": {}})
        put({"days": {}})
        self.assertEqual((rows.load(here(), "history"), len(here())), ({"days": {}}, 1), "small again: its pieces gone")

    def test_two_pages_writing_at_a_handover_leave_a_whole_value(self):
        rnd, now = random.Random(3), [T]
        hub = FakeHub(clock=lambda: now[0])
        values = [{str(i): rnd.randbytes(40).hex() for i in range(3000)} for _ in range(3)]
        changes = lambda v: rows.store("version", "history", v, hub.rows(("version",))["rows"])  # noqa: E731

        def write(change):
            now[0] += 1000
            hub.change(put=change[0], trim=change[1])
        load = lambda: rows.load(rows.bodies(hub.rows(("version",))["rows"], "version"), "history")  # noqa: E731
        write(changes(values[0]))
        # Both looked at the same rows: each one's value is whole after its write, whoever comes last.
        for a, b in ((values[1], values[2]), (values[0], values[1]), (values[1], values[0])):
            first, second = changes(a), changes(b)
            write(first)
            self.assertEqual(load(), a)
            write(second)
            self.assertEqual(load(), b)

    def test_a_nodes_stray_rows_are_a_few_kb_whatever_it_holds(self):
        # 15 Dec: 112 KB packed, of rows of one node that left; after the nodes got other names it is all of them.
        rnd = random.Random(2)
        h = lambda: rnd.randbytes(6).hex()  # noqa: E731
        devices = [h() for _ in range(5000)]
        part = {"at_ms": T, "id": "hub-1", "members": ["hub-1"], "messages": {"n": 10, "oldest": T - 5, "ages": [10, 0, 0, 0, 0],
                "devices": {d: 1 for d in devices}}, "blobs": {"n": 1, "bytes": 2},
                "orphans": {"messages": [[h(), rnd.choice(devices), T - rnd.randint(0, 10**9)] for _ in range(80_000)],
                            "blobs": [[h(), 1000] for _ in range(9000)]},
                "reports": [[rnd.randbytes(16).hex(), rnd.randbytes(16).hex(), rnd.randbytes(16).hex(), 1, T - i] for i in range(500)]}
        sums = rows.stray_sums(part)
        self.assertLess(len(json.dumps(rows.pack(sums))), 30_000)
        o = sums["orphans"]
        self.assertEqual((o["messages"]["n"], sum(o["messages"]["ages"]), o["blobs"]), (80_000, 80_000, {"n": 9000, "bytes": 9_000_000}))
        self.assertEqual(rows.stray_sums(sums), sums, "as it is, if it was")
        # Two nodes hold them: the mesh's count is each once.
        merged = load_admin().merge_stray([sums, {**sums, "id": "hub-2"}], T)
        self.assertEqual((merged["messages"], merged["blobs"][0]), (10 + 10 + 80_000, 1 + 1 + 9000))

    def test_a_nodes_parts_and_its_pages_heartbeat(self):
        got = [["node", "hub-1/now", 5, 0, {"v": 1}], ["node", "hub-1/admin", 6, 0, {"v": {}}],
               ["node", "hub-2/probe", 7, 0, {"v": 2}], ["seen", "12", 8, 0, {"v": 1}]]
        self.assertEqual(rows.node_parts(got), {"hub-1": {"now": (5, {"v": 1}), "admin": (6, {"v": {}})},
                                                "hub-2": {"probe": (7, {"v": 2})}})
        self.assertEqual(rows.heartbeats(got), {"hub-1": 6})

    def test_a_hub_of_a_release_before_is_unavailable(self):
        self.assertRaises(rows.Unavailable, rows.Hub("/nonexistent/admin.sock").rows, ("node",))


class MeshStoreTests(unittest.TestCase):
    def setUp(self):
        self.hub = FakeHub()
        self.store = incidents.MeshStore(lambda env: self.hub)

    def test_an_incident_of_a_round_is_in_the_mesh_with_an_id_of_its_own_and_its_mark_apart(self):
        wrong = {"node:hub-2": {"kind": "node", "nodes": ["hub-2"], "cause": "hub-2 does not report", "delay": 0}}
        self.store.seen_now("live", wrong, T, ())
        self.store.seen_now("live", wrong, T + 60_000, ())
        listed = self.store.list("live")
        self.assertEqual(len(listed), 1)
        i = listed[0]
        self.assertEqual((i["kind"], i["nodes"], i["end"], i["seen"]), ("node", ["hub-2"], None, False))
        self.assertTrue(0 < i["id"] < 2**53)
        self.assertEqual([k for (kind, k) in self.hub.table if kind == "incident"], [str(i["id"])])
        # Marked seen: a row of its own; the loop writing the incident again keeps it.
        self.assertTrue(self.store.mark("live", i["id"], True))
        self.store.seen_now("live", wrong, T + 120_000, ())
        self.assertTrue(self.store.list("live")[0]["seen"])
        self.assertFalse(self.store.mark("live", 7, True), "no such incident")
        # Gone for two rounds: closed; another page reading the mesh sees the same.
        self.store.seen_now("live", {}, T + 300_000, ())
        other = incidents.MeshStore(lambda env: self.hub)
        self.assertEqual(other.list("live")[0]["end"], T + 120_000)
        # Pruned after its time: its mark goes with it.
        self.store.prune(T + incidents.KEEP_MS + 1_000_000, "live")
        self.assertEqual(self.hub.table, {})

    def test_the_journals_incidents_go_in_once_and_unchanged_ones_are_not_written_again(self):
        events = {"hub-1": [[T - 3_600_000, "leader", "hub-2", T - 3_600_000], [T, "noread", "hub-2", T + 9_000],
                            [T + 11_000, "leader", "hub-1", T + 11_000]]}
        found = incidents.detect(events, T + 3_600_000)
        self.store.found("live", found, None, T + 3_600_000)
        calls = self.hub.calls
        self.store.found("live", found, None, T + 3_600_000)
        self.assertEqual(self.hub.calls, calls, "nothing changed: nothing written")
        self.store.found("live", incidents.detect(events, T + 3_660_000), None, T + 3_660_000)
        self.assertEqual(self.hub.calls, calls, "a closed one seen again a minute later: not written each minute")
        self.assertEqual([i["kind"] for i in self.store.list("live")], ["mesh"])


class LiveFromMinutesTests(unittest.TestCase):
    def test_the_other_nodes_yos_come_one_event_each_once_noted(self):
        admin = load_admin()
        seen = {}
        first = [["hub-2", 100, "yo-in", 3], ["hub-1", 100, "yo-in", 5], ["hub-2", 100, "http", 9]]
        idle = {}
        admin.live_from_minutes(idle, [], "hub-1")
        self.assertEqual(len(admin.live_from_minutes(idle, [["hub-2", 100, "yo-in", 2]], "hub-1")), 2,
                         "after an empty look the first Yos come")
        seen = {}
        self.assertEqual(admin.live_from_minutes(seen, first, "hub-1"), [], "the first look only notes them")
        more = [["hub-2", 100, "yo-in", 5], ["hub-2", 101, "bot-yo", 1], ["hub-1", 100, "yo-in", 9]]
        got = [json.loads(e[len(b"data: "):]) for e in admin.live_from_minutes(seen, more, "hub-1")]
        self.assertEqual(got, [{"k": "yo", "n": "hub-2"}] * 2 + [{"k": "bot", "n": "hub-2"}])


class NodeFiguresTests(unittest.TestCase):
    def test_a_nodes_parts_go_in_when_they_changed_and_come_out_as_its_node_json(self):
        import oy_node_stats as ns
        hub = FakeHub(node="hub-2", clock=lambda: int(time.time() * 1000))
        pub = ns.Publish("/nonexistent")
        pub.hub = hub
        out = {"id": "hub-2", "at_ms": T, "role": "follower", "events": [[T, "start", "", T]],
               "probe": {"url": "https://hub.example.org/x", "last": {"warm": 9.5, "mesh": {"hub-1": 1.0}}, "step": 10}}
        with patch.object(ns, "_publish", {"p": pub}), patch.object(ns, "ADMIN_SOCKET", "/nonexistent"):
            ns.publish(out, {"step": 10, "start_min": 5, "edge": [], "cold": [], "mesh": {}}, None)
            calls = hub.calls
            ns.publish(out, {"step": 10, "start_min": 5, "edge": [], "cold": [], "mesh": {}}, None)
            self.assertEqual(hub.calls, calls, "unchanged: nothing written")
        self.assertEqual(sorted(k for _, k in hub.table), ["hub-2/events", "hub-2/now", "hub-2/probe"])
        admin = load_admin()
        parts = rows.node_parts(hub.rows(("node",))["rows"])
        n = admin.mesh_node("hub-2", parts["hub-2"], "region-2")
        self.assertEqual((n["name"], n["role"], n["zone"], n["events"]), ("hub-2", "follower", "region-2", out["events"]))
        self.assertEqual(n["probe"]["last"]["warm"], 9.5)
        self.assertEqual(n["probe"]["start_min"], 5)
        # Another node's key: refused by its hub (a node writes its own only).
        self.assertRaises(OSError, hub.change, [{"kind": "node", "key": "hub-1/now", "body": {"v": 1}}])

    def test_many_events_keep_the_newest(self):
        import oy_node_stats as ns
        events = [[T + i, "leader", "hub-1", T + i] for i in range(10_000)]
        kept = ns.newest_events(events)
        self.assertLessEqual(len(json.dumps(kept, separators=(",", ":"))), ns.EVENTS_MOST)
        self.assertEqual(kept[-1], events[-1])


class MigrationTests(unittest.TestCase):
    def test_the_version_history_of_before_fills_what_the_mesh_lacks_and_its_file_goes(self):
        admin = load_admin()
        hub = FakeHub()
        hub.table[("node", "hub-1/admin")] = (T, 0, json.dumps({"v": {}}))
        # A page of this release began the history already: today's bucket is its.
        hub.table[("version", "history")] = (T, 0, json.dumps(rows.pack({"days": {"20": [9, 0, 0, 0]}, "hours": {},
                                                                         "build_days": {}, "build_hours": {}})))
        Path(admin.VERSIONS_FILE).write_text(json.dumps({"live": {"19": [1, 2, 3, 4], "20": [0, 0, 0, 0]}, "dev": {}}))
        with patch.object(admin, "mesh_hub", return_value=hub):
            admin.migrate_files()
        h = rows.unpack(json.loads(hub.table[("version", "history")][2]))
        self.assertEqual(h["days"], {"19": [1, 2, 3, 4], "20": [9, 0, 0, 0]})
        self.assertTrue(Path(admin.VERSIONS_FILE + ".migrated").exists())


    def test_an_incident_another_page_found_gives_way_to_the_kept_one_also_on_a_second_try(self):
        admin, hub = load_admin(), FakeHub()
        hub.table[("node", "hub-1/admin")] = (T, 0, json.dumps({"v": {}}))
        v = {"source": "journal", "key": "", "kind": "hub", "start": T, "end": T + 9000, "last": T + 9000,
             "nodes": ["hub-2"], "cause": "found", "planned": False}
        hub.table[("incident", "4242")] = (T, 0, json.dumps({"v": v}))
        hub.table[("incident", "5")] = (T, 0, json.dumps({"v": {**v, "nodes": ["hub-3"]}}))
        path = os.path.join(os.path.dirname(admin.DONE_FILE), "incidents.db")
        with patch.object(admin.incidents, "state_path", return_value=path), patch.object(admin, "mesh_hub", return_value=hub):
            store = incidents.Store(path)
            with store.db() as db:
                for id_ in (7, 8):  # 8: a moment after 7, on the same node (both kept: never compared with each other)
                    db.execute("INSERT INTO incident VALUES (?, 'live', 'journal', '', 'hub', ?, ?, ?, '[\"hub-2\"]', 'kept', 0, 1)",
                               (id_, T + id_, T + 9000, T + 9000))
            ids = lambda: sorted(k for kind, k in hub.table if kind == "incident")  # noqa: E731
            # The first try ends after its puts.
            trimmed = patch.object(hub, "change", side_effect=lambda put=(), delete=(), trim=(), real=hub.change: (
                real(put=put), (_ for _ in ()).throw(OSError("HTTP 503"))) if delete else real(put=put, trim=trim))
            with trimmed:
                admin.migrate_files()
            self.assertEqual(ids(), ["4242", "5", "7", "8"])
            self.assertTrue(os.path.exists(path), "not taken in yet")
            admin.migrate_files()
            self.assertEqual(ids(), ["5", "7", "8"])
            self.assertFalse(os.path.exists(path))


class ViewerTests(unittest.TestCase):
    def test_handed_web_calls_never_and_a_services_secrets_by_name_only(self):
        import users
        db = sqlite3.connect(":memory:")
        db.executescript("""CREATE TABLE service_hook (id TEXT, request TEXT);
            INSERT INTO service_hook VALUES ('a', '{"headers": {"authorization": "x"}}');
            CREATE TABLE service_secret (service TEXT, name TEXT, value TEXT);
            INSERT INTO service_secret VALUES ('bot', 'API_KEY', 's3cret');""")
        got = {t["name"]: t for t in users.tables(db)}
        self.assertNotIn("service_hook", got)
        self.assertEqual(got["service_secret"]["rows"], [["bot", "API_KEY", "<hidden>"]])


class LightCollectorTests(unittest.TestCase):
    """What the collector leaves out or reads once gives the same figures."""

    def test_the_answer_times_read_once_are_each_range_s_own(self):
        import users
        rnd, hour = random.Random(4), 500_000
        db = sqlite3.connect("file::memory:", uri=True)
        db.execute("ATTACH DATABASE ':memory:' AS synchronized")
        db.execute("CREATE TABLE synchronized.stat_hist (node TEXT, hour INTEGER, kind TEXT, hist TEXT)")
        db.execute("CREATE TABLE synchronized.stat_hist_day (node TEXT, day INTEGER, kind TEXT, hist TEXT)")
        text = lambda: ",".join(f"{b}:{rnd.randint(1, 9)}" for b in sorted(rnd.sample(range(1401), 20)))  # noqa: E731
        db.executemany("INSERT INTO synchronized.stat_hist VALUES (?, ?, ?, ?)", [
            (n, h, k, text()) for n in ("a", "b") for h in (*range(hour - 30, hour), hour - 167, hour - 168, hour - 400, hour - 800)
            for k in ("ping", "send")])
        db.execute("INSERT INTO synchronized.stat_hist_day VALUES ('a', 1, 'ping', '3:5,2000:7')")

        def plain(hours):  # each range read on its own, as before
            hists = {}
            q = "SELECT node, kind, hist FROM synchronized.stat_hist WHERE hour > ?"
            found = db.execute(q, (hour - hours if hours else -1,)).fetchall()
            found += db.execute("SELECT node, kind, hist FROM synchronized.stat_hist_day").fetchall() if not hours else []
            for node, kind, t in found:
                for who in (node, ""):
                    h = hists.setdefault(who, {}).setdefault(kind, {})
                    for part in t.split(","):
                        i, n = map(int, part.split(":"))
                        if i < 1401:
                            h[i] = h.get(i, 0) + n
            return {w: {k: [sum(h.values()), *(users.hist_quantile(h, q) for q in (.5, .9, .99))] for k, h in ks.items()}
                    for w, ks in hists.items()}
        self.assertEqual(users.answer_ranges(db, hour), {"-1": plain(2), "1": plain(24), "7": plain(168), "30": plain(720), "0": plain(None)})
        db.close()

    def test_a_node_nobody_looks_at_collects_every_five_minutes_unless_it_writes(self):
        import users
        with tempfile.TemporaryDirectory() as d:
            now = int(time.time() * 1000)
            os.makedirs(os.path.join(d, "murmur"))
            db = sqlite3.connect(os.path.join(d, "murmur", "app.db"))
            db.execute("CREATE TABLE ops_row (kind TEXT, key TEXT, at INTEGER, weight INTEGER, body TEXT, PRIMARY KEY (kind, key))")
            db.executemany("INSERT INTO ops_row VALUES ('node', ?, ?, 0, '{}')", [("hub-1/admin", now), ("hub-2/admin", now)])
            db.commit()
            made = Path(d, "users.json")
            made.write_text("{}")

            def idle(node, ago_s=60):
                os.utime(made, (now / 1000 - ago_s,) * 2)
                env = {"name": "live", "data": os.path.join(d, "murmur"), "node": node}
                with patch.object(users, "OUT", str(made)), patch.object(users.envs, "all", return_value=[env]), \
                        patch.dict(os.environ, {"ADMIN_REQUEST_FILE": os.path.join(d, "want")}):
                    return users.idle(now)
            self.assertTrue(idle("hub-2"))
            self.assertFalse(idle("hub-1"), "the writer: each minute")
            self.assertFalse(idle("hub-2", 295), "its five minutes over")
            Path(d, "came").touch()
            self.assertFalse(idle("hub-2"), "a page came: at once")
            os.utime(Path(d, "came"), (1, 1))
            self.assertTrue(idle("hub-2"))
            Path(d, "viewed").touch()
            self.assertFalse(idle("hub-2"), "looked at: each minute")
            db.close()


class SlowFiguresTests(unittest.TestCase):
    """users.py: the slow figures computed by the writer and put into the mesh; another node merges them with its own
    fast ones and computes nothing slow."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.data = self.dir / "murmur"
        self.data.mkdir()
        db = sqlite3.connect(self.data / "app.db")
        db.executescript("""CREATE TABLE ops_row (kind TEXT NOT NULL, key TEXT NOT NULL, at INTEGER NOT NULL,
            weight INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL, PRIMARY KEY (kind, key)) WITHOUT ROWID;""")
        db.commit()
        db.close()
        env = patch.dict(os.environ, {"ADMIN_LEVELS_DIR": str(self.dir), "ADMIN_USERS_FILE": str(self.dir / "users.json"),
                                      "ADMIN_REQUEST_FILE": str(self.dir / "want"),
                                      "ADMIN_CONFIG": write_config(self.dir, live={"data": str(self.data), "node": "hub-2",
                                                                                   "admin_socket": "/x"})})
        env.start()
        self.addCleanup(env.stop)
        import importlib
        import users
        self.users = importlib.reload(users)

    def put(self, kind, key, at, body):
        db = sqlite3.connect(self.data / "app.db")
        db.execute("INSERT OR REPLACE INTO ops_row VALUES (?, ?, ?, 0, ?)", (kind, key, at, json.dumps(body)))
        db.commit()
        db.close()

    def test_a_node_that_does_not_write_takes_the_meshs_slow_figures_and_computes_only_the_fast(self):
        now = int(time.time() * 1000)
        self.put("node", "hub-1/admin", now, {"v": {}})  # hub-1's page writes the mesh's
        self.put("node", "hub-2/admin", now, {"v": {}})
        refs = {}
        for key, value in (("retention", {"d1": [1, 2]}), ("events", {"yo-in": {
                "days": [5] * 14, "year": [5] * 365, "total": 70, "hours": [0] * 24, "today": 5, "minutes": [0] * 60}})):
            refs[key], pieces = rows.split("snapshot", key, value)
            for p in pieces:
                self.put("snapshot", p["key"], now, p["body"])
        self.put("snapshot", "meta", now, {"v": {"at": now, "refs": refs}})
        fast = {"total": 3, "events": {"yo-in": {"hours": [1] * 24, "today": 9, "minutes": [2] * 60}}, "errors": {}}
        with patch.object(self.users, "hub", side_effect=lambda name, path, fast_=False, **kw: fast if kw.get("fast") else self.fail("slow")) as h:
            got = self.users.collect_env("live", now)
        self.assertEqual(h.call_args.kwargs, {"fast": True})
        self.assertEqual((got["retention"], got["total"]), ({"d1": [1, 2]}, 3))
        e = got["events"]["yo-in"]
        self.assertEqual((e["today"], e["days"][-1], e["year"][-1], e["days"][0], e["hours"][0]), (9, 9, 9, 5, 1))

    def test_the_writer_computes_them_and_puts_only_what_changed_into_the_mesh(self):
        now = int(time.time() * 1000)
        self.put("node", "hub-2/admin", now, {"v": {}})
        ref, pieces = rows.split("snapshot", "retention", {"d1": [1, 2]})
        self.put("snapshot", pieces[0]["key"], now - 40 * 60_000, pieces[0]["body"])
        self.put("snapshot", "meta", now - 40 * 60_000, {"v": {"at": now - 40 * 60_000, "refs": {"retention": ref}}})
        hub = FakeHub(node="hub-2", clock=lambda: now)
        full = {"retention": {"d1": [1, 2]}, "signup_days": [[1, 2]], "total": 3, "users": [], "errors": {},
                "events": {"yo-in": {"days": [1] * 14, "year": [1] * 365, "total": 99, "hours": [0] * 24, "today": 1}}}
        with patch.object(self.users, "hub", return_value=dict(full)), patch.object(self.users, "write_detail"), \
                patch.object(self.users.rows, "Hub", return_value=hub):
            got = self.users.collect_env("live", now)
        self.assertEqual(got["total"], 3)
        written = [key.partition("@")[0] for (kind, key) in hub.put_keys if kind == "snapshot"]
        self.assertIn("signup_days", written)
        self.assertNotIn("retention", written, "unchanged: not written again")
        self.assertNotIn("total", written, "a fast one: never in the mesh")
        self.assertEqual(written[-1], "meta", "the list that names them last")
        refs = rows.unpack(json.loads(hub.table[("snapshot", "meta")][2]))["refs"]
        self.assertIn("retention", refs)
        self.assertNotIn("total", refs)
        self.assertIn("events", refs, "the events whole: their days, year and total")
        self.assertTrue((self.dir / "slow-live.json").exists(), "kept here too")


if __name__ == "__main__":
    unittest.main()
