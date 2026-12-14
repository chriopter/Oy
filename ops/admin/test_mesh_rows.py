"""The admin page on every node: its rows in the mesh (rows.py) as the hub keeps them, who writes the mesh's own, the
incidents and their marks there (MeshStore), a node's figures into it (oy_node_stats Publish) and out again
(admin.mesh_nodes), the other nodes' Yos from the mesh's minutes, and the collector's slow figures computed by one
node and read by the others (users.py)."""
import json
import os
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


class FakeHub:
    """An environment's hub's rows as Oy keeps them (db/admin_rows.rs): set, new, max; delete; trim."""

    def __init__(self, node="hub-1", clock=lambda: T):
        self.node, self.clock, self.table, self.calls, self.put_keys = node, clock, {}, 0, []

    def usable(self):
        return True

    def rows(self, kinds, since=0):
        return {"node": self.node, "now": self.clock(),
                "rows": [[k, key, at, w, json.loads(body)] for (k, key), (at, w, body) in sorted(self.table.items())
                         if k in kinds and at >= since]}

    def change(self, put=(), delete=(), trim=(), most=None):
        self.calls += 1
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
        self.put("snapshot", "retention", now, rows.pack({"d1": [1, 2]}))
        self.put("snapshot", "events", now, rows.pack({"yo-in": {"days": [5] * 14, "year": [5] * 365, "total": 70,
                                                                 "hours": [0] * 24, "today": 5, "minutes": [0] * 60}}))
        self.put("snapshot", "meta", now, {"v": {"at": now, "keys": ["events", "retention"]}})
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
        self.put("snapshot", "retention", now - 10 * 60_000, rows.pack({"d1": [1, 2]}))
        hub = FakeHub(node="hub-2", clock=lambda: now)
        for (kind, key), value in [(("snapshot", "retention"), {"d1": [1, 2]})]:
            hub.table[(kind, key)] = (now, 0, json.dumps(rows.pack(value)))
        full = {"retention": {"d1": [1, 2]}, "signup_days": [[1, 2]], "total": 3, "users": [], "errors": {},
                "events": {"yo-in": {"days": [1] * 14, "year": [1] * 365, "total": 99, "hours": [0] * 24, "today": 1}}}
        with patch.object(self.users, "hub", return_value=dict(full)), patch.object(self.users, "write_detail"), \
                patch.object(self.users.rows, "Hub", return_value=hub):
            got = self.users.collect_env("live", now)
        self.assertEqual(got["total"], 3)
        written = {key for (kind, key) in hub.put_keys if kind == "snapshot"}
        self.assertIn("signup_days", written)
        self.assertNotIn("retention", written, "unchanged: not written again")
        self.assertNotIn("total", written, "a fast one: never in the mesh")
        keys = rows.unpack(json.loads(hub.table[("snapshot", "meta")][2]))["keys"]
        self.assertIn("retention", keys)
        self.assertNotIn("total", keys)
        self.assertIn("events", keys, "the events whole: their days, year and total")
        self.assertEqual(hub.calls, 1, "the changed keys and their list in one write")
        self.assertTrue((self.dir / "slow-live.json").exists(), "kept here too")


if __name__ == "__main__":
    unittest.main()
