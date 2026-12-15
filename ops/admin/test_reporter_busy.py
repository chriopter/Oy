"""A node busy with its disk (15 Dec: Murmur's hourly sweep on a node of 1 GB): its figures of the minute go out all the
same, the slow parts keep their last value; the page calls a node without young figures down only if the mesh does not
reach it either; and the scan of stray.db reads what came new, not every envelope."""
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import envs
import incidents
from test_incidents import MIN, T, node
from test_mesh_globe import GLOBE, SOURCE, STATS
from test_mesh_rows import load_admin
from test_mesh_stray import MEMBERS, NOW, ns, stray_dir

STRAY = {"messages": {"n": 1, "oldest": None, "ages": [0] * 5, "devices": {}}, "blobs": {"n": 0, "bytes": 0},
         "orphans": {"messages": [], "blobs": []}, "reports": [], "at_ms": NOW}


class Hub:
    def __init__(self):
        self.rows = {}

    def change(self, put=(), delete=(), trim=()):
        self.rows.update({p["key"]: p["body"] for p in put})


class ReporterTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.hub, self.free, self.minute = tmp.name, Hub(), threading.Event(), 0
        self.free.set()
        self.addCleanup(self.free.set)
        self.addCleanup(patch.stopall)
        publish = ns.Publish("x")
        publish.hub = self.hub
        self.counted = 0

        def slow(value):
            def f(*_a, **_k):
                self.free.wait(20)  # a read in "D": nothing ends it before the disk answers
                return value() if callable(value) else value
            return f

        def counts():
            self.counted += 1
            return {"http": [self.counted]}
        for name, value in {"_publish": {"p": publish}, "_parts": {}, "_scans": {"minute": None}, "ADMIN_SOCKET": "x", "PROBE_URL": "", "SCAN_EVERY": 1,
                            "status": lambda: {"id": "hub-1", "zone": "z", "role": "leader"}, "counts": slow(counts),
                            "holding": slow({"rows": {"message": 7}}), "stray": slow(STRAY), "units": lambda _n: {"oy.service": {"state": "active"}},
                            "health": lambda: {}, "failed_units": lambda: [], "system": lambda: {"load": [self.minute]}}.items():
            patch.object(ns, name, value, create=True).start()
        self.history = ns.History(os.path.join(self.dir, "probes.json"))

    def round(self):
        self.minute += 1
        began = time.monotonic()
        with patch.object(ns.time, "time", return_value=NOW / 1000 + self.minute * 60):
            ns.round_once(self.dir, self.history, {}, None, 0.3)
        return time.monotonic() - began, self.hub.rows["hub-1/now"]["v"]

    def test_the_minute_s_figures_never_wait_for_a_blocked_database(self):
        _, first = self.round()
        self.assertEqual((first["counts"], first["holding"]), ({"http": [1]}, {"rows": {"message": 7}}))
        self.free.clear()
        for _ in range(4):
            took, now = self.round()
            self.assertLess(took, 3)
            self.assertEqual((now["at_ms"], now["system"]["load"]), (NOW + self.minute * 60_000, [self.minute]), "each minute, this minute's")
            self.assertEqual((now["counts"], now["holding"]), ({"http": [1]}, {"rows": {"message": 7}}), "the last value")
        self.assertLessEqual({"counts", "holding", "stray"}, set(now["late"]), "said so")
        self.assertEqual(self.counted, 1, "one read waits, not one more each minute")
        self.free.set()
        time.sleep(0.3)
        self.round()
        self.assertGreaterEqual(self.round()[1]["counts"]["http"][0], 2)

    def test_blocked_from_the_start_it_reports_all_the_same(self):
        self.free.clear()
        took, now = self.round()
        self.assertLess(took, 3)
        self.assertEqual((now["id"], now["system"]), ("hub-1", {"load": [1]}))
        self.assertNotIn("counts", now)

    def test_a_part_that_fails_says_so_and_keeps_its_last_value(self):
        self.round()
        with patch.object(ns, "counts", side_effect=sqlite3.OperationalError("disk I/O error")):
            _, now = self.round()
        self.assertEqual((now["counts"], now["errors"]), ({"http": [1]}, {"counts": "disk I/O error"}))
        with patch.object(ns, "status", side_effect=OSError("no answer")):
            _, now = self.round()
        self.assertEqual((now["id"], now["zone"], now.get("role")), ("hub-1", "z", None), "its name stays, its role is not known")

    def test_only_the_scans_go_behind_every_other_read(self):
        unit = (ns.__file__.replace("ops/admin/oy_node_stats.py", "ops/deploy/oy_deploy/steps.py"))
        with open(unit) as f:
            text = f.read()
        text = text[text.index("def node_stats_unit"):text.index("def node_stats_socket")]
        self.assertNotIn("\nIOSchedulingClass=idle", text, "the whole reporter starved behind the hub's reads")


class ScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def test_the_kept_index_gives_the_same_figures_as_all_rows(self):
        data, index = stray_dir(self.dir, "hub-15"), os.path.join(self.dir, "index.db")
        me = lambda index_: ns.stray(NOW, "hub-15", MEMBERS, data, index_)  # noqa: E731
        self.assertEqual(me(index), me(None))
        db = sqlite3.connect(os.path.join(data, "stray.db"))
        db.execute("DELETE FROM message WHERE id = '2'")
        db.execute("INSERT INTO message VALUES ('7', 'hub-15', 'hub-1', 'cc', ?, 'e')", (NOW - 5,))
        db.execute("INSERT INTO message VALUES ('8', 'hub-15', 'hub-1', 'cc', NULL, 'e')")
        db.commit()
        self.assertEqual(me(index), me(None))
        # The last row gone and another in its place (SQLite gives its number again).
        db.execute("DELETE FROM message WHERE id IN ('7', '8')")
        db.execute("INSERT INTO message VALUES ('9', 'hub-9', 'hub-9', 'dd', ?, 'e')", (NOW - 4,))
        db.commit()
        self.assertEqual(me(index), me(None))
        # And of the same millisecond.
        db.execute("DELETE FROM message WHERE id = '9'")
        db.execute("INSERT INTO message VALUES ('10', 'hub-15', 'hub-9', 'ee', ?, 'e')", (NOW - 4,))
        db.commit()
        self.assertEqual(me(index), me(None))
        self.assertEqual(ns.stray(NOW, "hub-15", [*MEMBERS, "hub-9"], data, index), ns.stray(NOW, "hub-15", [*MEMBERS, "hub-9"], data, None))
        with open(index, "wb") as f:
            f.write(b"not a database")
        self.assertEqual(me(index), me(None), "a broken index is made again")
        db.close()

    def test_a_second_scan_does_not_read_the_envelopes_again(self):
        data, index = stray_dir(self.dir, "hub-1"), os.path.join(self.dir, "index.db")
        db = sqlite3.connect(os.path.join(data, "stray.db"))
        db.executemany("INSERT INTO message VALUES (?, 'hub-1', 'hub-14', 'aa', ?, ?)", [(f"m{i}", NOW - i, "e" * 3000) for i in range(6000)])
        db.commit()
        db.close()

        def read(fn):
            chars = lambda: int(open("/proc/self/io").read().split("rchar: ")[1].split()[0])  # noqa: E731
            before = chars()
            fn()
            return chars() - before
        size = os.path.getsize(os.path.join(data, "stray.db"))
        read(lambda: ns.stray(NOW, "hub-1", MEMBERS, data, index))
        self.assertLess(read(lambda: ns.stray(NOW, "hub-1", MEMBERS, data, index)), size / 10)
        self.assertLess(read(lambda: ns.holding(data)), size / 20)


class BusyTests(unittest.TestCase):
    """No young figures, but the mesh reaches the node: busy, yellow, no incident; not reached either: down, red."""

    def wrong(self, **kw):
        nodes = [node("hub-1"), node("hub-14", at_ms=T - 6 * MIN, **kw)]
        return list(incidents.conditions(nodes, None, [], [], T))

    def test_an_incident_only_if_the_mesh_does_not_reach_it(self):
        self.assertEqual(self.wrong(), ["node:hub-14"])
        self.assertEqual(self.wrong(reachable=False), ["node:hub-14"])
        self.assertEqual(self.wrong(reachable=True), [])

    def test_who_reaches_it(self):
        admin = load_admin()
        status = {"id": "hub-1", "node": "a", "at_ms": T, "peers": {"b": {"id": "hub-14", "online": True}, "c": {"id": "hub-15", "online": False}}}
        probe = lambda **ms: {"url": "x", "last": {"mesh": {k.replace("_", "-"): v for k, v in ms.items()}}}  # noqa: E731

        def seen(at, figures, status_=status, rows_=True):
            with patch.object(admin, "nodes", return_value=figures), patch.object(admin, "left_nodes", return_value=[]), \
                    patch.object(admin, "mesh", return_value=status_), patch.object(envs, "names", return_value=["live"]), \
                    patch.object(admin, "this_node", return_value="hub-1"), patch.object(admin, "mesh_rows", return_value={} if rows_ else None), \
                    patch.object(admin.time, "time", return_value=at / 1000):
                (_, got, _, _), = admin.incident_view()
            return [n["reachable"] for n in got]
        three = [node(n) for n in ("hub-1", "hub-14", "hub-15")]
        self.assertEqual(seen(T + MIN, three), [True, True, False])
        # This node busy: its own status late too. Its hub answers, and the others' probes get through.
        late = [node("hub-1", at_ms=T - 9 * MIN), node("hub-14", probe=probe(hub_1=2.0, hub_15=None)), node("hub-15", at_ms=T - 9 * MIN)]
        self.assertEqual(seen(T, late, {**status, "at_ms": T - 9 * MIN}), [True, False, False])
        self.assertEqual(seen(T, late, None, False), [True, False, False], "by the probe alone")
        self.assertEqual(seen(T + 10 * MIN, late, None, False), [False] * 3, "a probe of long ago says nothing")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_the_card_says_busy(self):
        pure = SOURCE[SOURCE.index("const ZONE_CITY = "):SOURCE.index("// </mesh-view>")] + \
            SOURCE[SOURCE.index("const RTT_REGIONS = "):].split("\n", 1)[0] + "\n" + STATS + GLOBE

        def show(online, **kw):
            status = {"node": "fra", "id": "hub-1", "at_ms": T, "peers": {"nrt": {"id": "hub-14", "online": online}}}
            figures = [{**node("hub-1"), "zone": "fra"}, {**node("hub-14", at_ms=T - 6 * MIN), "zone": "nrt", **kw}]
            script = pure + f"""
const now = {T}, mesh = meshView({json.dumps(status)}, now), stats = {json.dumps(figures)};
const v = meshGlobeView({{ stats, mesh, h: {{}}, range: 1, now }});
console.log(JSON.stringify([v.nodes.find((n) => n.id === "hub-14"), v.status, nodeBusy(stats[1], mesh.nodes, now)]));"""
            r = subprocess.run(["node", "-e", script], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[-900:])
            return json.loads(r.stdout)
        n, status, busy = show(True)
        self.assertEqual((n["state"], n["error"], status["text"], status["cls"], busy),
                         ("busy", "busy: no figures for 6 min, the mesh reaches it", "2/2 online", "warn", "busy: no figures for 6 min, the mesh reaches it"))
        # The page's own status late: the server's word on it.
        n, _, _ = show(False, reachable=True)
        self.assertEqual(n["state"], "busy")
        n, status, busy = show(False)
        self.assertEqual((n["state"], status["text"], status["cls"], busy), ("down", "1/2 online", "bad", None))


if __name__ == "__main__":
    unittest.main()
