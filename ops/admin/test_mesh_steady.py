"""The Mesh card stays steady (app.js keepMesh, meshView, nodeState, meshGlobeView in node; admin.py mesh_rows): what a
page does not know now, a status file of an idle node, a read that failed, an answer of another node's page, never
shows a node "not reachable"; red is only one whose own figures stopped coming more than 3 minutes ago."""
import json
import shutil
import subprocess
import unittest
from unittest.mock import patch

import rows
from test_mesh_globe import GLOBE, NOW, SOURCE, STATS, THREE
from test_mesh_rows import FakeHub, load_admin

PURE = SOURCE[SOURCE.index("const ZONE_CITY = "):SOURCE.index("// </mesh-view>")] + \
    SOURCE[SOURCE.index("const RTT_REGIONS = "):].split("\n", 1)[0] + "\n" + STATS + GLOBE
NODES = {"fra": "hub-2", "nrt": "hub-4", "ord": "hub-5"}


def status(zone, at_ms, down=()):
    """status.json as the page of the node in `zone` has it."""
    return {"node": zone, "id": NODES[zone], "at_ms": at_ms, "peers": {
        z: {"id": i, "online": z not in down, "rtt_ms": 90 if z not in down else None, "last_ok_ms": at_ms, "error": None}
        for z, i in NODES.items() if z != zone}}


def figures(at_ms):
    return [{**n, "at_ms": at_ms} for n in THREE]


def show(*answers):
    """The card after each of the answers of /stats.json, as the page folds them in: [view or None]."""
    script = PURE + """
const out = []; let kept = null;
for (const s of JSON.parse(require("fs").readFileSync(0, "utf8"))) {
  kept = keepMesh(kept, s, s.env || "yo");
  out.push(meshGlobeView({ stats: kept.nodes, mesh: meshView(kept.mesh, kept.now), h: {}, range: 1, now: kept.now }));
}
console.log(JSON.stringify(out));"""
    r = subprocess.run(["node", "-e", script], input=json.dumps(answers), capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-1500:]
    return json.loads(r.stdout)


def states(v):
    return {n["id"]: n["state"] for n in v["nodes"]}


OK = {"hub-2": "ok", "hub-4": "ok", "hub-5": "ok"}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class SteadyTests(unittest.TestCase):
    def steady(self, v):
        self.assertEqual((states(v), v["status"]["text"], v["status"]["cls"]), (OK, "3/3 online", "ok"))
        self.assertFalse(any(p["down"] for p in v["pairs"]), v["pairs"])

    def test_a_page_opened_on_an_idle_node_whose_status_is_half_a_minute_old(self):
        # 15 Dec: "0/3 online", every node "not reachable", every line "timeout", with all three fine.
        self.steady(show({"now_ms": NOW, "nodes": figures(NOW - 40_000), "mesh": status("fra", NOW - 29_000)})[0])

    def test_another_node_s_page_answers_in_the_middle_of_it(self):
        none = [{"id": i, "zone": z, "unreachable": "no figures in the mesh"} for z, i in (("nrt", "hub-4"), ("fra", "hub-2"))]
        for answer in (
                {"mesh": status("nrt", NOW - 29_000), "nodes": figures(NOW - 70_000)},  # idle until now, its copy a moment behind
                {"mesh": None, "nodes": None},  # just started: it has read nothing yet
                {"mesh": None, "nodes": []},
                {"mesh": status("ord", NOW - 1000), "nodes": [THREE[1], *none]}):
            got = show({"now_ms": NOW - 3000, "nodes": figures(NOW - 20_000), "mesh": status("fra", NOW - 4000)},
                       {"now_ms": NOW, **answer}, {"now_ms": NOW + 3000, "nodes": figures(NOW), "mesh": status("fra", NOW)})
            for v in got:
                self.steady(v)

    def test_an_answer_without_the_nodes_keeps_them(self):
        # (Every 3 s the page asks for its server's figures alone, the nodes' every 30 s.)
        self.steady(show({"now_ms": NOW, "nodes": figures(NOW), "mesh": status("fra", NOW)},
                         {"now_ms": NOW + 3000, "mesh": status("fra", NOW)})[1])

    def test_nothing_known_yet_is_loading_never_not_reachable(self):
        for s in ({"now_ms": NOW, "nodes": None, "mesh": None}, {"now_ms": NOW, "nodes": [], "mesh": None}):
            self.assertEqual(show(s), [None])
        v = show({"now_ms": NOW, "nodes": None, "mesh": status("fra", NOW - 999_000)})[0]  # a status file of long ago
        self.assertEqual({n["state"] for n in v["nodes"]}, {"loading"})
        self.assertEqual((v["status"]["text"], v["status"]["cls"]), ("loading…", ""))
        self.assertFalse(any(p["down"] for p in v["pairs"]))

    def test_red_is_a_node_whose_own_figures_are_old_and_the_others_stay(self):
        old = [THREE[0], {**THREE[1], "at_ms": NOW - 181_000}, THREE[2]]
        v = show({"now_ms": NOW, "nodes": old, "mesh": status("fra", NOW, down=("ord",))})[0]
        self.assertEqual(states(v), {**OK, "hub-5": "down"})
        self.assertEqual((v["status"]["text"], v["status"]["cls"]), ("2/3 online", "bad"))
        # One that never said anything and that the mesh does not see: said, not counted, not red either.
        never = [THREE[0], {"id": "hub-5", "zone": "ord", "unreachable": "no figures in the mesh"}, THREE[2]]
        v = show({"now_ms": NOW, "nodes": never, "mesh": status("fra", NOW, down=("ord",))})[0]
        self.assertEqual((states(v)["hub-5"], v["status"]["text"], v["status"]["cls"]), ("quiet", "2/3 online", "warn"))
        # Seconds after it went, its figures still young: said, not red.
        v = show({"now_ms": NOW, "nodes": THREE, "mesh": status("fra", NOW, down=("ord",))})[0]
        self.assertEqual(states(v), {**OK, "hub-5": "unsure"})
        self.assertEqual((v["status"]["text"], v["status"]["cls"]), ("3/3 online", "warn"))

    def test_ages_by_the_server_s_clock_not_the_browser_s(self):
        # keepMesh takes the answer's own time: a phone whose clock is 10 minutes off, or a tab back after an hour, whose
        # kept figures are drawn before the next answer.
        got = show({"now_ms": NOW - 3_600_000, "nodes": figures(NOW - 3_600_000), "mesh": status("fra", NOW - 3_600_000)},
                   {"now_ms": NOW, "nodes": figures(NOW - 5000), "mesh": status("fra", NOW - 28_000)})
        for v in got:
            self.steady(v)
        self.assertNotRegex(SOURCE[SOURCE.index("const drawGlobe = "):SOURCE.index("let statsBusy")], r"Date\.now")

    def test_another_environment_keeps_nothing_of_this_one(self):
        got = show({"now_ms": NOW, "nodes": figures(NOW), "mesh": status("fra", NOW)},
                   {"now_ms": NOW, "env": "dev", "nodes": None, "mesh": None})
        self.assertIsNone(got[1])


class FailedReadTests(unittest.TestCase):
    """admin.py: a read that fails says so (the page keeps what it shows); it is not "no node reports"."""

    def setUp(self):
        self.admin = load_admin()
        self.hub = FakeHub(clock=lambda: NOW)
        for n in THREE:
            self.hub.node = n["id"]
            self.hub.change(put=[{"kind": "node", "key": f"{n['id']}/now", "body": rows.pack(n)}])
        self.hub.node = "hub-2"
        env = {"name": "live", "label": "Live", "node": "hub-2", "nodes": [{"id": n["id"], "zone": n["zone"]} for n in THREE]}
        self.addCleanup(patch.stopall)
        patch.object(self.admin, "mesh_hub", return_value=self.hub).start()
        patch.object(self.admin.envs, "get", return_value=env).start()
        patch.object(self.admin.envs, "names", return_value=["live"]).start()

    def fails(self):
        return patch.object(self.hub, "rows", side_effect=rows.Unavailable("timed out"))

    def test_a_failed_read_keeps_the_last_and_before_any_is_no_answer(self):
        with self.fails():
            self.assertRaises(rows.Unavailable, self.admin.mesh_nodes, "live")
            self.assertIsNone(self.admin.stats_now("live")["nodes"], "not read: said so, no node \"unreachable\"")
            self.assertFalse(self.admin.i_write("live"), "nor does this page write the mesh's")
            self.assertIsNone(self.admin.incident_writer("live"))
            self.assertEqual(self.admin.incident_view(), [], "no incident of a read that failed")
        self.admin._mesh_cache.clear()
        self.assertEqual([n.get("unreachable") for n in self.admin.mesh_nodes("live")], [None] * 3)
        self.admin._mesh_cache.clear()
        with self.fails():
            self.assertEqual([n["id"] for n in self.admin.mesh_nodes("live")], ["hub-4", "hub-5", "hub-2"])

    def test_the_answer_says_its_time(self):
        with patch.object(self.admin.time, "time", return_value=NOW / 1000):
            self.assertEqual(self.admin.stats_now("live")["now_ms"], NOW)

    def test_a_failed_read_never_takes_the_version_history_for_empty(self):
        snapshot = {"at": NOW, "collected": {"live": NOW}, "live": {"versions_day": {"current": 1}, "apps_today": [["ios/1", 1]]}}
        self.hub.change(put=[{"kind": "version", "key": "history", "body": rows.pack({"days": {"1": [1, 2, 3, 4]}})}])
        with self.fails(), patch.object(self.admin, "history_save", side_effect=AssertionError("nothing to save")):
            self.assertEqual(self.admin.version_days(snapshot, NOW)["live"]["version_days"], {})
        self.admin._mesh_cache.clear()
        with patch.object(self.admin, "history_save"):
            self.assertIn("1", self.admin.version_days(snapshot, NOW)["live"]["version_days"])


if __name__ == "__main__":
    unittest.main()
