"""The Mesh card (app.js's pure part, run in node) and the mesh part of stats.json: an environment's members from its
status file (by zone, shown by city), each line the round trip of both directions, green or red; a stale file makes
everything red."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from testing import write_config

SOURCE = (Path(__file__).with_name("app.js")).read_text()
FN = SOURCE[SOURCE.index("// <mesh-view>"):SOURCE.index("// </mesh-view>")]
HISTORY_FN = SOURCE[SOURCE.index("// <mesh-history-view>"):SOURCE.index("// </mesh-history-view>")]
NOW = 1_800_000_000_000


def up(rtt):
    return {"online": True, "rtt_ms": rtt, "last_ok_ms": NOW - 1000, "error": None}


DOWN = {"online": False, "rtt_ms": None, "last_ok_ms": NOW - 60000, "error": "ping timed out"}
STATUS = {"node": "cdg", "version": "0.1.0", "at_ms": NOW - 1000, "peers": {
    "sin": {**up(252.0), "view": {"cdg": up(254.0), "nbg1": DOWN}},
    "nbg1": {**up(107.0), "view": {"cdg": up(106.0), "sin": DOWN}}}}


def view(status, now=NOW):
    script = FN + "\nconst c = JSON.parse(process.argv[1]);\nconsole.log(JSON.stringify(meshView(c.m, c.now)));\n"
    out = subprocess.run(["node", "-e", script, json.dumps({"m": status, "now": now})], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class MeshViewTests(unittest.TestCase):
    def test_lines_both_directions_green_or_red_details_in_the_hover(self):
        v = view(STATUS)
        self.assertEqual([(n["label"], n["state"]) for n in v["nodes"]], [("Paris", "ok"), ("Nuremberg", "ok"), ("Singapore", "ok")])
        self.assertEqual([(e["a"], e["b"], e["rtt"], e["state"]) for e in v["edges"]],
                         [("cdg", "nbg1", 107, "ok"), ("cdg", "sin", 253, "ok"),
                          ("nbg1", "sin", None, "bad")])
        self.assertEqual((v["up"], v["total"]), (3, 3))
        self.assertEqual([d["label"] for d in v["dirs"]],
                         ["Paris → Nuremberg", "Nuremberg → Paris", "Paris → Singapore", "Singapore → Paris", "Nuremberg → Singapore", "Singapore → Nuremberg"])
        self.assertEqual([d["value"] for d in v["dirs"]], ["107 ms", "106 ms", "252 ms", "254 ms", "down", "down"])
        self.assertIn({"label": "Error", "value": "ping timed out"}, v["dirs"][4]["tip"]["rows"])
        self.assertEqual(v["edges"][0]["tip"]["head"], "Paris – Nuremberg")
        self.assertEqual([(r.get("label"), r.get("value")) for r in v["edges"][0]["tip"]["rows"][:2]],
                         [("Paris → Nuremberg", "107 ms"), ("Nuremberg → Paris", "106 ms")])
        self.assertIn({"label": "Error", "value": "ping timed out"}, v["edges"][2]["tip"]["rows"])
        rows = [(r.get("label"), r.get("value")) for r in v["rows"]]
        self.assertIn(("Paris → Nuremberg", "107 ms"), rows)
        self.assertIn(("Nuremberg → Singapore", "down"), rows)
        self.assertIn(("Error", "ping timed out"), rows)
        self.assertFalse(v["ok"])

    def test_rtt_shares(self):
        script = FN + HISTORY_FN + """
          const assert = require('node:assert/strict');
          const r = userRttView([[2, 1, 3, 0, 4], [0, 0, 0, 0, 0], [0, 0, 1, 0, 0]],
                                ["first", "second", "third"], "Europe", String);
          assert.deepEqual(r.values, [30, null, 0]);
          assert.equal(r.tip(0).head, "first");
          assert.deepEqual(r.tip(0).rows.slice(1).map(r => r.value), [10, "30", 2, 1, 3, 0, 4]);
        """
        subprocess.run(["node", "-e", script], check=True)

    def test_nodes_by_city_with_the_zone_small_unknown_zones_as_they_are(self):
        status = {"node": "cdg", "at_ms": NOW - 1000, "peers": {"sin": up(250.0), "syd": up(110.0), "xyz9": up(5.0),
                                                                  "nbg1/hub-12": up(3.0)}}
        v = view(status)
        self.assertEqual([(n["label"], n["zone"]) for n in v["nodes"]],
                         [("Paris", "cdg"), ("Nuremberg hub-12", "nbg1/hub-12"), ("Singapore", "sin"), ("Sydney", "syd"), ("XYZ9", "xyz9")])
        self.assertEqual(v["dirs"][0]["label"], "Paris → Nuremberg hub-12")

    def test_an_old_status_says_nothing_rather_than_all_red_and_none_is_none(self):
        v = view(STATUS, NOW + 240_000)
        self.assertEqual({n["state"] for n in v["nodes"]} | {e["state"] for e in v["edges"]}, {"unknown"})
        self.assertEqual([d["state"] for d in v["dirs"]], ["unknown"] * 6)
        # Half a minute (an idle node's, oy_status.py): as it was written.
        self.assertEqual([n["state"] for n in view(STATUS, NOW + 30_000)["nodes"]], [n["state"] for n in view(STATUS, NOW)["nodes"]])
        self.assertIsNone(view(None))


class MeshStatsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.status = Path(tmp.name, "status.json")
        env = patch.dict(os.environ, {
            "ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00", "ACCESS_TEAM": "invalid",
            "ACCESS_AUD": "test", "STATE_DIRECTORY": tmp.name,
            "ADMIN_CONFIG": write_config(tmp.name, live={"status_dir": tmp.name}, dev={"status_dir": tmp.name + "/none"})})
        env.start()
        self.addCleanup(env.stop)
        spec = importlib.util.spec_from_file_location("admin", Path(__file__).with_name("admin.py"))
        self.admin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.admin)

    def test_reads_the_environments_status_file_or_none(self):
        self.assertIsNone(self.admin.mesh("live"))
        self.status.write_text(json.dumps(STATUS))
        self.assertEqual(self.admin.mesh("live"), STATUS)
        self.assertIsNone(self.admin.mesh("dev"))
        self.assertIsNone(self.admin.mesh("other"))


if __name__ == "__main__":
    unittest.main()
