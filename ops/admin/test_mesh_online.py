"""The Mesh card's one truth for "online" (app.js nodeState, run in node): the mesh's own view (`oy status`, the
header's count) decides for a node without young figures; figures that do not answer only leave its numbers out. A node that does not answer
keeps its city (admin.py fetch_node: the configured zone)."""
import json
import shutil
import socket
import subprocess
import unittest
from pathlib import Path

from test_detail import load_admin

SOURCE = (Path(__file__).with_name("app.js")).read_text()
FN = SOURCE[SOURCE.index("// <node-stats-view>"):SOURCE.index("// </node-stats-view>")]
CITY = (SOURCE[SOURCE.index("const ZONE_CITY = "):SOURCE.index("const meshShort = ")]
        + SOURCE[SOURCE.index("const RTT_REGIONS = "):].split("\n", 1)[0] + "\n")


def run(expr):
    out = subprocess.run(["node", "-e", CITY + FN + f"\nconsole.log(JSON.stringify({expr}));"],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class OnlineTests(unittest.TestCase):
    def test_the_mesh_decides_node_stats_only_add_numbers(self):
        mesh = [{"name": "fra", "state": "ok"}, {"name": "nrt", "state": "ok"}, {"name": "ord", "state": "bad"}]
        states = run("[" + ",".join(f"nodeState({json.dumps(n)}, {json.dumps(mesh)})" for n in (
            {"id": "hub-4", "zone": "nrt", "unreachable": "timed out"},  # the mesh sees it: online, no numbers
            {"id": "hub-2", "zone": "fra"},
            {"id": "hub-5", "zone": "ord"},  # young figures, the mesh does not see it from here: unsure, not down
            {"id": "hub-5", "zone": "ord", "stale": True},  # its figures old too: down
            {"id": "hub-9", "unreachable": "timed out"},  # nothing known of it: neither
            {"id": "hub-9", "stale": True},  # its figures stopped coming: down
            {"id": "hub-8"},
        )) + "]")
        self.assertEqual([(s["online"], s["statsDown"], s["unsure"]) for s in states], [
            (True, True, False), (True, False, False), (True, False, True), (False, True, False), (None, True, False),
            (False, True, False), (True, False, False)])

    def test_a_node_that_does_not_answer_keeps_its_city(self):
        labels = run("nodeStatsView([{id: 'hub-4', zone: 'nrt', unreachable: 'timed out'}, {id: 'hub-9', unreachable: 'x'}],"
                     " Date.now()).nodes.map((n) => n.label)")
        self.assertEqual(labels, ["Tokyo", "HUB-9"])


class FetchTests(unittest.TestCase):
    def test_unreachable_with_its_configured_zone(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            admin = load_admin(d)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()  # nothing listens there
        out = admin.fetch_node("hub-4", f"127.0.0.1:{port}", "", ["k"], "nrt")
        self.assertEqual((out["id"], out["zone"]), ("hub-4", "nrt"))
        self.assertIn("unreachable", out)
        self.assertNotIn("zone", admin.fetch_node("hub-4", f"127.0.0.1:{port}", "", ["k"]))


if __name__ == "__main__":
    unittest.main()
