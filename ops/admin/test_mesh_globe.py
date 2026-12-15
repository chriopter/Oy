"""The Mesh card's globe (app.js meshGlobeView, run in node; meshGlobeCard's source checked): every member from its node
stats and yo-mesh's status, placed by its zone, online as the header counts it; a node that joins or leaves is there
or gone; the page's range picks the Yos and the ping; the round trip between two nodes from their probes."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SOURCE = (HERE / "app.js").read_text()
CITY = SOURCE[SOURCE.index("const ZONE_CITY = "):SOURCE.index("const meshShort = ")]
STATS = SOURCE[SOURCE.index("// <node-stats-view>"):SOURCE.index("// </node-stats-view>")]
GLOBE = SOURCE[SOURCE.index("// <mesh-globe-view>"):SOURCE.index("// </mesh-globe-view>")]
CARD = SOURCE[SOURCE.index("// <mesh-globe>"):SOURCE.index("// </mesh-globe>")]
NOW = 1_800_000_000_000
HOUR = NOW // 3_600_000


def stat(id, zone, role="follower", mesh=None, **extra):
    return {"id": id, "zone": zone, "role": role, "at_ms": NOW - 5000, "hour": HOUR, "lag": 0, "serving": True,
            "counts": {"yo-in": [10] * 24, "yo-out": [5] * 24, "http": [100] * 24},
            "holding": {"blob_bytes": 2_000_000_000}, "probe": {"last": {"mesh": mesh or {}}},
            "units": {"oy.service": {"state": "active", "since": NOW // 1000 - 7200, "restarts": 1},
                      "cloudflared-oy.service": {"state": "active", "since": 1, "restarts": 0}}, **extra}


THREE = [stat("hub-4", "nrt", mesh={"hub-5": 130, "hub-2": 240}), stat("hub-5", "ord", "leader", {"hub-4": 140, "hub-2": 100}),
         stat("hub-2", "fra", mesh={"hub-4": 242, "hub-5": 110})]
MESH = {"nodes": [{"name": "fra", "state": "ok"}, {"name": "nrt", "state": "ok"}, {"name": "ord", "state": "ok"}],
        "edges": [{"a": "fra", "b": "nrt", "rtt": 250, "state": "ok"}, {"a": "fra", "b": "ord", "rtt": 99, "state": "ok"},
                  {"a": "nrt", "b": "ord", "rtt": 120, "state": "ok"}]}
H = {"node_ranges": {"7": {"hub-4": {"yo_in": 600, "yo_out": 500}, "hub-5": {"yo_in": 300, "yo_out": 200},
                           "hub-2": {"yo_in": 100, "yo_out": 90}}},
     "node_24h": {"hub-4": {"yo_in": 60, "yo_out": 50}},
     "answer_ranges": {"7": {"hub-4": {"ping": [9, 120, 340, 900], "ping-client": [9, 30, 100, 300]}, "": {"ping": [30, 140, 330, 990]}}},
     "blobs": [10, 3_300_000_000], "ops_problems": [{"check": "backup", "node": "hub-5", "kind": "stale"}]}


def view(**kw):
    args = {"stats": THREE, "mesh": MESH, "h": H, "range": 7, "now": NOW, "version": "oy 0.6.15", "here": "fra", **kw}
    script = CITY + STATS + GLOBE + f"\nconsole.log(JSON.stringify(meshGlobeView({json.dumps(args)})));"
    return json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)


def by_id(v):
    return {n["id"]: n for n in v["nodes"]}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class ViewTests(unittest.TestCase):
    def test_three_hubs_online_with_their_numbers(self):
        v = view()
        self.assertEqual(v["status"], {"up": 3, "total": 3, "text": "3/3 online", "cls": "ok"})
        n = by_id(v)
        self.assertEqual([n[i]["city"] for i in ("hub-4", "hub-5", "hub-2")], ["Tokyo", "Chicago", "Frankfurt"])
        self.assertEqual((n["hub-4"]["lat"], n["hub-4"]["lon"]), (35.7, 139.7))
        self.assertEqual((n["hub-5"]["role"], n["hub-4"]["role"]), ("leader", "voter"))
        self.assertEqual((n["hub-4"]["yos"], n["hub-4"]["yosOut"], n["hub-4"]["pingP90"]), (600, 500, 340))
        self.assertEqual(n["hub-4"]["client"], [9, 30, 100, 300])
        self.assertEqual((n["hub-4"]["gb"], n["hub-4"]["req"], n["hub-4"]["restarts"], n["hub-4"]["cf"]), (2, 2400, 1, "active"))
        self.assertEqual(len(n["hub-4"]["taken"]), 24)
        self.assertEqual(v["total"], {"yos": 1000, "ping": 330, "gb": 3.3, "km": None,
                                      "regions": {"eu": None, "am": None, "as": None, "other": None}})
        self.assertEqual((n["hub-5"]["backup"], n["hub-4"]["backup"]), ("problem", "ok"))
        self.assertEqual((n["hub-2"]["ver"], n["hub-4"]["ver"]), ("oy 0.6.15", None), "the version known only here")
        self.assertEqual(v["span"], "7 days")
        rtt = {(p["a"], p["b"]): (p["rtt"], p["down"]) for p in v["pairs"]}
        self.assertEqual(rtt, {("hub-4", "hub-5"): (135, False), ("hub-4", "hub-2"): (241, False), ("hub-5", "hub-2"): (105, False)})
        self.assertNotIn("probes", n["hub-4"])

    def test_a_node_joins_and_leaves(self):
        joined = view(stats=THREE + [stat("hub-6", "lax")])
        self.assertEqual(len(joined["nodes"]), 4)
        self.assertEqual(len(joined["pairs"]), 6)
        la = by_id(joined)["hub-6"]
        self.assertEqual((la["city"], la["lat"], la["lon"], la["state"]), ("Los Angeles", 34, -118.2, "ok"))
        self.assertEqual(joined["status"]["text"], "4/4 online", "the mesh does not know it yet: its own stats")
        left = view(stats=THREE[:2], mesh={"nodes": MESH["nodes"][1:], "edges": MESH["edges"][2:]})
        self.assertEqual(sorted(by_id(left)), ["hub-4", "hub-5"])
        self.assertEqual((len(left["pairs"]), left["status"]["text"]), (1, "2/2 online"))

    def test_not_reachable_is_down_and_its_lines_too(self):
        stats = [THREE[0], {**THREE[1], "at_ms": NOW - 200_000}, THREE[2]]
        mesh = {**MESH, "nodes": [{"name": "fra", "state": "ok"}, {"name": "nrt", "state": "ok"}, {"name": "ord", "state": "bad"}]}
        v = view(stats=stats, mesh=mesh)
        n = by_id(v)
        self.assertEqual((n["hub-5"]["state"], n["hub-5"]["error"], n["hub-5"]["city"]), ("down", "no news for 3 minutes", "Chicago"))
        self.assertEqual(v["status"], {"up": 2, "total": 3, "text": "2/3 online", "cls": "bad"})
        self.assertEqual({(p["a"], p["b"]) for p in v["pairs"] if p["down"]}, {("hub-4", "hub-5"), ("hub-5", "hub-2")})

    def test_online_without_node_stats(self):
        stats = [{"id": "hub-4", "zone": "nrt", "unreachable": "timed out"}, *THREE[1:]]
        v = view(stats=stats)
        n = by_id(v)["hub-4"]
        self.assertEqual((n["state"], n["yos"] is not None), ("nostats", True), "its Yos come from the collector")
        self.assertEqual(v["status"], {"up": 3, "total": 3, "text": "3/3 online", "cls": "warn"})
        self.assertFalse(any(p["down"] for p in v["pairs"]))
        # A node whose stats stopped coming (3 minutes) while the mesh reaches it: busy.
        old = view(stats=[{**THREE[0], "at_ms": NOW - 200_000}, *THREE[1:]])
        self.assertEqual(by_id(old)["hub-4"]["state"], "busy")

    def test_from_the_mesh_alone_and_from_nothing(self):
        v = view(stats=[])
        self.assertEqual(sorted(by_id(v)), ["fra", "nrt", "ord"])
        self.assertEqual({n["state"] for n in v["nodes"]}, {"nostats"})
        self.assertEqual({(p["a"], p["b"]): p["rtt"] for p in v["pairs"]}[("fra", "nrt")], 250, "yo-mesh's round trip")
        self.assertIsNone(view(stats=None, mesh=None))
        self.assertEqual(view(mesh=None)["status"]["text"], "3/3 online", "without the mesh's view: the node stats'")

    def test_the_distance_to_the_node_in_km_and_the_ping_by_region(self):
        """The hub keeps the distance from the Cloudflare data centre to the node in tens of km (`colo-km10`, Oy spec
        4.1 Relay): shown in km, per node and for the mesh; the ping per region of that data centre (`ping-eu` …)."""
        answers = {"hub-4": {"ping": [9, 120, 340, 900], "colo-km10": [9, 1, 880, 935], "ping-as": [5, 40, 90, 200]},
                   "": {"ping": [30, 140, 330, 990], "colo-km10": [30, 3, 640, 930], "ping-eu": [20, 60, 120, 400],
                        "ping-as": [5, 40, 90, 200]}}
        v = view(h={**H, "answer_ranges": {"7": answers}})
        n = by_id(v)
        self.assertEqual(n["hub-4"]["km"], [9, 10, 8800, 9350])
        self.assertEqual(n["hub-4"]["regions"], {"eu": None, "am": None, "as": [5, 40, 90, 200], "other": None})
        self.assertIsNone(n["hub-2"]["km"])
        self.assertEqual(v["total"]["km"], [30, 30, 6400, 9300])
        self.assertEqual(v["total"]["regions"]["eu"], [20, 60, 120, 400])
        # The card shows them: the hover's latency rows and the summary line.
        for shown in ["CF entry → node", "Ping, ${label}", "CF → node "]:
            self.assertIn(shown, CARD)

    def test_the_range_picks_yos_and_ping(self):
        day = by_id(view(range=1))
        self.assertEqual((day["hub-4"]["yos"], day["hub-5"]["yos"]), (60, 240), "node_24h, else the node's own 24 hours")
        hour = view(range=-1)
        self.assertEqual((hour["span"], hour["pingSpan"], by_id(hour)["hub-4"]["yos"], hour["total"]["yos"]),
                         ("last hour", "last full hour", None, None))
        self.assertIsNone(by_id(hour)["hub-4"]["pingP90"])

    def test_an_unknown_zone_has_a_place_of_its_own(self):
        a, b = by_id(view(stats=[stat("hub-9", "xyz1")])), by_id(view(stats=[stat("hub-9", "xyz1")]))
        self.assertEqual((a["hub-9"]["lat"], a["hub-9"]["lon"]), (b["hub-9"]["lat"], b["hub-9"]["lon"]))
        self.assertTrue(-35 <= a["hub-9"]["lat"] <= 55 and -180 <= a["hub-9"]["lon"] <= 180)
        self.assertEqual(a["hub-9"]["city"], "XYZ1")
        two = by_id(view(stats=[stat("hub-7", "nbg1"), stat("hub-8", "nbg1/hub-8")], mesh=None))
        self.assertNotEqual((two["hub-7"]["lat"], two["hub-7"]["lon"]), (two["hub-8"]["lat"], two["hub-8"]["lon"]))


class SourceTests(unittest.TestCase):
    """The card: no HTML strings (the page's CSP has no inline styles), no eval, still while hidden or reduced."""

    def test_dom_and_canvas_only(self):
        self.assertNotIn("innerHTML", CARD)
        self.assertNotRegex(CARD, r"\beval\(|new Function|setAttribute\(\"style\"")
        self.assertIn("prefers-reduced-motion", CARD)
        self.assertIn("visibilitychange", CARD)
        self.assertIn("cancelAnimationFrame", CARD)

    def test_the_page_has_the_globe_and_not_the_old_card(self):
        html = (HERE / "dashboard.html").read_text()
        self.assertIn('id="mesh-globe"', html)
        self.assertNotIn("mesh-svg", html)
        self.assertNotIn("mesh-users", SOURCE)
        css = (HERE / "app.css").read_text()
        self.assertRegex(css, r"\.mglobe \{")
        self.assertIn(".mg-nc.sheet", css)


if __name__ == "__main__":
    unittest.main()
