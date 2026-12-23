"""The Sent and Accounts cards (app.js seriesPlot, dailyActive, run in node): Yos and new accounts as bars a slot,
each with its running total as a line; Daily active in the Active card; the cards' order on the page."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).parent
SOURCE = (HERE / "app.js").read_text()
FN = SOURCE[SOURCE.index("// <sent-accounts-view>"):SOURCE.index("// </sent-accounts-view>")]


def run(expr):
    out = subprocess.run(["node", "-e", FN + f"\nconsole.log(JSON.stringify({expr}));"], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


YOS = {"values": [1000, 1100, 1300, 1600], "incs": [100, 200, 300]}
ACC = {"values": [50, 50, 52, 60], "incs": [0, 2, 8]}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class PlotTests(unittest.TestCase):
    def test_a_bar_a_slot_in_the_lower_part(self):
        p = run(f"seriesPlot({{s: {json.dumps(YOS)}, W: 312, H: 170}})")
        self.assertEqual((p["slots"], len(p["bars"])), (3, 3))
        for b in p["bars"]:
            self.assertAlmostEqual(b["w"], p["gap"] - 1)
            self.assertAlmostEqual(b["x"], 6 + b["i"] * p["gap"] + 0.5)
            self.assertGreaterEqual(b["y"], p["padTop"] + (p["B"] - p["padTop"]) * 0.45 - 0.01)

    def test_accounts_a_bar_a_slot_too_no_area(self):
        p = run(f"seriesPlot({{s: {json.dumps(ACC)}, W: 312, H: 170}})")
        self.assertNotIn("area", p)
        self.assertEqual([b["v"] for b in p["bars"]], [0, 2, 8])
        self.assertAlmostEqual(p["bars"][0]["h"], 1.5, msg="no new accounts in the first slot: a stub on the foot")
        self.assertAlmostEqual(p["bars"][2]["y"] + p["bars"][2]["h"], p["B"])

    def test_the_line_from_lowest_to_highest(self):
        p = run(f"seriesPlot({{s: {json.dumps(YOS)}, W: 312, H: 170}})")["line"]
        self.assertEqual((p["lo"], p["hi"], len(p["points"])), (1000, 1600, 4))
        self.assertAlmostEqual(p["points"][-1][1], 14)
        self.assertAlmostEqual(p["points"][0][0], 6)
        self.assertAlmostEqual(p["points"][-1][0], 312 - 6)

    def test_nothing_yet_and_a_flat_line(self):
        p = run("seriesPlot({s: {values: [5, 5], incs: [0]}, W: 200, H: 120})")
        self.assertEqual(p["slots"], 1)
        self.assertEqual(p["line"]["points"][0][1], p["line"]["points"][1][1])


@unittest.skipUnless(shutil.which("node"), "node not installed")
class DailyActiveTests(unittest.TestCase):
    def test_today_and_the_change(self):
        self.assertEqual(run("dailyActive({99: 40, 100: 30}, 45, 100)"), {"today": 45, "yesterday": 40, "change": 5})
        self.assertEqual(run("dailyActive({99: 40}, 31, 100)")["change"], -9)
        self.assertEqual(run("dailyActive({}, 7, 100)"), {"today": 7, "yesterday": None, "change": None})


class PageTests(unittest.TestCase):
    def test_sent_then_accounts_then_mesh_then_app_then_the_rest(self):
        html = (HERE / "dashboard.html").read_text()
        ids = re.findall(r'<(?:article|div)[^>]*\bid="(t-yc|t-uc|t-mesh|grp-vr|grp-pr|uc-rows|acc-rows|delivery-rows)"', html)
        self.assertEqual(ids, ["t-yc", "t-uc", "t-mesh", "grp-vr", "delivery-rows", "uc-rows", "acc-rows", "grp-pr"])
        for i in ("yc-t", "yc-n", "uc-t", "uc-n", "yc-svg", "uc-svg"):
            self.assertIn(f'id="{i}"', html)

    def test_daily_active_and_no_dau_line(self):
        self.assertIn('label: "Daily active"', SOURCE)
        self.assertNotIn("Active (48 h)", SOURCE)


if __name__ == "__main__":
    unittest.main()
