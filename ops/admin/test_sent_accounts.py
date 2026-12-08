"""Sent & Accounts (app.js sentAccountsPlot, dailyActive, run in node): Yos as bars in front of the new accounts
as an area, both running totals as lines, each on its own scale; Daily active in the Active card; the cards' order on the page."""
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
    def test_yos_bars_in_front_of_the_accounts_area(self):
        p = run(f"sentAccountsPlot({{yos: {json.dumps(YOS)}, acc: {json.dumps(ACC)}, W: 312, H: 170}})")
        self.assertEqual((p["slots"], len(p["bars"])), (3, 3), "one bar a slot, Yos only")
        self.assertEqual({b["kind"] for b in p["bars"]}, {"yos"})
        for b in p["bars"]:  # the slot's width less a gap, no pairing
            self.assertAlmostEqual(b["w"], p["gap"] - 1)
            self.assertAlmostEqual(b["x"], 6 + b["i"] * p["gap"] + 0.5)
        # The area: closed on the foot, a point at each slot's middle, the highest slot as high as the highest bar.
        pts = p["area"]["points"]
        self.assertEqual(len(pts), 3 + 4)
        self.assertEqual((pts[0][1], pts[-1][1]), (p["B"], p["B"]))
        self.assertAlmostEqual(pts[2][1], p["B"], msg="no new accounts in the first slot: on the foot")
        self.assertAlmostEqual(min(y for _, y in pts), min(b["y"] for b in p["bars"]), msg="two scales, the same room")
        self.assertTrue(all(b["y"] >= p["padTop"] + (p["B"] - p["padTop"]) * 0.45 - 0.01 for b in p["bars"]), "in the lower part")

    def test_two_lines_from_lowest_to_highest(self):
        p = run(f"sentAccountsPlot({{yos: {json.dumps(YOS)}, acc: {json.dumps(ACC)}, W: 312, H: 170}})")
        self.assertEqual((p["yos"]["lo"], p["yos"]["hi"], p["acc"]["lo"], p["acc"]["hi"]), (1000, 1600, 50, 60))
        for kind in ("yos", "acc"):
            pts = p[kind]["points"]
            self.assertEqual(len(pts), 4)
            self.assertAlmostEqual(pts[-1][1], p["padTop"], msg="the total at the top")
            self.assertAlmostEqual(pts[0][1], p["B"] - 3, msg="the start at the bottom")
            self.assertAlmostEqual(pts[0][0], 6)
            self.assertAlmostEqual(pts[-1][0], 312 - 6)

    def test_nothing_yet_and_a_flat_line(self):
        p = run("sentAccountsPlot({yos: {values: [0], incs: []}, acc: {values: [5, 5], incs: [0]}, W: 200, H: 120})")
        self.assertEqual(p["slots"], 1)
        self.assertEqual(p["acc"]["points"][0][1], p["acc"]["points"][1][1], "flat: in the middle")


@unittest.skipUnless(shutil.which("node"), "node not installed")
class DailyActiveTests(unittest.TestCase):
    def test_today_and_the_change(self):
        self.assertEqual(run("dailyActive({99: 40, 100: 30}, 45, 100)"), {"today": 45, "yesterday": 40, "change": 5})
        self.assertEqual(run("dailyActive({99: 40}, 31, 100)")["change"], -9)
        self.assertEqual(run("dailyActive({}, 7, 100)"), {"today": 7, "yesterday": None, "change": None})


class PageTests(unittest.TestCase):
    def test_one_card_then_mesh_then_app_then_the_rest(self):
        html = (HERE / "dashboard.html").read_text()
        ids = re.findall(r'<(?:article|div)[^>]*\bid="(t-yc|t-uc|t-mesh|grp-vr|grp-pr|uc-rows|delivery-rows)"', html)
        self.assertEqual(ids, ["t-yc", "t-mesh", "grp-vr", "grp-pr", "uc-rows", "delivery-rows"])
        for i in ("yc-t", "yc-n", "uc-t", "uc-n"):
            self.assertIn(f'id="{i}"', html)
        self.assertIn("Sent &amp; Accounts", html)

    def test_the_legend_and_daily_active(self):
        self.assertIn('[["Yos", "l-yos"], ["Accounts", "l-accs"]]', SOURCE)
        self.assertIn('label: "Daily active"', SOURCE)
        self.assertNotIn("Active (48 h)", SOURCE, "the green line left the chart")


if __name__ == "__main__":
    unittest.main()
