"""The Performance card's Ping p90 row (app.js pingRow, run in node): the mesh's p90 per finished hour for 1H and 1D,
per day for 7D, 30D and Total; each slot by its thresholds; the current value the last finished hour's."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

SOURCE = (Path(__file__).parent / "app.js").read_text()
FN = SOURCE[SOURCE.index("// <ping-row>"):SOURCE.index("// </ping-row>")]
HOUR = 500_000
NOW = HOUR * 3_600_000 + 1_200_000
DAY = HOUR // 24


def run(expr):
    out = subprocess.run(["node", "-e", FN + f"\nconsole.log(JSON.stringify({expr}));"], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


SERIES = {"hours": {"ping": {str(HOUR - 1): 280, str(HOUR - 2): 450, str(HOUR - 30): 900, str(HOUR): 999},
                    "ping-as": {str(HOUR - 1): 410}},
          "days": {"ping": {str(DAY): 300, str(DAY - 1): 520, str(DAY - 40): 610}}}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class PingRowTests(unittest.TestCase):
    def row(self, rng, series=SERIES):
        return run(f"pingRow({json.dumps(series)}, {rng}, {NOW})")

    def test_one_day_the_last_24_finished_hours(self):
        p = self.row(1)
        self.assertTrue(p["hourly"])
        self.assertEqual((len(p["values"]), p["keys"][-1], p["keys"][0]), (24, HOUR - 1, HOUR - 24))
        self.assertEqual(p["values"][-2:], [450, 280])
        self.assertEqual(p["levels"][-2:], ["warn", "ok"])
        self.assertNotIn(900, p["values"], "30 hours back: not in the last 24")
        self.assertEqual(p["regions"][2]["values"][-1], 410)

    def test_the_current_value_the_last_finished_hour_not_the_running_one(self):
        self.assertEqual((self.row(30)["current"], self.row(30)["level"]), (280, "ok"))

    def test_seven_and_thirty_days_by_the_day_total_from_the_first(self):
        p = self.row(7)
        self.assertEqual((p["hourly"], len(p["values"]), p["values"][-2:]), (False, 7, [520, 300]))
        self.assertEqual(p["levels"][-2:], ["bad", "warn"])
        self.assertEqual(len(self.row(30)["values"]), 30)
        t = self.row(0)
        self.assertEqual((t["keys"][0], len(t["values"]), t["values"][0]), (DAY - 40, 41, 610))
        self.assertIsNone(t["values"][1], "a day not recorded: empty")

    def test_an_old_hour_is_not_current(self):
        old = {"hours": {"ping": {str(HOUR - 20): 280}}, "days": {}}
        self.assertEqual((self.row(1, old)["current"], self.row(1, old)["level"]), (None, None))
        self.assertEqual(self.row(1, {"hours": {"ping": {str(HOUR - 2): 310}}})["current"], 310, "the hour before, while the last is written")

    def test_nothing_recorded_yet(self):
        p = self.row(0, {})
        self.assertEqual((p["values"], p["current"], p["level"]), ([None], None, None))
        self.assertEqual(self.row(1, {})["values"], [None] * 24)


if __name__ == "__main__":
    unittest.main()
