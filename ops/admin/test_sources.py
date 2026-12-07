"""Installs by source (`source:*` hourly levels): Play, F-Droid, GitHub APK, Android (unknown), iOS, the watches, CLI."""
import json
import re
import sqlite3
import subprocess
import unittest
from pathlib import Path

from users import levels


class SourceLevelsTests(unittest.TestCase):
    def test_source_levels_from_stat(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE stat (metric TEXT, key TEXT DEFAULT '', hour INTEGER, value INTEGER)")
        hour = 3_600_000
        h0 = 20_400 * 24
        now = (h0 + 3) * hour + 600_000
        self.assertEqual(levels(db, now)["source_levels"], {})
        db.executemany("INSERT INTO stat(metric, hour, value) VALUES (?, ?, ?)", [
            ("source:ios", h0, 10), ("source:play", h0, 4),
            ("source:play", h0 + 3, 6), ("source:fdroid", h0 + 3, 5), ("source:github", h0 + 3, 2),
            ("source:android", h0 + 3, 3), ("source:ios", h0 + 3, 12), ("source:cli", h0 + 3, 1),
            ("source:play", h0 + 3 - 200, 9),  # > 1 week old, odd hour: thinned out
            ("source:play", h0 + 3 - 203, 7),  # > 1 week old, divisible by 4 (489400): kept
            ("source:github", h0, 0),          # zero omitted
        ])
        out = levels(db, now)["source_levels"]
        self.assertEqual(out, {
            str(h0 + 3 - 203): {"play": 7},
            str(h0): {"ios": 10, "play": 4},
            str(h0 + 3): {"play": 6, "fdroid": 5, "github": 2, "android": 3, "ios": 12, "cli": 1},
        })

    def test_latest_sources_picks_the_newest_hour(self):
        src = Path(__file__).with_name("app.js").read_text()
        fn = re.search(r"// @install-sources\n(.*?)// @end", src, re.S).group(1)
        data = {
            "100": {"play": 3, "cli": 9},
            "101": {"play": 6, "fdroid": 5, "github": 2, "android": 3, "ios": 12, "watchos": 4, "wearos": 1},
        }
        js = fn + (f"console.log(JSON.stringify([latestSources({{}}), latestSources({json.dumps(data)}), "
                   f"latestSources({json.dumps(data)}, 102), latestSources({json.dumps(data)}, 101)]));")
        empty, got, stale, current = json.loads(
            subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)
        self.assertIsNone(empty)
        # The hub sampled hour 102 and counted no device by source: no stale count from hour 101.
        self.assertIsNone(stale)
        self.assertEqual(current, got)
        self.assertEqual(got["hour"], 101)
        self.assertEqual(got["total"], 33)
        self.assertEqual([(e["label"], e["n"]) for e in got["entries"]], [
            ("Play", 6), ("F-Droid", 5), ("GitHub APK", 2), ("Android (unknown)", 3), ("iOS", 12),
            ("Apple Watch", 4), ("Wear OS", 1), ("CLI", 0),
        ])


if __name__ == "__main__":
    unittest.main()
