"""The header's live Yos (app.js's pure parts, run in node): each dot's arc starts at an element that is drawn, never at
the page's corner, and the environment switcher's short names (no network)."""
import json
import re
import subprocess
import unittest
from pathlib import Path

HERE = Path(__file__).parent


def block(name):
    return re.search(rf"// @{name}\n(.*?)// @end", (HERE / "app.js").read_text(), re.S).group(1)


def run(js):
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)


class LiveArcTests(unittest.TestCase):
    def test_the_arc_starts_at_a_drawn_element(self):
        hidden = {"left": 0, "right": 0, "top": 0, "bottom": 0, "width": 0, "height": 0}
        switch = {"left": 16, "right": 150, "top": 20, "bottom": 50, "width": 134, "height": 30}
        badge = {"left": 16, "right": 76, "top": 12, "bottom": 72, "width": 60, "height": 60}
        got = run(block("live-from") + "console.log(JSON.stringify(["
                  f"liveFrom({json.dumps([hidden, switch])}), liveFrom({json.dumps([badge, switch])}),"
                  f"liveFrom({json.dumps([hidden, None, hidden])}), liveFrom([])]))")
        self.assertEqual(got, [switch, badge, None, None])

    def test_the_badge_hidden_the_switcher_is_a_start(self):
        # The badge is hidden in the top bar; the dots must then start at the switcher, not at a zero rect.
        css, js = (HERE / "app.css").read_text(), (HERE / "app.js").read_text()
        self.assertIn(".topbar .logo { display: none; }", css)
        fly = re.search(r"const liveFly = \(bot\) => \{(.*?)\n  \};", js, re.S).group(1)
        self.assertIn('#env-switch button.on', fly)
        self.assertIn("liveFrom(", fly)

    def test_the_switchers_short_names(self):
        envs = [{"name": "live", "label": "Yo"}, {"name": "dev", "label": "Yo dev"},
                {"name": "live", "label": "Live"}, {"name": "dev", "label": "Dev"},
                {"name": "live", "label": "live"}, {"name": "staging", "label": "Staging"},
                {"name": "dev", "label": "Yo dev", "short": "D"}]
        got = run(block("env-short") + f"console.log(JSON.stringify({json.dumps(envs)}.map((e) => envShort(e, 'live'))))")
        self.assertEqual(got, ["Yo Live", "Yo Dev", "Live", "Dev", "Live", "Staging", "D"])


if __name__ == "__main__":
    unittest.main()
