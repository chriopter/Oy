"""The device platforms on the page: iOS, Android and the watches (Apple Watch `watchos/…`, Wear OS `wearos/…`), each
with its label, order, colour and icon (no network)."""
import json
import re
import subprocess
import unittest
from pathlib import Path

import users

HERE = Path(__file__).parent


def block(name):
    return re.search(rf"// @{name}\n(.*?)// @end", (HERE / "app.js").read_text(), re.S).group(1)


def run(js):
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)


class PlatformTests(unittest.TestCase):
    def test_labels_order_and_keys(self):
        names, order, keys, device = run(block("platforms") + (
            "console.log(JSON.stringify([PLATFORM, PLAT_ORDER,"
            " ['iOS', 'Apple Watch', 'Wear OS', 'Bot', 'CLI', 'unknown'].map(platKey),"
            " ['watchos/202612071200', 'wearos/1', 'android/2', 'cli/7', 'chatbot/1', 'unknown', null].map(onDevice)]))"))
        self.assertEqual(names, {"ios": "iOS", "android": "Android", "watchos": "Apple Watch", "wearos": "Wear OS"})
        self.assertEqual(order, ["iOS", "Android", "Apple Watch", "Wear OS", "Bot", "CLI"])
        # One class each: a label with a space must not become two classes.
        self.assertEqual(keys, ["ios", "watchos", "wearos", "bot", "cli", "other"])
        self.assertEqual(device, [True, True, True, False, False, False, False])

    def test_each_platform_has_its_colour_and_icon(self):
        css, js = (HERE / "app.css").read_text(), (HERE / "app.js").read_text()
        icons = re.search(r"const ICONS = \{(.*?)\n  \};", js, re.S).group(1)
        for key in ("ios", "android", "watchos", "wearos"):
            self.assertRegex(icons, rf"\n    {key}: '<", key)
            for bar in (".stack.plats", ".hc-pbar.plats"):
                self.assertIn(f"{bar} .p-{key} {{ background:", css)
        self.assertRegex(css, r"--watchos: #[0-9a-f]{6};")
        self.assertRegex(css, r"--wearos: #[0-9a-f]{6};")

    def test_the_collectors_platforms_are_the_pages(self):
        page = run(block("platforms") + "console.log(JSON.stringify(PLATFORMS))")
        self.assertEqual(page, [[k, v[0]] for k, v in users.DEVICE_PLATFORMS.items()])


if __name__ == "__main__":
    unittest.main()
