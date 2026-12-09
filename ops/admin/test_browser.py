"""The admin page in real browsers (dev/browser_check.mjs on the demo, dev/demo.py): WebKit, Safari's engine, and
Chromium, every range and environment, a fresh visitor each: no page or console error, the header's numbers, the
Sent & Accounts chart, the Mesh globe's hubs and the Active card filled, the cards in their order. Runs where
OY_ADMIN_BROWSER=1 (CI installs Playwright and both browsers); elsewhere each engine that cannot start is skipped.
The page's script and style carry their content's hash (admin.py page): never an app.js of another release."""
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).parent
REQUIRED = os.environ.get("OY_ADMIN_BROWSER") == "1"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(shutil.which("node"), "node not installed")
class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.demo = subprocess.Popen([sys.executable, str(HERE / "dev" / "demo.py"), "--demo", "--port", str(cls.port), "--seed", "3"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{cls.port}/users.json", timeout=2).read()
                break
            except OSError:
                time.sleep(0.5)
        time.sleep(2)  # the collector's first run

    @classmethod
    def tearDownClass(cls):
        cls.demo.send_signal(signal.SIGINT)  # its own exit: the demo's temporary world removed (atexit)
        cls.demo.wait(10)

    def check(self, engine):
        run = subprocess.run(["node", str(HERE / "dev" / "browser_check.mjs"), f"http://127.0.0.1:{self.port}/", engine],
                             capture_output=True, text=True, timeout=600)
        if run.returncode and not REQUIRED:
            self.skipTest(f"playwright not here: {run.stderr.strip().splitlines()[-1:]}")
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        out = json.loads(run.stdout)[engine]
        if "launch" in out:
            if REQUIRED:
                self.fail(f"{engine} did not start: {out['launch']}")
            self.skipTest(f"{engine} cannot start here: {out['launch'][:200]}")
        self.assertEqual(len(out["runs"]), 10)
        for key, r in out["runs"].items():
            with self.subTest(engine=engine, run=key):
                self.assertEqual(r["errors"], [])
                s = r["seen"]
                self.assertNotIn(s["cpu"], (None, "–"))
                self.assertNotIn(s["yos"], (None, "–"))
                self.assertNotIn(s["mesh"], (None, "–"))
                self.assertGreater(s["bars"], 0)
                self.assertEqual(s["lines"], 2)
                self.assertEqual(s["area"], 1, "the Accounts card's area")
                self.assertGreater(s["hubs"], 0)
                self.assertGreater(s["rows"], 0)
                self.assertEqual(s["order"][:4], ["t-yc", "t-uc", "t-mesh", "grp-vr"])
                self.assertTrue(s["services"], "the Services row in the Problems card")

    def actions(self, engine):
        run = subprocess.run(["node", str(HERE / "dev" / "browser_actions.mjs"), f"http://127.0.0.1:{self.port}/", engine],
                             capture_output=True, text=True, timeout=600)
        if run.returncode and not REQUIRED:
            self.skipTest(f"playwright not here: {run.stderr.strip().splitlines()[-1:]}")
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        out = json.loads(run.stdout)[engine]
        if "launch" in out:
            if REQUIRED:
                self.fail(f"{engine} did not start: {out['launch']}")
            self.skipTest(f"{engine} cannot start here: {out['launch'][:200]}")
        self.assertEqual(out["errors"], [])
        for nav in ("Reports", "Problems"):
            with self.subTest(engine=engine, view=nav):
                r = out["res"][nav]
                self.assertGreater(r["before"]["open"], 0, "something open to mark")
                self.assertIn(r["status"], (200, 204), "the request went")
                for k in ("after", "reloaded"):
                    self.assertEqual(r[k]["open"], r["before"]["open"] - 1, k)
                    self.assertEqual(r[k]["done"], r["before"]["done"] + 1, k)
        s = out["res"]["Support"]
        self.assertIn(s["status"], (200, 204), "the support message's tick went")
        self.assertEqual(s["after"], s["before"] + 1)

    def test_webkit(self):
        self.check("webkit")

    def test_webkit_actions(self):
        self.actions("webkit")

    def test_chromium_actions(self):
        self.actions("chromium")

    def test_chromium(self):
        self.check("chromium")


class VersionedAssetsTests(unittest.TestCase):
    def test_the_page_names_its_script_and_style_by_their_content(self):
        import hashlib
        from test_detail import load_admin
        with tempfile.TemporaryDirectory() as d:
            admin = load_admin(d)
        for name in ("dashboard.html", "login.html"):
            body = admin.page(name).decode()
            for asset in ("app.js", "app.css"):
                if f"/{asset}" not in (HERE / name).read_text():
                    continue
                want = hashlib.sha256((HERE / asset).read_bytes()).hexdigest()[:12]
                self.assertIn(f'"/{asset}?v={want}"', body, name)
                self.assertNotRegex(body, rf'"/{re.escape(asset)}"')


if __name__ == "__main__":
    unittest.main()
