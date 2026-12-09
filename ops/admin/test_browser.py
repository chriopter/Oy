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


def start_demo():
    """A demo of its own (dev/demo.py) on a free port, once it answers: (process, port)."""
    port = free_port()
    demo = subprocess.Popen([sys.executable, str(HERE / "dev" / "demo.py"), "--demo", "--port", str(port), "--seed", "3"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/users.json", timeout=2).read()
            break
        except OSError:
            time.sleep(0.5)
    time.sleep(2)  # the collector's first run
    return demo, port


def stop_demo(demo):
    demo.send_signal(signal.SIGINT)  # its own exit: the demo's temporary world removed (atexit)
    demo.wait(10)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.demo, cls.port = start_demo()

    @classmethod
    def tearDownClass(cls):
        stop_demo(cls.demo)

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
                self.assertEqual(s["area"], 0, "no area: bars")
                self.assertEqual(s["accBars"], s["bars"], "the Accounts card: a purple bar a slot, as many as Yos'")
                self.assertGreater(s["hubs"], 0)
                self.assertGreater(s["rows"], 0)
                self.assertEqual(s["order"][:4], ["t-yc", "t-uc", "t-mesh", "grp-vr"])
                self.assertTrue(s["services"], "the Services row in the Problems card")

    def actions(self, engine):
        # A fresh demo each: the actions change it (every problem marked done), the next engine starts from the same.
        demo, port = start_demo()
        self.addCleanup(stop_demo, demo)
        run = subprocess.run(["node", str(HERE / "dev" / "browser_actions.mjs"), f"http://127.0.0.1:{port}/", engine],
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
                self.assertIn(r["status"], (200, 204), f"the request went: {r.get('tries')}")
                for k in ("after", "reloaded"):
                    self.assertEqual(r[k]["open"], r["before"]["open"] - 1, k)
                    self.assertEqual(r[k]["done"], r["before"]["done"] + 1, k)
        s = out["res"]["Support"]
        self.assertIn(s["status"], (200, 204), "the support message's tick went")
        self.assertEqual(s["after"], s["before"] + 1)
        p503, pending = out["res"]["People503"], out["res"]["Peoplepending"]
        self.assertGreaterEqual(p503["asked"], 1, "the users asked for")
        self.assertLessEqual(p503["asked"], 3, "a 503 is not asked again at once")
        self.assertEqual(pending["text"], "Loading…")
        self.assertTrue(p503["recovered"] and pending["recovered"], "asked again with the next publish: the users come")
        ops = out["res"]["RingOps"]
        self.assertEqual(ops["n"], "2", "the demo's two ops failures, every cause done")
        self.assertIn("bad", ops["cls"], "a failed backup or restore test: red")
        self.assertRegex(out["res"]["RingStill"], r"Done, still reported in 24 h\s+[1-9]", "done ones still reported, the case of 9 Dec")
        ring = out["res"]["Ring"]
        self.assertEqual(ring["n"], "0", "every problem marked done")
        self.assertIn("ok", ring["cls"], "the ring green at 0, done ones still reported do not colour it")
        self.assertNotIn("bad", ring["cls"])
        self.assertNotIn("warn", out["res"]["StatusFresh"], "security updates younger than a day on every node: not yellow")
        self.assertNotIn("bad", out["res"]["StatusFresh"])
        st = out["res"]["Status"]
        self.assertIn("warn", st["cls"], "an update pending past a day on a node: yellow")
        self.assertNotIn("bad", st["cls"])
        self.assertRegex(st["tip"], r"5 \(1 security\), oldest 9 h")
        self.assertRegex(st["tip"], r"hub-14\s+3 security, oldest 30 h")
        live = int(out["res"]["Live"]["n"].replace(",", ""))
        self.assertGreaterEqual(live, 60, "Yos/min at a minute's start: the last 60 seconds, not the empty running minute")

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
