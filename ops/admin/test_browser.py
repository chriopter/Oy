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
_JS = (HERE / "app.js").read_text()
_DEFS = _JS[_JS.index("const ROW_DEFS = {"):_JS.index("};", _JS.index("const ROW_DEFS = {"))]
ROW_DEFS = set(re.findall(r'^\s+"?([^":\n]+?)"?: "', _DEFS, re.M))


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
        self.assertEqual(len(out["runs"]), 14, "10 on a phone, 3 at 1,280 px, 1 at 1,000 px")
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
                mh = s["meshHead"]
                if mh is not None and key.startswith("live"):
                    self.assertEqual(mh["out"], [], "the Mesh header within its card")
                    self.assertFalse(mh["cut"], "the Mesh header not cut off")
                    self.assertTrue(mh["clear"] and mh["below"], f"the globe starts under the header: {mh['sumBottom']} > {mh['zoneTop']}")
                    self.assertLessEqual(mh["height"], 24)
                    self.assertIn("Yos", mh["text"])
                    self.assertIn("GB", mh["text"])
                    self.assertIn("CF → node", mh["details"])
                    self.assertIn("Ping p90", mh["details"])
                    if key == "live -1":
                        self.assertTrue(mh["details"].startswith("last full hour"))
                    self.assertIn("%", s["nodeLine"])
                    self.assertNotIn("p90", mh["text"] + s["nodeLine"])
                caps = {c["id"]: c for c in s["cards"]}
                self.assertEqual([caps[i]["cap"] for i in ("delivery-rows", "uc-rows", "acc-rows", "grp-pr")],
                                 ["Performance", "Users", "Accounts & security", "Problems & operations"])
                self.assertEqual(caps["grp-pr"]["rows"][:3], ["Problems", "Support", "Reports"])
                self.assertIn("Incidents", caps["grp-pr"]["rows"])
                self.assertEqual(caps["delivery-rows"]["rows"][:4], ["Ping p90", "Delivered < 1 s", "Queue", "Media queue"])
                self.assertEqual(caps["uc-rows"]["rows"], ["Daily active", "Active", "Yos / user", "Groups", "Media", "Bots"])
                # Sources and the vault only where the hub has them.
                self.assertEqual([r for r in caps["acc-rows"]["rows"] if r != "Sources" and not r.startswith("Vault")], ["Devices", "Secured", "Attested"])
                self.assertNotIn("Speed", sum((c["rows"] for c in s["cards"]), []))
                for label in sum((c["rows"] for c in s["cards"]), []):
                    self.assertIn(label, ROW_DEFS, f"a one-line definition for the row {label!r} (app.js ROW_DEFS)")
                self.assertGreater(s["pingBars"], 0, "the Ping p90 bars, by their thresholds")
                # Each card's [left, top, right, bottom]: Accounts & security under Users, Performance under Problems, a gap apart.
                pl = s["place"]
                for above, below in (("uc-rows", "acc-rows"), ("grp-pr", "delivery-rows")):
                    self.assertEqual((pl[above][0], pl[above][2]), (pl[below][0], pl[below][2]), f"{below} as wide as {above}")
                    self.assertTrue(8 <= pl[below][1] - pl[above][3] <= 20, f"{below} right under {above}: {pl}")
                if key.endswith("1280"):
                    self.assertEqual(pl["grp-vr"][1], pl["uc-rows"][1], "App, Users and Problems side by side at the top")
                    self.assertEqual(pl["uc-rows"][1], pl["grp-pr"][1])
                    self.assertTrue(pl["grp-vr"][0] < pl["uc-rows"][0] < pl["grp-pr"][0], "App left, Users in the middle, Problems right")
                    bottoms = [pl[i][3] for i in ("grp-vr", "acc-rows", "delivery-rows")]
                    self.assertLessEqual(max(bottoms) - min(bottoms), 1, "the three columns equally high")
                elif key.endswith("1000"):
                    self.assertEqual(pl["t-mesh"][1], pl["grp-vr"][1], "App beside the Mesh")
                    self.assertEqual(pl["uc-rows"][1], pl["grp-pr"][1], "below them Users and Problems side by side")
                    self.assertLessEqual(abs(pl["delivery-rows"][3] - pl["acc-rows"][3]), 1, "the two columns equally high")
                else:
                    tops = [pl[i][1] for i in ("grp-vr", "uc-rows", "acc-rows", "grp-pr", "delivery-rows")]
                    self.assertEqual(tops, sorted(tops), "on a phone one under the other, in this order")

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
        inc = out["res"]["Incidents"]
        self.assertEqual(len(inc["before"]["rows"]), 3, "the demo's three outages; its two rollouts apart")
        self.assertRegex(inc["before"]["rows"][0], r"Mesh · hub-15 .*lost the mesh; hub-14 took over.* 9 s Mark seen")
        self.assertEqual((inc["before"]["buttons"], inc["before"]["planned"]), (1, "Planned restarts (2)"))
        self.assertLessEqual(inc["before"]["wide"], 1, "the list within its pane")
        self.assertRegex(inc["before"]["row"], r"Incidents \d")
        self.assertEqual(inc["status"], 204)
        self.assertEqual((inc["after"]["buttons"], inc["reloaded"]["buttons"], len(inc["reloaded"]["rows"])), (0, 0, 3), "seen, and still listed")
        self.assertGreater(inc["narrow"], 0.7, "on a phone the cause over the card's whole width")
        self.assertLessEqual(inc["reloaded"]["wide"], 1)
        self.assertEqual((inc["going"]["n"], "bad" in inc["going"]["cls"]), ("1", True), "one going on: red, counted")
        self.assertEqual((inc["unseen"]["n"], "warn" in inc["unseen"]["cls"]), ("0", True), "one over, not seen: yellow, not counted")
        ops = out["res"]["RingOps"]
        self.assertEqual(ops["n"], "2", "the demo's two ops failures, every cause done")
        self.assertIn("bad", ops["cls"], "a failed backup: red")
        self.assertRegex(out["res"]["RingStill"], r"Done, still reported in 24 h\s+[1-9]", "done ones still reported, the case of 9 Dec")
        ring = out["res"]["Ring"]
        self.assertEqual(ring["n"], "0", "every problem marked done")
        self.assertIn("ok", ring["cls"], "the ring green at 0, done ones still reported do not colour it")
        self.assertNotIn("bad", ring["cls"])
        self.assertNotIn("warn", out["res"]["StatusFresh"], "security updates younger than a day on every node: not yellow")
        self.assertNotIn("bad", out["res"]["StatusFresh"])
        rb = out["res"]["StatusReboot"]
        self.assertIn("Packages", dict(rb["rows"]), "the packages that need the reboot")
        self.assertEqual([r for r in rb["rows"] if r[1] > 24], [], "every label on one line")
        self.assertEqual(rb["wide"], 0, "nothing past the card")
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
