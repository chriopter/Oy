"""Push per account in three ways (users.py push_state, push_share; admin.py people; app.js pushTag, pushShareOf):
a token, an F-Droid or GitHub build woken by its own connection, or off; the share leaves those builds and bots out."""
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import users
from test_detail import load_admin
from test_murmur import oy_node

HERE = Path(__file__).parent
HOUR = 3_600_000


def block(name):
    return re.search(rf"// @{name}\n(.*?)// @end", (HERE / "app.js").read_text(), re.S).group(1)


def run(js):
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)


class StateTests(unittest.TestCase):
    def test_a_floss_build_by_its_source_or_without_play_integrity(self):
        self.assertTrue(users.floss_device("android/202612050000", "1.0.3+fdroid", False))
        self.assertTrue(users.floss_device("android/202612050000", "1.0.3+github", True), "the source named wins")
        self.assertFalse(users.floss_device("android/202612050000", "1.0.3+play", False))
        # No source named (every build out now): Play Integrity tells, which only the Play build asks.
        self.assertTrue(users.floss_device("android/202612012153", "1.0.0-RC46", False))
        self.assertFalse(users.floss_device("android/202611261721", "1.0.0-RC46", True))
        self.assertFalse(users.floss_device("ios/202611251500", None, False))
        self.assertFalse(users.floss_device(None, None, False))

    def test_three_states(self):
        floss = ("android/1", "1.0.3+fdroid", False)
        self.assertEqual(users.push_state([("ios/1", None, True)], False), "token")
        self.assertEqual(users.push_state([floss, ("ios/1", None, True)], False), "token", "any token is on")
        self.assertEqual(users.push_state([floss], False), "connection")
        self.assertEqual(users.push_state([("android/1", "1.0.0", False)], True), "off", "Play without a token")
        self.assertEqual(users.push_state([("ios/1", None, False)], False), "off")
        self.assertEqual(users.push_state([], False), "off")

    def test_the_share_leaves_floss_bots_and_the_cli_out(self):
        now = 100 * users.DAY_MS
        seen, old = now - HOUR, now - 31 * users.DAY_MS
        u = lambda i, app, push, last=seen, apps=None: {  # noqa: E731
            "id": bytes([i]).hex() * 16, "app": app, "push": push, "last_seen": last,
            "device_list": [{"app": a} for a in (apps or [app])]}
        out = users.push_share([
            u(1, "ios/1", "token"), u(2, "ios/1", "off"), u(3, "android/1", "token"), u(4, "android/1", "connection"),
            u(5, "android/1", "connection"), u(6, "cli/1", "off"), u(7, "chatbot/1", "off"), u(8, "ios/1", "off"),
            u(9, "ios/1", "off", old), u(10, "android/1", "off", None)], {bytes([8]) * 16}, ["chatbot", "cli"], now)
        self.assertEqual(out["platforms"], {"ios": {"token": 1, "connection": 0, "off": 1},
                                            "android": {"token": 1, "connection": 2, "off": 0}})
        self.assertEqual((out["bots"], out["days"]), (3, 30))
        # A person also on a bot app (YoGPT) counts under their phone's platform, not the bot app's.
        mixed = users.push_share([u(11, "yogpt/1", "token", apps=["ios/1", "yogpt/1"])], set(), ["yogpt", "cli"], now)
        self.assertEqual(mixed["platforms"], {"ios": {"token": 1, "connection": 0, "off": 0}})
        # The CLI is left out even where bot_apps does not name it.
        bare = users.push_share([u(6, "cli/1", "off"), u(1, "ios/1", "token")], set(), [], now)
        self.assertEqual((bare["platforms"], bare["bots"]), ({"ios": {"token": 1, "connection": 0, "off": 0}}, 1))


class HubTests(unittest.TestCase):
    """From a node's data: an F-Droid device, a Play device without a token, a floss device with no source named."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.data = os.path.join(self.dir, "murmur")
        os.makedirs(self.data)
        oy_node(self.data)
        app = sqlite3.connect(os.path.join(self.data, "app.db"))
        now = int(time.time() * 1000)
        for i, name, app_id, version, token, attest in (
                (0x21, "fred", "android/202612050000", "1.0.3+fdroid", b"", None),
                (0x22, "paula", "android/202611261721", "1.0.0-RC46", b"", "attested"),
                (0x23, "gina", "android/202612012153", "1.0.0-RC46", b"", None),
                (0x24, "petra", "android/202611261721", "1.0.0-RC46", b"\x01", "attested"),
                (0x25, "ivo", "ios/202611251500", "1.0.0-RC43", b"", "attested")):
            uid = bytes([i]) * 16
            app.execute("INSERT INTO account(id, account_key, created_at, bot) VALUES(?, ?, ?, 0)", (uid, uid, now))
            app.execute("INSERT INTO account_name(kind, value, user_id, spelling) VALUES(2, ?, ?, ?)",
                        (name.encode(), uid, name.title()))
            app.execute("INSERT INTO account_device(id, user_id, home_node, device_key, auth_key, push_platform, push_token,"
                        " created_at, last_seen_at, app, version) VALUES(?, ?, 'hub-1', ?, x'00', ?, ?, ?, ?, ?, ?)",
                        (uid, uid, uid, 3 if token else 0, token, now, now - HOUR, app_id, version))
            if attest:
                app.execute("INSERT INTO account_attestation VALUES(?, ?, ?, NULL, NULL, ?)",
                            (uid, attest, app_id.split("/")[0], now))
        app.commit()
        app.close()
        self.h = users.hub("live", self.data)

    def test_each_account_and_its_devices(self):
        self.assertEqual(self.h["errors"], {})
        push = {u["name"]: u["push"] for u in self.h["users"]}
        self.assertEqual(push, {"Anna": "token", "Botty": "token", "Fred": "connection", "Paula": "off",
                                "Gina": "connection", "Petra": "token", "Ivo": "off"})
        fred = next(u for u in self.h["users"] if u["name"] == "Fred")
        self.assertEqual(fred["device_list"][0]["push"], "connection")
        petra = next(u for u in self.h["users"] if u["name"] == "Petra")
        self.assertEqual(petra["device_list"][0]["push"], "FCM")

    def test_the_share_on_the_dashboard(self):
        # Anna and Botty were seen in 1970: out of the window. Botty (marked) would be left out anyway.
        self.assertEqual(self.h["push_share"]["platforms"], {"ios": {"token": 0, "connection": 0, "off": 1},
                                                             "android": {"token": 1, "connection": 2, "off": 1}})
        self.assertIn("push_share", users.slim(self.h))

    def test_people_pages_sort_and_old_detail_databases(self):
        with patch.object(users, "DETAIL_DIR", self.dir):
            users.write_detail("live", self.h)
        admin = load_admin(self.dir)
        page = admin.people("live", 0, "push", True, "")
        self.assertEqual([u["push"] for u in page["users"]][:3], ["token"] * 3)
        self.assertEqual([u["push"] for u in page["users"]][3:5], ["connection"] * 2)
        # A detail database written by a collector from before: 1 or 0.
        db = sqlite3.connect(os.path.join(self.dir, "detail-live.db"))
        db.execute("UPDATE users SET push = CASE push WHEN 'token' THEN 1 ELSE 0 END")
        db.commit()
        db.close()
        page = admin.people("live", 0, "push", True, "")
        self.assertEqual(sorted({u["push"] for u in page["users"]}), ["off", "token"])


class PageTests(unittest.TestCase):
    def test_tags_and_the_share(self):
        tags, share, empty, title = run(block("push-state") + (
            "console.log(JSON.stringify([[true, false, null, 'token', 'connection', 'off', 'x'].map(pushTag),"
            " pushShareOf({platforms: {ios: {token: 9, connection: 0, off: 1}, android: {token: 3, connection: 40, off: 1}},"
            " bots: 2}), pushShareOf(null), PUSH_CON_TITLE]))"))
        # "con": a narrow pill; its hover says it in full.
        self.assertEqual(tags, [["on", "ok"], ["off", "muted"], ["off", "muted"], ["on", "ok"], ["con", "info"],
                                ["off", "muted"], ["off", "muted"]])
        self.assertIn("Persistent connection", title)
        self.assertIn("F-Droid or GitHub build without FCM", title)
        self.assertEqual((share["token"], share["off"], share["connection"], share["bots"]), (12, 2, 40, 2))
        self.assertAlmostEqual(share["share"], 100 * 12 / 14)
        self.assertEqual([r["share"] for r in share["rows"]], [90, 75])
        self.assertIsNone(empty["share"])


if __name__ == "__main__":
    unittest.main()
