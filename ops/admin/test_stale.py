"""Stale accounts (users.py is_stale, not_a_person; admin.py people's `only`; app.js staleTitle): older than eight
weeks and never active after the UTC day they signed up on; bots, services and the CLI never; shown only."""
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
DAY = users.DAY_MS
HOUR = 3_600_000


class RuleTests(unittest.TestCase):
    def test_older_than_eight_weeks_and_nothing_after_its_sign_up_day(self):
        now = 1000 * DAY + 12 * HOUR
        old = now - 57 * DAY - 12 * HOUR  # 57 days before, at midnight UTC
        self.assertTrue(users.is_stale(old, None, now), "never seen")
        self.assertTrue(users.is_stale(old, old + 23 * HOUR, now), "seen the same UTC day")
        self.assertFalse(users.is_stale(old, old + 24 * HOUR, now), "seen the day after")
        self.assertFalse(users.is_stale(old, now - DAY, now), "seen yesterday")
        young = now - 55 * DAY
        self.assertFalse(users.is_stale(young, None, now), "younger than eight weeks")
        self.assertFalse(users.is_stale(None, None, now))
        self.assertTrue(users.is_stale(now - users.STALE_AGE_MS, None, now), "eight weeks to the ms")

    def test_bots_services_and_the_cli_are_no_people(self):
        u = lambda i, *apps: {"id": bytes([i]).hex() * 16, "device_list": [{"app": a} for a in apps]}  # noqa: E731
        self.assertTrue(users.not_a_person(u(1, "cli/1"), set(), []), "the CLI, named or not")
        self.assertTrue(users.not_a_person(u(2, "chatbot/1"), set(), ["chatbot"]))
        self.assertTrue(users.not_a_person(u(3, "ios/1"), {bytes([3]) * 16}, []), "marked (a service's account)")
        self.assertFalse(users.not_a_person(u(4, "ios/1", "cli/1"), set(), []), "a person also on the CLI")
        self.assertFalse(users.not_a_person(u(5, None), set(), []))


class HubTests(unittest.TestCase):
    """From a node's data: each way an account is stale or not."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.data = os.path.join(self.dir, "murmur")
        os.makedirs(self.data)
        oy_node(self.data)
        app = sqlite3.connect(os.path.join(self.data, "app.db"))
        now = int(time.time() * 1000)
        made = (now // DAY - 70) * DAY + 10 * HOUR  # ten weeks ago, 10:00 UTC
        rows = (  # name, bot, [(app, created, last seen)], backup, storage
            ("gone", 0, [("ios/1", made, made + 2 * HOUR)], None, None),
            ("back", 0, [("ios/1", made, now - DAY)], None, None),
            ("night", 0, [("android/1", made, made + 20 * HOUR)], None, None),  # 06:00 the day after
            ("second", 0, [("ios/1", made, made), ("ios/1", made + 5 * DAY, made + 5 * DAY)], None, None),
            ("saved", 0, [("ios/1", made, made)], made + 3 * DAY, None),
            ("synced", 0, [("ios/1", made, made)], None, made + 9 * DAY),
            ("fresh", 0, [("ios/1", now - 10 * DAY, now - 10 * DAY)], None, None),
            ("robot", 1, [("ios/1", made, made)], None, None),
            ("cli", 0, [("cli/1", made, made)], None, None),
            ("bare", 0, [], None, None),
        )
        for i, (name, bot, devices, backup, storage) in enumerate(rows, 0x30):
            uid = bytes([i]) * 16
            app.execute("INSERT INTO account(id, account_key, created_at, bot) VALUES(?, ?, ?, ?)", (uid, uid, made, bot))
            app.execute("INSERT INTO account_name(kind, value, user_id, spelling) VALUES(2, ?, ?, ?)",
                        (name.encode(), uid, name.title()))
            for n, (app_id, created, seen) in enumerate(devices, 1):
                did = bytes([i, n]) + bytes(14)
                app.execute("INSERT INTO account_device(id, user_id, home_node, device_key, auth_key, push_platform,"
                            " push_token, created_at, last_seen_at, app, number) VALUES(?, ?, 'hub-1', ?, x'00', 0, x'',"
                            " ?, ?, ?, ?)", (did, uid, did, created, seen, app_id, n))
            if backup:
                app.execute("INSERT INTO account_backup(user_id, record, updated_at) VALUES(?, x'00', ?)", (uid, backup))
            if storage:
                app.execute("INSERT INTO account_storage VALUES(?, 1, x'00', ?)", (uid, storage))
        app.commit()
        app.close()
        self.h = users.hub("live", self.data)

    def test_each_account(self):
        self.assertEqual(self.h["errors"], {})
        stale = {u["name"] for u in self.h["users"] if u["stale"]}
        # Anna and Botty (oy_node) signed up in 1970 and were seen an hour later: Anna is stale, Botty a bot (marked).
        self.assertEqual(stale, {"Anna", "Gone"})
        self.assertEqual(self.h["stale"], {"count": 2, "weeks": 8})
        self.assertEqual(users.slim(self.h)["stale"], {"count": 2, "weeks": 8})

    def test_the_table_shows_them_alone(self):
        with patch.object(users, "DETAIL_DIR", self.dir):
            users.write_detail("live", self.h)
        admin = load_admin(self.dir)
        page = admin.people("live", 0, "name", False, "", "stale")
        self.assertEqual((page["total"], [u["name"] for u in page["users"]]), (2, ["Anna", "Gone"]))
        self.assertTrue(all(u["stale"] is True for u in page["users"]))
        self.assertEqual(admin.people("live", 0, "name", False, "go", "stale")["total"], 1, "with a search")
        self.assertEqual(admin.people("live", 0, "name", False, "")["total"], 12, "without the filter: everyone")
        # A detail database from before has no stale column: the filter finds none, the table still shows.
        db = sqlite3.connect(os.path.join(self.dir, "detail-live.db"))
        db.execute("ALTER TABLE users DROP COLUMN stale")
        db.commit()
        db.close()
        self.assertEqual(admin.people("live", 0, "name", False, "", "stale")["total"], 0)
        self.assertFalse(admin.people("live", 0, "name", False, "")["users"][0]["stale"])


class PageTests(unittest.TestCase):
    def test_the_title_says_why_and_that_nothing_is_deleted(self):
        src = re.search(r"// @stale\n(.*?)// @end", (HERE / "app.js").read_text(), re.S).group(1)
        out = json.loads(subprocess.run(["node", "-e", src + "console.log(JSON.stringify([staleTitle(8), staleTitle()]))"],
                                        capture_output=True, text=True, check=True).stdout)
        self.assertIn("older than 8 weeks", out[0])
        self.assertIn("nothing is deleted", out[0])
        self.assertEqual(out[0], out[1])


if __name__ == "__main__":
    unittest.main()
