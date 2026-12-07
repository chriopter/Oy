"""The admin's environments (envs.py): its configuration, what the page gets of it, and what follows from it: each
hub's token, the switcher's list on the page, the history kept under an environment's former name."""
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import envs
from test_help import load
from testing import write_config


class ConfigTests(unittest.TestCase):
    def test_the_example_two_environments_the_first_the_default(self):
        with patch.dict(os.environ, {"ADMIN_CONFIG": ""}):
            self.assertEqual(envs.names(), ["live", "dev"])
            self.assertEqual(envs.default(), "live")
            self.assertEqual(envs.get("dev")["hub_url"], "http://localhost:8090")
            self.assertEqual(envs.get("nope"), {})
            self.assertEqual(envs.get("dev")["services"], {})  # an optional table: empty, not missing
            public = envs.public()
            self.assertEqual([(e["name"], e["label"]) for e in public], [("live", "Live"), ("dev", "Dev")])
            self.assertEqual(public[0]["services"], ["Chatbot"])
            self.assertNotIn("token_var", json.dumps(public))  # no token names, no paths on the page
            self.assertNotIn("./hub", json.dumps(public))

    def test_each_hubs_token_by_its_own_variable(self):
        with patch.dict(os.environ, {"ADMIN_CONFIG": "", "OY_ADMIN_TOKEN_LIVE": "a"}):
            self.assertEqual((envs.token("live"), envs.token("dev"), envs.token("nope")), ("a", "", ""))

    def test_names_checked_and_read_again_when_changed(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "admin.toml")
            path.write_text('[[environment]]\nname = "Bad Name"\n')
            with patch.dict(os.environ, {"ADMIN_CONFIG": str(path)}):
                with self.assertRaises(ValueError):
                    envs.config()
                path.write_text('[[environment]]\nname = "a"\n\n[[environment]]\nname = "a"\n')
                os.utime(path, ns=(1, 1))
                with self.assertRaises(ValueError):
                    envs.config()
                path.write_text('[[environment]]\nname = "yo-dev"\nlabel = "Yo dev"\n')
                os.utime(path, ns=(2, 2))
                self.assertEqual((envs.default(), envs.get("yo-dev")["label"]), ("yo-dev", "Yo dev"))
                path.write_text("")
                os.utime(path, ns=(3, 3))
                with self.assertRaises(ValueError):
                    envs.config()


class AdminTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        env = patch.dict(os.environ, {
            "ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00", "ACCESS_TEAM": "invalid",
            "ACCESS_AUD": "test", "STATE_DIRECTORY": tmp.name,
            "ADMIN_CONFIG": write_config(tmp.name, live={"name": "yo", "label": "Yo", "formerly": "live"},
                                         dev={"name": "yo-dev", "label": "Yo dev", "formerly": "dev"})})
        env.start()
        self.addCleanup(env.stop)
        self.admin = load("admin")

    def test_the_page_gets_the_environments_on_its_body(self):
        body = self.admin.page("dashboard.html").decode()
        start = body.index('data-envs="') + len('data-envs="')
        import html
        listed = json.loads(html.unescape(body[start:body.index('"', start)]))
        self.assertEqual([e["label"] for e in listed], ["Yo", "Yo dev"])

    def test_stats_for_a_named_environment_only(self):
        with patch.object(self.admin, "unit", return_value={"state": "active"}):
            out = self.admin.stats_now("yo")
        self.assertEqual(out["env"], "yo")
        self.assertEqual(list(out["hubs"]), ["yo-dev"])  # the other environments' hubs, for Status
        self.assertEqual([s["label"] for s in out["services"]], ["Chatbot"])
        self.assertEqual(out["nodes"], [])
        with self.assertRaises(ValueError):
            self.admin.hub_admin("nope")
        with self.assertRaises(ValueError):  # no token configured for it
            self.admin.hub_admin("yo")

    def test_history_and_done_marks_move_to_the_new_name_once(self):
        Path(self.admin.DONE_FILE).write_text(json.dumps(["live:12", "dev:r0a", "other:3"]))
        Path(self.admin.VERSIONS_FILE).write_text(json.dumps({"live": {"1": [1, 0, 0, 0]}, "live_hours": {}, "dev": {}}))
        self.admin.rename_environments()
        self.assertEqual(json.loads(Path(self.admin.DONE_FILE).read_text()), ["other:3", "yo-dev:r0a", "yo:12"])
        history = json.loads(Path(self.admin.VERSIONS_FILE).read_text())
        self.assertEqual(set(history), {"yo", "yo_hours", "yo-dev"})
        self.admin.rename_environments()  # again: nothing more to move
        self.assertEqual(history, json.loads(Path(self.admin.VERSIONS_FILE).read_text()))


class CollectorTests(unittest.TestCase):
    def test_bots_are_marked_or_the_environments_bot_apps_but_the_cli(self):
        """A bot: marked (PUT /v1/bot), or every device one of bot_apps; a person on the CLI is a person."""
        users = load("users")
        with sqlite3.connect(":memory:") as db:
            db.executescript("""CREATE TABLE account(id, created_at, bot); CREATE TABLE account_device(user_id, app);
                INSERT INTO account VALUES (1, 0, 0), (2, 0, 0), (3, 0, 0), (4, 0, 1);
                INSERT INTO account_device VALUES (1, 'chatbot/5'), (2, 'ios/1'), (2, 'cli/1'), (3, 'cli/2'),
                    (4, 'cli/2');""")
            bots = lambda apps: [i for (i,) in db.execute(f"SELECT id FROM account u WHERE {users.bot_user(apps)} ORDER BY id")]  # noqa: E731
            self.assertEqual(bots(["chatbot", "cli"]), [1, 4])
            self.assertEqual(bots(["cli", "x'; DROP"]), [4])  # a name that is no app platform is never SQL
            self.assertEqual(bots([]), [4])


if __name__ == "__main__":
    unittest.main()
