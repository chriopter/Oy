"""App states: current is the highest iOS build two users report (no network)."""
import unittest

import users

NEWEST = "202611181859"
BOTS = {"chatbot": "Bot", "cli": "CLI"}  # the example configuration's bot apps


class ClassifyTests(unittest.TestCase):
    def c(self, app, newest=NEWEST, bot=None):
        return users.classify(app, newest, bot)

    def test_classify(self):
        bot = "chatbot/202611182059"
        for app, newest, bot_min, label, state in [
            ("ios/202611181859", NEWEST, None, "iOS", "current"),
            ("ios/202611191257", NEWEST, None, "iOS", "fresh"),  # newer than the baseline: one user so far
            ("ios/202611171622", NEWEST, None, "iOS", "update"),
            ("ios/202611171622", None, None, "iOS", None),
            ("ios/1", NEWEST, None, "iOS", None),
            ("chatbot/202611182101", NEWEST, bot, "Bot", "current"),
            ("chatbot/202611181000", NEWEST, bot, "Bot", "update"),
            ("android/202611181859", NEWEST, None, "Android", "current"),
            ("android/202611191257", NEWEST, None, "Android", "fresh"),
            ("android/202611160001", NEWEST, None, "Android", "update"),  # RC8 and older: a fixed build
            ("android/202611160001", None, None, "Android", None),
            ("android/29919800", NEWEST, None, "Android", None),  # not a minute: a dev build
            ("android/0202611191257", NEWEST, None, "Android", None),  # Yo's dev builds: their minute after a 0
        ]:
            r = self.c(app, newest, bot_min)
            self.assertEqual((r["label"], r["state"]), (label, state), app)
        self.assertIn(NEWEST, self.c("ios/202611171622")["title"])
        self.assertIn("fresh: only 1 user so far", self.c("ios/202611191257")["title"])
        self.assertEqual(self.c(None)["label"], "unknown")

    def test_baseline_is_the_highest_build_two_users_report(self):
        out = {"live": {"apps": [["ios/202611171622", 2], ["ios/202611191257", 1]],
                        "users": [{"id": "aa", "app": "ios/202611171622", "device_list": [{"app": "ios/202611171622"}]},
                                  {"id": "bb", "app": "ios/202611181859", "device_list": []},
                                  {"id": "cc", "app": "ios/202611181859", "device_list": []},
                                  {"id": "team", "app": "ios/202611191257", "device_list": [{"app": "ios/202611191257"}]}],
                        "bot_min": "chatbot/202611182059"},
               "dev": {"apps": [["chatbot/202611182101", 1], ["unknown", 3], ["ios/1", 1]], "users": []}}
        b = users.app_builds(out)
        self.assertEqual(set(b), {"ios/202611171622", "ios/202611181859", "ios/202611191257", "chatbot/202611182101", "ios/1"})
        self.assertEqual(b["ios/202611191257"]["state"], "fresh")
        self.assertEqual(b["ios/202611181859"]["state"], "current")
        self.assertEqual(b["ios/202611171622"]["state"], "update")
        # a second user (even on the other hub, with several devices counting once) makes the newest the baseline
        out["dev"]["users"] = [{"id": "team", "app": "ios/202611191257", "device_list": []},
                               {"id": "dd", "app": "ios/202611191257", "device_list": []}]
        b = users.app_builds(out)
        self.assertEqual(b["ios/202611191257"]["state"], "current")
        self.assertEqual(b["ios/202611181859"]["state"], "update")

    def test_android_builds_are_compared_only_with_android(self):
        us = lambda *p: [{"id": i, "app": a, "device_list": []} for i, a in p]
        out = {"live": {"users": us(("a", "android/202611160001"), ("b", "android/202611200930"), ("c", "android/202611200930"),
                                    ("d", "android/202611201200"), ("e", "android/1"), ("f", "ios/202611181859"))}}
        b = users.app_builds(out)
        self.assertEqual([b[f"android/{n}"]["state"] for n in (202611160001, 202611200930, 202611201200)], ["update", "current", "fresh"])
        self.assertIsNone(b["android/1"]["state"])
        self.assertEqual(b["android/1"]["title"], "Android dev build 1")
        self.assertEqual(b["ios/202611181859"]["state"], "current")  # alone on iOS, not judged against Android

    def test_an_older_build_of_the_current_version_is_current(self):
        # Play's 1.0.3 came as two uploads a day apart: both are the release, neither must update.
        us = lambda *p: [{"id": i, "app": a, "device_list": []} for i, a in p]
        out = {"live": {"users": us(("a", "android/202612100024"), ("b", "android/202612100024"), ("c", "android/202612101921"),
                                    ("d", "android/202612101921"), ("e", "android/202612061816"), ("f", "android/202612012153"),
                                    ("g", "android/202612012153"), ("h", "android/202612201200")),
                        "app_versions": {"android/202612100024": "1.0.3", "android/202612101921": "1.0.3",
                                         "android/202612061816": "1.0.3", "android/202612012153": "1.0.3-RC2"}}}
        b = users.app_builds(out)
        self.assertEqual([b[f"android/{n}"]["state"] for n in (202612101921, 202612100024, 202612061816, 202612012153, 202612201200)],
                         ["current", "current", "current", "update", "fresh"])
        self.assertIn("same version as 202612101921", b["android/202612100024"]["title"])
        # Without a version (a build of main) an older build stays "update".
        del out["live"]["app_versions"]["android/202612100024"]
        self.assertEqual(users.app_builds(out)["android/202612100024"]["state"], "update")

    def test_without_any_build_of_two_users_the_highest_is_current(self):
        out = {"live": {"users": [{"id": "aa", "app": "ios/202611171622"}, {"id": "bb", "app": "ios/202611181859"}]}}
        b = users.app_builds(out)
        self.assertEqual(b["ios/202611181859"]["state"], "current")
        self.assertEqual(b["ios/202611171622"]["state"], "update")

    def test_watches_are_their_own_platforms(self):
        for app, label, title in [("watchos/202611181859", "Apple Watch", "TestFlight build 202611181859"),
                                  ("wearos/202611181859", "Wear OS", "Play build 202611181859"),
                                  ("watchos/1", "Apple Watch", "Apple Watch dev build 1"),
                                  ("wearos/0202611191257", "Wear OS", "Wear OS dev build 0202611191257")]:
            r = self.c(app, None)
            self.assertEqual((r["label"], r["state"]), (label, None), app)
            self.assertTrue(r["title"].startswith(title), r["title"])
        self.assertIn("no Apple Watch release yet", self.c("watchos/202611181859", None)["title"])
        self.assertEqual(self.c("watchos/202611171622")["state"], "update")  # with a baseline: judged as any

    def test_watch_builds_have_no_state_until_their_platform_has_a_release(self):
        us = lambda *p: [{"id": i, "app": a, "device_list": []} for i, a in p]
        out = {"live": {"users": us(("a", "watchos/202611160001"), ("b", "watchos/202611200930"), ("c", "watchos/202611200930"),
                                    ("d", "wearos/202611200930"), ("e", "wearos/202611210930"), ("f", "ios/202611181859"))}}
        b = users.app_builds(out)
        self.assertEqual({a: x["state"] for a, x in b.items() if not a.startswith("ios/")},
                         {"watchos/202611160001": None, "watchos/202611200930": None,
                          "wearos/202611200930": None, "wearos/202611210930": None})
        self.assertEqual(b["watchos/202611160001"]["label"], "Apple Watch")
        self.assertEqual(b["ios/202611181859"]["state"], "current")  # the phones as before
        # A release of the Apple Watch (a store build naming its version): its builds are judged, Wear OS's not yet.
        out["live"]["app_versions"] = {"watchos/202611200930": "1.0.0", "wearos/1": "0.1"}
        b = users.app_builds(out)
        self.assertEqual([b[f"watchos/{n}"]["state"] for n in (202611160001, 202611200930)], ["update", "current"])
        self.assertEqual({b["wearos/202611200930"]["state"], b["wearos/202611210930"]["state"]}, {None})

    def test_watches_count_as_devices_in_the_versions_and_crash_figures(self):
        self.assertEqual(users.version_day([["watchos/202611181859", 2], ["wearos/3", 1]],
                                           {"watchos/202611181859": {"state": "current"}}, "wearos/5", BOTS),
                         {"current": 2, "update": 0, "must": 1, "unknown": 0})
        import sqlite3
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE account_device(app TEXT, last_seen_at INTEGER)")
        db.executemany("INSERT INTO account_device VALUES(?, 1)", [("ios/1",), ("watchos/1",), ("wearos/1",), ("cli/1",), ("chatbot/1",)])
        self.assertEqual(db.execute(f"SELECT count(*) FROM account_device WHERE {users.PHONE_APP.format('app')}").fetchone()[0], 3)

    def test_version_day_counts_todays_devices(self):
        builds = {"ios/202611181859": {"state": "current"}, "ios/202611171622": {"state": "update"},
                  "ios/202611100000": {"state": "update"}, "chatbot/202611182101": {"state": "current"},
                  "ios/202611191257": {"state": "fresh"}}
        apps = [["ios/202611181859", 5], ["ios/202611171622", 3], ["ios/202611100000", 2], ["ios/1", 1],
                ["android/4", 1], ["chatbot/202611182101", 1], ["cli/7", 1], ["unknown", 2], ["ios/202611191257", 2]]
        self.assertEqual(users.version_day(apps, builds, "ios/202611150000", BOTS), {"current": 7, "update": 3, "must": 3, "unknown": 3})
        self.assertEqual(users.version_day(apps, builds, "android/5, ios/202611150000", BOTS)["must"], 4)  # the hub refuses ios/1 too
        self.assertEqual(users.version_day(apps, builds, None, BOTS)["must"], 0)


if __name__ == "__main__":
    unittest.main()
