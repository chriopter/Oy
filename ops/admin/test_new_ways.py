"""Issue #29: the phones seen in 30 days on a version that knows each new way, per platform."""
import contextlib
import sqlite3
import unittest

from users import COUNTER_KINDS, DAY_MS, group_ways, new_ways, version_parts


class NewWaysTests(unittest.TestCase):
    def test_share_per_platform_by_the_version_named(self):
        now = 100 * DAY_MS
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            db.executescript("CREATE TABLE account_device(id, user_id, last_seen_at, app);")
            self.assertIsNone(new_ways(db, now), "a hub before the column")
            db.executescript("ALTER TABLE account_device ADD COLUMN version TEXT;")
            db.executemany("INSERT INTO account_device VALUES(?,?,?,?,?)", [
                (1, 1, now, "ios/1", "1.0.0-RC46"), (2, 2, now, "ios/1", "1.0.3"), (3, 3, now, "ios/1", "1.1.0-RC1"),
                (4, 4, now, "ios/1", None), (5, 5, now - 31 * DAY_MS, "ios/1", "1.1.0"),
                (6, 6, now, "android/61", "1.10.0+fdroid"), (7, 7, now, "cli/1", "1.1.0")])
            out = new_ways(db, now)
            self.assertEqual((out["ios"]["seen"], out["ios"]["unnamed"]), (4, 1))
            self.assertEqual([[since, n] for since, _, n in out["ios"]["ways"]], [["1.0.3", 2], ["1.1.0", 1]])
            self.assertEqual([n for *_, n in out["android"]["ways"]], [1, 1])

    def test_group_yos_in_one_request_and_one_by_one(self):
        now = 100 * DAY_MS
        hour = now // 3_600_000
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE stat(metric, key, hour, value)")
            self.assertEqual(group_ways(db, now), {"once": 0, "alone": None}, "a hub that does not count them yet")
            db.executemany("INSERT INTO stat VALUES(?, '', ?, ?)", [
                ("group-send", hour, 3), ("group-send-accounts", hour, 30), ("group-send-accounts", hour - 1, 10),
                ("group-back-devices", hour, 2), ("group-back-old", hour, 1), ("group-back-full", hour, 1),
                ("group-back-unknown", hour, 1), ("group-back-later", hour, 1),
                ("group-alone", hour, 7), ("group-alone", hour - 29 * 24, 5),
                ("group-alone", hour - 31 * 24, 900), ("group-send-accounts", hour - 31 * 24, 900)])
            # Given back is not reached at once: that account gets its own.
            self.assertEqual(group_ways(db, now), {"once": 34, "alone": 12})
            self.assertEqual(group_ways(db, now + 60 * DAY_MS), {"once": 0, "alone": 0}, "counted before, none lately")

    def test_the_groups_counts_are_the_meshs_not_this_nodes_twice(self):
        for kind in ("group-send-accounts", "group-alone", "group-back-old"):
            self.assertIn(kind, COUNTER_KINDS)

    def test_a_version_without_numbers_is_none(self):
        self.assertEqual([version_parts(v) for v in (None, "", "dev", "1.0.3-RC6")], [None, None, None, (1, 0, 3)])


if __name__ == "__main__":
    unittest.main()
