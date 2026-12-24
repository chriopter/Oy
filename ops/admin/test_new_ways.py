"""Issue #29: the phones seen in 30 days on a version that knows each new way, per platform."""
import contextlib
import sqlite3
import unittest

from users import DAY_MS, new_ways, version_parts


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

    def test_a_version_without_numbers_is_none(self):
        self.assertEqual([version_parts(v) for v in (None, "", "dev", "1.0.3-RC6")], [None, None, None, (1, 0, 3)])


if __name__ == "__main__":
    unittest.main()
