"""The hub's 5xx answers by why (server/src/error.rs REASONS): each history beside `http-5xx`, whatever the reason's name."""
import sqlite3
import unittest

import users


class ErrorReasonTests(unittest.TestCase):
    def test_each_reason_has_its_history(self):
        now = 1000 * users.DAY_MS + 5 * 3600000
        hour, minute = now // 3600000, now // 60000
        db = sqlite3.connect(":memory:")
        db.executescript("CREATE TABLE stat (metric TEXT, key TEXT DEFAULT '', hour INTEGER, value INTEGER);"
                         "CREATE TABLE stat_minute (kind TEXT, minute INTEGER, n INTEGER);")
        db.executemany("INSERT INTO stat VALUES (?, '', ?, ?)", [
            ("http-5xx", hour, 5), ("http-5xx:mesh", hour, 3), ("http-5xx:writer", hour - 30, 2), ("http-6xx:no", hour, 9)])
        db.execute("INSERT INTO stat_minute VALUES ('http-5xx:mesh', ?, 3)", (minute,))
        whole, fast = users.events(db, now), users.events(db, now, fast=True)
        self.assertEqual((whole["http-5xx:mesh"]["today"], whole["http-5xx:mesh"]["hours"][-1]), (3, 3))
        self.assertEqual((whole["http-5xx:writer"]["today"], whole["http-5xx:writer"]["total"]), (0, 2))
        self.assertEqual((fast["http-5xx:mesh"]["minutes"][-1], fast["http-5xx:mesh"]["today"]), (3, 3))
        self.assertNotIn("http-6xx:no", whole)
        self.assertEqual(users.merge_events(whole, fast)["http-5xx:mesh"]["total"], 3)

    def test_the_mesh_adds_them_up(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE stat (metric TEXT, key TEXT)")
        db.executemany("INSERT INTO stat VALUES (?, '')", [("http-5xx:mesh",), ("queue-envelopes",)])
        self.assertEqual(db.execute(f"SELECT metric FROM stat WHERE {users.COUNTER_SQL}").fetchall(), [("http-5xx:mesh",)])


if __name__ == "__main__":
    unittest.main()
