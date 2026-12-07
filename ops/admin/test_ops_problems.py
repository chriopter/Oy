"""The operator's checks in Problems (ops_report, `oy report`): failed, stale and missing ones are problems."""
import sqlite3
import unittest

import users

H = 3600 * 1000
NOW = 1000 * H


def db(rows, nodes=("hub-2", "hub-4")):
    d = sqlite3.connect(":memory:")
    d.executescript("""
    CREATE TABLE ops_report (name TEXT, node TEXT, ok INTEGER, reason TEXT, at INTEGER, last_ok INTEGER,
        PRIMARY KEY (name, node));
    CREATE TABLE node_app (node TEXT PRIMARY KEY, names TEXT, digest TEXT, at INTEGER);
    """)
    d.executemany("INSERT INTO ops_report VALUES (?, ?, ?, ?, ?, ?)", rows)
    d.executemany("INSERT INTO node_app VALUES (?, '', '', 0)", [(n,) for n in nodes])
    return d


def kinds(rows, nodes=("hub-2", "hub-4")):
    return {(p["check"], p["node"], p["kind"]) for p in users.ops_problems(db(rows, nodes), NOW)}


class OpsProblemTests(unittest.TestCase):
    def test_all_fresh_is_no_problem(self):
        rows = [("backup", "hub-2", 1, "", NOW - H, NOW - H), ("backup", "hub-4", 1, "", NOW - H, NOW - H),
                ("offsite", "hub-2", 1, "", NOW - H, NOW - H), ("pull", "operator", 1, "", NOW - 2 * H, NOW - 2 * H),
                ("restore-test", "operator", 1, "", NOW - 7 * 24 * H, NOW - 7 * 24 * H)]
        self.assertEqual(kinds(rows), set())

    def test_a_failure_is_one_with_its_reason(self):
        rows = [("backup", "hub-2", 1, "", NOW, NOW), ("backup", "hub-4", 1, "", NOW, NOW),
                ("restore-test", "operator", 0, "export failed", NOW - H, NOW - 2 * 24 * H)]
        problems = users.ops_problems(db(rows), NOW)
        self.assertEqual([(p["check"], p["kind"], p["reason"], p["at"]) for p in problems],
                         [("restore-test", "failed", "export failed", NOW - H)])

    def test_each_check_goes_stale_after_its_own_hours(self):
        rows = [("backup", "hub-2", 1, "", NOW - 3 * H, NOW - 3 * H), ("backup", "hub-4", 1, "", NOW, NOW),
                ("offsite", "hub-4", 1, "", NOW - 2 * H - 1, NOW - 2 * H - 1),
                ("pull", "operator", 1, "", NOW - 3 * H + 1, NOW - 3 * H + 1),
                ("restore-test", "operator", 1, "", NOW - 9 * 24 * H, NOW - 9 * 24 * H)]
        self.assertEqual(kinds(rows), {("backup", "hub-2", "stale"), ("offsite", "hub-4", "stale"),
                                       ("restore-test", "operator", "stale")})

    def test_a_node_without_a_backup_and_no_restore_test_ever_are_missing(self):
        rows = [("backup", "hub-2", 1, "", NOW, NOW)]
        self.assertEqual(kinds(rows), {("backup", "hub-4", "missing"), ("restore-test", "operator", "missing")})

    def test_an_older_hub_without_the_table_has_none_but_the_missing_ones(self):
        d = sqlite3.connect(":memory:")
        self.assertEqual([(p["check"], p["kind"]) for p in users.ops_problems(d, NOW)], [("restore-test", "missing")])


if __name__ == "__main__":
    unittest.main()
