"""The operator's checks in Problems (ops_report, `oy report`): failed, stale and missing ones are problems."""
import sqlite3
import unittest

import users

H = 3600 * 1000
NOW = 1000 * H


def db(rows, nodes=("hub-12", "hub-14")):
    d = sqlite3.connect(":memory:")
    d.executescript("""
    CREATE TABLE ops_report (name TEXT, node TEXT, ok INTEGER, reason TEXT, at INTEGER, last_ok INTEGER,
        PRIMARY KEY (name, node));
    CREATE TABLE node_app (node TEXT PRIMARY KEY, names TEXT, digest TEXT, at INTEGER);
    """)
    d.executemany("INSERT INTO ops_report VALUES (?, ?, ?, ?, ?, ?)", rows)
    d.executemany("INSERT INTO node_app VALUES (?, '', '', 0)", [(n,) for n in nodes])
    return d


def kinds(rows, nodes=("hub-12", "hub-14"), members=None):
    return {(p["check"], p["node"], p["kind"]) for p in users.ops_problems(db(rows, nodes), NOW, members)}


FRESH_OPERATOR = [("pull", "operator", 1, "", NOW, NOW), ("restore-test", "operator", 1, "", NOW, NOW)]


class OpsProblemTests(unittest.TestCase):
    def test_all_fresh_is_no_problem(self):
        rows = [("backup", "hub-12", 1, "", NOW - H, NOW - H), ("backup", "hub-14", 1, "", NOW - H, NOW - H),
                ("offsite", "hub-12", 1, "", NOW - H, NOW - H), ("pull", "operator", 1, "", NOW - 2 * H, NOW - 2 * H),
                ("restore-test", "operator", 1, "", NOW - 7 * 24 * H, NOW - 7 * 24 * H)]
        self.assertEqual(kinds(rows), set())

    def test_a_failure_is_one_with_its_reason(self):
        rows = [("backup", "hub-12", 1, "", NOW, NOW), ("backup", "hub-14", 1, "", NOW, NOW),
                ("pull", "operator", 1, "", NOW, NOW),
                ("restore-test", "operator", 0, "export failed", NOW - H, NOW - 2 * 24 * H)]
        problems = users.ops_problems(db(rows), NOW)
        self.assertEqual([(p["check"], p["kind"], p["reason"], p["at"]) for p in problems],
                         [("restore-test", "failed", "export failed", NOW - H)])

    def test_each_check_goes_stale_after_its_own_hours(self):
        rows = [("backup", "hub-12", 1, "", NOW - 3 * H, NOW - 3 * H), ("backup", "hub-14", 1, "", NOW, NOW),
                ("offsite", "hub-14", 1, "", NOW - 2 * H - 1, NOW - 2 * H - 1),
                ("pull", "operator", 1, "", NOW - 3 * H + 1, NOW - 3 * H + 1),
                ("restore-test", "operator", 1, "", NOW - 9 * 24 * H, NOW - 9 * 24 * H)]
        self.assertEqual(kinds(rows), {("backup", "hub-12", "stale"), ("offsite", "mesh", "stale"),
                                       ("restore-test", "operator", "stale")})

    def test_a_node_without_a_backup_and_operator_checks_never_reported_are_missing(self):
        rows = [("backup", "hub-12", 1, "", NOW, NOW)]
        self.assertEqual(kinds(rows), {("backup", "hub-14", "missing"), ("pull", "operator", "missing"),
                                       ("restore-test", "operator", "missing")})

    def test_a_node_no_longer_in_the_mesh_is_no_problem(self):
        # hub-1 left: its old rows (a stale backup, a failed off-site copy) and its old node_app row count no more.
        rows = [("backup", "hub-1", 1, "", NOW - 30 * H, NOW - 30 * H), ("offsite", "hub-1", 0, "the upload failed", 1, 1),
                ("backup", "hub-12", 1, "", NOW, NOW)] + FRESH_OPERATOR
        self.assertEqual(kinds(rows, nodes=("hub-1", "hub-12"), members=["hub-12"]), set())

    def test_the_off_site_copy_is_the_mesh_s_whoever_leads(self):
        backups = [("backup", "hub-12", 1, "", NOW, NOW), ("backup", "hub-14", 1, "", NOW, NOW)] + FRESH_OPERATOR
        # hub-14 leads and uploaded an hour ago; hub-12 skips (its last upload a day ago): no problem.
        fresh = [("offsite", "hub-12", 2, "follower", NOW, NOW - 24 * H), ("offsite", "hub-14", 1, "", NOW - H, NOW - H)]
        self.assertEqual(kinds(backups + fresh), set())
        # Every node skips (no leader uploads, or the leader's run fails silently): the mesh's copy goes stale.
        skips = [("offsite", "hub-12", 2, "follower", NOW, NOW - 3 * H), ("offsite", "hub-14", 2, "follower", NOW, None)]
        problems = users.ops_problems(db(backups + skips), NOW)
        self.assertEqual([(p["check"], p["node"], p["kind"], p["last_ok"]) for p in problems],
                         [("offsite", "mesh", "stale", NOW - 3 * H)])
        # The leader's upload failed after the mesh's last upload: red, with its reason.
        failed = [("offsite", "hub-12", 2, "follower", NOW, NOW - H), ("offsite", "hub-14", 0, "the upload failed", NOW, None)]
        problems = users.ops_problems(db(backups + failed), NOW)
        self.assertEqual([(p["check"], p["node"], p["kind"], p["reason"]) for p in problems],
                         [("offsite", "mesh", "failed", "hub-14: the upload failed")])
        # Two nodes failed (a leader change in between): still one row, the newest failure.
        two = [("offsite", "hub-12", 0, "the role check failed", NOW - 1, NOW - 3 * H),
               ("offsite", "hub-14", 0, "the upload failed", NOW, None)]
        problems = users.ops_problems(db(backups + two), NOW)
        self.assertEqual([(p["check"], p["node"], p["kind"], p["reason"]) for p in problems],
                         [("offsite", "mesh", "failed", "hub-14: the upload failed")])
        # An old leader's failure before the new leader's upload is over.
        over = [("offsite", "hub-12", 0, "the upload failed", NOW - 2 * H, NOW - 3 * H), ("offsite", "hub-14", 1, "", NOW - H, NOW - H)]
        self.assertEqual(kinds(backups + over), set())

    def test_an_older_hub_without_the_table_has_none_but_the_missing_ones(self):
        d = sqlite3.connect(":memory:")
        self.assertEqual({(p["check"], p["kind"]) for p in users.ops_problems(d, NOW)},
                         {("pull", "missing"), ("restore-test", "missing")})


if __name__ == "__main__":
    unittest.main()
