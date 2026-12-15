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


# The operator's checks of before (retired): their rows, even old or failed, count no more.
FRESH_OPERATOR = [("pull", "operator", 1, "", NOW - 99 * H, NOW - 99 * H), ("restore-test", "operator", 0, "x", NOW, 1)]


class OpsProblemTests(unittest.TestCase):
    def test_all_fresh_is_no_problem(self):
        rows = [("backup", "hub-12", 1, "", NOW - H, NOW - H), ("backup", "hub-14", 1, "", NOW - H, NOW - H),
                ("offsite", "hub-12", 1, "", NOW - H, NOW - H), ("pull", "operator", 1, "", NOW - 2 * H, NOW - 2 * H),
                ("restore-test", "operator", 1, "", NOW - 7 * 24 * H, NOW - 7 * 24 * H)]
        self.assertEqual(kinds(rows), set())

    def test_a_failure_is_one_with_its_reason(self):
        rows = [("backup", "hub-12", 1, "", NOW, NOW), ("backup", "hub-14", 0, "snapshot", NOW - H, NOW - 2 * 24 * H)]
        problems = users.ops_problems(db(rows + FRESH_OPERATOR), NOW)
        self.assertEqual([(p["check"], p["node"], p["kind"], p["reason"], p["at"]) for p in problems],
                         [("backup", "hub-14", "failed", "snapshot", NOW - H)])

    def test_a_backup_that_skips_on_a_node_that_does_not_lead_is_fine_while_it_reports(self):
        # Backups off site only: the leader uploads (ok), the others report a skip and never a success of their own.
        rows = [("backup", "hub-12", 1, "", NOW - H, NOW - H), ("backup", "hub-14", 2, "follower", NOW - H, None),
                ("offsite", "hub-12", 1, "", NOW - H, NOW - H), ("offsite", "hub-14", 2, "follower", NOW - H, None)]
        self.assertEqual(kinds(rows), set())
        rows[1] = ("backup", "hub-14", 2, "follower", NOW - 3 * H, None)
        self.assertEqual(kinds(rows), {("backup", "hub-14", "stale")}, "a skip that stopped reporting goes stale")

    def test_each_check_goes_stale_after_its_own_hours(self):
        rows = [("backup", "hub-12", 1, "", NOW - 3 * H, NOW - 3 * H), ("backup", "hub-14", 1, "", NOW, NOW),
                ("offsite", "hub-14", 1, "", NOW - 2 * H - 1, NOW - 2 * H - 1),
                ("pull", "operator", 1, "", NOW - 3 * H - 1, NOW - 3 * H - 1),
                ("restore-test", "operator", 1, "", NOW - 9 * 24 * H, NOW - 9 * 24 * H)]
        self.assertEqual(kinds(rows), {("backup", "hub-12", "stale"), ("offsite", "mesh", "stale")})

    def test_a_node_without_a_backup_is_missing_the_operators_checks_are_expected_no_more(self):
        rows = [("backup", "hub-12", 1, "", NOW, NOW)]
        self.assertEqual(kinds(rows), {("backup", "hub-14", "missing")})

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

    def test_an_environment_without_backups_has_no_backup_check_the_others_stay(self):
        rows = [("backup", "hub-12", 1, "", NOW - 30 * H, NOW - 30 * H), ("offsite", "hub-12", 0, "x", NOW, 1),
                ("verify", "hub-12", 0, "refused", NOW, None)]
        off = users.ops_problems(db(rows), NOW, None, False)
        self.assertEqual([(p["check"], p["node"]) for p in off], [("verify", "hub-12")], "neither failed, stale nor missing")
        self.assertEqual(kinds(rows), {("backup", "hub-12", "stale"), ("backup", "hub-14", "missing"), ("offsite", "mesh", "failed"),
                                       ("verify", "hub-12", "failed")}, "with backups: all red")

    def test_an_open_backup_incident_of_an_environment_without_them_closes_unseen(self):
        # A dev environment is collected only while somebody looks at it: no fresh data closes its incident.
        import os
        import tempfile
        import incidents
        with tempfile.TemporaryDirectory() as d:
            store, at = incidents.Store(os.path.join(d, "i.db")), NOW
            wrong = {"ops_problems": [{"check": c, "node": "hub-12", "kind": "stale"} for c in ("backup", "offsite", "verify")]}
            nodes = lambda t: [{"id": "hub-12", "at_ms": t}]  # noqa: E731
            incidents.one_round(store, "dev", nodes(at), wrong, True, {}, at)
            open_ = lambda: sorted(i["cause"].split()[0] for i in store.list("dev") if i["end"] is None)  # noqa: E731
            self.assertEqual(open_(), ["backup", "offsite", "verify"])
            for k in (1, 2, 3):
                incidents.one_round(store, "dev", nodes(at + k * 60_000), wrong, False, {}, at + k * 60_000)
            self.assertEqual(open_(), ["backup", "offsite", "verify"], "with backups: kept open without fresh data")
            incidents.one_round(store, "dev", nodes(at + 240_000), wrong, False, {}, at + 240_000, backups=False)
            self.assertEqual(open_(), ["verify"])
            incidents.one_round(store, "dev", nodes(at + 300_000), wrong, True, {}, at + 300_000, backups=False)
            self.assertEqual(open_(), ["verify"], "nor does a snapshot of before open it again")

    def test_an_older_hub_without_the_table_has_none(self):
        d = sqlite3.connect(":memory:")
        self.assertEqual(users.ops_problems(d, NOW), [])


if __name__ == "__main__":
    unittest.main()
