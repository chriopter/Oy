"""The mesh's counts and problems (Oy's server/src/db/mesh_stat.rs): each node adds what it took to synced tables;
the collector reads them there, summed over the nodes, in place of the admin node's own, never adding its own a
second time, and keeps its levels as they are. A 3-node fixture: an Oy node's Murmur data dir (local.db, app.db,
stray.db) whose synced tables hold hub-1's, hub-14's and hub-15's rows."""
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from test_help import load
from testing import write_config

DAY = 86_400_000
NOW = 20_792 * DAY + 10 * 3_600_000  # 5 Dec 2026, 10:00 UTC
HOUR, MINUTE = NOW // 3_600_000, NOW // 60_000
YESTERDAY = (HOUR // 24 - 1) * 24
SIGNATURE = "c2lnbmF0dXJlLW9uZQ"


def data_dir(path, mesh=True):
    """hub-1's data dir: its local tables (its own counts, levels and group) and, with `mesh`, the synced ones."""
    os.makedirs(path)
    local = sqlite3.connect(os.path.join(path, "local.db"))
    local.executescript(f"""
        CREATE TABLE stat (metric TEXT, key TEXT NOT NULL DEFAULT '', hour INTEGER, value INTEGER, PRIMARY KEY (metric, key, hour));
        CREATE TABLE stat_minute (kind TEXT, minute INTEGER, n INTEGER, PRIMARY KEY (kind, minute));
        CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT, signature TEXT, count INTEGER, first_seen INTEGER,
            last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER, done_builds TEXT, done_at INTEGER);
        CREATE TABLE diag_build (diagnostic_id INTEGER, app TEXT, count INTEGER, last_seen INTEGER);
        CREATE TABLE diag_install (diagnostic_id INTEGER, install BLOB, day INTEGER, at INTEGER);
        INSERT INTO stat VALUES ('yo-out', '', {YESTERDAY + 9}, 5478), ('yo-in', '', {HOUR}, 10),
            ('active-48h', '', {HOUR}, 300), ('diag', '1', {HOUR}, 1);
        INSERT INTO stat_minute VALUES ('yo-in', {MINUTE}, 1);
        INSERT INTO diag VALUES (1, 'error', 'local-only', 1, {NOW}, {NOW}, 'ios/1', '26', 'iPhone', '{{}}', 0, NULL, NULL);""")
    local.commit()
    local.close()
    sqlite3.connect(os.path.join(path, "stray.db")).close()
    app = sqlite3.connect(os.path.join(path, "app.db"))
    app.execute("CREATE TABLE account (id BLOB PRIMARY KEY, created_at INTEGER)")
    if mesh:
        app.executescript(f"""
            CREATE TABLE stat_mesh (node TEXT, hour INTEGER, metric TEXT, key TEXT NOT NULL DEFAULT '', value INTEGER,
                PRIMARY KEY (node, hour, metric, key));
            CREATE TABLE stat_mesh_day (node TEXT, day INTEGER, metric TEXT, key TEXT NOT NULL DEFAULT '', value INTEGER,
                PRIMARY KEY (node, day, metric, key));
            CREATE TABLE stat_mesh_minute (node TEXT, minute INTEGER, kind TEXT, n INTEGER, PRIMARY KEY (node, minute, kind));
            CREATE TABLE mesh_diag (signature TEXT PRIMARY KEY, kind TEXT, count INTEGER, first_seen INTEGER,
                last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER, done_builds TEXT, done_at INTEGER);
            CREATE TABLE mesh_diag_build (signature TEXT, app TEXT, count INTEGER, last_seen INTEGER);
            CREATE TABLE mesh_diag_install (signature TEXT, install BLOB, day INTEGER, at INTEGER);
            -- 4 Dec's Yos fetched, as each node counted them (hub-1's are its local 5,478 again: never twice).
            INSERT INTO stat_mesh VALUES ('hub-1', {YESTERDAY + 9}, 'yo-out', '', 5478), ('hub-14', {YESTERDAY + 9}, 'yo-out', '', 23709),
                ('hub-15', {YESTERDAY + 12}, 'yo-out', '', 2476), ('hub-1', {HOUR}, 'yo-in', '', 10),
                ('hub-14', {HOUR}, 'yo-in', '', 20), ('hub-15', {HOUR - 3}, 'yo-in', '', 30),
                ('hub-14', {HOUR}, 'diag', '{SIGNATURE}', 2);
            INSERT INTO stat_mesh_day VALUES ('hub-14', {HOUR // 24 - 40}, 'yo-out', '', 100);
            INSERT INTO stat_mesh_minute VALUES ('hub-1', {MINUTE}, 'yo-in', 1), ('hub-14', {MINUTE}, 'yo-in', 3);
            -- A problem two nodes took reports of: one group of the mesh's, with its build and two installs.
            INSERT INTO mesh_diag VALUES ('{SIGNATURE}', 'error', 3, {NOW - DAY}, {NOW}, 'ios/202612050000', '26.1', 'iPhone',
                '{{"domain":"Test","code":"7","place":"A.swift:1"}}', 0, NULL, NULL);
            INSERT INTO mesh_diag_build VALUES ('{SIGNATURE}', 'ios/202612050000', 3, {NOW});
            INSERT INTO mesh_diag_install VALUES ('{SIGNATURE}', x'01', {NOW // DAY}, {NOW}), ('{SIGNATURE}', x'02', {NOW // DAY}, {NOW});""")
    app.commit()
    app.close()


class MeshTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.data = os.path.join(self.dir, "murmur")
        env = patch.dict(os.environ, {"ADMIN_CONFIG": write_config(self.dir, live={"data": self.data, "nodes": [
            {"id": "hub-1", "zone": "cdg"}, {"id": "hub-14", "zone": "icn"}, {"id": "hub-15", "zone": "ewr"},
            {"id": "hub-6", "zone": "sin"}]})})
        env.start()
        self.addCleanup(env.stop)
        self.users = load("users")

    def snapshot(self):
        with patch.object(self.users.time, "time", return_value=NOW / 1000):
            return self.users.hub("live", self.data)

    def test_counts_are_the_meshs_sum_never_this_nodes_twice_its_levels_its_own(self):
        data_dir(self.data)
        h = self.snapshot()
        self.assertEqual(h["events"]["yo-out"]["days"][-2], 5478 + 23709 + 2476)  # 4 Dec: 31,663, as counted live
        self.assertEqual(h["events"]["yo-out"]["total"], 5478 + 23709 + 2476 + 100)  # with hub-14's older days
        self.assertEqual(h["events"]["yo-in"]["hours"][-1], 10 + 20)
        self.assertEqual(h["live"]["minutes"][-1], 1 + 3)
        db = self.users.murmur_db(self.data)
        self.users.mesh_views(db, "live", NOW)
        self.assertEqual(db.execute("SELECT value FROM stat WHERE metric = 'active-48h'").fetchall(), [(300,)])
        db.close()
        self.assertEqual({c["id"]: c["error"] for c in h["counted"]},
                         {"hub-1": None, "hub-14": None, "hub-15": "stale", "hub-6": "no counts in the mesh"})

    def test_problems_are_the_meshs_groups_by_their_signature(self):
        data_dir(self.data)
        h = self.snapshot()
        [group] = h["diagnostics"]  # the mesh's group; this node's own (local-only) is not shown beside it
        self.assertEqual((group["id"], group["count"], group["installs"]), (SIGNATURE, 3, 2))
        self.assertEqual(group["builds"], [["ios/202612050000", 3, NOW]])
        self.assertEqual(group["hours_24h"][-1], 2)
        self.assertEqual(h["diagnostics_open"], 1)

    def test_a_mesh_back_on_a_release_from_before_this_nodes_own_again(self):
        data_dir(self.data)
        with sqlite3.connect(os.path.join(self.data, "app.db")) as app:  # nobody wrote a minute for ten minutes
            app.execute("UPDATE stat_mesh_minute SET minute = minute - 10")
        h = self.snapshot()
        self.assertEqual(h["events"]["yo-out"]["days"][-2], 5478)
        self.assertEqual([c["id"] for c in h["counted"]], ["this node"])

    def test_a_mesh_of_a_release_from_before_this_nodes_own_as_before(self):
        data_dir(self.data, mesh=False)
        h = self.snapshot()
        self.assertEqual(h["events"]["yo-out"]["days"][-2], 5478)
        self.assertEqual([g["id"] for g in h["diagnostics"]], [1])
        self.assertEqual([c["id"] for c in h["counted"]], ["this node"])


class LevelHistoryTests(unittest.TestCase):
    """The levels' history kept from the node the admin ran on before (oy-deploy admin --levels-from): per hour the
    fuller of the two (more devices in its builds), counters never from it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.data = os.path.join(self.dir, "murmur")
        env = patch.dict(os.environ, {"ADMIN_LEVELS_DIR": self.dir, "ADMIN_CONFIG": write_config(self.dir, live={
            "data": self.data, "nodes": [{"id": "hub-1", "zone": "cdg"}]})})
        env.start()
        self.addCleanup(env.stop)
        self.users = load("users")
        data_dir(self.data)
        local = sqlite3.connect(os.path.join(self.data, "local.db"))
        # This node since an hour ago: part of the mesh's devices (before device_seen) in that hour, all now.
        local.executemany("INSERT INTO stat VALUES (?, '', ?, ?)", [
            ("build:ios/202612050000", HOUR - 1, 40), ("active-48h", HOUR - 1, 41),
            ("build:ios/202612050000", HOUR, 900)])
        local.commit()
        local.close()
        kept = sqlite3.connect(os.path.join(self.dir, "levels-live.db"))
        kept.execute("CREATE TABLE stat (metric TEXT, key TEXT, hour INTEGER, value INTEGER, PRIMARY KEY (metric, key, hour))")
        kept.executemany("INSERT INTO stat VALUES (?, '', ?, ?)", [
            ("build:ios/202612010000", HOUR - 48, 700), ("source:fdroid", HOUR - 48, 90), ("active-48h", HOUR - 48, 650),
            ("build:ios/202612050000", HOUR - 1, 800), ("active-48h", HOUR - 1, 820),
            ("build:ios/202612050000", HOUR, 300)])
        kept.commit()
        kept.close()

    def test_each_hour_from_the_fuller_source(self):
        db = self.users.murmur_db(self.data)
        self.users.mesh_views(db, "live", NOW)
        got = {(m, h): v for m, h, v in db.execute(
            "SELECT metric, hour, value FROM stat WHERE metric GLOB 'build:*' OR metric = 'active-48h'")}
        self.assertEqual(got[("build:ios/202612010000", HOUR - 48)], 700)  # only kept: from before this node
        self.assertEqual((got[("build:ios/202612050000", HOUR - 1)], got[("active-48h", HOUR - 1)]), (800, 820))
        self.assertEqual(got[("build:ios/202612050000", HOUR)], 900)  # this node's, fuller now
        self.assertEqual(got[("active-48h", HOUR)], 300)  # this node's own level (data_dir), the whole hour its
        # Counters stay the mesh's: 4 Dec as before.
        self.assertEqual(db.execute("SELECT sum(value) FROM stat WHERE metric = 'yo-out' AND hour / 24 = ?",
                                    (YESTERDAY // 24,)).fetchone()[0], 5478 + 23709 + 2476)
        db.close()

    def test_the_page_sees_the_history_from_before(self):
        with patch.object(self.users.time, "time", return_value=NOW / 1000):
            h = self.users.hub("live", self.data)
        self.assertEqual(h["build_levels"][str(HOUR - 48)], {"ios/202612010000": 700})
        self.assertEqual(h["source_levels"][str(HOUR - 48)], {"fdroid": 90})


class DoneTests(unittest.TestCase):
    def test_a_group_marked_done_by_its_signature_or_a_hubs_own_by_its_id(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {
                "ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00", "ACCESS_TEAM": "invalid",
                "ACCESS_AUD": "test", "STATE_DIRECTORY": d, "OY_ADMIN_TOKEN_LIVE": "t", "OY_ADMIN_TOKEN_DEV": "t",
                "ADMIN_CONFIG": write_config(d)}):
            admin = load("admin")
            with patch.object(admin, "hub_call", return_value=b"[]") as send:
                admin.diagnostics_request("live", {"signature": SIGNATURE, "done": True})
                import json
                self.assertEqual(json.loads(send.call_args.args[0].data), {"signature": SIGNATURE, "done": True})


if __name__ == "__main__":
    unittest.main()
