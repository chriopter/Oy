import json
import os
import re
import sqlite3
import tempfile
import unittest

import users

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "..", "server", "src", "db")
SERVER = os.path.join(HERE, "..", "..", "server", "src")


def stray_schemas() -> str:
    """The stray tables' SQL as Oy registers it with Murmur (`crate::murmur::STRAY_SCHEMAS`: constants beside their
    code)."""
    found = []
    for name in ("support.rs", "db/inbox.rs", "db/shared.rs", "blobs.rs"):
        text = open(os.path.join(SERVER, name)).read()
        found += re.findall(r'_SCHEMA: &str = "\\\n(.*?)";', text, re.S)
    assert len(found) == 6, found
    # Beside them Murmur's own table of which rows are deleted, as far as it is read here.
    return "\n".join(found) + "\nCREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, deleted INTEGER);"


def oy_node(path):
    """An Oy node's three files as Murmur keeps them, with Oy's schema and a few rows: two accounts (one a bot), a
    device each, one seen later on this node (device_activity), an envelope, a photo, a report made twice."""
    app = sqlite3.connect(os.path.join(path, "app.db"))
    app.executescript(open(os.path.join(SRC, "synced.sql")).read())
    a, b = bytes(16), b"\x01" * 16
    app.executemany("INSERT INTO account(id, account_key, created_at, bot) VALUES(?,?,?,?)",
                    [(a, b"ka", 1000, 0), (b, b"kb", 2000, 1)])
    app.executemany("INSERT INTO account_name(kind, value, user_id, spelling) VALUES(2,?,?,?)",
                    [(b"anna", a, "Anna"), (b"botty", b, "Botty")])
    app.executemany("INSERT INTO account_device(id, user_id, home_node, device_key, auth_key, push_platform, push_token,"
                    " created_at, last_seen_at, app) VALUES(?,?,'hub-1',?,x'00',1,x'01',?,?,?)",
                    [(b"\x0a" * 16, a, b"da", 1000, 3600000, "ios/202612010000"),
                     (b"\x0b" * 16, b, b"db", 2000, 3600000, "cli/1")])
    app.execute("INSERT INTO name_reserved(skeleton, spelling, created_at) VALUES('boss', 'Boss', 5)")
    # Help threads are synced (every node has them).
    app.execute("INSERT INTO support(install, from_team, text, created_at) VALUES(?, 0, 'help', 50)", (b"\x05" * 16,))
    app.commit()
    app.close()
    stray = sqlite3.connect(os.path.join(path, "stray.db"))
    stray.executescript(stray_schemas())
    stray.execute("INSERT INTO message VALUES('1', 'hub-1', 'hub-1', ?, 4000, 'QUJD')", ((b"\x0a" * 16).hex(),))
    stray.execute("INSERT INTO message_blob VALUES('p1', 'hub-1', 'hub-1', ?, 2, 500, 4000)", (a.hex(),))
    for at, reason in ((10, 1), (20, 2)):
        stray.execute("INSERT INTO support_report VALUES(?, ?, ?, ?, ?)",
                      (f"{a.hex()}/ff/{at}/{reason}", "ff" * 16, a.hex(), reason, at))
    stray.commit()
    stray.close()
    local = sqlite3.connect(":memory:")
    local.execute("ATTACH DATABASE ? AS local", (os.path.join(path, "local.db"),))
    # Oy's local tables (its indexes on Murmur's own stray tables left out: no Murmur here).
    local.executescript("\n".join(line for line in open(os.path.join(SRC, "local.sql"))
                                  if not line.startswith("CREATE INDEX IF NOT EXISTS stray.")))
    local.execute("INSERT INTO local.device_activity VALUES(?, 7200000, 'ios/202612020000', '1.0', NULL)", (b"\x0a" * 16,))
    local.commit()
    local.close()


class MurmurTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        oy_node(self.dir.name)

    def test_a_data_dir_reads_as_a_hub(self):
        out = users.hub("live", self.dir.name)
        self.assertEqual(out["errors"], {})
        self.assertEqual((out["total"], out["devices"], out["messages"], out["reserved"]), (2, 2, 1, 1))
        self.assertEqual(tuple(out["blobs"]), (1, 500))
        anna = next(u for u in out["users"] if u["name"] == "Anna")
        # This node's activity over the synced row: last seen and the app it named since.
        self.assertEqual((anna["last_seen"], anna["app"], anna["queued"]), (7200000, "ios/202612020000", 1))
        # A pair reported twice is one report (its latest), as in the legacy table; a bot's left out.
        self.assertEqual(len(out["reports"]), 1)
        self.assertEqual(out["reports"][0]["reason"], "abuse")
        self.assertEqual(out["reports"][0]["reported_name"], "Anna")
        self.assertEqual(len(out["support_last"]), 1)
        self.assertGreater(out["size"], 0)

    def test_the_database_widget_shows_oy_tables_not_murmurs(self):
        names = [t["name"] for t in users.hub("live", self.dir.name)["tables"]]
        self.assertIn("account", names)
        self.assertIn("support", names)
        self.assertIn("message", names)
        self.assertFalse([n for n in names if n.startswith("__") or n in users.MURMUR_INTERNAL])
        message = next(t for t in users.hub("live", self.dir.name)["tables"] if t["name"] == "message")
        self.assertEqual(message["rows"][0][message["columns"].index("envelope")], "<4 chars>")

    def test_reading_writes_nothing(self):
        before = sorted(os.listdir(self.dir.name))
        users.hub("live", self.dir.name)
        self.assertEqual(sorted(os.listdir(self.dir.name)), before)

    def test_the_devices_as_the_mesh_saw_them(self):
        """Every node's devices (device_seen): the mesh's day and build where newer than this node's own activity,
        its OHTTP day; a device this node never saw by the mesh's row, not its registration."""
        day = 86_400_000
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.execute("INSERT INTO account(id, account_key, created_at, bot) VALUES(?, x'0c', 3000, 0)", (b"\x02" * 16,))
        app.execute("INSERT INTO account_device(id, user_id, home_node, device_key, auth_key, push_platform, push_token,"
                    " created_at, last_seen_at, app) VALUES(?, ?, 'hub-1', x'0d', x'00', 1, x'01', 3000, 3000,"
                    " 'android/202611010000')", (b"\x0c" * 16, b"\x02" * 16))
        app.executemany("INSERT INTO device_seen VALUES(?, ?, ?, ?, ?)", [
            (b"\x0a" * 16, "ios/202612050000", "1.0.2", 20, 20),  # seen later at another node
            (b"\x0c" * 16, "android/202612050000", "1.0.2", 21, None)])  # never at this one
        app.commit()
        app.close()
        db = users.murmur_db(self.dir.name)
        rows = dict(((i, (seen, a, o)) for i, seen, a, o in db.execute(
            "SELECT id, last_seen_at, app, ohttp_at FROM account_device")))
        self.assertEqual(rows[b"\x0a" * 16], (20 * day, "ios/202612050000", 20 * day))
        self.assertEqual(rows[b"\x0c" * 16], (21 * day, "android/202612050000", None))
        self.assertEqual(rows[b"\x0b" * 16], (3600000, "cli/1", None), "no mesh row: as before")
        self.assertEqual(users.ohttp_share(db, 22 * day), {"ios": {"seen": 1, "ohttp": 1},
                                                           "android": {"seen": 1, "ohttp": 0}})
        db.close()

    def test_without_device_seen_this_nodes_own_activity(self):
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.execute("DROP TABLE device_seen")
        app.commit()
        app.close()
        anna = next(u for u in users.hub("live", self.dir.name)["users"] if u["name"] == "Anna")
        self.assertEqual((anna["last_seen"], anna["app"]), (7200000, "ios/202612020000"))

    def test_a_users_requests_in_24_hours_are_the_meshs(self):
        """The mesh's finished hours (each node's, metric "request") and this node's running hour; this node's own
        finished hours are in the mesh's already, never twice. Without any in the mesh: this node's own."""
        hour, user = 500_000, bytes(16)
        local = sqlite3.connect(os.path.join(self.dir.name, "local.db"))
        local.executemany("INSERT INTO stat_request VALUES (?, ?, ?)", [(user, hour - 2, 4), (user, hour, 2)])
        local.commit()
        local.close()
        db = users.murmur_db(self.dir.name)
        self.assertEqual(dict(users.requests_24h(db, hour)), {user: 6}, "no mesh rows: this node's own")
        db.close()
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.executemany("INSERT INTO stat_mesh VALUES (?, ?, 'request', ?, ?)", [
            ("hub-1", hour - 2, user.hex(), 4), ("hub-14", hour - 2, user.hex(), 6), ("hub-14", hour - 30, user.hex(), 9)])
        app.commit()
        app.close()
        db = users.murmur_db(self.dir.name)
        self.assertEqual(dict(users.requests_24h(db, hour)), {user: 4 + 6 + 2})
        db.close()

    def test_vaults_and_their_doors_counts_only(self):
        """Anna has a vault with a signed-in device and a recovery key (one way back); Botty only the old backup; a
        third account neither. Counts, kinds, serial and time only: nothing sealed leaves the table."""
        from unittest.mock import patch
        a, b = bytes(16), b"\x01" * 16
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.execute("INSERT INTO account(id, account_key, created_at, bot) VALUES(?, x'0c', 3000, 0)", (b"\x02" * 16,))
        app.execute("INSERT INTO account_vault VALUES (?, 7, x'5ea1ed', x'00', x'00', x'00', ?)", (a, 1000))
        app.executemany("INSERT INTO account_mailbox VALUES (?, 'yo', ?, ?, x'00', x'5ea1ed', x'00')",
                        [(a, 0, b"\x0a" * 32), (a, 1, b"\x0b" * 16)])
        cols = [r[1] for r in app.execute("PRAGMA table_info(account_backup)")]
        app.execute(f"INSERT INTO account_backup({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                    [b if c == "user_id" else (0 if "at" in c or c in ("serial", "version") else b"\x00") for c in cols])
        app.commit()
        app.close()
        with patch.object(users, "env_value", lambda name, key: "1" if key == "YO_VAULT" else None):
            out = users.hub("live", self.dir.name)
        self.assertEqual(out["vault"], {"enabled": True, "enforce": True, "offer": True, "min_build": [], "total": 3,
                                        "vault": 1, "backup_only": 1, "neither": 1,
                                        "one_door": 1, "no_door": 0, "updated_24h": 0})
        anna = next(u for u in out["users"] if u["name"] == "Anna")
        self.assertEqual((anna["doors"], anna["door_kinds"]), (2, {"device": 1, "recovery key": 1}))
        botty = next(u for u in out["users"] if u["name"] == "Botty")
        self.assertEqual((botty["doors"], botty["door_kinds"]), (None, None))
        self.assertNotIn("5ea1ed", json.dumps(out["users"]) + json.dumps(out["vault"]))
        self.assertFalse(users.hub("live", self.dir.name)["vault"]["enabled"], "YO_VAULT not set: off")

    def test_the_vault_setting_of_the_hubs_config(self):
        """[apps.NAME] vault in the hub's YO_CONFIG (a file, or a directory with oy.toml): on, the dry run unless
        vault_enforce, the first builds; a hub without it, or without a readable config, off."""
        from unittest.mock import patch
        path = os.path.join(self.dir.name, "oy.toml")
        with open(path, "w") as f:
            f.write('[apps.yo]\nlink = true\nvault = true\nvault_min_build = ["ios/202612080000", "android/140"]\n')
        for config in (path, self.dir.name):
            with patch.object(users, "env_value", lambda name, key: config if key == "YO_CONFIG" else None):
                self.assertEqual(users.vault_setting("live"), {"enabled": True, "enforce": False, "offer": True,
                                                               "min_build": ["ios/202612080000", "android/140"]})
        with open(path, "w") as f:
            f.write('[apps.yo]\nvault = true\nvault_enforce = true\nvault_offer = false\n')
        with patch.object(users, "env_value", lambda name, key: path if key == "YO_CONFIG" else None):
            self.assertEqual(users.vault_setting("live"), {"enabled": True, "enforce": True, "offer": False, "min_build": []})
        with open(path, "w") as f:
            f.write('[apps.yo]\nlink = true\n')
        with patch.object(users, "env_value", lambda name, key: path if key == "YO_CONFIG" else None):
            self.assertFalse(users.vault_setting("live")["enabled"])
        with patch.object(users, "env_value", lambda name, key: None):
            self.assertFalse(users.vault_setting("live")["enabled"])
        # oy-deploy's hub.toml beside the env file (the unit's --config), without YO_CONFIG.
        with open(os.path.join(self.dir.name, "hub.toml"), "w") as f:
            f.write('[apps.yo]\nvault = true\n')
        with patch.object(users, "env_value", lambda name, key: None), \
                patch.object(users.envs, "get", lambda name: {"env_file": os.path.join(self.dir.name, "oy.env")}):
            self.assertEqual(users.vault_setting("live")["enabled"], True)
            self.assertEqual(users.vault_setting("live")["enforce"], False)

    def test_a_users_last_seen_is_the_newest_of_its_devices_and_sources(self):
        """Per device the newest of the synced row's time, this node's own activity and the mesh's day (device_seen,
        its start); per user the newest of its devices; none at all: 0 (the page's "–"). Every account is listed."""
        day = 86_400_000
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        accounts = {b"\x21" * 16: "synced only", b"\x22" * 16: "mesh only", b"\x23" * 16: "both", b"\x24" * 16: "none"}
        for i, uid in enumerate(accounts):
            app.execute("INSERT INTO account(id, account_key, created_at, bot) VALUES(?, ?, 5, 0)", (uid, bytes([i])))
        devices = [(b"\x31" * 16, b"\x21" * 16, 3 * day + 5), (b"\x32" * 16, b"\x22" * 16, 0),
                   (b"\x33" * 16, b"\x23" * 16, 2 * day), (b"\x34" * 16, b"\x23" * 16, 9 * day + 7),
                   (b"\x35" * 16, b"\x24" * 16, 0)]
        app.executemany("INSERT INTO account_device(id, user_id, home_node, device_key, auth_key, push_platform, push_token,"
                        " created_at, last_seen_at, app, number) VALUES(?, ?, 'hub-1', ?, x'00', 1, x'01', 5, ?, 'ios/202612010000', ?)",
                        [(i, u, i, seen, n) for n, (i, u, seen) in enumerate(devices)])
        app.executemany("INSERT INTO device_seen VALUES(?, 'ios/202612010000', '1.0', ?, NULL)",
                        [(b"\x32" * 16, 6), (b"\x33" * 16, 8)])  # the mesh's: day 6; day 8 over the synced day 2
        app.commit()
        app.close()
        out = users.hub("live", self.dir.name)
        seen = {u["id"]: u["last_seen"] for u in out["users"]}
        self.assertEqual(len(out["users"]), out["total"], "every account")
        self.assertEqual(seen[(b"\x21" * 16).hex()], 3 * day + 5)  # only the synced row
        self.assertEqual(seen[(b"\x22" * 16).hex()], 6 * day)  # only the mesh's day
        self.assertEqual(seen[(b"\x23" * 16).hex()], 9 * day + 7)  # its newest device (the other: day 8 by the mesh)
        self.assertFalse(seen[(b"\x24" * 16).hex()], "nothing: no time")

    def test_each_nodes_last_24_hours_from_the_synced_statistics(self):
        hour = 500_000
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.executemany("INSERT INTO stat_mesh VALUES (?, ?, ?, '', ?)", [
            ("hub-14", hour, "yo-in", 10), ("hub-14", hour - 3, "yo-in", 5), ("hub-14", hour - 30, "yo-in", 99),
            ("hub-14", hour, "yo-out", 7), ("hub-14", hour, "rtt-as-1", 3), ("hub-14", hour, "rtt-eu-1", 2), ("hub-14", hour, "rtt-am-4", 1),
            ("hub-15", hour, "http", 50)])
        app.commit()
        app.close()
        db = users.murmur_db(self.dir.name)
        self.assertEqual(users.node_24h(db, hour), {"hub-14": {"yo_in": 15, "yo_out": 7}})
        ranges = users.node_ranges(db, hour)
        self.assertEqual((ranges["1"]["hub-14"]["yo_in"], ranges["7"]["hub-14"]["yo_in"], ranges["0"]["hub-14"]["yo_in"]), (15, 114, 114))
        db.close()

    def test_each_nodes_answer_times_merged_per_range_and_over_the_mesh(self):
        """Quantiles from the nodes' histograms as the hub reckons them (a bucket's least time); the mesh's from every
        node's merged; a day's row only in all time; nothing without the table."""
        hour, day = 500_000, 500_000 // 24 - 40
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.executemany("INSERT INTO stat_hist VALUES (?, ?, ?, ?)", [
            ("hub-14", hour, "send", "10:50,20:40,300:10"), ("hub-14", hour - 5, "send", "10:0"),
            ("hub-15", hour, "send", "90:100"), ("hub-15", hour - 30, "send", "900:100"), ("hub-15", hour, "fetch", "1200:1"), ("hub-15", hour, "ping", "80:9,140:1")])
        app.execute("INSERT INTO stat_hist_day VALUES ('hub-14', ?, 'send', '1400:5')", (day,))
        app.commit()
        app.close()
        db = users.murmur_db(self.dir.name)
        r = users.answer_ranges(db, hour)
        self.assertEqual(r["1"]["hub-14"]["send"], [100, 10, 20, 300])
        self.assertEqual(r["1"]["hub-15"]["fetch"], [1, 3000, 3000, 3000])  # bucket 1200: 1 s + 200 × 10 ms
        self.assertEqual(r["1"][""]["send"], [200, 90, 90, 300])  # merged: the 100th of 200 is hub-15's 90 ms
        self.assertEqual(r["7"]["hub-15"]["send"][0], 200)
        self.assertEqual(r["1"]["hub-15"]["ping"], [10, 80, 80, 140])  # the ping kinds as any other
        self.assertEqual(r["1"][""]["ping"], [10, 80, 80, 140])
        self.assertEqual(r["0"]["hub-14"]["send"], [105, 20, 300, 5000])  # with its day's five beyond 5 s: the 53rd of 105 is 20 ms
        # 1H: the histograms are per finished hour, so the last ones (after hour - 2), never the hours before.
        self.assertEqual(r["-1"]["hub-14"]["send"], [100, 10, 20, 300])
        self.assertEqual(r["-1"][""]["ping"], [10, 80, 80, 140])
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.execute("DROP TABLE stat_hist")
        app.commit()
        app.close()
        db.close()
        db = users.murmur_db(self.dir.name)
        self.assertEqual(users.answer_ranges(db, hour), {"1": {}, "7": {}, "30": {}, "0": {}, "-1": {}})
        db.close()

    def test_the_ping_p90_per_hour_and_per_day_over_the_mesh(self):
        hour = 500_000
        day = hour // 24
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.executemany("INSERT INTO stat_hist VALUES (?, ?, ?, ?)", [
            ("hub-14", hour - 1, "ping", "100:9,400:1"), ("hub-15", hour - 1, "ping", "200:10"),
            ("hub-14", hour - 60, "ping", "600:10"), ("hub-14", hour - 1, "ping-eu", "50:10"), ("hub-14", hour - 1, "send", "9:9")])
        app.execute("INSERT INTO stat_hist_day VALUES ('hub-14', ?, 'ping', '700:10')", (day - 30,))
        app.commit()
        app.close()
        db = users.murmur_db(self.dir.name)
        s = users.ping_series(db, hour)
        self.assertEqual(s["hours"]["ping"], {str(hour - 1): 200}, "the nodes merged: the 18th of 20 is hub-15's 200 ms; hour - 60 too old")
        self.assertEqual(s["hours"]["ping-eu"], {str(hour - 1): 50})
        self.assertNotIn("send", s["hours"])
        self.assertEqual(s["days"]["ping"][str(day - 30)], 700, "a day kept, a month back")
        self.assertEqual(s["days"]["ping"][str((hour - 60) // 24)], 600, "an hour still unrolled, by its day")
        db.close()

    def test_each_nodes_yos_of_the_last_hour_from_its_minutes(self):
        """1H: each node's Yos in the last 60 minutes, the running one in, from stat_mesh_minute; none without it."""
        now = 30_000_000 * 60_000 + 30_000
        minute = now // 60_000
        app = sqlite3.connect(os.path.join(self.dir.name, "app.db"))
        app.execute("CREATE TABLE IF NOT EXISTS stat_mesh_minute (node TEXT, minute INTEGER, kind TEXT, n INTEGER, "
                    "PRIMARY KEY (node, minute, kind))")
        app.executemany("INSERT INTO stat_mesh_minute VALUES (?, ?, ?, ?)", [
            ("hub-14", minute, "yo-in", 3), ("hub-14", minute - 59, "yo-in", 2), ("hub-14", minute - 60, "yo-in", 100),
            ("hub-14", minute - 10, "yo-out", 4), ("hub-15", minute - 1, "yo-in", 1), ("hub-15", minute, "http", 50)])
        app.commit()
        app.close()
        db = users.murmur_db(self.dir.name)
        self.assertEqual(users.node_hour(db, now), {"hub-14": {"yo_in": 5, "yo_out": 4}, "hub-15": {"yo_in": 1, "yo_out": 0}})
        self.assertEqual(users.node_ranges(db, now // 3_600_000, now)["-1"], users.node_hour(db, now))
        db.close()

    def test_not_a_data_dir(self):
        os.remove(os.path.join(self.dir.name, "local.db"))
        with self.assertRaises(OSError):
            users.hub("live", self.dir.name)


if __name__ == "__main__":
    unittest.main()
