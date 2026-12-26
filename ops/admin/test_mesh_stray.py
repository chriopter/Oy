"""The mesh's stray rows counted once: each node's oy-node-stats (oy_node_stats.stray: the rows it wrote, those of a
member gone it is for, the rest by a hash of their ids), the admin's sum (admin.merge_stray) and the collector's use
of it in place of one node's copies (users.apply_mesh_stray). Three nodes, each row on two of them."""
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from test_help import load
from test_murmur import oy_node, stray_schemas
from testing import write_config

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("oy_node_stats", HERE / "oy_node_stats.py")
ns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ns)

NOW = 1_796_400_000_000
HOUR = 3_600_000
MEMBERS = ["hub-1", "hub-14", "hub-15"]
# id, writer, the node it is for, device, received; held by
MESSAGES = [("1", "hub-1", "hub-1", "aa", NOW - 30 * 60_000, ("hub-1", "hub-14")),
            ("2", "hub-14", "hub-15", "aa", NOW - 2 * HOUR, ("hub-14", "hub-15")),
            ("3", "hub-9", "hub-15", "bb", NOW - 30 * HOUR, ("hub-15", "hub-1")),   # its writer gone: hub-15's
            ("4", "hub-9", "hub-9", "bb", NOW - 9 * 24 * HOUR, ("hub-14", "hub-15"))]  # both gone: an orphan
BLOBS = [("b1", "hub-1", "hub-14", 100, ("hub-1", "hub-14")), ("b2", "hub-9", "hub-9", 50, ("hub-14", "hub-15"))]
REPORTS = [("00/0a/1/1", "00" * 16, "0a" * 16, 1, 10, ("hub-1", "hub-14")),
           ("ff/0a/2/2", "ff" * 16, "0a" * 16, 2, 20, ("hub-14", "hub-15"))]


def load_admin(state):
    with patch.dict(os.environ, {"ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00",
                                 "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test", "STATE_DIRECTORY": state,
                                 "OY_ADMIN_TOKEN_LIVE": "t", "OY_ADMIN_TOKEN_DEV": "t", "ADMIN_CONFIG": write_config(state)}):
        return load("admin")


def stray_dir(root, node):
    path = os.path.join(root, node)
    os.makedirs(path)
    db = sqlite3.connect(os.path.join(path, "stray.db"))
    db.executescript(stray_schemas())
    db.executemany("INSERT INTO message VALUES (?, ?, ?, ?, ?, 'e')",
                   [m[:5] for m in MESSAGES if node in m[5]])
    db.executemany("INSERT INTO message_blob VALUES (?, ?, ?, '00', 1, ?, 5)", [b[:4] for b in BLOBS if node in b[4]])
    db.executemany("INSERT INTO support_report VALUES (?, ?, ?, ?, ?)", [r[:5] for r in REPORTS if node in r[5]])
    db.commit()
    db.close()
    return path


def append_db(path, waiting, open_at=1, file="append.db", rows="row_"):
    """The node's append.db with `waiting` (id, writer, the node it is for, device, received), beside one deleted, one that
    went to stray.db and one let go of; the first of `waiting` was deleted once and put again, and is just moved to the next table."""
    db = sqlite3.connect(os.path.join(path, file))
    db.execute("CREATE TABLE place(n INTEGER PRIMARY KEY, place TEXT NOT NULL)")
    for n in (open_at, open_at + 1):
        db.execute(f"CREATE TABLE {rows}{n}(seq INTEGER PRIMARY KEY, id INTEGER, device BLOB, place INTEGER, received_at INTEGER,"
                   " written INTEGER, envelope BLOB)")
        db.execute(f"CREATE TABLE end_{n}(seq INTEGER PRIMARY KEY, id INTEGER, at INTEGER, kind INTEGER, place INTEGER,"
                   " written INTEGER, segment INTEGER)")
    gone = [(str(n), "hub-1", "hub-1", "cc", NOW) for n in (901, 902, 903)]
    for seq, (id_, writer, to, device, at) in enumerate([*waiting, *gone], 1):
        db.execute("INSERT INTO place VALUES (?, ?)", (seq, json.dumps({"from": writer, "to": to, "addr": "", "aliases": []})))
        db.execute(f"INSERT INTO {rows}{open_at} VALUES (?, ?, ?, ?, ?, 0, x'00')", (seq, int(id_), bytes.fromhex(device), seq, at))
    db.execute(f"INSERT INTO {rows}{open_at + 1} SELECT * FROM {rows}{open_at} WHERE seq = 1")
    n, again = len(waiting), int(waiting[0][0])
    db.executemany(f"INSERT INTO end_{open_at + 1} VALUES (?, ?, 0, ?, NULL, 0, NULL)",
                   [(n + 1, 901, 0), (n + 2, 902, 1), (n + 3, 903, 2), (n + 9, again, 0)])
    db.commit()
    db.close()


class YoStoreTests(unittest.TestCase):
    """The same figures wherever a node keeps its envelopes: all in stray.db, all in append.db (yo.db of oy 0.10.0), or some in
    each."""

    def test_the_same_from_either_store(self):
        with tempfile.TemporaryDirectory() as root:
            want = ns.stray(NOW, "hub-14", MEMBERS, stray_dir(root, "hub-14"))
            for part, file in ((0, ("append.db", "row_")), (1, ("append.db", "row_")), (2, ("yo.db", "yo_"))):
                path = stray_dir(os.path.join(root, str(part)), "hub-14")
                mine = [m[:5] for m in MESSAGES if "hub-14" in m[5]][part % 2:]
                db = sqlite3.connect(os.path.join(path, "stray.db"))
                db.executemany("DELETE FROM message WHERE id = ?", [(m[0],) for m in mine])
                db.commit()
                db.close()
                append_db(path, mine, file=file[0], rows=file[1])
                index = os.path.join(root, f"index-{part}.db")
                for index_ in (None, index, index):
                    got = ns.stray(NOW, "hub-14", MEMBERS, path, index_)
                    got["orphans"]["messages"].sort()
                    self.assertEqual(got, want)
                self.assertEqual(ns.holding(path)["rows"]["message"], 3)


class StrayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.parts = [ns.stray(NOW, n, MEMBERS, stray_dir(self.dir, n)) for n in MEMBERS]

    def test_each_node_counts_what_it_wrote_or_is_for_and_hashes_the_orphans(self):
        own = {p["id"]: (p["messages"]["n"], p["blobs"]["n"], len(p["orphans"]["messages"])) for p in self.parts}
        self.assertEqual(own, {"hub-1": (1, 1, 0), "hub-14": (1, 0, 1), "hub-15": (1, 0, 1)})
        orphan = self.parts[1]["orphans"]["messages"][0]
        self.assertEqual(orphan, self.parts[2]["orphans"]["messages"][0], "the same hash at every node")
        self.assertEqual([len(orphan[0]), len(orphan[1])], [12, 12])  # hashes: neither the id nor the device

    def test_messages_to_several_accounts_count_as_any(self):
        """Their rows (`group_message`) are a device's as an envelope is, but for one deleted that still lies there; the
        node's own index of the rows follows as they come and go."""
        path, index = os.path.join(self.dir, "hub-1"), os.path.join(self.dir, "index.db")
        count = lambda: ns.stray(NOW, "hub-1", MEMBERS, path, index)["messages"]  # noqa: E731
        self.assertEqual(count()["n"], 1)
        db = sqlite3.connect(os.path.join(path, "stray.db"))
        for i in ("7", "8", "9"):
            db.execute("INSERT INTO group_message VALUES (?, 'hub-1', 'hub-14', 'aa', ?, 1, '5', 'p')", (i, NOW - HOUR))
        db.execute("INSERT INTO records VALUES ('group_message' || char(0) || '9', 5)")
        db.commit()
        got = count()
        self.assertEqual((got["n"], list(got["devices"].values())), (3, [3]))
        db.execute("DELETE FROM group_message WHERE id = '7'")
        db.commit()
        db.close()
        self.assertEqual(count()["n"], 2)

    def test_the_admin_counts_each_row_once(self):
        admin = load_admin(self.dir)
        m = admin.merge_stray(self.parts + [{"id": "hub-6", "error": "timed out"}], NOW)
        self.assertEqual(m["messages"], 4)  # 8 copies on 3 nodes
        self.assertEqual(m["blobs"], [2, 150])
        self.assertEqual(m["ages"], [1, 1, 0, 1, 1])  # under 1 h, 1-6 h, 6-24 h, 1-7 d, older
        self.assertEqual(m["oldest"], NOW - 9 * 24 * HOUR)
        self.assertEqual(sorted(m["devices"].values()), [2, 2])
        self.assertEqual([r[0] for r in m["reports"]], ["00/0a/1/1", "ff/0a/2/2"])
        self.assertEqual((m["answered"], m["missing"]), (MEMBERS, {"hub-6": "timed out"}))

    def test_hours_add_up_own_rows_and_half_the_orphans(self):
        admin = load_admin(self.dir)
        for p in self.parts:
            p["hours"] = ns.StrayHours(os.path.join(self.dir, p["id"] + "-hours.json")).add(NOW // HOUR, p)
        m = admin.merge_stray(self.parts, NOW)
        self.assertEqual(m["hours"][str(NOW // HOUR)], [4, 2, 150, 1, 1, 0, 1, 1])
        again = ns.StrayHours(os.path.join(self.dir, "hub-1-hours.json"))  # kept across a restart
        self.assertEqual(list(again.hours), [NOW // HOUR])


class CollectorTests(unittest.TestCase):
    """users.hub on a node with its own copies: the mesh's figures where the admin's file is fresh."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.data = os.path.join(self.dir, "murmur")
        os.makedirs(self.data)
        oy_node(self.data)  # one envelope, one photo of 500 bytes, one report: this node's copies
        env = patch.dict(os.environ, {"ADMIN_LEVELS_DIR": self.dir, "ADMIN_CONFIG": write_config(self.dir, live={
            "data": self.data, "nodes": [{"id": n, "zone": "z"} for n in MEMBERS]})})
        env.start()
        self.addCleanup(env.stop)
        self.users = load("users")
        admin = load_admin(self.dir)
        parts = [ns.stray(NOW, n, MEMBERS, stray_dir(self.dir, n)) for n in MEMBERS]
        for p in parts:
            p["hours"] = {str(NOW // HOUR - 1): [1, 0, 0, 0, 1, 0, 0, 0] + [0] * 8, str(NOW // HOUR): [1, 1, 100] + [0] * 13}
        self.merged = admin.merge_stray(parts, NOW)

    def snapshot(self, at=NOW):
        with patch.object(self.users.time, "time", return_value=at / 1000):
            return self.users.hub("live", self.data)

    def write(self, merged):
        Path(self.dir, "mesh-stray-live.json").write_text(json.dumps(merged))

    def test_the_meshs_queue_photos_and_reports(self):
        self.write(self.merged)
        h = self.snapshot()
        self.assertEqual((h["messages"], h["blobs"], h["oldest_waiting"]), (4, [2, 150], NOW - 9 * 24 * HOUR))
        self.assertEqual(h["queue_ages"]["now"], [1, 1, 0, 1, 1])
        self.assertEqual(h["queue_ages"]["24h"], [0.0, 1.5, 0.0, 0.0, 0.0])
        self.assertEqual(len(h["reports"]), 2)  # this node holds one of them
        self.assertEqual(h["queue_hours"][str(NOW // HOUR - 1)], [3, 0])
        self.assertEqual(h["queue_hours"][str(NOW // HOUR)], [4, 150])  # now: the mesh's
        self.assertEqual(next(t["count"] for t in h["tables"] if t["name"] == "message"), 4)
        self.assertEqual(h["stray_counted"]["answered"], MEMBERS)
        self.assertEqual(h["push_backlog_devices"], 0)

    def test_a_stale_file_leaves_this_nodes_own(self):
        self.write({**self.merged, "at_ms": NOW - 10 * 60_000})
        h = self.snapshot()
        self.assertEqual((h["messages"], tuple(h["blobs"])), (1, (1, 500)))
        self.assertNotIn("stray_counted", h)


if __name__ == "__main__":
    unittest.main()
