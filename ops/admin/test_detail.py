"""The page's data split (users.py write_detail and slim; admin.py people, table_rows, users_body per environment):
the dashboard's users.json small, the users and the tables' rows in a detail database the backend pages through."""
import gzip
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import users
from test_help import load
from test_murmur import oy_node
from testing import write_config

HERE = Path(__file__).parent


def load_admin(state):
    with patch.dict(os.environ, {"ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00",
                                 "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test", "STATE_DIRECTORY": state,
                                 "OY_ADMIN_TOKEN_LIVE": "t", "OY_ADMIN_TOKEN_DEV": "t", "ADMIN_CONFIG": write_config(state),
                                 "ADMIN_USERS_FILE": os.path.join(state, "users.json")}):
        return load("admin")


class SplitTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.data = os.path.join(self.dir, "murmur")
        os.makedirs(self.data)
        oy_node(self.data)
        app = sqlite3.connect(os.path.join(self.data, "app.db"))
        for i in range(250):  # 252 accounts: three pages
            uid = bytes([2, i % 256]) + bytes(14)
            app.execute("INSERT INTO account(id, account_key, created_at, bot) VALUES(?, ?, ?, 0)", (uid, uid, 10_000 + i))
            app.execute("INSERT INTO account_name(kind, value, user_id, spelling) VALUES(2, ?, ?, ?)",
                        (f"user{i:03d}".encode(), uid, f"User{i:03d}"))
        app.commit()
        app.close()
        self.h = users.hub("live", self.data)
        with patch.object(users, "DETAIL_DIR", self.dir):
            users.write_detail("live", self.h)
        self.admin = load_admin(self.dir)

    def test_the_dashboard_keeps_numbers_the_users_and_rows_go_to_the_detail_database(self):
        slim = users.slim(self.h)
        self.assertNotIn("users", slim)
        self.assertEqual(slim["users_total"], 252)
        self.assertTrue(all(set(t) == {"name", "count"} for t in slim["tables"]))
        self.assertLess(len(json.dumps(slim)), len(json.dumps(self.h)) / 2)
        self.assertEqual(slim["accounts_by_platform"], {"ios": 1, "android": 0, "watchos": 0, "wearos": 0})
        self.assertEqual(sum(slim["user_apps"].values()), 2)  # Anna's two builds (her device and its activity)

    def test_people_a_page_at_a_time_sorted_and_searched_by_the_backend(self):
        first = self.admin.people("live", 0, "created", True, "")
        self.assertEqual((first["total"], len(first["users"]), first["page"]), (252, 100, 100))
        self.assertEqual(first["users"][0]["name"], "User249")  # newest sign-up first
        last = self.admin.people("live", 200, "created", True, "")
        self.assertEqual(len(last["users"]), 52)
        by_name = self.admin.people("live", 0, "name", False, "")
        self.assertEqual(by_name["users"][0]["name"], "Anna")
        found = self.admin.people("live", 0, "created", True, "user04")
        self.assertEqual([u["name"] for u in found["users"]], [f"User04{i}" for i in range(9, -1, -1)])
        self.assertEqual(self.admin.people("live", 0, "created", True, "%")["total"], 0, "a search is not a pattern")
        hostile = self.admin.people("live", 0, "created; DROP TABLE users", True, "")  # not a column: by sign-up
        self.assertEqual(hostile["total"], 252)
        anna = next(u for u in by_name["users"] if u["name"] == "Anna")
        self.assertIsInstance(anna["device_list"], list)
        self.assertEqual(anna["push"], "token")

    def test_people_of_an_environment_not_collected_yet_pending_not_an_error(self):
        os.remove(os.path.join(self.dir, "detail-live.db"))
        self.assertEqual(self.admin.people("live"), {"pending": True, "total": 0, "offset": 0, "page": self.admin.PEOPLE_PAGE,
                                                     "users": [], "at": 0})

    def test_a_tables_rows_when_it_is_opened(self):
        t = self.admin.table_rows("live", "account")
        self.assertEqual(t["count"], 252)
        self.assertIn("id", t["columns"])
        with self.assertRaises(KeyError):
            self.admin.table_rows("live", "no_such_table")

    def test_users_json_per_environment_and_an_etag_without_the_clocks(self):
        snapshot = {"at": 1, "tag": "x", "updates": {"at": 1, "n": 2}, "app_builds": {}, "live": {"a": 1}, "dev": {"b": 2}}
        path = os.path.join(self.dir, "users.json")
        Path(path).write_text(json.dumps(snapshot))
        with patch.object(self.admin, "version_days", lambda s: s):
            (body, tag, _, packed), _ = self.admin.users_body(path, "live")
            self.assertEqual(json.loads(body), {k: v for k, v in snapshot.items() if k != "dev"})
            self.assertEqual(json.loads(gzip.decompress(packed)), json.loads(body))
            Path(path).write_text(json.dumps({**snapshot, "at": 2, "updates": {"at": 2, "n": 2}, "dev": {"b": 3}}))
            os.utime(path, ns=(10**18, 10**18))
            (_, again, _, _), _ = self.admin.users_body(path, "live")
            self.assertEqual(again, tag, "only the clocks and another environment changed: the same ETag (a 304)")


class LightTests(unittest.TestCase):
    def test_a_problem_reports_details_wait_for_its_group_to_open(self):
        payload = json.dumps({"domain": "Test", "code": "7", "place": "A.swift:1", "details": "x" * 5000, "uuid": "u",
                              "frames": "0 libsystem\n3 Yo A.swift:1 f()\n4 UIKit"})
        light = json.loads(users.light_payload(payload))
        self.assertEqual(light, {"domain": "Test", "code": "7", "place": "A.swift:1", "frames": "3 Yo A.swift:1 f()"})
        h = {"users": [], "tables": [], "diagnostics": [{"id": 4, "payload": payload, "count": 2}],
             "services": {"bots": [], "table": {"name": "services_yos", "columns": ["id"], "rows": [[1], [2]], "count": 2}}}
        slim = users.slim(h)
        self.assertTrue(slim["diagnostics"][0]["light"])
        self.assertLess(len(slim["diagnostics"][0]["payload"]), 200)
        self.assertNotIn("rows", slim["services"]["table"])
        with tempfile.TemporaryDirectory() as d, patch.object(users, "DETAIL_DIR", d):
            users.write_detail("live", h)
            admin = load_admin(d)
            self.assertEqual(admin.diag_payloads("live", ["4", "9"]), {"4": payload})
            self.assertEqual(admin.table_rows("live", "services_yos")["rows"], [[1], [2]])


class NodeSideTests(unittest.TestCase):
    def test_tables_by_their_type_as_murmur_runs_them(self):
        spec = importlib.util.spec_from_file_location("oy_status", HERE / "oy_status.py")
        st = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(st)
        out = st.tables({"tables": ["message: stray (listed, stray.db), parity 2 nodes in 2 zones, schema application",
                                    "account: synced (default, app.db)", "diag: local (listed, local.db)", "garbage"]})
        self.assertEqual(out, {"message": {"type": "stray", "file": "stray.db", "copies": 2, "zones": 2},
                               "account": {"type": "synced", "file": "app.db"}, "diag": {"type": "local", "file": "local.db"}})

    def test_a_node_says_what_it_holds(self):
        spec = importlib.util.spec_from_file_location("oy_node_stats", HERE / "oy_node_stats.py")
        ns = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ns)
        with tempfile.TemporaryDirectory() as d:
            oy_node(d)
            held = ns.holding(d)
        rows = {"message": 1, "message_blob": 1, "support_report": 2, "blob_done": 0, "group_message": 0, "group_body": 0}
        self.assertEqual(held["rows"], rows)
        self.assertEqual(held["blob_bytes"], 500)
        self.assertGreater(held["synced_bytes"], 0)


class StaticTests(unittest.TestCase):
    def test_the_pages_files_gzipped_and_a_304_when_unchanged(self):
        import http.client
        import threading
        with tempfile.TemporaryDirectory() as d:
            admin = load_admin(d)
            server = admin.ThreadingHTTPServer(("127.0.0.1", 0), admin.Admin)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.shutdown)
            with patch.object(admin.Admin, "who", return_value="test"):
                def get(headers):
                    c = http.client.HTTPConnection(*server.server_address)
                    c.request("GET", "/app.js", headers=headers)
                    r = c.getresponse()
                    body = r.read()
                    c.close()
                    return r.status, r.getheader("Content-Encoding"), r.getheader("ETag"), body
                status, enc, tag, body = get({"Accept-Encoding": "gzip"})
                self.assertEqual((status, enc), (200, "gzip"))
                self.assertEqual(gzip.decompress(body), (HERE / "app.js").read_bytes())
                self.assertEqual(get({"Accept-Encoding": "gzip", "If-None-Match": tag})[0], 304)


if __name__ == "__main__":
    unittest.main()
