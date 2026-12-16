"""Run: python3 -m unittest discover -s admin -p 'test_*.py'. Attention: diagnostics, reports and support."""
import importlib.util
import io
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).parent
# The example configuration's environments (admin.example.toml): live and dev, each hub's token by its variable.
TOKENS = {"OY_ADMIN_TOKEN_LIVE": "test-token", "OY_ADMIN_TOKEN_DEV": "test-token"}


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HelpTests(unittest.TestCase):
    def test_diagnostics_collector_and_done_proxy(self):
        users = load("users")
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "hub.sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE diag(id INTEGER, kind TEXT, count INTEGER, first_seen INTEGER, last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER)")
                db.execute("INSERT INTO diag VALUES(7,'error',20,1,3,'ios/1','26','iPhone','{}',1)")
                db.execute("INSERT INTO diag VALUES(8,'crash',2,2,4,'ios/1','26','iPhone','{}',0)")
                db.execute("CREATE TABLE diagnostic_days(day INTEGER,kind TEXT,count INTEGER)")
                db.execute("INSERT INTO diagnostic_days VALUES(20000,'crash',2),(20000,'error',20)")
            snapshot = users.hub("live", path)
            self.assertIsNone(snapshot["crash_free"])  # an older hub: no diagnostic_installs
            self.assertIsNone(snapshot["diagnostics"][0]["installs"])
            self.assertFalse({"diagnostics", "crash_free", "tables"} & set(snapshot["errors"]))
            self.assertEqual(snapshot["diagnostics_open"], 1)
            self.assertEqual(snapshot["diagnostic_days"], [{"day":20000,"kind":"crash","count":2},{"day":20000,"kind":"error","count":20}])
            rows = snapshot["diagnostics"]
            self.assertEqual(rows[1]["count"], 20)
            self.assertEqual(rows[1]["done"], 1)
        with patch.dict(os.environ, {"ADMIN_USER":"test", "ADMIN_PASSWORD_HASH":"unused", "ADMIN_SESSION_KEY":"00",
                "ACCESS_TEAM":"invalid", "ACCESS_AUD":"test", **TOKENS}):
            admin = load("admin")
        with patch.dict(os.environ, TOKENS), patch.object(admin, "hub_call", return_value=b'[]') as send:
            admin.diagnostics_request("dev", {"id":7, "done":True})
            request = send.call_args.args[0]
            self.assertTrue(request.full_url.endswith("/v1/admin/diagnostics"))
            self.assertEqual(request.method, "PUT")
            self.assertEqual(request.get_header("Yo-admin-token"), "test-token")

    def test_problem_installs_leave_out_the_networks_own_errors(self):
        users = load("users")
        now = int(users.time.time() * 1000)
        today = now // users.DAY_MS
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE diag(id TEXT, kind TEXT, app TEXT, os TEXT, payload TEXT)")
            db.executemany("INSERT INTO diag VALUES(?,?,?,?,?)", [
                ("crash", "crash", "ios/1", "26", "{}"), ("error", "error", "android/1", "16", '{"domain":"HTTP","code":"500"}'),
                ("offline", "error", "ios/1", "26", '{"domain":"NSURLErrorDomain","code":"-1001"}'),
                ("crashed offline", "crash", "ios/1", "26", '{"domain":"HTTP","code":"503"}'),
                ("mac", "error", "ios/1", "macOS 26", '{"domain":"HTTP","code":"500"}')])
            db.execute("CREATE TABLE account_device(last_seen_at INTEGER, app TEXT)")
            db.executemany("INSERT INTO account_device VALUES(?,?)", [(now, "ios/1"), (now, "ios/1"), (now, "android/1")])
            db.execute("CREATE TABLE diag_install(diagnostic_id TEXT, install BLOB, day INTEGER)")
            db.executemany("INSERT INTO diag_install VALUES(?,?,?)", [
                ("crash", b"a", today), ("error", b"b", today), ("error", b"c", today), ("offline", b"d", today),
                ("crashed offline", b"f", today), ("mac", b"e", today)])
            # [with an error, with any; iOS: with any, phones seen, with a crash; Android the same]
            self.assertEqual(users.problem_installs(db, now)["1"], [2, 3, 1, 2, 2, 2, 1, 0])
            self.assertEqual(users.daily_problem_installs(db, now), {today: 3})

    def test_crash_installs_and_installs_per_group(self):
        users = load("users")
        today = int(users.time.time() * 1000) // users.DAY_MS
        a, b, c = b"\x0a" * 16, b"\x0b" * 16, b"\x0c" * 16
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "hub.sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE diag(id INTEGER, kind TEXT, count INTEGER, first_seen INTEGER, last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER)")
                db.execute("INSERT INTO diag VALUES(1,'crash',5,1,3,'ios/1','26','iPhone','{}',0),(2,'crash',1,1,2,'android/1','16','Pixel','{}',0),(3,'error',9,1,4,'ios/1','26','iPhone','{}',0),"
                           "(4,'crash',1,1,2,'ios/1','macOS 26','Mac','{}',0)")
                db.execute("CREATE TABLE account_device(id BLOB, user_id BLOB, last_seen_at INTEGER, app TEXT)")
                now = int(users.time.time() * 1000)
                db.executemany("INSERT INTO account_device VALUES(?,?,?,?)", [
                    (b"1", b"u", now, "ios/1"), (b"2", b"u", now, "android/1"), (b"3", b"v", now, "chatbot/1"),
                    (b"4", b"w", (today - 1) * users.DAY_MS, "ios/1"), (b"5", b"x", (today - 20) * users.DAY_MS, "ios/1")])
                db.execute("CREATE TABLE diag_install(diagnostic_id INTEGER, install BLOB, day INTEGER, PRIMARY KEY(diagnostic_id, install, day))")
                db.executemany("INSERT INTO diag_install VALUES(?,?,?)", [
                    (1, a, today), (1, a, today - 1), (1, b, today - 6),  # a twice, b on the 7th day back: 2
                    (2, a, today), (2, c, today - 7),                    # c too old for 7 days
                    (3, c, today),                                       # an error, no crash
                    (4, c, today)])                                      # macOS: left out
            snapshot = users.hub("live", path)
            # Installs with a crash against the phones seen (bots left out), per range of the page.
            self.assertEqual(snapshot["crash_free"], {"1": [1, 3], "7": [2, 3], "30": [3, 4], "0": [3, 4]})
            self.assertEqual({d["id"]: d["installs"] for d in snapshot["diagnostics"]}, {1: 2, 2: 2, 3: 1, 4: 1})
            # The Errors tab (the diagnostics table as it is) gains an installs column.
            table = next(t for t in snapshot["tables"] if t["name"] == "diag")
            self.assertEqual(table["columns"][-1], "installs")
            self.assertEqual(sorted((r[0], r[-1]) for r in table["rows"]), [(1, 2), (2, 2), (3, 1), (4, 1)])
            self.assertEqual(table["count"], 4)
            with sqlite3.connect(path) as db:
                stamp = users.datetime.datetime.fromtimestamp(now / 1000 - 3600, users.datetime.timezone.utc).strftime("%Y%m%d%H%M")
                db.execute("CREATE TABLE levels(kind TEXT, hour INTEGER, value INTEGER, PRIMARY KEY(kind, hour))")
                db.executemany("INSERT INTO levels VALUES(?,?,?)", [(f"build:ios/{stamp}", 1, 9), (f"build:ios/{stamp}", 2, 2), ("build:ios/202001010000", 2, 7)])
                db.execute("INSERT INTO diag VALUES(5,'error',1,1,2,?,'26','iPhone','{}',0)", (f"ios/{stamp}",))
                db.execute("INSERT INTO diag_install VALUES(5,?,?)", (a, today))  # no at: the day's start
                # The network's own errors count against no phone.
                db.execute("INSERT INTO diag VALUES(6,'error',1,1,2,?,'26','iPhone','{\"domain\":\"NSURLErrorDomain\",\"code\":\"-1001\"}',0)", (f"ios/{stamp}",))
                db.execute("INSERT INTO diag_install VALUES(6,?,?)", (c, today))
                # Phones on builds under 24 h (latest level), and of them those with a report.
                users.prepare_stats(db)
                self.assertEqual(users.current_build_installs(db, now), [2, 1, 2, 1, 0, 0])

    def test_reports_by_install_without_a_name(self):
        users = load("users")
        install, reported = bytes.fromhex("a3f09c" + "0" * 26), b"\x05" * 16
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "hub.sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE account_name(value TEXT, spelling TEXT, user_id BLOB, kind INTEGER)")
                db.execute("INSERT INTO account_name VALUES('eve','Eve',?,2)", (reported,))
                db.execute("CREATE TABLE support_report(reporter BLOB, reported_id BLOB, reason INTEGER, created_at INTEGER, PRIMARY KEY(reporter, reported_id))")
                db.execute("INSERT INTO support_report VALUES(?,?,2,9)", (install, reported))
            [r] = users.hub("live", path)["reports"]
            self.assertEqual(r, {"id": install.hex()[:16] + reported.hex()[:16], "reporter": install.hex(),
                                 "reported": reported.hex(), "reported_name": "Eve", "reason": "abuse", "at": 9})
            self.assertNotIn("reporter_name", r)

    def test_support_unread_days_and_last_line(self):
        users = load("users")
        now = users.time.time() * 1000
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "hub.sqlite")
            with sqlite3.connect(path) as db:
                # Hub schema 9: threads by a random install id (16 bytes), no account.
                db.execute("CREATE TABLE support(id INTEGER PRIMARY KEY, install BLOB NOT NULL, from_team INTEGER, text TEXT, created_at INTEGER, read_at INTEGER, app_version TEXT, done_at INTEGER)")
                day = users.DAY_MS
                db.executemany("INSERT INTO support VALUES(?,?,?,?,?,?,?,?)", [
                    (1, b"\x01" * 16, 0, "old, read yesterday", now - 5 * day, now - day, "ios/1", now - day),
                    (2, b"\x01" * 16, 1, "team answer", now - day + 1000, None, None, None),
                    (3, b"\xab" * 16, 0, "still open", now - 3 * day, now - day, "ios/1", None)])
            snapshot = users.hub("live", path)
            days = snapshot["support_unread_days"]
            self.assertEqual(len(days), 14)
            self.assertEqual(days[-1], 1)
            self.assertEqual(max(days), 2)
            self.assertEqual(snapshot["support_last"]["01" * 16], {"text": "team answer", "team": True})
            self.assertEqual(snapshot["support_last"]["ab" * 16]["text"], "still open")  # lower case, as the hub's list
            self.assertEqual(sum(snapshot["support_days"]), 2)
            self.assertEqual(snapshot["problems_open"]["days"][-1], 1)
            self.assertFalse({k for k in snapshot["errors"] if k.startswith(("support", "problems"))})

    def test_problems_open_counts_causes_not_builds(self):
        import json
        users = load("users")
        now = int(users.time.time() * 1000)
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "hub.sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE diag(id INTEGER PRIMARY KEY, kind TEXT, signature TEXT, count INTEGER, first_seen INTEGER, last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER)")
                error = lambda app, place, **more: json.dumps({"app": app, "domain": "SharedAccess", "code": "35", "place": place, **more})
                db.executemany("INSERT INTO diag(kind, signature, count, first_seen, last_seen, app, os, model, payload, done) VALUES(?,?,1,?,?,?,'','',?,?)", [
                    # One cause on three builds, from the app and the notification service, on other lines: one problem.
                    ("error", "a", now - 3000, now - 3000, "ios/1", error("ios/1", "YoNotify/SharedAccess.swift:140 take(_:)"), 0),
                    ("error", "b", now - 2000, now - 2000, "ios/2", error("ios/2", "YoApp/SharedAccess.swift:142 take(_:)"), 0),
                    ("error", "c", now - 1000, now - 1000, "ios/3", error("ios/3", "YoNotify/SharedAccess.swift:140 take(_:)"), 0),
                    # Another code: another problem; an expected one and a done one: none.
                    ("error", "d", now - 1000, now - 1000, "ios/3", error("ios/3", "YoApp/SharedAccess.swift:140 take(_:)", code="89"), 0),
                    ("error", "e", now - 1000, now - 1000, "ios/3", error("ios/3", "YoApp/Hub.swift:1 x", severity="expected"), 0),
                    ("crash", "f", now - 9000, now - 8000, "ios/1", json.dumps({"exception": "x", "termination": "y"}), 1)])
            self.assertEqual(users.hub("live", path)["problems_open"]["hours"][-1], 2)

    def test_support_proxy_plain_text_and_no_content(self):
        with patch.dict(os.environ, {"ADMIN_USER":"test", "ADMIN_PASSWORD_HASH":"unused",
                "ADMIN_SESSION_KEY":"00", "ACCESS_TEAM":"invalid", "ACCESS_AUD":"test",
                **TOKENS}):
            admin = load("admin")
        with patch.dict(os.environ, TOKENS), patch.object(admin,"hub_call",return_value=b"") as send:
            self.assertEqual(admin.support_request("dev","messages/" + "a"*32,"reply 🎨"),{})
            request = send.call_args.args[0]
            self.assertEqual(request.full_url,"http://localhost:8090/v1/admin/messages/" + "a"*32)
            self.assertEqual(request.data,"reply 🎨".encode())
            self.assertEqual(request.get_header("Yo-admin-token"),"test-token")


class ReservedTests(unittest.TestCase):
    def setUp(self):
        with patch.dict(os.environ, {"ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused",
                "ADMIN_SESSION_KEY": "00", "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test",
                **TOKENS}):
            self.admin = load("admin")
        tokens = patch.dict(os.environ, TOKENS)
        tokens.start()
        self.addCleanup(tokens.stop)

    def test_proxy_methods_bodies_and_skeleton_name_encoding(self):
        import json
        for method, data, name, suffix in [
                ("GET", None, None, ""),
                ("POST", ["Admin", "Support"], None, ""),
                ("POST", ["Admin", {"name": "Open", "note": "App command: yo://open"}], None, ""),
                ("DELETE", None, "Ädm1n/a", "/%C3%84dm1n%2Fa")]:
            with self.subTest(method=method), patch.object(self.admin, "hub_call",
                    return_value=b'{"names": []}') as send:
                self.admin.reserved_request("dev", method, data, name)
                request = send.call_args.args[0]
                self.assertEqual(request.full_url, "http://localhost:8090/v1/admin/reserved" + suffix)
                self.assertEqual(request.method, method)
                self.assertEqual(request.get_header("Yo-admin-token"), "test-token")
                self.assertEqual(None if request.data is None else json.loads(request.data), data)

    def test_support_requires_login_origin_and_valid_input(self):
        import http.client
        import json
        import threading
        admin = self.admin
        with patch.object(admin.Admin,"who",return_value="test"), \
                patch.object(admin,"session_valid",return_value=True) as login, \
                patch.object(admin,"support_request",return_value={}) as proxy:
            server = admin.ThreadingHTTPServer(("127.0.0.1",0),admin.Admin)
            thread = threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                def call(method,path,data=None,origin=None):
                    conn=http.client.HTTPConnection(*server.server_address)
                    headers={"Content-Type":"application/json"}
                    if origin: headers["Origin"]=origin
                    conn.request(method,path,None if data is None else json.dumps(data),headers)
                    response=conn.getresponse(); response.read(); conn.close()
                    return response.status
                data={"hub":"dev","install":"a"*32,"action":"reply","text":"hello"}
                self.assertEqual(call("POST","/support",data,"https://invalid.example"),403)
                login.return_value=False
                self.assertEqual(call("POST","/support",data),401)
                self.assertEqual(call("GET","/support.json?hub=dev"),401)
                login.return_value=True
                for invalid in [{**data,"hub":"other"},{**data,"install":"../x"},{**data,"install":"a"*31},{"hub":"dev","user":"a"*32,"action":"reply","text":"hello"},{**data,"text":"x"*2001},{**data,"action":"erase"}]:
                    self.assertEqual(call("POST","/support",invalid),400)
                proxy.assert_not_called()
                self.assertEqual(call("POST","/support",data),200)
                proxy.assert_called_with("dev","messages/"+"a"*32,"hello")
                self.assertEqual(call("GET","/support.json?hub=dev&install="+"a"*32),200)
                proxy.assert_called_with("dev","messages/"+"a"*32)
                self.assertEqual(call("GET","/support.json?hub=dev&install="+"a"*33),400)
                self.assertEqual(call("GET","/support.json?hub=dev"),200)
                proxy.assert_called_with("dev","messages")
                self.assertEqual(call("POST","/support",{"hub":"dev","install":"a"*32,"action":"handled","through":5}),200)
                proxy.assert_called_with("dev","messages/"+"a"*32+"/handled","5")
                self.assertEqual(call("POST","/support/done",{"hub":"dev","id":3,"done":False}),200)
                proxy.assert_called_with("dev","messages/done/3","0")
                self.assertEqual(call("GET","/support.json?hub=dev&install=team"),400)
                # A problem group done: a hub's own by its id, the mesh's by its signature (Oy's mesh_diag).
                with patch.object(admin, "diagnostics_request", return_value=[]) as done:
                    self.assertEqual(call("POST", "/diagnostics/done", {"hub": "dev", "id": 7, "done": True}), 204)
                    done.assert_called_with("dev", {"id": 7, "done": True})
                    self.assertEqual(call("POST", "/diagnostics/done", {"hub": "dev", "id": "c2ln-bmF0_dXJl", "done": False}), 204)
                    done.assert_called_with("dev", {"signature": "c2ln-bmF0_dXJl", "done": False})
                    for bad in (0, "", "x" * 65, "a b", "../x", None):
                        self.assertEqual(call("POST", "/diagnostics/done", {"hub": "dev", "id": bad, "done": True}), 400)
                for path in ("/support", "/users", "/diagnostics", "/reserved", "/db", "/detail/accounts"):
                    self.assertEqual(call("GET", path), 200)
                for path in ("/todos", "/detail/Upper", "/detail/a/b"):
                    self.assertEqual(call("GET", path), 404)
                self.assertEqual(call("POST", "/todos", {}), 404)
            finally:
                server.shutdown(); server.server_close(); thread.join()

    def test_the_tunnel_stopped_out_of_rotation_is_off_not_down(self):
        import tempfile
        admin = self.admin
        with tempfile.TemporaryDirectory() as d:
            marker = os.path.join(d, "rotation-off")
            with patch.object(admin, "ROTATION_OFF", marker), \
                    patch.object(admin, "unit", side_effect=lambda name: {"state": "inactive"}):
                self.assertEqual(admin.tunnel("cloudflared-oy.service"), {"state": "inactive"})  # no marker: down
                open(marker, "w").close()
                self.assertEqual(admin.tunnel("cloudflared-oy.service"), {"state": "inactive", "off": "off: not in rotation"})
            with patch.object(admin, "ROTATION_OFF", marker), \
                    patch.object(admin, "unit", side_effect=lambda name: {"state": "active"}):
                self.assertEqual(admin.tunnel("cloudflared-oy.service"), {"state": "active"})

    def test_writes_require_login_origin_and_valid_hub(self):
        import http.client
        import json
        import threading
        admin = self.admin
        with patch.object(admin.Admin, "who", return_value="test"), \
                patch.object(admin, "session_valid", return_value=True) as logged_in, \
                patch.object(admin, "reserved_request", return_value={}) as request:
            server = admin.ThreadingHTTPServer(("127.0.0.1", 0), admin.Admin)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                def post(data, origin=None):
                    conn = http.client.HTTPConnection(*server.server_address)
                    headers = {"Content-Type": "application/json"}
                    if origin is not None:
                        headers["Origin"] = origin
                    conn.request("POST", "/reserved", json.dumps(data), headers)
                    response = conn.getresponse()
                    response.read()
                    conn.close()
                    return response.status
                data = {"hub": "dev", "action": "switch", "enabled": False}
                self.assertEqual(post(data, "https://invalid.example"), 403)
                logged_in.return_value = False
                self.assertEqual(post(data), 401)
                logged_in.return_value = True
                self.assertEqual(post({**data, "hub": "other"}), 400)
                request.assert_not_called()
                self.assertEqual(post(data), 400)
                self.assertEqual(post({"hub": "dev", "action": "add", "names": ["Test"]}), 200)
                request.assert_called_once_with("dev", "POST", ["Test"], None, None)
                self.assertEqual(post({"hub": "dev", "action": "remove", "name": "porn", "kind": "contains"}), 200)
                request.assert_called_with("dev", "DELETE", None, "porn", "contains")
                self.assertEqual(post({"hub": "dev", "action": "remove", "name": "porn", "kind": "regex"}), 400)
                with patch.object(admin, "names_request", return_value={}) as names:
                    self.assertEqual(post({"hub": "dev", "action": "import", "text": "porn\n=ass\n"}), 200)
                    names.assert_called_with("dev", "import", "porn\n=ass\n")
                    self.assertEqual(post({"hub": "dev", "action": "test", "name": "PornAnime"}), 200)
                    names.assert_called_with("dev", "test", json.dumps({"name": "PornAnime"}))
                    self.assertEqual(post({"hub": "dev", "action": "report"}), 200)
                    names.assert_called_with("dev", "report")
                    self.assertEqual(post({"hub": "dev", "action": "test", "name": 5}), 400)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()


if __name__ == "__main__":
    unittest.main()
