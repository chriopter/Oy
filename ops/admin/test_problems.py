"""Problems: each group's builds and its reports of the last 24 hours, per hour (spec 4.2), for "still reported"."""
import re
import sqlite3
import time
import unittest

import users


class ProblemTests(unittest.TestCase):
    def test_builds_and_the_last_24_hours(self):
        db = sqlite3.connect(":memory:")
        h = int(time.time()) // 3600
        db.executescript(f"""
        CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT, signature TEXT, count INTEGER, first_seen INTEGER,
            last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER, done_builds TEXT, done_at INTEGER);
        CREATE TABLE diag_build (diagnostic_id INTEGER, app TEXT, count INTEGER, last_seen INTEGER);
        CREATE TABLE diagnostic_hours (diagnostic_id INTEGER, hour INTEGER, count INTEGER);
        INSERT INTO diag VALUES (1, 'error', 's', 5, 1, 2, 'ios/2', '26', 'x', '{{}}', 1, 'ios/2', 2);
        INSERT INTO diag_build VALUES (1, 'ios/2', 3, 2), (1, 'ios/1', 2, 1);
        INSERT INTO diagnostic_hours VALUES (1, {h}, 4), (1, {h - 3}, 1), (1, {h - 30}, 9);
        """)
        users.prepare_stats(db)
        row = users.diagnostics(db)[0]
        self.assertEqual(row["builds"], [["ios/1", 2, 1], ["ios/2", 3, 2]])
        self.assertEqual(sum(row["hours_24h"]), 5)
        self.assertEqual((row["hours_24h"][-1], row["hours_24h"][-4]), (4, 1))

    def test_an_older_hub_has_no_builds(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT, count INTEGER, last_seen INTEGER, payload TEXT)")
        db.execute("INSERT INTO diag VALUES (1, 'error', 1, 1, '{}')")
        users.prepare_stats(db)
        row = users.diagnostics(db)[0]
        self.assertEqual((row["builds"], sum(row["hours_24h"])), ([], 0))

    def test_what_is_no_fault_of_the_app_is_expected_whichever_build_sent_it(self):
        expected = lambda payload, kind="error": users.expected_report(kind, payload)
        # Network, proxy, a hub's "later", a locked phone, iOS taking the time back: expected.
        self.assertTrue(expected({"domain": "NSURLErrorDomain", "code": "-1001"}))
        self.assertTrue(expected({"domain": "HTTP", "code": "502", "place": "Hub.swift:273 PUT v1/blobs"}))
        self.assertTrue(expected({"domain": "HTTP", "code": "503", "place": "POST v1/lookup"}))
        self.assertTrue(expected({"domain": "YoCore.YoError", "code": "Save/TurnEnded"}))
        self.assertTrue(expected({"domain": "Keychain", "code": "-25308"}))
        # A delivery refused for its key: expected; a 403 elsewhere stays a problem.
        self.assertTrue(expected({"domain": "HTTP", "code": "403", "place": "Hub.swift:273 HubTransport.request POST v1/inbox"}))
        self.assertFalse(expected({"domain": "HTTP", "code": "403", "place": "Hub.swift:273 HubTransport.request GET v1/vault"}))
        # A broken TLS handshake from a build before 26 Nov: expected; since then only a refused certificate comes.
        self.assertTrue(expected({"domain": "NSURLErrorDomain", "code": "-1200", "app": "ios/202611251500"}))
        self.assertFalse(expected({"domain": "NSURLErrorDomain", "code": "-1200", "app": "ios/202612061715"}))
        self.assertFalse(expected({"domain": "NSURLErrorDomain", "code": "-1200"}))
        # Problems stay problems; a crash is never expected by a rule.
        self.assertFalse(expected({"domain": "HTTP", "code": "500"}))
        self.assertFalse(expected({"domain": "YoCore.YoError", "code": "State"}))
        self.assertFalse(expected({"domain": "AVFoundationErrorDomain", "code": "-11830"}))
        self.assertFalse(expected({"domain": "HTTP", "code": "502"}, "crash"))
        self.assertTrue(expected({"severity": "expected", "domain": "Anything"}))

    def test_rows_and_the_open_count_leave_the_expected_out(self):
        db = sqlite3.connect(":memory:")
        now = int(time.time() * 1000)
        db.executescript("""
        CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT, signature TEXT, count INTEGER, first_seen INTEGER,
            last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER, done_builds TEXT, done_at INTEGER);
        """)
        db.executemany("INSERT INTO diag VALUES (?, 'error', ?, 1, ?, ?, 'ios/202611251500', '', '', ?, 0, NULL, NULL)", [
            (1, "a", now - 1000, now, '{"domain":"HTTP","code":"502","place":"PUT v1/blobs","app":"ios/202611251500"}'),
            (2, "b", now - 1000, now, '{"domain":"YoCore.YoError","code":"State","place":"StatusPage.swift body"}'),
        ])
        users.prepare_stats(db)
        rows = {r["id"]: r for r in users.diagnostics(db)}
        self.assertEqual((rows[1]["expected"], rows[2]["expected"]), (True, False))
        self.assertEqual(users.open_problems(db, now)["hours"][-1], 1, "only the State group is open")

    def test_the_page_keeps_a_group_the_rules_expect_under_expected(self):
        import json
        import subprocess
        from pathlib import Path
        src = Path(__file__).with_name("app.js").read_text()
        block = re.search(r"// @diag-info\n(.*?)// @end", src, re.S).group(1)
        rows = [{"kind": "error", "payload": '{"domain":"HTTP","code":"502"}', "expected": True},
                {"kind": "error", "payload": '{"domain":"YoCore.YoError","code":"State"}'},
                {"kind": "error", "payload": '{"domain":"X","severity":"expected"}'}]
        script = block + f"console.log(JSON.stringify({json.dumps(rows)}.map(d => diagInfo(d).expected)));"
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out), [True, False, True])


if __name__ == "__main__":
    unittest.main()
