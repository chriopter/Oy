"""Problems: each group's builds and its reports of the last 24 hours, per hour (spec 4.2), for "still reported"."""
import json
import re
import sqlite3
import time
import unittest
from pathlib import Path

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

    def test_the_hub_and_the_page_leave_out_the_same_reports(self):
        source = (Path(__file__).parents[2] / "server/src/db.rs").read_text()
        table = source[source.index("const NOT_THE_APPS"):]
        table = table[table.index("= [") + 3:table.index("];")]
        rules = re.findall(r'\(\s*"([^"]*)",\s*&\[([^\]]*)\],\s*"([^"]*)",?\s*\)', table)
        hub = sorted((domain, code, place) for domain, codes, place in rules for code in re.findall(r'"([^"]*)"', codes))
        self.assertEqual(hub, users.not_the_apps())

    def test_only_the_apps_own_problems_count_against_a_phone(self):
        now = 1000 * users.DAY_MS + 3600000
        db = sqlite3.connect(":memory:")
        db.executescript("""
        CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT, app TEXT, os TEXT, payload TEXT);
        CREATE TABLE diag_install (diagnostic_id INTEGER, install BLOB, day INTEGER, at INTEGER);
        CREATE TABLE account_device (id BLOB, user_id BLOB, last_seen_at INTEGER, app TEXT);""")
        reports = [
            ("error", {"domain": "NSURLErrorDomain", "code": "-1001"}, False),
            ("error", {"domain": "HTTP", "code": "503"}, False),
            ("error", {"domain": "HTTP", "code": 507}, False),
            ("error", {"domain": "Keychain", "code": "-25308"}, False),
            ("error", {"domain": "HTTP", "code": "403", "place": "Hub.swift:273 POST v1/inbox"}, False),
            ("error", {"domain": "Anything", "code": "1", "severity": "expected"}, False),
            ("error", {"domain": "HTTP", "code": "403", "place": "Hub.swift:273 GET v1/vault"}, True),
            ("error", {"domain": "YoCore.YoError", "code": "Save/Io/13"}, True),
            ("crash", {"exception": "SIGSEGV"}, True),
        ]
        for i, (kind, payload, _) in enumerate(reports):
            db.execute("INSERT INTO diag VALUES (?, ?, 'ios/202612100000', '26', ?)", (i, kind, json.dumps(payload)))
            db.execute("INSERT INTO diag_install VALUES (?, ?, ?, ?)", (i, bytes([i]), now // users.DAY_MS, now))
        own = dict(db.execute(users.problem_groups() + "SELECT id, own FROM problem"))
        self.assertEqual([bool(own[i]) for i in range(len(reports))], [counts for *_, counts in reports])
        self.assertEqual(users.problem_installs(db, now)["1"][:2], [2, 3])

    def test_what_is_no_fault_of_the_app_is_expected_whichever_build_sent_it(self):
        expected = lambda payload, kind="error", apps=(): users.expected_report(kind, payload, apps)
        # Network, the proxy in front, a locked phone, iOS taking the time back: expected.
        self.assertTrue(expected({"domain": "NSURLErrorDomain", "code": "-1001"}))
        self.assertTrue(expected({"domain": "HTTP", "code": "502", "place": "Hub.swift:273 PUT v1/blobs", "app": "ios/202611251500"}))
        # Today's apps count a proxy's 502 themselves: one from a newer build (or none known) is something else.
        self.assertFalse(expected({"domain": "HTTP", "code": "502", "app": "ios/202612061715"}))
        self.assertFalse(expected({"domain": "HTTP", "code": "502", "app": "hub"}))
        self.assertTrue(expected({"domain": "HTTP", "code": "429", "app": "ios/202612061715"}))
        self.assertTrue(expected({"domain": "YoCore.YoError", "code": "Save/TurnEnded"}))
        self.assertTrue(expected({"domain": "Keychain", "code": "-25308"}))
        # A delivery refused for its key: expected; a 403 elsewhere stays a problem.
        self.assertTrue(expected({"domain": "HTTP", "code": "403", "place": "Hub.swift:273 HubTransport.request POST v1/inbox"}))
        self.assertFalse(expected({"domain": "HTTP", "code": "403", "place": "Hub.swift:273 HubTransport.request GET v1/vault"}))
        # What only the app can tell apart stays a problem here: a hub's 503, 410, 426, a socket's or file's failure,
        # a group the app thinks it is in, a push to the wrong topic.
        for domain, code in [("HTTP", "503"), ("HTTP", "410"), ("HTTP", "426"), ("NSPOSIXErrorDomain", "28"),
                             ("NSCocoaErrorDomain", "513"), ("YoCore.YoError", "Protocol/protocol: not in this group"),
                             ("push", "400 DeviceTokenNotForTopic")]:
            self.assertFalse(expected({"domain": domain, "code": code, "place": "Media.swift:37 write"}), (domain, code))
        # Problems stay problems; a crash is never expected by a rule.
        self.assertFalse(expected({"domain": "HTTP", "code": "500"}))
        self.assertFalse(expected({"domain": "YoCore.YoError", "code": "State"}))
        self.assertFalse(expected({"domain": "AVFoundationErrorDomain", "code": "-11830"}))
        self.assertFalse(expected({"domain": "HTTP", "code": "502"}, "crash"))
        self.assertTrue(expected({"severity": "expected", "domain": "Anything"}))

    def test_a_tls_failure_is_expected_only_from_builds_that_reported_every_one(self):
        tls = {"domain": "NSURLErrorDomain", "code": "-1200", "app": "ios/202611251500"}
        expected = lambda apps=(), payload=tls: users.expected_report("error", payload, apps)
        self.assertTrue(expected())
        self.assertTrue(expected(["ios/202611251500", "ios/1"]), "a dev build's short number is older too")
        self.assertFalse(expected(["ios/202611251500", "ios/202612061715"]), "one newer build: a refused certificate")
        self.assertFalse(expected(["ios/202611261400"]), "the cut-off build reports only refusals")
        self.assertFalse(expected(["android/202611200000"]), "another platform: not by this rule")
        self.assertFalse(expected(payload={"domain": "NSURLErrorDomain", "code": "-1200"}), "no build known")

    def test_rows_and_the_open_count_leave_the_expected_out(self):
        db = sqlite3.connect(":memory:")
        now = int(time.time() * 1000)
        db.executescript("""
        CREATE TABLE diag (id INTEGER PRIMARY KEY, kind TEXT, signature TEXT, count INTEGER, first_seen INTEGER,
            last_seen INTEGER, app TEXT, os TEXT, model TEXT, payload TEXT, done INTEGER, done_builds TEXT, done_at INTEGER);
        CREATE TABLE diag_build (diagnostic_id INTEGER, app TEXT, count INTEGER, last_seen INTEGER);
        INSERT INTO diag_build VALUES (3, 'ios/202612061715', 1, 1), (3, 'ios/202611251500', 1, 2);
        """)
        db.executemany("INSERT INTO diag VALUES (?, 'error', ?, 1, ?, ?, 'ios/202611251500', '', '', ?, 0, NULL, NULL)", [
            (1, "a", now - 1000, now, '{"domain":"HTTP","code":"502","place":"PUT v1/blobs","app":"ios/202611251500"}'),
            (2, "b", now - 1000, now, '{"domain":"YoCore.YoError","code":"State","place":"StatusPage.swift body"}'),
            # The last report from an old build, an earlier one from a new build: a refused certificate, open.
            (3, "c", now - 1000, now, '{"domain":"NSURLErrorDomain","code":"-1200","app":"ios/202611251500"}'),
        ])
        users.prepare_stats(db)
        rows = {r["id"]: r for r in users.diagnostics(db)}
        self.assertEqual((rows[1]["expected"], rows[2]["expected"], rows[3]["expected"]), (True, False, False))
        self.assertEqual(users.open_problems(db, now)["hours"][-1], 2, "the State and the TLS group are open")

    def test_an_older_hubs_table_without_ids_still_counts(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE diag(kind TEXT, first_seen INTEGER, last_seen INTEGER, done INTEGER, payload TEXT)")
        db.execute("""INSERT INTO diag VALUES ('error', 1, 2, 0, '{"domain":"HTTP","code":"500"}')""")
        self.assertEqual(users.open_problems(db, 3)["hours"][-1], 1)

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
