"""The outages logged by themselves (incidents.py): from the nodes' journals (a link lost for 9 s between two rounds,
merged over the nodes; our own restarts no alarm) and from what a round sees; kept, marked seen; the page's counts."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import incidents

T = 1_780_308_960_000  # 1 Jun 2026, 10:16:00 UTC
MIN, HOUR = 60_000, 3_600_000


def ev(at, kind, detail="", last=None):
    return [T + at, kind, detail, T + (at if last is None else last)]


# A leader loses the mesh for some seconds between two polls; all three nodes' journals see it.
LINK = {"hub-1": [ev(-HOUR, "leader", "hub-15"), ev(7_709, "noread"), ev(9_361, "noread", "hub-15"), ev(11_587, "leader", "hub-14"), ev(12_713, "noread", "hub-14")],
        "hub-14": [ev(-HOUR, "leader", "hub-15"), ev(8_338, "noread", "hub-15", 9_379), ev(11_607, "leader", "hub-14")],
        "hub-15": [ev(-HOUR, "leader", "hub-15"), ev(9_592, "noread", "self"), ev(15_958, "leader", "hub-14")]}


def restart(at, down=2_000):
    return [ev(at, "stop"), ev(at + down, "start")]


def unplanned(found):
    return [i for i in found if not i["planned"]]


class JournalTests(unittest.TestCase):
    def test_a_link_lost_for_seconds_is_one_incident_of_three_nodes(self):
        found = incidents.detect(LINK, T + HOUR)
        self.assertEqual(len(found), 1, found)
        i = found[0]
        self.assertEqual((i["kind"], i["nodes"], i["planned"]), ("mesh", ["hub-15"], False))
        self.assertEqual((i["start"], i["end"]), (T + 2_709, T + 15_958), "from when the first failed read was asked")
        self.assertEqual(i["cause"], "hub-15, the leader, lost the mesh; hub-14 took over. Reads failed on hub-1, hub-14 and hub-15")

    def test_it_goes_on_until_a_minute_without(self):
        self.assertIsNone(incidents.detect(LINK, T + 30_000)[0]["end"])

    def test_our_rollout_is_one_maintenance_and_its_faults_no_alarm(self):
        events = {"hub-14": [ev(-HOUR, "leader", "hub-15"), *restart(0), ev(6_000, "leader", "hub-15")],
                  # hub-15 gives the lead on, stops; a read fails meanwhile
                  "hub-15": [ev(-HOUR, "leader", "hub-15"), ev(7 * MIN, "handoff", "hub-1"), *restart(7 * MIN + 500, 11_000), ev(7 * MIN + 900, "leader", "hub-1")],
                  "hub-1": [ev(-HOUR, "leader", "hub-15"), ev(7 * MIN + 300, "leader", "hub-1"), ev(7 * MIN + 9_000, "noread"), *restart(14 * MIN),
                            ev(14 * MIN + 1_000, "crash", "exit-code"), ev(14 * MIN + 2_000, "start")]}
        found = incidents.detect(events, T + HOUR)
        self.assertEqual([(i["kind"], i["planned"], i["nodes"]) for i in found], [("maintenance", True, ["hub-14", "hub-15", "hub-1"])])
        self.assertEqual(found[0]["cause"], "The hub restarted on hub-14, hub-15 and hub-1")

    def test_a_handoff_alone_is_none_a_leader_gone_is_one(self):
        a = {"hub-1": [ev(-HOUR, "leader", "hub-15"), ev(0, "leader", "hub-1")], "hub-15": [ev(-1_000, "handoff", "hub-1")]}
        self.assertEqual(incidents.detect(a, T + HOUR), [])
        # Small clock skew between nodes (-2 s) still matches the handoff.
        a["hub-15"] = [ev(2_000, "handoff", "hub-1")]
        self.assertEqual(incidents.detect(a, T + HOUR), [])
        # Handoff aimed at another node does not excuse an unplanned election of a third node.
        a["hub-15"] = [ev(-1_000, "handoff", "hub-14")]
        self.assertEqual([i["kind"] for i in incidents.detect(a, T + HOUR)], ["mesh"])
        a["hub-15"] = []
        self.assertEqual([i["kind"] for i in incidents.detect(a, T + HOUR)], ["mesh"])

    def test_a_fault_that_outlasts_the_restart_is_an_incident(self):
        events = {"hub-14": restart(0), "hub-1": [ev(s * 1000, "noread") for s in range(5, 400, 20)]}
        self.assertEqual([i["kind"] for i in unplanned(incidents.detect(events, T + HOUR))], ["mesh"])

    def test_maintenance_on_one_node_does_not_hide_crash_on_another_or_unrecovered_crash(self):
        events = {"hub-14": restart(0), "hub-15": [ev(1_000, "crash", "oom-kill"), ev(3_000, "start")]}
        self.assertEqual([(i["kind"], i["nodes"]) for i in unplanned(incidents.detect(events, T + HOUR))], [("hub", ["hub-15"])])
        # A crash during a node's own restart that never comes back is still an incident.
        stuck = {"hub-14": [*restart(0), ev(5_000, "crash", "exit-code")]}
        self.assertEqual([(i["kind"], i["end"]) for i in unplanned(incidents.detect(stuck, T + HOUR))], [("hub", None)])

    def test_a_hub_not_started_again_is_an_outage_whoever_stopped_it(self):
        self.assertEqual(incidents.detect({"hub-14": [ev(0, "stop")]}, T + 5 * MIN), [])
        found = incidents.detect({"hub-14": [ev(0, "stop")]}, T + 15 * MIN)
        self.assertEqual([(i["kind"], i["end"]) for i in found], [("hub", None)])

    def test_a_crash_and_a_reset_are_outages_a_reboot_is_not(self):
        found = incidents.detect({"hub-14": [ev(0, "crash", "oom-kill"), ev(2_000, "start")]}, T + HOUR)
        self.assertEqual((found[0]["kind"], found[0]["end"] - found[0]["start"], found[0]["planned"]), ("hub", 2_000, False))
        self.assertIn("oom-kill", found[0]["cause"])
        found = incidents.detect({"hub-14": [ev(0, "boot"), ev(0, "start")]}, T + HOUR)
        self.assertEqual(found[0]["cause"], "hub-14 restarted without a shutdown")
        found = incidents.detect({"hub-14": [ev(0, "stop"), ev(30_000, "boot"), ev(30_000, "start"), ev(31_000, "crash", "exit-code"), ev(33_000, "start")]}, T + HOUR)
        self.assertEqual([(i["cause"], i["planned"]) for i in found], [("hub-14 rebooted", True)])
        # An unexpected tunnel crash is an outage; one during a deliberate stop is not.
        found = incidents.detect({"hub-1": [ev(0, "tunnel-crash", "exit-code"), ev(3_000, "tunnel-start")]}, T + HOUR)
        self.assertEqual([(i["kind"], i["end"] - i["start"], i["planned"]) for i in found], [("tunnel", 3_000, False)])
        stopped = incidents.detect({"hub-1": [ev(0, "tunnel-stop"), ev(3_000, "tunnel-crash", "exit-code"), ev(10_000, "tunnel-start")]}, T + HOUR)
        self.assertEqual(stopped, [])

    def test_the_services_down_everywhere_after_a_rollout(self):
        # Each hub restarted during a rollout, and none started its services again for eight minutes.
        why = "ping: /etc/systemd/system/oy-svc-runner.service is not as Oy would write it"
        events = {n: [*restart(at), ev(at + 500, "svc-down", "ping"), ev(at + 8_000, "svc-why", why, 20 * MIN), ev(back, "svc-up", "ping")]
                  for n, at, back in (("hub-14", -14 * MIN, 8 * MIN), ("hub-15", -7 * MIN, 9 * MIN), ("hub-1", 0, 10 * MIN))}
        found = unplanned(incidents.detect(events, T + HOUR))
        self.assertEqual([(i["kind"], i["start"] - T, i["end"] - T) for i in found], [("service", 500, 8 * MIN)])
        self.assertEqual(found[0]["cause"], "ping ran on no node: /etc/systemd/system/oy-svc-runner.service is not as Oy would write it")
        self.assertEqual(unplanned(incidents.detect(events, T + HOUR, services=False)), [])
        # Switched off by hand (no restart, no reason): none.
        off = {n: [ev(0, "svc-down", "ping")] for n in events}
        self.assertEqual(incidents.detect(off, T + HOUR), [])


def node(name, **kw):
    return {"id": name, "at_ms": T, "probe": {"url": "x", "last": {"warm": 20, "mesh": {}}}, "units": {"oy.service": {"state": "active"}}, "lag": 0, "serving": True, **kw}


class RoundTests(unittest.TestCase):
    def wrong(self, nodes, health=None, ops=(), ours=()):
        return incidents.conditions(nodes, health, list(ops), list(ours), T)

    def test_all_well(self):
        self.assertEqual(self.wrong([node("hub-1"), node("hub-14")]), {})

    def test_each_thing_wrong(self):
        got = self.wrong([node("hub-1", probe={"url": "x", "last": {"error": "timed out", "mesh": {"hub-15": None}}}, failed=["x.service"]),
                          node("hub-14", probe={"url": "x", "last": {"error": "timed out", "mesh": {"hub-15": None}}}, lag=5000),
                          {"id": "hub-15", "unreachable": "timed out"}],
                         {"services": [{"name": "ping", "nodes": [{"node": "hub-1", "state": "down"}], "hours": [[0, 0]]}]},
                         [{"check": "backup", "node": "hub-14", "kind": "failed", "reason": "the copy failed"}])
        self.assertEqual({k: c["kind"] for k, c in got.items()}, {
            "node:hub-15": "node", "edge": "edge", "peer:hub-15": "mesh", "lag:hub-14": "mesh", "failed:hub-1:x.service": "unit",
            "service:ping": "service", "check:backup:hub-14": "backup"})
        self.assertEqual(got["edge"]["nodes"], ["hub-1", "hub-14"], "one, not one per node")

    def test_not_while_we_restart_one(self):
        down = [{"id": "hub-15", "unreachable": "refused"}, node("hub-1")]
        self.assertEqual(self.wrong(down, ours=[(T - 5_000, T + 85_000, "hub-15")]), {})
        # Restarting hub-14 does not hide hub-15 going unreachable.
        self.assertEqual(list(self.wrong(down, ours=[(T - 5_000, T + 85_000, "hub-14")])), ["node:hub-15"])
        self.assertEqual(list(self.wrong(down, ours=[(T - HOUR, T - 1, "hub-15")])), ["node:hub-15"])

    def test_auto_restart_unit_loop_caught(self):
        looping = [node("hub-1", units={"oy.service": {"state": "activating", "sub": "auto-restart"}})]
        got = self.wrong(looping)
        self.assertEqual(list(got), ["unit:hub-1:oy.service"])
        self.assertIn("auto-restart", got["unit:hub-1:oy.service"]["cause"])


class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = incidents.Store(str(Path(tmp.name) / "incidents.db"))

    def round(self, nodes, at, kept, data=None, fresh=True):
        incidents.one_round(self.store, "live", nodes, {} if data is None else data, fresh, kept, T + at)
        return self.store.list("live")

    def nodes(self, events, at):
        return [node(n, events=e, at_ms=T + at) for n, e in events.items()]

    def test_one_entry_however_often_it_is_found_and_its_mark_stays(self):
        kept = {}
        first = self.round(self.nodes(LINK, 30_000), 30_000, kept)
        self.assertEqual((len(first), first[0]["end"]), (1, None))
        self.assertTrue(self.store.mark("live", first[0]["id"], True))
        self.assertFalse(self.store.mark("dev", first[0]["id"], True), "another environment's")
        for k in range(2, 5):
            got = self.round(self.nodes(LINK, k * MIN), k * MIN, kept)
        self.assertEqual([(i["id"], i["end"], i["seen"]) for i in got], [(first[0]["id"], T + 15_958, True)])

    def test_a_node_that_tells_later_that_we_restarted_it_takes_the_alarm_back(self):
        kept, lost = {}, {"hub-1": [ev(-HOUR, "leader", "hub-15"), ev(3_000, "noread"), ev(4_000, "leader", "hub-1")], "hub-15": []}
        self.assertEqual([i["planned"] for i in self.round(self.nodes(lost, MIN), MIN, kept)], [False])
        away = [self.nodes(lost, 2 * MIN)[0], {"id": "hub-15", "unreachable": "refused"}]
        self.assertEqual([i["planned"] for i in self.round(away, 2 * MIN, kept)], [False], "not known yet")
        lost["hub-15"] = restart(1_000, 60_000)
        self.assertEqual([(i["kind"], i["planned"]) for i in self.round(self.nodes(lost, 3 * MIN), 3 * MIN, kept)], [("maintenance", True)])

    def test_a_condition_has_to_last_and_ends_when_it_is_gone(self):
        kept, down = {}, lambda at: [node("hub-1", at_ms=T + at), {"id": "hub-15", "unreachable": "timed out"}]
        well = lambda at: [node("hub-1", at_ms=T + at), node("hub-15", at_ms=T + at)]  # noqa: E731
        self.assertEqual(self.round(down(0), 0, kept), [])
        self.assertEqual(self.round(well(MIN), MIN, kept), [], "a single look: none")
        for k in (2, 3, 4, 5):
            got = self.round(down(k * MIN), k * MIN, kept)
        self.assertEqual([(i["kind"], i["start"], i["end"]) for i in got], [("node", T + 2 * MIN, None)])
        for k in (6, 7):
            got = self.round(well(k * MIN), k * MIN, kept)
        self.assertEqual([i["end"] for i in got], [T + 5 * MIN])

    def test_simultaneous_crashes_on_two_nodes_stay_distinct(self):
        kept = {}
        ev2 = {"hub-14": [ev(0, "crash", "oom-kill"), ev(2_000, "start")],
               "hub-15": [ev(5_000, "crash", "exit-code"), ev(7_000, "start")]}
        got = self.round(self.nodes(ev2, 2 * MIN), 2 * MIN, kept)
        self.assertEqual(sorted(i["nodes"][0] for i in got), ["hub-14", "hub-15"])

    def test_unrelated_journal_crash_does_not_suppress_live_fault_on_another_node(self):
        kept = {}
        ev1 = {"hub-14": [ev(0, "crash", "oom-kill")], "hub-15": []}
        for k in (1, 2, 3):
            ns = [node("hub-14", events=ev1["hub-14"], at_ms=T + k * MIN),
                  node("hub-15", events=[], at_ms=T + k * MIN, units={"oy.service": {"state": "failed"}})]
            got = self.round(ns, k * MIN, kept)
        self.assertEqual(sorted(i["nodes"][0] for i in got), ["hub-14", "hub-15"])

    def test_all_nodes_lost_and_stale_snapshot_keep_open_checks(self):
        kept = {}
        ops = {"ops_problems": [{"check": "backup", "node": "hub-1", "kind": "failed", "reason": "disk"}]}
        # First round learns hub-1 + sees backup failure.
        got = self.round([node("hub-1", events=[], at_ms=T)], 0, kept, data=ops, fresh=True)
        self.assertEqual([i["kind"] for i in got], ["backup"])
        # Collector goes stale and all nodes drop out (admin._nodes() -> []): backup stays open, node outage opens.
        for k in (1, 2, 3, 4):
            got = self.round([], k * MIN, kept, data=ops, fresh=False)
        self.assertEqual(sorted((i["kind"], i["end"] is None) for i in got), [("backup", True), ("node", True)])

    def test_aged_out_open_journal_incident_closes_when_nodes_report_clean(self):
        kept = {}
        self.round(self.nodes({"hub-14": [ev(0, "crash", "oom-kill")]}, 2 * MIN), 2 * MIN, kept)
        self.assertIsNone(self.store.list("live")[0]["end"])
        # Nine days later the crash aged out of events.json and the node reports clean events: closed, not pinned open.
        later = 9 * 24 * HOUR
        got = self.round([node("hub-14", events=[], at_ms=T + later)], later, kept)
        self.assertIsNotNone(got[0]["end"])

    def test_kept_90_days(self):
        self.round(self.nodes(LINK, 2 * MIN), 2 * MIN, {})
        self.assertEqual(len(self.store.list("live")), 1)
        self.store.prune(T + 91 * 24 * HOUR)
        self.assertEqual(self.store.list("live"), [])


class HttpTests(unittest.TestCase):
    def test_incidents_endpoints_require_login_and_mark_seen(self):
        import http.client
        import threading
        from unittest.mock import patch
        from test_detail import load_admin
        with tempfile.TemporaryDirectory() as d:
            admin = load_admin(d)
            admin.INCIDENTS = incidents.Store(str(Path(d) / "incidents.db"))
            admin.INCIDENTS.found("live", [{"kind": "mesh", "start": T, "end": T + 9_000, "nodes": ["hub-15"],
                                            "cause": "lost the mesh", "planned": False}], None, T + MIN)
            item_id = admin.INCIDENTS.list("live")[0]["id"]
            with patch.object(admin.Admin, "who", return_value="test"), \
                    patch.object(admin, "session_valid", return_value=True) as login:
                server = admin.ThreadingHTTPServer(("127.0.0.1", 0), admin.Admin)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    def call(method, path, data=None, origin=None):
                        conn = http.client.HTTPConnection(*server.server_address)
                        headers = {"Content-Type": "application/json"}
                        if origin:
                            headers["Origin"] = origin
                        conn.request(method, path, None if data is None else json.dumps(data), headers)
                        r = conn.getresponse()
                        body = r.read()
                        conn.close()
                        return r.status, body
                    login.return_value = False
                    self.assertEqual(call("GET", "/incidents.json?hub=live")[0], 401)
                    self.assertEqual(call("POST", "/incidents/seen", {"hub": "live", "id": item_id, "seen": True})[0], 401)
                    login.return_value = True
                    self.assertEqual(call("POST", "/incidents/seen", {"hub": "live", "id": item_id, "seen": True}, "https://evil.example")[0], 403)
                    self.assertEqual(call("GET", "/incidents.json?hub=nope")[0], 400)
                    st, body = call("GET", "/incidents.json?hub=live")
                    self.assertEqual(st, 200)
                    self.assertEqual(len(json.loads(body)), 1)
                    for bad in ({"hub": "nope", "id": item_id, "seen": True}, {"hub": "live", "id": "1", "seen": True},
                                {"hub": "live", "id": 1 << 63, "seen": True}, {"hub": "live", "id": 0, "seen": True},
                                {"hub": "live", "id": item_id, "seen": 1}):
                        self.assertEqual(call("POST", "/incidents/seen", bad)[0], 400)
                    self.assertEqual(call("POST", "/incidents/seen", {"hub": "live", "id": 999999, "seen": True})[0], 404)
                    self.assertEqual(call("POST", "/incidents/seen", {"hub": "live", "id": item_id, "seen": True})[0], 204)
                    self.assertTrue(json.loads(call("GET", "/incidents.json?hub=live")[1])[0]["seen"])
                finally:
                    server.shutdown()
                    server.server_close()


SOURCE = (Path(__file__).parent / "app.js").read_text()
FN = SOURCE[SOURCE.index("// <incident-view>"):SOURCE.index("// </incident-view>")]


@unittest.skipUnless(shutil.which("node"), "node not installed")
class ViewTests(unittest.TestCase):
    def run_js(self, expr):
        return json.loads(subprocess.run(["node", "-e", FN + f"\nconsole.log(JSON.stringify({expr}))"], capture_output=True, text=True, check=True).stdout)

    def test_open_unseen_and_planned(self):
        i = lambda id_, **kw: {"id": id_, "kind": "mesh", "start": T - HOUR, "end": T - HOUR + 9_000, "planned": False, "seen": False, **kw}  # noqa: E731
        got = self.run_js(f"incidentView({json.dumps([i(1), i(2, end=None), i(3, seen=True), i(4, planned=True), i(5, start=T - 99 * HOUR, end=T - 98 * HOUR), i(6, kind='backup', end=None)])}, {T})".replace("None", "null"))
        self.assertEqual({k: [x["id"] for x in v] for k, v in got.items()},
                         {"outages": [1, 2, 3, 5, 6], "planned": [4], "open": [2], "unseen": [1]})

    def test_the_row_shows_the_ones_going_on_not_the_range_s(self):
        # 15 Dec: a yellow 32 (all of the range) while nothing was wrong. As Problems, Support and Reports: what is open.
        i = lambda id_, **kw: {"id": id_, "kind": "mesh", "start": T - HOUR, "end": T - HOUR + 9_000, "planned": False,  # noqa: E731
                               "seen": False, "cause": "x", **kw}
        row = SOURCE[SOURCE.index("  const incidentRow = "):]
        row = row[:row.index("\n  };\n") + 6]

        def show(*incidents_):
            return self.run_js(f"""(() => {{ Date.now = () => {T}; const num = String, date = String, showTable = () => 0;
                const incidents = {json.dumps(incidents_)}; {row}
                return incidentRow(["a", "b"], () => 1, 2, {T - 24 * HOUR}); }})()""")
        past = [i(1), i(2), i(3, seen=True), i(4, planned=True, end=None), i(5, kind="backup", end=None)]
        got = show(*past)
        self.assertEqual((got["value"], got["cls"]), ("0", ""), "unseen ones of today are no alarm; a backup's is the ops problem's")
        self.assertEqual(got["values"], [0, 4], "the bars: the range's, as before")
        rows = {r.get("label"): r.get("value") for r in got["title"]["rows"]}
        self.assertEqual((rows["Going on"], rows["In 24 h, not seen"], rows["In the range"]), ("0", "2", "4"))
        got = show(i(6, end=None), i(7, end=None), *past)
        self.assertEqual((got["value"], got["cls"]), ("2", "bad"))

    def test_how_long(self):
        self.assertEqual(self.run_js(f"[9000, 100, 500000, 36e5 * 5, null].map((d) => lasted({{ start: {T}, end: d && {T} + d }}, {T} + 30000))"),
                         ["9 s", "1 s", "8 min", "5 h", "30 s"])


if __name__ == "__main__":
    unittest.main()