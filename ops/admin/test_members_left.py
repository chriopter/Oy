"""A node removed from the mesh: the mesh's own list of members (oy_status.py's status.json) decides, not the admin's
configuration of before nor the rows the node left; nothing of it stays red, its past incidents stay as they were, and
a member that is down is red as ever."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import envs
import incidents
import rows
from test_incidents import HOUR, MIN, T, ev, node, restart
from test_mesh_rows import FakeHub, load_admin

A, B, GONE, NEW = "hub-a", "hub-b", "hub-gone", "hub-new"


class MembersTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.env = {"name": "live", "label": "Live", "node": A, "status_dir": self.dir, "node_stats": "",
                    "nodes": [{"id": A, "zone": "fra", "stats": "local"}, {"id": B, "zone": "nrt"}, {"id": GONE, "zone": "ord"}]}
        self.addCleanup(patch.stopall)
        patch.object(envs, "get", return_value=self.env).start()
        patch.object(envs, "names", return_value=["live"]).start()

    def mesh(self, *ids, at=T, retired=()):
        Path(self.dir, "status.json").write_text(json.dumps({"node": "fra", "id": A, "at_ms": at, "peers": {
            i: {"id": i, "zone": "z-" + i, "online": i not in retired, "error": "retired" if i in retired else None} for i in ids if i != A}}))

    def ids(self, now=T):
        return [m["id"] for m in envs.members("live", now)]

    def test_the_mesh_s_own_list_decides(self):
        self.assertEqual(self.ids(), [A, B, GONE], "no status: as configured")
        self.mesh(A, B, NEW)
        self.assertEqual(envs.members("live", T), [{"id": A, "zone": "fra", "stats": "local"}, {"id": B, "zone": "nrt"},
                                                   {"id": NEW, "zone": "z-" + NEW}])
        self.mesh(A, B, GONE, retired=(GONE,))
        self.assertEqual(self.ids(), [A, B], "leaving now: no member any more")
        self.mesh(A, B, at=T - 2 * HOUR)
        self.assertEqual(self.ids(), [A, B, GONE], "a list of hours ago decides nothing")
        Path(self.dir, "status.json").write_text("[]")
        self.assertEqual(self.ids(), [A, B, GONE])

    def test_the_page_s_nodes_and_the_queue_without_it(self):
        admin, hub = load_admin(), FakeHub(clock=lambda: T)
        for id_ in (A, B, GONE, NEW):
            hub.node = id_
            hub.change(put=[{"kind": "node", "key": f"{id_}/now", "body": rows.pack(node(id_, at_ms=T))},
                            {"kind": "node", "key": f"{id_}/events", "body": rows.pack([ev(0, "stop")])}])
        hub.node = A
        hub.clock = lambda: T + HOUR
        self.mesh(A, B, NEW, at=T + HOUR)
        with patch.object(admin, "mesh_hub", return_value=hub), patch.object(admin.time, "time", return_value=(T + HOUR) / 1000):
            self.assertEqual([n["id"] for n in admin.mesh_nodes("live")], [A, B, NEW])
            self.assertEqual([p["id"] for p in admin.mesh_stray_parts("live", T + HOUR)], [A, B, NEW])
            (_, seen, _, _), = admin.incident_view()
            self.assertEqual([(n["id"], n.get("left")) for n in seen], [(A, None), (B, None), (NEW, None), (GONE, T)],
                             "its journal still tells of the days it was here")

    def test_the_list_changes_during_a_look(self):
        admin = load_admin()
        with patch.object(admin, "nodes", return_value=[node(A), node(GONE)]), patch.object(admin, "left_nodes", return_value=[node(GONE, left=T)]):
            (_, seen, _, _), = admin.incident_view()
        self.assertEqual([(n["id"], n.get("left")) for n in seen], [(A, None), (GONE, None)], "once, a member until the next look")

    def test_the_collector_s_parts_go_by_it(self):
        source = Path(__file__).with_name("users.py").read_text()
        self.assertFalse('.get("nodes"' in source, "envs.members, not the configuration's list")


class LeftTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store, self.kept = incidents.Store(os.path.join(tmp.name, "incidents.db")), {}

    def round(self, at, gone=None, health=(), ops=(), events=None, lost=()):
        """A minute's look at A and B, and at the node that goes: `gone` its entry."""
        events = events or {}
        ns = [node(n, at_ms=T + at, events=events.get(n, []), probe={"url": "x", "last": {"mesh": {p: None for p in lost}}}) for n in (A, B)]
        data = {"service_health": {"services": [{"name": "ping", "hours": [[0, 0]], "nodes": [
            {"node": n, "state": "down" if n in health else "up"} for n in (A, B, *health)]}]}, "ops_problems": list(ops)}
        incidents.one_round(self.store, "live", ns + ([gone] if gone else []), data, True, self.kept, T + at)
        return self.store.list("live")

    def test_what_was_open_of_it_closes_once_it_is_removed(self):
        stale = [{"check": "backup", "node": GONE, "kind": "stale"}]
        for k in range(4, 14):
            got = self.round(k * MIN, node(GONE, at_ms=T, events=[]), health=(GONE,), ops=stale, lost=(GONE,))
        self.assertEqual(sorted(i["cause"] for i in got if i["end"] is None), [
            f"backup on {GONE}: no success for too long", f"{A} and {B} could not reach {GONE}", f"{GONE} does not report",
            f"ping does not run on {GONE}"])
        # Removed: the collector's parts go by the members; the others' probes may still try it.
        for k in range(14, 18):
            got = self.round(k * MIN, node(GONE, at_ms=T, events=[], left=T), lost=(GONE,))
        self.assertEqual([i["cause"] for i in got if i["end"] is None], [])
        self.assertEqual(len(got), 4, "kept as what they were")

    def test_its_hub_stopped_for_good_is_no_outage_and_its_past_stays(self):
        # Two days ago: a crash of its own, and a rollout in which the others' reads failed for a moment.
        day = 24 * HOUR
        events = [ev(-2 * day, "crash", "oom-kill"), ev(-2 * day + 2_000, "start"), *restart(-day), ev(0, "tunnel-crash", "x"), ev(1_000, "stop")]
        others = {A: [ev(-day + 1_000, "noread")]}
        before = self.round(MIN, node(GONE, at_ms=T + MIN, events=events), events=others)
        self.assertEqual(sorted((i["kind"], i["planned"]) for i in before if i["start"] < T - HOUR), [("hub", False), ("maintenance", True)])
        for kept in (self.kept, {}):  # (and a page that starts now)
            self.kept = kept
            for k in range(20, 24):
                got = self.round(k * MIN, node(GONE, at_ms=T + MIN, events=events, left=T + MIN), events=others)
            self.assertEqual([i["cause"] for i in got if i["end"] is None], [])
            self.assertEqual([i for i in got if i["start"] < T - HOUR], [i for i in before if i["start"] < T - HOUR])
        # A member's hub that stops is one as ever.
        got = self.round(24 * MIN, node(GONE, at_ms=T + MIN, events=events), events=others)
        self.assertIn(f"The hub on {GONE} was stopped and not started again", [i["cause"] for i in got if i["end"] is None])

    def test_a_service_it_ran_last_is_not_taken_as_running_there(self):
        down = {GONE: [ev(-HOUR, "svc-down", "ping"), ev(-HOUR + 5_000, "svc-up", "ping")],
                A: [ev(-HOUR, "svc-up", "ping"), ev(10 * MIN, "svc-down", "ping"), ev(10 * MIN, "svc-why", "ping: no key")]}
        find = lambda **kw: [i["cause"] for i in incidents.detect(down, T + 20 * MIN, **kw) if i["end"] is None]  # noqa: E731
        self.assertEqual(find(), [])
        self.assertEqual(find(left={GONE: T}), ["ping ran on no node: no key"])
        # Nor is it an outage when the node that went was the only one to say anything of the service.
        self.assertEqual(incidents.detect({GONE: down[GONE]}, T + 20 * MIN, left={GONE: T}), [])


if __name__ == "__main__":
    unittest.main()
