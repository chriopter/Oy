"""The header's Problems ring, Yos/min and the Status' updates (app.js problemRing, liveRate, updateState, run in
node): the ring's colour and trend from what its number counts; Yos/min the last 60 seconds; updates yellow only once
pending 24 hours on a node, red only for a reboot needed 24 hours."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

SOURCE = (Path(__file__).parent / "app.js").read_text()
FN = "".join(SOURCE[SOURCE.index(f"// <{k}>"):SOURCE.index(f"// </{k}>")] for k in ("problem-ring", "live-rate", "update-state"))


def run(expr):
    out = subprocess.run(["node", "-e", FN + f"\nconsole.log(JSON.stringify({expr}));"], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def hours(**at):
    h = [0] * 24
    for k, v in at.items():
        h[int(k[1:])] = v
    return h


@unittest.skipUnless(shutil.which("node"), "node not installed")
class RingTests(unittest.TestCase):
    def ring(self, open_, ops):
        return run(f"problemRing({json.dumps(open_)}, {json.dumps(ops)})")

    def test_green_at_nothing_open_whatever_done_ones_still_report(self):
        # 9 Dec: 0 open, 19 done still reported, the hub's open-crashes level above 0: it was red.
        self.assertEqual(self.ring([], [])["level"], "ok")
        self.assertEqual(self.ring([], [])["hours"], [0] * 24)

    def test_red_for_an_open_cause(self):
        r = self.ring([{"kind": "error", "hours_24h": hours(h20=2, h23=1)}, {"kind": "crash", "hours_24h": hours(h23=4)}], [])
        self.assertEqual(r["level"], "bad")
        self.assertEqual(r["hours"], hours(h20=2, h23=5), "the trend: the open ones' reports per hour")

    def test_yellow_for_an_ops_warning_alone_red_for_a_failure(self):
        self.assertEqual(self.ring([], [{"check": "verify", "kind": "warn"}])["level"], "warn")
        self.assertEqual(self.ring([], [{"check": "backup", "kind": "failed"}])["level"], "bad")
        self.assertEqual(self.ring([], [{"check": "restart", "kind": "down"}, {"check": "verify", "kind": "warn"}])["level"], "bad")


@unittest.skipUnless(shutil.which("node"), "node not installed")
class LiveRateTests(unittest.TestCase):
    M = 29_946_914

    def rate(self, minutes, minute, sec):
        return run(f"liveRate({json.dumps(minutes)}, {minute}, {(self.M * 60 + sec) * 1000})")

    def test_at_a_minutes_start_the_minute_before_counts(self):
        # 9 Dec: 0 in the header at each minute's start, a few Yos a minute coming in.
        self.assertEqual(self.rate([5, 12, 0], self.M, 3), 11)
        self.assertEqual(self.rate([5, 12, 0], self.M, 30), 6)

    def test_late_in_the_minute_mostly_its_own(self):
        self.assertEqual(self.rate([5, 12, 9], self.M, 59), 9)

    def test_just_after_the_hubs_start_a_0_is_not_shown(self):
        now = (self.M * 60 + 30) * 1000
        self.assertIsNone(run(f"liveShown(0, {self.M * 60 - 60}, {now})"))
        self.assertEqual(run(f"liveShown(4, {self.M * 60 - 60}, {now})"), 4)
        self.assertEqual(run(f"liveShown(0, {self.M * 60 - 600}, {now})"), 0)
        self.assertEqual(run(f"liveShown(0, null, {now})"), 0)

    def test_counts_from_an_older_minute_move_along(self):
        self.assertEqual(self.rate([5, 12, 6], self.M - 1, 15), 5, "the kept minute is the one before now")
        self.assertEqual(self.rate([5, 12, 6], self.M - 5, 15), 0)
        self.assertEqual(self.rate([], self.M, 15), 0)


DAY = 86400
NOW = 1_796_814_000_000


def node(name, security=0, oldest=None, reboot=None, packages=None, at=NOW):
    return {"id": name, "name": name, "at_ms": at, "updates": {"security": security, "packages": packages if packages is not None else security,
                                                                "oldest_s": oldest, "reboot_s": reboot}}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class UpdateStateTests(unittest.TestCase):
    def state(self, nodes, here="hub-2", u=None, now=NOW):
        return run(f"updateState({json.dumps(u)}, {json.dumps(nodes)}, {json.dumps(here)}, {now})")

    def test_pending_under_a_day_is_fine(self):
        s = self.state([node("hub-2", 14, 3 * 3600), node("hub-4", 13, 20 * 3600), node("hub-5")])
        self.assertIsNone(s["level"])
        self.assertEqual(s["late"], [])
        self.assertEqual((s["here"]["security"], s["here"]["oldest_s"]), (14, 3 * 3600))

    def test_a_day_on_one_node_yellow(self):
        s = self.state([node("hub-2", 14, 3 * 3600), node("hub-4", 13, DAY)])
        self.assertEqual(s["level"], "warn")
        self.assertEqual(s["late"], [{"node": "hub-4", "text": "13 security, oldest 24 h", "cls": "warn"}])

    def test_red_only_for_a_reboot_needed_a_day(self):
        self.assertIsNone(self.state([node("hub-2", reboot=3600)])["level"], "a fresh reboot need: not coloured")
        s = self.state([node("hub-2", reboot=DAY + 7200)])
        self.assertEqual(s["level"], "bad")
        self.assertEqual(s["late"][0]["text"], "reboot needed for 26 h")

    def test_the_age_counts_on_from_when_the_node_wrote_it(self):
        self.assertEqual(self.state([node("hub-4", 2, DAY - 60, at=NOW - 120_000)])["level"], "warn")

    def test_without_node_figures_this_servers_collector(self):
        now = NOW / 1000
        u = {"apt": {"packages": 14, "security": 14, "security_since": now - 2 * 3600}, "reboot": False}
        s = self.state([], u=u)
        self.assertIsNone(s["level"])
        self.assertAlmostEqual(s["here"]["oldest_s"], 2 * 3600)
        u["apt"]["security_since"] = now - 25 * 3600
        self.assertEqual(self.state([{"name": "hub-4", "unreachable": "timeout"}], u=u)["level"], "warn")

    def test_this_servers_collector_beside_the_others_when_its_node_reports_none(self):
        now = NOW / 1000
        u = {"apt": {"packages": 2, "security": 2, "security_since": now - 30 * 3600}, "reboot": False}
        s = self.state([node("hub-4", 1, 3600)], u=u)
        self.assertEqual(s["level"], "warn")
        self.assertEqual(s["here"]["id"], "hub-2")
        self.assertEqual([l["node"] for l in s["late"]], ["hub-2"])

    def test_another_node_is_never_this_one(self):
        s = self.state([node("hub-4", 3, DAY + 60)])
        self.assertIsNone(s["here"])
        self.assertEqual(s["late"][0]["node"], "hub-4")

    def test_ages_in_words(self):
        self.assertEqual(run("[ageText(59), ageText(600), ageText(3 * 3600), ageText(47 * 3600), ageText(3 * 86400)]"),
                         ["0 min", "10 min", "3 h", "47 h", "3 d"])


if __name__ == "__main__":
    unittest.main()
