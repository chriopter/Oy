"""A hub that does not come up is a Problems row (app.js restartProblem, run in node), from its node's own stats: a
restart loop, or the unit's start limit that ended one. 8 Dec: a hub.toml the hub refused looped 72 restarts unseen."""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

SOURCE = (Path(__file__).with_name("app.js")).read_text()
FN = SOURCE[SOURCE.index("// <restart-problem>"):SOURCE.index("// </restart-problem>")]
NOW = 1_765_000_000_000


def rows(nodes):
    out = subprocess.run(["node", "-e", FN + f"\nconsole.log(JSON.stringify(restartProblem({json.dumps(nodes)}, {NOW})));"],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def node(name, state, sub, restarts=0, result="success", at=NOW - 30_000, **more):
    return {"name": name, "at_ms": at, "units": {"oy.service": {"state": state, "sub": sub, "restarts": restarts,
                                                                "result": result},
                                                 "cloudflared-oy.service": {"state": "active", "sub": "running"}},
            **more}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class RestartProblemTests(unittest.TestCase):
    def test_a_loop_and_a_start_limit_are_rows_a_running_or_stopped_hub_is_not(self):
        got = rows([node("fra", "active", "running", restarts=4),            # restarted before, runs now
                    node("nrt", "activating", "auto-restart", restarts=1),  # one restart of an update
                    node("ord", "inactive", "dead"),                         # stopped on purpose
                    node("hel", "activating", "auto-restart", restarts=7),
                    node("sin", "failed", "failed", restarts=10, result="start-limit-hit")])
        self.assertEqual([(r["node"], r["kind"]) for r in got], [("hel", "down"), ("sin", "down")])
        self.assertIn("restarting in a loop (7 restarts): journalctl -u oy", got[0]["reason"])
        self.assertIn("stopped after 10 restarts (start limit)", got[1]["reason"])
        self.assertIn("reset-failed", got[1]["reason"])

    def test_stats_that_are_old_or_a_node_that_does_not_answer_say_nothing_here(self):
        self.assertEqual(rows([node("hel", "failed", "failed", at=NOW - 600_000),
                               node("sin", "failed", "failed", unreachable="timed out"),
                               {"name": "x", "at_ms": NOW}]), [])


if __name__ == "__main__":
    unittest.main()
