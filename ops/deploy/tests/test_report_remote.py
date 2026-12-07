"""backup/oy-report-remote: a unit's result on the operator's machine to the mesh over SSH (`oy report`)."""
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "backup" / "oy-report-remote"
REMOTE = "timeout -k 5 30 runuser -u yo -- /opt/yo/oy report {} --node operator --config /etc/yo"


def run(tmp_path, check="pull", **env):
    calls = tmp_path / "ssh.txt"
    if calls.exists():
        calls.unlink()
    ssh = tmp_path / "ssh"
    ssh.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {calls}\n')
    ssh.chmod(0o755)
    r = subprocess.run(["sh", str(SCRIPT), check], env={"PATH": f"{tmp_path}:{os.environ['PATH']}", **env},
                       capture_output=True, text=True, check=False)
    return r.returncode, calls.read_text().splitlines() if calls.exists() else None


def test_ok_and_how_it_failed_go_to_the_node(tmp_path):
    code, args = run(tmp_path, REPORT_TO="root@node", SERVICE_RESULT="success")
    assert code == 0 and args[-2:] == ["root@node", REMOTE.format("pull ok ''")]
    code, args = run(tmp_path, "restore-test", REPORT_TO="root@node", SERVICE_RESULT="exit-code")
    assert args[-1] == REMOTE.format("restore-test fail 'the run failed: exit-code'")


def test_only_known_words_reach_the_remote_command(tmp_path):
    code, args = run(tmp_path, REPORT_TO="root@node", SERVICE_RESULT="x'; touch /tmp/owned; '")
    assert args[-1] == REMOTE.format("pull fail 'the run failed'"), "an unknown result: a fixed reason"
    code, args = run(tmp_path, "pull; reboot", REPORT_TO="root@node")
    assert code == 2 and args is None, "not a check: nothing sent"


def test_nothing_without_a_node(tmp_path):
    assert run(tmp_path, SERVICE_RESULT="exit-code") == (0, None)
