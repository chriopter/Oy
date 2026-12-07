"""backup/oy-report-remote: a unit's result on the operator's machine to the mesh over SSH (`oy report`)."""
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "backup" / "oy-report-remote"


def run(tmp_path, **env):
    calls = tmp_path / "ssh.txt"
    ssh = tmp_path / "ssh"
    ssh.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > {calls}\n')
    ssh.chmod(0o755)
    r = subprocess.run(["sh", str(SCRIPT), "pull"], env={"PATH": f"{tmp_path}:{os.environ['PATH']}", **env},
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    return calls.read_text().splitlines() if calls.exists() else None


def test_ok_and_how_it_failed_go_to_the_node(tmp_path):
    args = run(tmp_path, REPORT_TO="root@node", SERVICE_RESULT="success")
    assert args[-2:] == ["root@node", "runuser -u yo -- /opt/yo/oy report pull ok '' --node operator --config /etc/yo"]
    args = run(tmp_path, REPORT_TO="root@node", SERVICE_RESULT="exit-code")
    assert args[-1] == ("runuser -u yo -- /opt/yo/oy report pull fail 'the run failed: exit-code' --node operator "
                        "--config /etc/yo")


def test_nothing_without_a_node(tmp_path):
    assert run(tmp_path, SERVICE_RESULT="exit-code") is None
