import dataclasses
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import nounit
from oy_deploy import cli, config, run, steps

PIN = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
CFG = """
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
tailscale_tags = "tag:oy-deploy"
[[node]]
id = "hub-1"
zone = "eu"
ssh = "root@192.0.2.10"
[[node]]
id = "hub-6"
zone = "us"
ssh = "admin@192.0.2.20"
"""
SECRET = "test-auth-key-NEVER-PRINTED"
OPERATOR_KEY = "0f" * 32  # the operator key's seed: never on a command line, never printed
TRUST = {"mesh_name": "test", "operator_keys": [PIN]}


def write_config(tmp_path):
    path = tmp_path / "oy-deploy.toml"
    path.write_text(CFG)
    return str(path)


def dry(tmp_path, capsys, *args):
    assert cli.main(["--config", write_config(tmp_path), *args]) == 0
    return capsys.readouterr().out


def test_add_dry_run_prints_every_step_in_order(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("OY_DEPLOY_TS_AUTHKEY", SECRET)
    out = dry(tmp_path, capsys, "add", "--from", "hub-1", "--ssh", "root@192.0.2.30", "--id", "hub-3",
              "--zone", "asia", "--dry-run")
    s = config.parse({**TRUST, "tailscale_tags": "tag:oy-deploy", "node": [
        {"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"},
        {"id": "hub-6", "zone": "us", "ssh": "admin@192.0.2.20"}]})
    n = cli.new_node(s, "root@192.0.2.30", "hub-3", "asia")
    plan = steps.add_plan(s, s.node("hub-1"), n, "oy")
    headers = [line for line in out.splitlines() if line.startswith("# [")]
    assert len(headers) == len(plan)
    phases = [h.split("]")[0][3:] for h in headers]
    assert phases == sorted(phases, key=["base", "tailscale", "node", "join", "online", "sync", "media"].index)
    assert "apt-get -o DPkg::Lock::Timeout=900 install -yq curl ca-certificates ufw unattended-upgrades jq" in out
    assert 'Unattended-Upgrade::Automatic-Reboot "false";' in out and "Automatic-Reboot-Time" not in out
    assert "ufw allow in on tailscale0" in out
    assert "--hostname=hub-3 --advertise-tags=tag:oy-deploy" in out
    assert "# stdin: tailscale-auth-key (secret from the operator, not shown)" in out
    assert SECRET not in out
    # the new node makes its key; the existing node's address and key id; the authorization signed here with the
    # operator key (stdin, never shown), only by a pinned one; into the new node's join.env; then online, sync, media
    assert "# [join] node key on hub-3 -- hub-3, ssh root@192.0.2.30" in out
    assert "runuser -u yo -- env YO_CONFIG=/etc/yo/hub.toml" in out and "/opt/yo/oy node-key new" in out
    assert "# [join] contact: hub-1's address and key id -- hub-1, ssh root@192.0.2.10" in out
    # the key id read with python3 (on every Ubuntu), not jq (an in-place node was never provisioned with it)
    assert "printf '%s=%s\\n' hub-1:7400" in out and 's.get("key_id")' in out
    assert "| jq " not in out
    assert "# [join] sign the join authorization (here, operator key) -- operator, locally" in out
    assert "authorize --operator-key - " in out and f"--pin {PIN}" in out and "--name hub-3 --mesh test" in out
    assert "# stdin: operator-key (secret from the operator, not shown)" in out
    assert "# stdin: node-key (from an earlier step, not shown)" in out
    assert "invite" not in out
    assert out.index("sign the join authorization") < out.index("YO_MURMUR_JOIN") < out.index("# [online] bring online")
    assert out.index("# [sync] main sync") < out.index("# [media] media distribution")
    # keys go node to node, configs are shown in full
    assert "base64 -w0 /etc/yo/server.cert" in out and "# stdin: key:server.cert (from an earlier step" in out
    assert '#   seeds = ["hub-1:7400", "hub-6:7400"]' in out
    assert '#   id = "hub-3"' in out


def test_existing_non_root_node_uses_sudo(tmp_path, capsys):
    out = dry(tmp_path, capsys, "add", "--from", "hub-6", "--ssh", "root@192.0.2.30", "--id", "hub-3",
              "--zone", "asia", "--dry-run")
    assert "# [join] contact: hub-6's address and key id -- hub-6, ssh admin@192.0.2.20 (sudo)" in out
    assert run.argv(config.Node("hub-6", "us", "admin@192.0.2.20"), "true")[-1].startswith("sudo -n bash -c ")


def test_update_is_one_node_in_place(tmp_path, capsys):
    out = dry(tmp_path, capsys, "update", "hub-6", "--dry-run")
    titles = [line.split("] ", 1)[1].split(" -- ")[0] for line in out.splitlines() if line.startswith("# [")]
    assert titles == ["safe to update (upgrade blockers)", "upload binary (checksum checked on the node)",
                      steps.SAME_WIRE, steps.GROUP_BACK, steps.YO_BACK, steps.CONFIG_CHECK, steps.NO_SERVICES_CHECK, steps.UNIT_SETTINGS,
                      "hand leadership over (if it leads)",
                      "swap binary (the one before kept as .prev)", "restart", "wait healthy", "catch up",
                      "the leader answers this node", "the leader answers this node"]
    others = [line for line in out.splitlines() if line.startswith("# [") and "-- hub-1" in line]
    assert len(others) == 1 and "the leader answers this node" in others[0], "the others are only asked"
    assert " leave" not in out, "never oy leave: it is final"
    assert "sha256sum -c" in out and ".prev" in out


@pytest.mark.parametrize("new, running, said", [
    ("account_device_removed account_retired_key", ("account_device_removed", "account_device_removed"), ""),
    ("account_device_removed account_retired_key", ("", "account_device_removed"), "refused: hub-1 "),
    # Another node of the mesh is still of before
    ("account_device_removed account_retired_key", ("account_device_removed", ""), "refused: hub-2 "),
    # 0.9.2 itself, the first of the two rounds
    ("account_device_removed", ("", ""), ""),
])
def test_an_update_from_0_8_goes_by_0_9_2(tmp_path, new, running, said):
    """Two rounds: a release after 0.9.2 only once no node runs one of before 0.9, whichever node is updated."""
    binary = tmp_path / "new"
    binary.write_text(new)
    mesh = []
    for i, text in enumerate(running, 1):
        (tmp_path / f"oy{i}").write_text(text)
        mesh.append(config.Node(f"hub-{i}", "eu", f"root@192.0.2.1{i}", bin=str(tmp_path / f"oy{i}")))
    plan = steps.update_plan(mesh[0], str(binary), "0" * 64, alone=False, mesh=mesh)
    titles = [st.title for st in plan]
    checks = [st for st in plan if st.title == steps.FROM_092]
    assert len(checks) == (2 if "retired" in new else 0)
    assert not checks or titles.index("upload binary (checksum checked on the node)") > 2, "before anything is sent"
    runs = [subprocess.run(["bash", "-c", "set -eu\n" + st.script], capture_output=True, text=True) for st in checks]
    assert "".join(r.stderr for r in runs).startswith(said)
    assert any(r.returncode for r in runs) == bool(said)
    alone = steps.update_plan(mesh[0], str(binary), "0" * 64, alone=True)
    assert steps.FROM_092 not in [st.title for st in alone], "one node is never beside another"


def test_a_mesh_of_one_node_may_change_murmur(tmp_path):
    n = config.Node("hub-1", "eu", "root@192.0.2.10")
    titles = [st.title for st in steps.update_plan(n, "oy", "0" * 64, alone=True)]
    assert steps.SAME_WIRE not in titles
    titles = [st.title for st in steps.update_plan(n, "oy", "0" * 64, alone=False)]
    assert steps.SAME_WIRE in titles


@pytest.mark.parametrize("old, new, allowed", [
    # the same Murmur, as before
    ("oy 0.2.2 (oy aa) murmur de294fec626c1ac8cad29e7ac1212a48afe4f1d0",
     "oy 0.2.3 (oy bb) murmur de294fec626c1ac8cad29e7ac1212a48afe4f1d0", True),
    # release-8 (no wire named; its Murmur speaks 2) to a build naming wire 2: node by node
    ("oy 0.2.2 (oy aa) murmur de294fec626c1ac8cad29e7ac1212a48afe4f1d0",
     "oy 0.2.3 (oy bb) murmur a97830138551ac8077f7b2a15a66fde3d2be432a wire 2", True),
    ("oy 0.2.3 (oy bb) murmur 1111111111111111111111111111111111111111 wire 2",
     "oy 0.2.4 (oy cc) murmur 2222222222222222222222222222222222222222 wire 2", True),
    # another wire, or one that cannot be told: refused
    ("oy 0.2.3 (oy bb) murmur 1111111111111111111111111111111111111111 wire 2",
     "oy 0.3.0 (oy cc) murmur 2222222222222222222222222222222222222222 wire 3", False),
    ("oy 0.1.0 (oy aa) murmur 58fccc429cec346e12ebcbf16878d0510c3c6fc3",
     "oy 0.2.3 (oy bb) murmur a97830138551ac8077f7b2a15a66fde3d2be432a wire 2", False),
    ("oy 0.2.2 (oy aa) murmur 3333333333333333333333333333333333333333",
     "oy 0.2.3 (oy bb) murmur a97830138551ac8077f7b2a15a66fde3d2be432a wire 2", False),
])
def test_an_update_keeps_the_murmur_wire_version(tmp_path, old, new, allowed):
    """Node by node only between builds whose Murmur speaks the same wire version (`oy --version`'s last word; an
    older binary's by its Murmur revision); else the new binary is removed and the update refused."""
    cur, nxt = tmp_path / "oy", tmp_path / "oy.new"
    for path, text in ((cur, old), (nxt, new)):
        path.write_text(f"#!/bin/sh\necho '{text}'\n")
        path.chmod(0o755)
    run = subprocess.run(["bash", "-c", "set -eu\n" + steps.same_wire(str(cur), str(nxt))], capture_output=True, text=True)
    assert (run.returncode == 0) == allowed, run.stderr
    assert nxt.exists() == allowed
    if not allowed:
        assert "update every node at once" in run.stderr


@pytest.mark.parametrize("answer, code, allowed, said", [
    ("ok: /etc/oy/hub.toml (apps: yo; services: none), /etc/oy/murmur.toml (node hub-1)", 0, True, "ok: "),
    # 8 Dec: what v0.6.12 said at its start, 72 times
    # (its words in the node's root-only reason file, never in the output: oy may quote a secret)
    ("oy: hub.toml: TOML parse error at line 9\nunknown field `service_checkout`, expected `enabled`", 1, False,
     "refused: config: the new oy would not start with this node's configuration"),
    # a binary before 0.6.13 (its usage for any other words; it never starts with them)
    ("oy: usage: oy [--config oy.toml]", 1, True, "skipped: this oy has no check-config"),
])
def test_an_update_starts_nothing_the_new_binary_would_not_start_with(tmp_path, answer, code, allowed, said):
    """The new binary reads the node's configuration before it is swapped in; refused, it is removed and the plan
    stops there (the old binary runs on, nothing restarted)."""
    n = config.Node("hub-1", "eu", "root@192.0.2.10", etc=str(tmp_path), service="oy-test-nosuch")
    new = tmp_path / "oy.new"
    seen = tmp_path / "args"
    to = "" if code == 0 else " >&2"  # oy says ok on stdout, the rest on stderr
    new.write_text(f"#!/bin/sh\necho \"$@\" > {seen}\nprintf '%s\\n' '{answer}'{to}\nexit {code}\n")
    new.chmod(0o755)
    reason = tmp_path / "reason"
    run = subprocess.run(["bash", "-c", "set -eu\n" + steps.config_check(n, str(new))], capture_output=True, text=True,
                         env={**nounit.env(tmp_path), "OY_CHECK_REASON": str(reason)})
    assert (run.returncode == 0) == allowed, run.stderr
    assert said in (run.stdout + run.stderr)
    assert new.exists() == allowed
    if not allowed:
        assert "unknown field" not in run.stdout + run.stderr and "unknown field" in reason.read_text()
    assert seen.read_text().split() == ["check-config", "--config", f"{tmp_path}/hub.toml"]
    plan = [st.title for st in steps.update_plan(n, "oy", "0" * 64, alone=False)]
    assert plan.index(steps.CONFIG_CHECK) < plan.index("swap binary (the one before kept as .prev)") < plan.index("restart")


# What an oy of each release has in it: 0.10.0 and 0.10.1 the command and its file, those after them another file and the name of the first.
OYS = {"0.9.2": "message", "0.10.0": "group_message oy yo-store: in yo.db",
       "0.10.1": "group_message oy yo-store: in yo.db",
       "0.10.2": "group_message oy yo-store: in append.db, no longer yo.db"}
# The marks of Murmur 0.7.7 and 0.7.8 in the data dir (append.rs), and one of a real backup.
MARKS = {"yo.db": "yo.db holds waiting Yos an older version does not know: `oy yo-store off` first. Not a backup.\n",
         "append.db": "Not a backup: append.db holds rows that a version without it does not read. Turn that store off first, "
                      "with the version that wrote it.\n", "backup": "an Oy backup snapshot: never a node's data dir\n"}
HOLDS = {"off": False, "says": "going back: 3 envelopes"}
WILL = {"off": False, "says": "on from this hub's next start: restart it"}
OFF = {"off": True, "says": "off: every envelope that waits here is in stray.db"}
OTHERS = [("0.10.0", "0.9.2"), ("0.10.2", "0.9.2"), ("0.10.2", "0.10.0"), ("0.10.0", "0.10.2"),
          ("0.10.1", "0.10.2"), ("0.10.2", "0.10.1")]


@pytest.fixture
def hub(tmp_path):
    """yo_back, or another `step`, on a node: `runs` the release of the process (None: stopped), `lies` that of the file at its path, which also
    answers `status` with `said` (None: it does not answer)."""
    running = []

    def go(runs, lies, new, said=None, mark=None, step=steps.yo_back, key="yo_store", advice="oy yo-store off", stray=None):
        n = config.Node("hub-1", "eu", "root@192.0.2.10", etc=str(tmp_path), data=str(tmp_path), bin=str(tmp_path / "oy"), run_as="")
        new_bin, status, pid = tmp_path / "oy.new", tmp_path / "status.json", 0
        if runs:
            # A program with that release's words in it; gone from its path, as after a swap. A bash that waits in a builtin: it has no
            # child, and unlike `sleep` it is a program of its own everywhere (Ubuntu 26.04's coreutils are one, which refuses a copy).
            program = tmp_path / "running" / "bash"
            program.parent.mkdir()
            program.write_bytes(Path(shutil.which("bash")).read_bytes() + OYS[runs].encode())
            program.chmod(0o755)
            running.append(subprocess.Popen([program, "-c", "echo up; read"], stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            assert running[0].stdout.readline() == b"up\n", "the stand-in for the running oy did not start"
            pid = running[0].pid
            program.unlink()
        (tmp_path / "stub").mkdir()
        nounit.write(tmp_path / "stub" / "systemctl", f"#!/bin/sh\n[ \"$*\" = 'show -p MainPID --value oy.service' ] && echo {pid}\n")
        (tmp_path / "murmur").mkdir()
        if mark:
            (tmp_path / "murmur" / "restored-from-backup").write_text(MARKS[mark])
        if stray:
            (tmp_path / "murmur" / stray).write_text("CREATE TABLE group_message(id TEXT PRIMARY KEY)")
        status.write_text(json.dumps({"id": "hub-1", **({key: said} if said else {})}))
        answer = "exit 1" if said is None else f"cat {status}"
        nounit.write(tmp_path / "oy", f"#!/bin/sh\n# {OYS[lies]}\n{answer}\n")
        nounit.write(new_bin, f"#!/bin/sh\n# {OYS[new]}\n")
        ran = subprocess.run(["bash", "-c", "set -eu -o pipefail\n" + step(n, str(new_bin))], capture_output=True, text=True,
                             env={**os.environ, "PATH": f"{tmp_path / 'stub'}:{os.environ['PATH']}"})
        assert not running or running[0].poll() is None, "the stand-in for the running oy ended before the step did"
        assert new_bin.exists() == (ran.returncode == 0), ran.stderr
        assert ran.returncode == 0 or advice in ran.stderr
        return ran

    yield go
    for process in running:
        process.kill()
        process.communicate()


@pytest.mark.parametrize("runs, new, said, allowed", [
    ("0.9.2", "0.9.2", {}, True),
    ("0.9.2", "0.10.2", {}, True),
    ("0.10.0", "0.10.0", HOLDS, True),  # another build that reads the same file
    ("0.10.0", "0.10.1", HOLDS, True),
    ("0.10.1", "0.10.0", HOLDS, True),
    ("0.10.2", "0.10.2", HOLDS, True),
    *[(runs, new, said, said is OFF) for runs, new in OTHERS for said in (OFF, HOLDS, WILL, None)],  # None: no answer
])
def test_an_oy_that_does_not_read_the_file_waits_for_its_envelopes(hub, runs, new, said, allowed):
    """The hub would not start on that data dir: refused while the node keeps envelopes there, or will."""
    ran = hub(runs, runs, new, said)
    assert (ran.returncode == 0) == allowed, ran.stderr
    assert allowed or f"does not read {'yo.db' if runs in ('0.10.0', '0.10.1') else 'append.db'} " in ran.stderr


@pytest.mark.parametrize("runs, lies, new, said, allowed", [
    ("0.10.0", "0.10.2", "0.10.2", HOLDS, False),  # stopped before the restart, then `oy yo-store on`, and the update again
    ("0.10.0", "0.10.2", "0.10.2", OFF, True),
    ("0.10.0", "0.10.2", "0.10.0", HOLDS, True),  # put back before the restart
    ("0.10.2", "0.10.0", "0.10.0", HOLDS, False),
])
def test_the_oy_that_runs_counts_not_the_file_at_its_path(hub, runs, lies, new, said, allowed):
    ran = hub(runs, lies, new, said)
    assert (ran.returncode == 0) == allowed, ran.stderr


@pytest.mark.parametrize("lies, new, mark, allowed", [
    ("0.10.2", "0.10.2", "yo.db", False),  # 0.10.2 did not start on it, and is not put there again
    ("0.10.2", "0.10.0", "yo.db", True),  # what puts it right
    ("0.10.2", "0.10.2", "append.db", True),
    ("0.10.2", "0.10.0", "append.db", False),
    ("0.10.0", "0.9.2", "yo.db", False),
    ("0.10.0", "0.10.2", None, True),
    ("0.10.0", "0.10.2", "backup", True),  # the hub itself refuses that one
])
def test_where_no_hub_runs_the_mark_names_the_file(hub, lies, new, mark, allowed):
    ran = hub(None, lies, new, mark=mark)
    assert (ran.returncode == 0) == allowed, ran.stderr
    assert allowed or f"does not read {mark} (its hub does not run" in ran.stderr


GROUP = {"step": steps.group_back, "key": "group_send", "advice": "oy group-send-back"}
NONE = {"on": False, "rows": {"hub-1": 0, "hub-2": 0}}
SOME = {"on": False, "rows": {"hub-1": 0, "hub-2": 3}}


@pytest.mark.parametrize("runs, new, said, allowed", [
    ("0.10.2", "0.10.0", {"on": True, "rows": {"hub-1": 5}}, True),  # another release that has them
    ("0.9.2", "0.9.2", {}, True),
    ("0.10.0", "0.9.2", {"on": False, "rows": {"hub-1": 0, "hub-2": 0}}, True),
    ("0.10.0", "0.9.2", {"on": False, "rows": {"hub-1": 0, "hub-2": 0}, "kept": {"hub-2": 4}}, True),  # they stay for later
    ("0.10.0", "0.9.2", {"on": False, "rows": {"hub-1": 0, "hub-2": 3}}, False),
    ("0.10.0", "0.9.2", {"on": False, "rows": {"hub-1": 0, "hub-2": None}}, False),  # hub-2 does not say
    ("0.10.0", "0.9.2", {"on": True, "rows": {"hub-1": 0, "hub-2": 0}}, False),
    ("0.10.0", "0.9.2", {"on": False, "configured": True, "rows": {"hub-1": 0, "hub-2": 0}}, False),  # on any moment
    ("0.10.0", "0.9.2", None, False),  # the hub does not answer
])
def test_a_way_back_waits_for_the_group_messages(hub, runs, new, said, allowed):
    """A release that does not know `group_message` hands out none of its rows: refused while any node has some."""
    ran = hub(runs, runs, new, said, **GROUP)
    assert (ran.returncode == 0) == allowed, ran.stderr
    kept = allowed and new == "0.9.2" and (said or {}).get("kept")
    assert (steps.KEPT_STAYS in ran.stdout and "hub-2 4" in ran.stdout) == bool(kept), ran.stdout


@pytest.mark.parametrize("runs, lies, new, said, stray, allowed", [
    ("0.10.0", "0.9.2", "0.9.2", SOME, None, False),  # stopped before the restart, and the update again
    ("0.10.0", "0.9.2", "0.9.2", NONE, None, True),
    ("0.9.2", "0.10.0", "0.9.2", {}, "stray.db", True),  # an update that stopped there, taken back
    (None, "0.10.0", "0.9.2", None, "stray.db", False),  # nobody says what waits
    (None, "0.9.2", "0.9.2", None, "stray.db-wal", False),
    (None, "0.10.0", "0.10.2", None, "stray.db", True),
    (None, "0.9.2", "0.9.2", None, None, True),  # it never had any
])
def test_the_oy_that_runs_counts_for_group_messages_too(hub, runs, lies, new, said, stray, allowed):
    ran = hub(runs, lies, new, said, stray=stray, **GROUP)
    assert (ran.returncode == 0) == allowed, ran.stderr


def test_no_secret_on_any_command_line():
    s = config.parse({**TRUST, "node": [{"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"}]})
    n = cli.new_node(s, "root@192.0.2.30", "hub-3", "asia")
    plan = steps.add_plan(s, s.nodes[0], n, "oy")
    names = set()
    for st in plan:
        if st.stdin and st.stdin[0] in ("secret", "value", "lines"):
            names |= {name for _, name in (st.stdin[1] if st.stdin[0] == "lines" else [st.stdin])}
    assert names == {"tailscale-auth-key", "operator-key", "node-key", "contact", "authorization",
                     f"key:{config.ENV_FILE}"} | {f"key:{k}" for k in config.KEYS}
    lines = []
    runner = run.Runner({"tailscale-auth-key": SECRET, "operator-key": OPERATOR_KEY}, dry_run=True, out=lines.append)
    runner.run(plan)
    shown = "\n".join(lines)
    assert SECRET not in shown and OPERATOR_KEY not in shown and all("key:" not in st.script for st in plan)
    # The operator key goes to the operator's machine only: the one step that reads it runs locally.
    assert [st.node.ssh for st in plan if "operator-key" in str(st.stdin)] == ["local"]


def test_steps_run_locally_with_values_passed_through_stdin(tmp_path):
    n = config.Node("hub-1", "local", "local")
    out = tmp_path / "got"
    plan = [
        steps.Step("x", "produce", n, "echo token-123", capture="invite"),
        steps.Step("x", "consume", n, f"cat > {out}", stdin=("value", "invite")),
        steps.Step("x", "secret", n, f"cat >> {out}", stdin=("secret", "k")),
        steps.Step("x", "lines", n, f"cat >> {out}", stdin=("lines", [("secret", "k"), ("value", "invite")])),
    ]
    run.Runner({"k": "-s3cret"}).run(plan)
    assert out.read_text() == "token-123-s3cret-s3cret\ntoken-123\n"


def test_failed_step_stops_the_plan(tmp_path):
    n = config.Node("hub-1", "local", "local")
    marker = tmp_path / "after"
    plan = [steps.Step("x", "fails", n, "echo boom >&2; exit 3"), steps.Step("x", "never", n, f"touch {marker}")]
    try:
        run.Runner().run(plan)
        raise AssertionError("expected Failed")
    except run.Failed as e:
        assert "exit 3" in str(e) and "boom" in str(e)
    assert not marker.exists()


class Seen:
    def __init__(self):
        self.events = []

    def progress(self, *a):
        self.events.append(("progress", *a))

    def countdown(self, s):
        self.events.append(("countdown", s))


def test_waits_read_the_status_contract():
    obs = Seen()
    st = lambda hub, healthy=True: {"reachable": True, "healthy": healthy, "status": hub}  # noqa: E731
    assert not run.done("online", st({}, healthy=False), obs)
    assert not run.done("online", st({}), obs)  # its page answers, its status does not
    assert run.done("online", st({"role": "follower"}), obs)
    assert not run.done("online", st({"role": "learner"}), obs)
    assert not run.done("sync", st({"sync": {"done": 3, "total": 10}}), obs)
    assert run.done("sync", st({"sync": {"done": 10, "total": 10}}), obs)
    assert not run.done("sync", st({"lag": 4}), obs) and run.done("sync", st({"lag": 0}), obs)
    assert not run.done("media", st({"media": {"starts_in": 30, "done": 0, "total": 5}}), obs)
    assert run.done("media", st({"media": {"starts_in": 0, "done": 5, "total": 5}}), obs)
    assert ("countdown", 30) in obs.events and ("progress", "sync", 3, 10) in obs.events


def test_status_script_against_a_fake_hub(tmp_path):
    hub = tmp_path / "oy"
    hub.write_text('#!/bin/sh\n[ "$1 $2" = "status --json" ] && echo \'{"role":"leader","lag":0}\'\n')
    hub.chmod(0o755)
    n = config.Node("hub-1", "local", "local", bin=str(hub), run_as="", listen="127.0.0.1:1")
    got = run.probe(n)
    assert got == {"reachable": True, "healthy": False, "status": {"role": "leader", "lag": 0}, "version": ""}
    row = run.row(n)
    assert row["role"] == "leader" and row["reachable"] and not row["healthy"]
    assert "hub-1" in run.table([row])
    json.dumps(row)


@pytest.mark.parametrize("args", [["--all"], [], ["hub-1", "hub-6"], ["hub-6", "--skip-leave"]])
def test_update_takes_one_node_only(tmp_path, monkeypatch, args):
    cfg = tmp_path / "one.toml"
    cfg.write_text("")
    monkeypatch.setattr(cli.config, "load", lambda _: None)
    monkeypatch.setattr(cli.run, "Runner", lambda *a, **k: pytest.fail("ran a step"))
    with pytest.raises(SystemExit):
        cli.main(["--config", str(cfg), "update", *args])


def plans(tmp_path):
    s = config.parse({**TRUST, "tailscale_tags": "tag:oy-deploy", "node": [
        {"id": "hub-1", "zone": "eu", "ssh": "root@192.0.2.10"},
        {"id": "hub-6", "zone": "us", "ssh": "admin@192.0.2.20"}]})
    n = cli.new_node(s, "root@192.0.2.30", "hub-3", "asia")
    return s, n


def test_add_never_copies_a_data_dir_from_another_node(tmp_path):
    s, n = plans(tmp_path)
    src = s.node("hub-1")
    plan = steps.add_plan(s, src, n, "oy")
    assert not [st for st in plan if st.node.id != n.id and (src.data in st.script or "node.key" in st.script)]
    assert not [st for st in plan if st.node.id != n.id and "node-key" in st.script]  # only the new node's own
    copied = plan + [steps.Step("node", "copy the data dir", src, f"tar -C {src.data}/murmur -c .", capture="state")]
    with pytest.raises(ValueError, match="Murmur state"):
        steps.copies_no_data_dir(copied, n)
    with pytest.raises(ValueError, match="Murmur state"):
        steps.copies_no_data_dir(plan + [steps.Step("node", "key", src, f"cat {src.data}/murmur/node.key")], n)


def run_join(tmp_path, state_files, step=0, stdin=""):
    """A join step's script on a fake node (step 0: its node key, 3: the join itself): its data dir holds
    `state_files`; systemctl and oy are stubs (oy prints what it was asked)."""
    s, n = plans(tmp_path)
    n.data = str(tmp_path / "data")
    n.run_as = ""
    state = tmp_path / "data" / "murmur"
    state.mkdir(parents=True)
    for name in state_files:
        (tmp_path / "data" / name).write_text("x")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "systemctl").write_text("#!/bin/sh\necho systemctl \"$@\"\n")
    (bin_dir / "systemctl").chmod(0o755)
    (bin_dir / "oy").write_text("#!/bin/sh\necho oy \"$@\"\n")
    (bin_dir / "oy").chmod(0o755)
    n.bin = str(bin_dir / "oy")
    script = steps.join(s, s.node("hub-1"), n)[step].script.replace("/run/oy-deploy", str(tmp_path / "run"))
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
    return subprocess.run(["sh", "-c", script], input=stdin, capture_output=True, text=True, env=env)


@pytest.mark.parametrize("files", [
    ["murmur/node.key", "murmur/synchronized.db", "murmur/restored-from-backup"],
    ["restored-from-backup", "murmur/node.key", "murmur/synchronized.db"],
])
def test_join_refuses_a_restored_data_dir(tmp_path, files):
    done = run_join(tmp_path, files)
    assert done.returncode == 78 and "restored from a backup" in done.stderr and "oy remove hub-3" in done.stderr, done
    assert "oy node-key" not in done.stdout, "no key made"


def test_the_new_node_makes_its_own_key_once(tmp_path):
    fresh = run_join(tmp_path / "a", [])
    assert fresh.returncode == 0 and "oy node-key new" in fresh.stdout, fresh
    # A key there (a join tried before; or a lost disk with the key kept, which the mesh's leader refuses: "was a
    # member"): kept, its key id printed again.
    kept = run_join(tmp_path / "b", ["murmur/node.key"])
    assert kept.returncode == 0 and "oy node-key public" in kept.stdout, kept


def test_join_starts_a_member_and_joins_with_the_authorization(tmp_path):
    member = run_join(tmp_path / "a", ["murmur/node.key", "murmur/synchronized.db", "murmur.last-run"], 3, "AUTH")
    assert member.returncode == 0 and "already a member" in member.stdout, member
    for name, files in (("b", []), ("c", ["murmur/node.key", "murmur/synchronized.db"])):  # c: a join tried before
        fresh = run_join(tmp_path / name, files, 3, "AUTH")
        assert fresh.returncode == 0 and "systemctl restart" in fresh.stdout, fresh
        assert (tmp_path / name / "run" / "join.env").read_text() == "YO_MURMUR_JOIN=AUTH\n"


def test_the_authorization_is_signed_locally_with_the_key_on_stdin(tmp_path):
    s, n = plans(tmp_path)
    fake = tmp_path / "oy"
    fake.write_text('#!/bin/sh\necho "args: $*"; echo "stdin: $(cat)"\n')
    fake.chmod(0o755)
    s.local_binary = str(fake)
    sign = steps.join(s, s.node("hub-1"), n)[2]
    assert sign.node is steps.OPERATOR and sign.capture == "authorization"
    node, via = "cd" * 32, "hub-1:7400=" + "ef" * 32
    done = subprocess.run(["bash", "-c", sign.script], input=f"{OPERATOR_KEY}\n{node}\n{via}\n", capture_output=True,
                          text=True)
    assert done.returncode == 0, done
    args, stdin = done.stdout.splitlines()
    assert stdin == f"stdin: {OPERATOR_KEY}" and OPERATOR_KEY not in args
    assert args == (f"args: authorize --operator-key - --node-pub {node} --name hub-3 --mesh test --via {via} "
                    f"--role voter --valid 1h --pin {PIN}")


@pytest.mark.skipif(not os.environ.get("OY_DEPLOY_TEST_OY"), reason="OY_DEPLOY_TEST_OY: an oy binary to sign with")
def test_the_sign_step_with_the_real_oy(tmp_path):
    oy = os.environ["OY_DEPLOY_TEST_OY"]
    made = subprocess.run([oy, "operator-key", "new", str(tmp_path / "op.key")], capture_output=True, text=True)
    pin, seed = made.stdout.strip(), (tmp_path / "op.key").read_text().strip()
    s, n = plans(tmp_path)
    s.local_binary, s.operator_keys = oy, [pin]
    script = steps.join(s, s.node("hub-1"), n)[2].script
    lines = f"{seed}\n{'cd' * 32}\nhub-1:7400={'ef' * 32}\n"
    done = subprocess.run(["bash", "-c", script], input=lines, capture_output=True, text=True)
    assert done.returncode == 0 and len(done.stdout.strip()) > 9000, done  # an ML-DSA-87 authorization, base64url
    s.operator_keys = [PIN]  # a key the mesh does not pin signs nothing
    refused = subprocess.run(["bash", "-c", steps.join(s, s.node("hub-1"), n)[2].script], input=lines,
                             capture_output=True, text=True)
    assert refused.returncode != 0 and "none the mesh trusts" in refused.stderr and not refused.stdout, refused


@pytest.mark.parametrize("status,ok", [
    ('{"upgrade":{"safe":true,"blockers":[]}}', True),
    ('{"upgrade":{"safe":false,"blockers":["hub-3 (id 7, generation 1) is retired but still a member"]}}', False),
    ('{"role":"leader"}', False),
])
def test_update_refuses_unless_the_hub_says_it_is_safe(tmp_path, status, ok):
    import subprocess
    hub = tmp_path / "oy"
    hub.write_text(f"#!/bin/sh\n[ \"$1 $2\" = \"status --json\" ] && echo '{status}'\n")
    hub.chmod(0o755)
    n = config.Node("hub-1", "local", "local", bin=str(hub), run_as="", listen="127.0.0.1:1")
    done = subprocess.run(["sh", "-c", steps.upgrade_check(n).script], capture_output=True, text=True)
    assert (done.returncode == 0) == ok, done
    if not ok:
        assert "refused: not safe to update now" in done.stderr, done
    if "retired" in status:
        assert "is retired but still a member" in done.stderr


REMOVED = "node 7 was removed 14 h ago and may still hand over its rows for up to 23 h: wait until its handover_pending is None, or make sure it is dead or stopped"
RETIRED = "hub-3 (id 9, generation 1) is retired but still a member: finish its leave, or remove it, first"


@pytest.mark.parametrize("blockers,flag,ok", [
    ([REMOVED], False, False),            # Murmur's block holds without the operator's word
    ([REMOVED], True, True),              # the operator knows the removed node is stopped after its handover
    ([REMOVED, REMOVED.replace("7", "8", 1)], True, True),
    ([REMOVED, RETIRED], True, False),    # any other reason still refuses
    ([RETIRED], True, False),
    ([], True, False),                    # "not safe" without reasons: cannot tell, refused
])
def test_removed_stopped_lets_only_removals_pass(tmp_path, blockers, flag, ok):
    import json
    import subprocess
    status = json.dumps({"upgrade": {"safe": False, "blockers": blockers}})
    hub = tmp_path / "oy"
    hub.write_text(f"#!/bin/sh\n[ \"$1 $2\" = \"status --json\" ] && echo '{status}'\n")
    hub.chmod(0o755)
    n = config.Node("hub-1", "local", "local", bin=str(hub), run_as="", listen="127.0.0.1:1")
    done = subprocess.run(["sh", "-c", steps.upgrade_check(n, removed_stopped=flag).script], capture_output=True,
                          text=True)
    assert (done.returncode == 0) == ok, done
    if ok:
        assert "removed members, stopped after their handover" in done.stdout and "node 7 was removed" in done.stdout
    else:
        assert "refused: not safe to update now" in done.stderr, done


def test_removed_stopped_reaches_update_and_murmur(tmp_path, capsys):
    for cmd in (["update", "hub-6", "--binary", "/bin/true"], ["murmur", "hub-6"]):
        out = dry(tmp_path, capsys, *cmd, "--removed-stopped", "--dry-run")
        assert "--removed-stopped" in out and "removed members, stopped after their handover" in out, out[:400]


def test_murmur_writes_one_node_s_murmur_toml_and_restarts_it(tmp_path, capsys):
    out = dry(tmp_path, capsys, "murmur", "hub-6", "--dry-run")
    titles = [line.split("] ", 1)[1].split(" -- ")[0] for line in out.splitlines() if line.startswith("# [")]
    assert titles == ["safe to update (upgrade blockers)", "an oy that reads this murmur.toml",
                      "murmur.toml (the one before kept as .prev)", "hand leadership over (if it leads)", "restart",
                      "wait healthy", "catch up"]
    assert "-- hub-1" not in out, "only the node named"
    with pytest.raises(SystemExit, match="one node at a time"):
        dry(tmp_path, capsys, "murmur", "hub-1", "hub-6", "--dry-run")


def test_murmur_toml_is_readable_by_the_user_the_node_runs_as(tmp_path):
    """A second instance beside the first (its own user): the file belongs to its group, not to `yo` (a hub that
    cannot read its murmur.toml does not start)."""
    s = config.parse({"mesh_name": "test", "operator_keys": ["ab" * 32],
                      "node": [{"id": "hub-1", "zone": "eu", "ssh": "x", "etc": "/etc/oy-dev", "run_as": "yo-dev"},
                               {"id": "hub-6", "zone": "us", "ssh": "y"}]})
    write = lambda n: next(st for st in steps.murmur_plan(s, n) if st.title.startswith("murmur.toml")).script
    assert "-o root -g yo-dev /dev/stdin /etc/oy-dev/murmur.toml" in write(s.node("hub-1"))
    assert "-o root -g yo /dev/stdin" in write(s.node("hub-6"))


def test_murmur_writes_what_the_config_renders_and_keeps_the_one_before(tmp_path):
    """The write step on a node (here a directory): unchanged writes nothing; a change is shown, the one before kept
    as murmur.toml.prev; an oy without a Murmur wire version in its --version is refused (it cannot read it)."""
    s = config.parse({"mesh_name": "test", "operator_keys": ["ab" * 32],
                      "murmur": {"parity": {"message_blob": {"nodes": 3, "zones": 3}}},
                      "node": [{"id": "hub-1", "zone": "eu", "ssh": "x", "etc": str(tmp_path), "bin": str(tmp_path / "oy")}]})
    n = s.nodes[0]
    check, reads, write = steps.murmur_plan(s, n)[:3]
    sh = lambda step: subprocess.run(["bash", "-c", "set -eu\n" + step.script.replace(
        "install -D -m 0640 -o root -g yo /dev/stdin", "cat >"), "-"], input=step.stdin[1] if step.stdin else "",
        capture_output=True, text=True)
    (tmp_path / "oy").write_text("#!/bin/sh\necho 'oy 0.2.2 (oy aa) murmur de294fec626c1ac8cad29e7ac1212a48afe4f1d0'\n")
    (tmp_path / "oy").chmod(0o755)
    assert sh(reads).returncode == 1 and "oy-deploy update hub-1 first" in sh(reads).stderr
    (tmp_path / "oy").write_text("#!/bin/sh\necho 'oy 0.2.3 (oy bb) murmur 1111111111111111111111111111111111111111 wire 2'\n")
    assert sh(reads).returncode == 0
    before = "[tables.message]\ntype = \"stray\"\n"
    (tmp_path / "murmur.toml").write_text(before)
    done = sh(write)
    assert done.returncode == 0, done.stderr
    assert "+message_blob = { parity = { nodes = 3, zones = 3 } }" in done.stdout
    assert (tmp_path / "murmur.toml.prev").read_text() == before
    assert (tmp_path / "murmur.toml").read_text() == config.murmur_toml(s, n, s.nodes)
    again = sh(write)
    assert again.returncode == 0 and "unchanged" in again.stdout
    assert (tmp_path / "murmur.toml.prev").read_text() == before


def test_a_new_node_s_oy_must_read_the_murmur_toml_written_for_it(tmp_path):
    """found, restore and a bare add write murmur.toml in today's form: an oy that names no Murmur wire version
    (release-8's and before) cannot read it and is refused before it replaces anything."""
    s = config.parse({"mesh_name": "test", "operator_keys": ["ab" * 32],
                      "node": [{"id": "hub-1", "zone": "eu", "ssh": "x", "bin": str(tmp_path / "oy")}]})
    step = steps.node_files(s, s.nodes[0], s.nodes, "oy")[0]
    for version, ok in (("oy 0.2.2 (oy aa) murmur de294fec626c1ac8cad29e7ac1212a48afe4f1d0", False),
                        ("oy 0.2.4 (oy bb) murmur 1111111111111111111111111111111111111111 wire 2", True)):
        binary = f"#!/bin/sh\necho '{version}'\n"
        run = subprocess.run(["bash", "-c", "set -eu\n" + step.script], input=binary, capture_output=True, text=True)
        assert (run.returncode == 0) == ok, run.stderr
        assert (tmp_path / "oy").exists() == ok
        assert not (tmp_path / "oy.new").exists()


def test_grant_apply_applies_a_node_s_own_authorization_there_and_restarts_it(tmp_path, capsys):
    grant = tmp_path / "hub-6.grant"
    grant.write_text("AUTHORIZATION-TEXT\n")
    out = dry(tmp_path, capsys, "grant-apply", "hub-6", str(grant), "--dry-run")
    titles = [line.split("] ", 1)[1].split(" -- ")[0] for line in out.splitlines() if line.startswith("# [")]
    assert titles == ["safe to update (upgrade blockers)", "hub-6's own authorization, applied on hub-6",
                      "hand leadership over (if it leads)", "restart", "wait healthy", "catch up"]
    assert "grant --apply -" in out and "#   AUTHORIZATION-TEXT" in out
    assert "-- hub-1" not in out, "only the node named"


def test_an_update_ends_with_every_node_asking_the_leader(tmp_path):
    n = config.Node("fra", "eu", "root@192.0.2.10")
    far = config.Node("nrt", "as", "root@192.0.2.11")
    plan = steps.update_plan(n, "oy", "0" * 64, alone=False, mesh=[n, far])
    assert [(st.title, st.node.id) for st in plan[-2:]] == [("the leader answers this node", i) for i in ("fra", "nrt")]
    for status, code, said in (('{"leader_answers_ms": 141}', 0, "141 ms"), ('{"lag": 0}', 0, "an oy of before"),
                               ('{"lag": 0, "serving": true, "leader_answers_ms": null}', 1, "nrt: no answer"),
                               ('{"upgrade": {"safe": false, "blockers": ["a recent join"]}}', 0, "an oy of before"),
                               ('{"upgrade": {"safe": false, "blockers": ["cannot tell: no answer within 8 s"]}}', 1,
                                "nrt: no answer")):
        oy = tmp_path / "oy"
        oy.write_text(f"#!/bin/sh\necho '{status}'\n")
        oy.chmod(0o755)
        here = dataclasses.replace(far, bin=str(oy), run_as="")
        script = steps.leader_way(here).script.replace("sleep 3", "sleep 0")
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        assert (done.returncode, said in done.stdout + done.stderr) == (code, True), (status, done)
