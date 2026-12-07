"""oy-deploy and services (protocol/SPEC.md §4.5): [services] validation, checkout copy, COMMIT, pins and hub.toml."""

import io
import subprocess
import tarfile
import tomllib
from pathlib import Path

import pytest

from oy_deploy import addnode, cli, config, run, steps

HEAD = "abcdef1234567890abcdef1234567890abcdef12"

PIN = f"""[services.ping]
app = "yo"
program = "ping/run"
args = [[], ["--fast"]]
commit = "{HEAD[:7]}"
"""

BASE_CFG = """
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "root@192.0.2.10"
[[node]]
id = "hub-2"
zone = "us"
ssh = "admin@192.0.2.20"
"""


def setup_services(tmp_path: Path, monkeypatch, pin_text: str = PIN, pin_name: str = "ping.oy-service.toml",
                   head: str = HEAD) -> tuple[str, Path, Path]:
    """Creates a services checkout, one pin file and an oy-deploy config with relative paths; stubs git_head."""
    monkeypatch.setattr(config, "git_head", lambda checkout: head)
    checkout = tmp_path / "yo-services"
    (checkout / "ping").mkdir(parents=True)
    pin = checkout / "ping" / pin_name
    pin.write_text(pin_text)
    cfg_dir = tmp_path / "net"
    cfg_dir.mkdir(exist_ok=True)
    cfg = cfg_dir / "oy-deploy.toml"
    cfg.write_text(BASE_CFG + f'\n[services]\ncheckout = "../yo-services"\npins = ["../yo-services/ping/{pin_name}"]\n')
    return str(cfg), checkout, pin


def test_valid_pin_and_relative_paths(tmp_path, monkeypatch):
    pin_text = PIN + 'env_file = "/etc/yo/ping.env"\n'
    cfg, checkout, pin = setup_services(tmp_path, monkeypatch, pin_text=pin_text)
    monkeypatch.chdir(tmp_path)  # not the config's directory
    s = config.load(cfg)
    assert s.services is not None
    assert s.services.head == HEAD
    assert Path(s.services.checkout).resolve() == checkout.resolve()
    assert len(s.services.loaded) == 1
    loaded = s.services.loaded[0]
    assert loaded.name == "ping"
    assert loaded.app == "yo"
    assert loaded.program == "ping/run"
    assert loaded.args == [[], ["--fast"]]
    assert loaded.commit == HEAD[:7]
    assert loaded.env_file == "/etc/yo/ping.env"
    assert loaded.text == pin_text


@pytest.mark.parametrize("name", ["Ping", "a", "1abc", "a" * 17, "bad_name", "-abc"])
def test_rejects_bad_service_name(tmp_path, monkeypatch, name):
    bad = PIN.replace("[services.ping]", f"[services.{name}]")
    cfg, _, _ = setup_services(tmp_path, monkeypatch, pin_text=bad)
    with pytest.raises(SystemExit, match="2 to 16"):
        config.load(cfg)


@pytest.mark.parametrize("program", ["../escape", "ping/../run", "a/..", "/usr/bin/ping", "./ping/run", ""])
def test_rejects_bad_program_path(tmp_path, monkeypatch, program):
    bad = PIN.replace('program = "ping/run"', f'program = "{program}"')
    cfg, _, _ = setup_services(tmp_path, monkeypatch, pin_text=bad)
    with pytest.raises(SystemExit, match="relative path"):
        config.load(cfg)


@pytest.mark.parametrize("commit,match", [
    ("abcdef", "at least 7 hex"),
    ("zzzzzzz", "at least 7 hex"),
    ("1234567", "does not match checkout HEAD"),
    ("abcdef1999", "does not match checkout HEAD"),
])
def test_rejects_bad_or_mismatched_commit(tmp_path, monkeypatch, commit, match):
    bad = PIN.replace(f'commit = "{HEAD[:7]}"', f'commit = "{commit}"')
    cfg, _, _ = setup_services(tmp_path, monkeypatch, pin_text=bad)
    with pytest.raises(SystemExit, match=match):
        config.load(cfg)


def test_rejects_bad_pin_files_and_missing_checkout(tmp_path, monkeypatch):
    # Two [services.*] tables in one pin file
    two = PIN + f'\n[services.pong]\napp = "yo"\nprogram = "pong/run"\nargs = [[]]\ncommit = "{HEAD[:7]}"\n'
    cfg, checkout, _ = setup_services(tmp_path / "two", monkeypatch, pin_text=two)
    with pytest.raises(SystemExit, match="exactly one"):
        config.load(cfg)

    # args must be a list of lists of strings
    bad_args = PIN.replace('args = [[], ["--fast"]]', 'args = ["--fast"]')
    cfg, _, _ = setup_services(tmp_path / "args", monkeypatch, pin_text=bad_args)
    with pytest.raises(SystemExit, match="list of lists"):
        config.load(cfg)

    # Unknown key in pin
    extra = PIN + 'extra = 1\n'
    cfg, _, _ = setup_services(tmp_path / "extra", monkeypatch, pin_text=extra)
    with pytest.raises(SystemExit, match="unknown keys"):
        config.load(cfg)

    # Missing checkout directory
    with pytest.raises(SystemExit, match="not a directory"):
        config.parse({"services": {"checkout": str(tmp_path / "missing"), "pins": []}})

    # Duplicate service name across two pin files
    dup_dir = tmp_path / "dup"
    cfg, dup_checkout, _ = setup_services(dup_dir, monkeypatch)
    second = dup_checkout / "ping" / "other.oy-service.toml"
    second.write_text(PIN)
    with pytest.raises(SystemExit, match="pinned twice"):
        config.parse({"services": {"checkout": str(dup_checkout),
                                   "pins": [str(dup_checkout / "ping" / "ping.oy-service.toml"), str(second)]}})


def test_hub_toml_keys_only_with_services_and_before_tables(tmp_path, monkeypatch):
    cfg, _, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    text = config.hub_toml(s, s.nodes[0])
    assert text.index('service_checkout = "/opt/oy-services"') < text.index("[limits]")
    assert text.index('service_state = "/var/lib/yo/services"') < text.index("[limits]")
    parsed = tomllib.loads(text)
    assert parsed["service_checkout"] == "/opt/oy-services"
    assert parsed["service_state"] == "/var/lib/yo/services"

    # Without [services]: neither key appears.
    plain = config.parse(tomllib.loads(BASE_CFG))
    plain_text = config.hub_toml(plain, plain.nodes[0])
    assert "service_checkout" not in plain_text and "service_state" not in plain_text


def test_planned_node_steps_include_services_only_when_configured(tmp_path, monkeypatch, capsys):
    cfg, checkout, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    new = cli.new_node(s, "root@192.0.2.30", "hub-3", "asia")
    plan = steps.add_plan(s, s.node("hub-1"), new, "oy")
    node_steps = [st for st in plan if st.phase == "node"]
    by_title = {st.title: st for st in node_steps}

    # The pinned commit (git archive) as a release of its own, COMMIT in it, then one rename switches to it
    release_step = by_title["services release"]
    assert release_step.node.id == "hub-3"
    script = release_step.script
    assert f"/opt/oy-services.d/{HEAD}.new" in script and "tar --no-same-owner -x -C" in script
    assert f"/opt/oy-services.d/{HEAD}.new/COMMIT" in script and HEAD in script
    assert "mv -Tf /opt/oy-services.next /opt/oy-services" in script
    assert script.index("COMMIT") < script.index("mv -Tf"), "COMMIT is there before the switch"
    assert 'prev=$(readlink /opt/oy-services || true)' in script and "ls -1dt" not in script
    users = by_title["service users"].script
    assert "for u in oy-svc; do" in users and "useradd --system --user-group" in users, "one runner user, no per-pin one"
    units = by_title["service units"].script
    assert "service-units --mode system --node hub-3" in units and "--out /etc/systemd/system" in units
    assert "--pins /etc/oy-services" in units and '--oy "$(readlink -f /opt/yo/oy)"' in units
    assert "systemctl daemon-reload" in units and "/etc/polkit-1/rules.d/50-oy-services.rules" in units
    assert 'units.indexOf(action.lookup("unit")) >= 0' in units and '["start", "stop", "restart"]' in units
    assert 'indexOf("oy-svc-")' not in units, "no rule by a name's prefix"
    assert subprocess.run(["bash", "-n", "-c", units]).returncode == 0, "the script parses"
    assert units.index("50-oy-services.rules\n") < units.index("ln -sfn /dev/null"), "the rule first, then the masks"
    assert "rm -f" not in units, "a unit of a pin that went is masked, never removed"
    assert 'service_sandbox = "system"' in by_title["hub.toml"].stdin[1]
    assert 'service_pins = "/etc/oy-services"' in by_title["hub.toml"].stdin[1]
    assert "SupplementaryGroups=oy-svc" in by_title["systemd unit"].stdin[1], "Oy shares the runtime with the runner"
    dropped = by_title["service pins dropped"].script
    assert "/etc/oy-services/ping.oy-service.toml" in dropped and 'rm -f "$f"' in dropped
    assert release_step.stdin == ("tar", f"{Path(s.services.checkout).expanduser()}@{HEAD}")

    # Pin file in the pins directory as NAME.oy-service.toml, mode 0644, root's
    pin_step = by_title["service pin ping"]
    assert "install -D -m 0644 -o root -g root /dev/stdin /etc/oy-services/ping.oy-service.toml" in pin_step.script
    assert pin_step.stdin == ("text", PIN)

    # hub.toml carries the two top-level keys
    hub_text = by_title["hub.toml"].stdin[1]
    assert 'service_checkout = "/opt/oy-services"' in hub_text
    assert 'service_state = "/var/lib/yo/services"' in hub_text
    assert hub_text.index("service_checkout") < hub_text.index("[limits]")

    # addnode stage2 (node_files_from) also gets checkout, COMMIT and pins
    a = addnode.Add(s, "hub-2", dry_run=True)
    a.n.mesh = a.n.mesh_listen = "100.64.0.2:7400"
    stage2_titles = [st.title for st in a.stage2() if st.phase == "node"]
    assert {"services release", "service pin ping"} <= set(stage2_titles)

    # Dry-run shows all of them cleanly
    assert cli.main(["--config", cfg, "add", "--from", "hub-1", "--ssh", "root@192.0.2.30",
                     "--id", "hub-3", "--zone", "asia", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "# [node] services release -- hub-3" in out
    assert "(git archive)" in out
    assert "# [node] service pin ping -- hub-3" in out
    assert '/etc/oy-services/ping.oy-service.toml' in out
    assert '#   service_checkout = "/opt/oy-services"' in out
    assert '#   service_state = "/var/lib/yo/services"' in out

    # Without [services]: none of these steps or keys appear
    plain = config.parse(tomllib.loads(BASE_CFG))
    plain_new = cli.new_node(plain, "root@192.0.2.30", "hub-3", "asia")
    plain_plan = steps.add_plan(plain, plain.node("hub-1"), plain_new, "oy")
    plain_text = "\n".join(st.script + (st.stdin[1] if st.stdin and st.stdin[0] == "text" else "") for st in plain_plan)
    assert "/opt/oy-services" not in plain_text
    assert "oy-service.toml" not in plain_text
    assert "service_checkout" not in plain_text and "service_state" not in plain_text


def test_pins_are_root_s_and_the_rule_names_the_node_s_user(tmp_path, monkeypatch):
    cfg, _, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    dev = config.Node(id="hub-1", zone="eu", ssh="root@192.0.2.10", etc="/etc/oy-dev", data="/var/lib/oy-dev",
                      run_as="yo-dev")
    plan = steps.service_files(s, dev)
    pin_step = next(st for st in plan if st.title == "service pin ping")
    assert "install -D -m 0644 -o root -g root /dev/stdin /etc/oy-services/ping.oy-service.toml" in pin_step.script
    assert 'subject.user == "yo-dev"' in next(st for st in plan if st.title == "service units").script
    hub = tomllib.loads(config.hub_toml(s, dev))
    assert hub["service_checkout"] == "/opt/oy-services" and hub["service_state"] == "/var/lib/oy-dev/services"


def test_the_checkout_goes_as_its_commit_and_nothing_of_the_working_tree(tmp_path):
    git = ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
           "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], check=True)
    (tmp_path / "ping").mkdir()
    (tmp_path / "ping" / "run").write_text("#!/bin/sh\necho hi\n")
    (tmp_path / "ping" / "run").chmod(0o755)
    (tmp_path / ".gitignore").write_text(".env\n")
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "one"], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    # After the commit: a change, an untracked file and an ignored one. None of them goes.
    (tmp_path / "ping" / "run").write_text("#!/bin/sh\necho changed\n")
    (tmp_path / "new.py").write_text("x = 1\n")
    (tmp_path / ".env").write_text("SECRET=1\n")
    data = run.git_archive(f"{tmp_path}@{head}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tf:
        names = set(tf.getnames())
        assert {".gitignore", "ping/run"} <= names and not {"new.py", ".env"} & names, names
        assert tf.extractfile("ping/run").read() == b"#!/bin/sh\necho hi\n"
        assert tf.getmember("ping/run").mode & 0o111
    with pytest.raises(run.Failed):
        run.git_archive(f"{tmp_path}@{'0' * 40}")



def test_a_release_switches_in_one_rename_keeps_the_one_before_and_drops_old_pins(tmp_path, monkeypatch):
    """The node's scripts run for real, under a temporary root: three deploys, the first over a plain directory."""
    cfg, _, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    root = tmp_path / "root"
    etc = root / "etc" / "oy-services"
    etc.mkdir(parents=True)
    n = config.Node(id="hub-1", zone="eu", ssh="local", etc=str(etc), data=str(root / "data"))
    (root / "opt").mkdir()
    (root / "opt" / "oy-services").mkdir()  # from before releases
    (root / "opt" / "oy-services" / "old.txt").write_text("old\n")
    (etc / "gone.oy-service.toml").write_text("[services.gone]\n")

    def deploy(head: str) -> None:
        s.services.head = head
        for step in steps.service_files(s, n):
            if step.title in ("service users", "service units"):
                continue
            script = step.script.replace("/opt/", f"{root}/opt/").replace("/etc/oy-services", str(etc))
            script = script.replace("-o root -g root ", "")
            script = script.replace("install -D -m 0644 -o root -g yo ", "install -D -m 0644 ")
            data = b"" if step.stdin is None else (step.stdin[1].encode() if step.stdin[0] == "text" else tar_of("ping/run"))
            subprocess.run(["bash", "-c", "set -eu\n" + script], input=data, check=True, capture_output=True)

    for head in ("a" * 40, "b" * 40, "c" * 40):
        deploy(head)
    current = root / "opt" / "oy-services"
    assert current.is_symlink() and (current / "COMMIT").read_text() == "c" * 40 + "\n"
    releases = sorted(p.name for p in (root / "opt" / "oy-services.d").iterdir())
    assert releases == ["b" * 40, "c" * 40], "the one before stays, older ones go"
    assert not (etc / "gone.oy-service.toml").exists() and (etc / "ping.oy-service.toml").exists()


def tar_of(name: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name)
        body = b"#!/bin/sh\n"
        info.size, info.mode = len(body), 0o755
        tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def test_a_pin_of_several_processes_is_taken(tmp_path, monkeypatch):
    setup_services(tmp_path, monkeypatch)
    pin = tmp_path / "multi.oy-service.toml"
    pin.write_text(f'[services.multi]\napp = "yo"\ncommit = "{HEAD[:7]}"\nargs = [["yo/ping", "ping"]]\n'
                   '[services.multi.process.script]\nprogram = "/usr/bin/python3"\nlisten = true\n'
                   '[services.multi.process.main]\nprogram = "/opt/yo/yo-services"\n')
    assert config.parse_pin(str(pin), HEAD).name == "multi"
    pin.write_text(f'[services.multi]\napp = "yo"\ncommit = "{HEAD[:7]}"\n[services.multi.process.helper]\nprogram = "x"\n')
    with pytest.raises(SystemExit, match="one of them main"):
        config.parse_pin(str(pin), HEAD)


def test_the_units_rule_names_units_and_verbs_and_nothing_else():
    rule = steps.units_rule("yo")
    assert 'subject.user == "yo"' in rule and "var units = [$list];" in rule
    assert '["start", "stop", "restart"]' in rule and 'indexOf("oy-svc-")' not in rule


def test_an_isolated_pin_gets_a_user_of_its_own(tmp_path, monkeypatch):
    cfg, _, pin = setup_services(tmp_path, monkeypatch)
    pin.write_text(PIN + "isolate = true\n")
    s = config.load(cfg)
    assert s.services.loaded[0].isolate
    users = next(st for st in steps.service_files(s, s.nodes[0]) if st.title == "service users").script
    assert "for u in oy-svc oy-svc-ping; do" in users
    pin.write_text(PIN.replace("services.ping", "services.runner"))
    with pytest.raises(SystemExit, match="runner"):
        config.load(cfg)
