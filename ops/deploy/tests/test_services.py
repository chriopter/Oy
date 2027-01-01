"""oy-deploy and services (protocol/SPEC.md §4.5): [services] validation, checkout copy, COMMIT, pins and hub.toml."""

import hashlib
import io
import subprocess
import tarfile
import tomllib

import nounit
from pathlib import Path

import pytest

from oy_deploy import addnode, cli, config, run, steps

HEAD = "abcdef1234567890abcdef1234567890abcdef12"

SERVICES = """
[services]
checkout = "../yo-services"
app = "yo"
services = { ping = "yo/ping", ifttt = "partner/ifttt" }
[services.process.script]
program = "/usr/bin/python3"
argv = ["-I", "-B", "{checkout}/runner.py", "{checkout}/{dir}/{name}.py"]
listen = true
[services.process.main]
program = "/opt/yo/yo-services"
argv = ["{checkout}/{dir}"]
env = { YO_STATE = "{state}/account" }
"""

BASE_CFG = """
mesh_name = "test"
operator_keys = ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
[[node]]
id = "hub-1"
zone = "eu"
ssh = "root@192.0.2.10"
[[node]]
id = "hub-6"
zone = "us"
ssh = "admin@192.0.2.20"
"""


def setup_services(tmp_path: Path, monkeypatch, section: str = SERVICES, head: str = HEAD) -> tuple[str, Path]:
    """Creates a services checkout with the services' folders and an oy-deploy config with relative paths; stubs
    git_head."""
    monkeypatch.setattr(config, "git_head", lambda checkout: head)
    checkout = tmp_path / "yo-services"
    for folder in ("yo/ping", "partner/ifttt"):
        (checkout / folder).mkdir(parents=True)
    cfg_dir = tmp_path / "net"
    cfg_dir.mkdir(exist_ok=True)
    cfg = cfg_dir / "oy-deploy.toml"
    cfg.write_text(BASE_CFG + section)
    return str(cfg), checkout


SHARED = SERVICES.split("[services.process.script]")[0] + 'runtime = "yo-shared"\n'
PINS = f'YO_TRUST_ROOTS = "{"A" * 43}"\nYO_ZK_PARAMS = "YWJj"\nYO_OHTTP_KEYS = "ZA,ZWY"\n'
PIN_HASH = hashlib.sha256(PINS.encode()).hexdigest()


def pin_source(contents=PINS):
    return f'pins_from = "pins.toml"\npins_sha256 = "{hashlib.sha256(contents.encode()).hexdigest()}"\n'


def test_shared_runtime_renders_like_explicit_services(tmp_path, monkeypatch):
    cfg, _ = setup_services(tmp_path, monkeypatch, SHARED)
    monkeypatch.chdir(tmp_path)
    explicit = BASE_CFG + SHARED.split("runtime =")[0] + """
[services.process.script]
program = "{oy}"
argv = ["service-script", "{checkout}/{dir}/{name}.py"]
listen = true
[services.shared.yo]
program = "/opt/yo/yo-svc"
argv = ["serve", "{state}/yo.sock", "--root", "{state}/.."]
[services.process.main]
program = "{oy}"
argv = ["service-host", "{checkout}/{dir}"]
[services.process.main.env]
YO_BIN = "/opt/yo/yo-svc"
YO_SERVE = "{state}/../_shared/yo.sock"
SCRIPT_SOCKET = "{runtime}/script.sock"
YO_STATE = "{state}/account"
SERVICES_DB = "{state}/book.sqlite"
"""
    simple = config.load(cfg).services.text()
    Path(cfg).write_text(explicit)
    assert config.load(cfg).services.text() == simple
    Path(cfg).write_text(explicit + PINS)
    expected = config.load(cfg).services.text()
    contents = "\n".join(reversed(PINS.splitlines()))
    Path(cfg).with_name("pins.toml").write_text(contents)
    Path(cfg).write_text(BASE_CFG + SHARED + pin_source(contents))
    assert config.load(cfg).services.text() == expected


@pytest.mark.parametrize("section", [
    SHARED.replace("yo-shared", "unknown"), SHARED + "[services.process.main]", SHARED + "[services.shared]",
    SHARED + f'pins_from = false\npins_sha256 = "{PIN_HASH}"', SHARED + f'pins_sha256 = "{PIN_HASH}"',
])
def test_bad_service_defaults(tmp_path, monkeypatch, section):
    cfg, _ = setup_services(tmp_path, monkeypatch, section)
    with pytest.raises(SystemExit, match="runtime|pins_from"):
        config.load(cfg)


@pytest.mark.parametrize("contents", [
    None, "", "invalid", PINS + "extra = 1", "[pins]\n" + PINS, PINS + PINS,
    PINS.replace('"YWJj"', "1"), PINS.replace("YWJj", ""), PINS.replace("YWJj", "YWJj,YWJj"),
    PINS.replace("ZA,ZWY", "ZA,ZA"), PINS.replace("ZA", "{oy}"), PINS.replace("A" * 43, "ZA"),
])
def test_bad_service_pins(tmp_path, monkeypatch, contents):
    cfg, _ = setup_services(tmp_path, monkeypatch, SHARED + pin_source(contents or ""))
    if contents is not None:
        Path(cfg).with_name("pins.toml").write_text(contents)
    with pytest.raises(SystemExit, match="pins_from"):
        config.load(cfg)


@pytest.mark.parametrize("digest", ["", 'pins_sha256 = true', 'pins_sha256 = "abc"', f'pins_sha256 = "{"x"*64}"'])
def test_pins_require_sha256(tmp_path, monkeypatch, digest):
    cfg, _ = setup_services(tmp_path, monkeypatch, SHARED + 'pins_from = "pins.toml"\n' + digest)
    Path(cfg).with_name("pins.toml").write_text(PINS)
    with pytest.raises(SystemExit, match="pins_sha256"):
        config.load(cfg)


def test_pins_hash_exact_bytes_in_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    cfg, _ = setup_services(tmp_path, monkeypatch, SHARED + pin_source().replace("pins.toml", "~/pins.toml"))
    path = tmp_path / "pins.toml"
    path.write_bytes(PINS.encode())
    assert config.load(cfg).services.processes["main"]["env"]["YO_ZK_PARAMS"] == "YWJj"
    path.write_bytes(PINS.replace("\n", "\r\n").encode())
    with pytest.raises(SystemExit, match="pins_sha256 mismatch"):
        config.load(cfg)


def test_explicit_main_with_separate_pins(tmp_path, monkeypatch):
    section = SERVICES.replace("[services]", "[services]\n" + pin_source())
    cfg, _ = setup_services(tmp_path, monkeypatch, section)
    Path(cfg).with_name("pins.toml").write_text(PINS)
    assert config.load(cfg).services.processes["main"]["env"] == {"YO_STATE": "{state}/account", **tomllib.loads(PINS)}
    Path(cfg).write_text(BASE_CFG + section.replace("YO_STATE =", 'YO_ZK_PARAMS = "YWJj", YO_STATE ='))
    with pytest.raises(SystemExit, match="pins_from"):
        config.load(cfg)


def test_one_standard_for_every_service_and_relative_paths(tmp_path, monkeypatch):
    cfg, checkout = setup_services(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)  # not the config's directory
    s = config.load(cfg)
    assert s.services is not None and s.services.head == HEAD
    assert Path(s.services.checkout).resolve() == checkout.resolve()
    assert s.services.services == {"ping": "yo/ping", "ifttt": "partner/ifttt"}
    pins = tomllib.loads(s.services.text())
    assert (pins["app"], pins["commit"]) == ("yo", HEAD), "the checkout's commit, the operator's"
    assert pins["services"] == {"ping": "yo/ping", "ifttt": "partner/ifttt"}
    assert pins["process"]["script"]["argv"][3] == "{checkout}/{dir}/{name}.py" and pins["process"]["script"]["listen"]
    assert pins["process"]["main"]["env"] == {"YO_STATE": "{state}/account"}
    # Whatever the operator's strings hold, the pins file is TOML that reads back the same.
    # The services' API host goes into hub.toml with the other service keys; a bad one is refused.
    assert "service_api_host" not in config.service_keys(s.nodes[0], s.services)
    s.services.api_host = "api.example.org"
    s.services.check()
    assert config.service_keys(s.nodes[0], s.services)["service_api_host"] == "api.example.org"
    s.services.api_host = "API example"
    with pytest.raises(SystemExit, match="api_host"):
        s.services.check()
    s.services.api_host = ""
    # Oy itself as every service's program, no release beside it (spec 4.5).
    s.services.processes["main"] = {"program": "{oy}", "argv": ["service-host", "{checkout}/{dir}"], "env": {}}
    s.services.check()
    assert tomllib.loads(s.services.text())["process"]["main"]["program"] == "{oy}"
    odd = "a\rb\tc\x01d\"e\\f\x7f"
    s.services.processes["main"]["env"]["ODD"] = odd
    assert tomllib.loads(s.services.text())["process"]["main"]["env"]["ODD"] == odd


def test_a_folder_that_links_out_of_the_checkout_is_refused(tmp_path, monkeypatch):
    cfg, checkout = setup_services(tmp_path, monkeypatch)
    (tmp_path / "elsewhere").mkdir()
    (checkout / "yo" / "ping").rmdir()
    (checkout / "yo" / "ping").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(SystemExit, match="links resolved"):
        config.load(cfg)


@pytest.mark.parametrize("name", ["Ping", "a", "1abc", "a" * 17, "bad_name", "-abc", "runner"])
def test_rejects_bad_service_name(tmp_path, monkeypatch, name):
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES.replace("ping = ", f'"{name}" = '))
    with pytest.raises(SystemExit, match="2 to 16"):
        config.load(cfg)


@pytest.mark.parametrize("folder,match", [("../escape", "inside the checkout"), ("yo/../x", "inside the checkout"),
                                          ("/abs", "inside the checkout"), ("Yo/Ping", "inside the checkout"),
                                          ("yo/pong", "no folder")])
def test_rejects_a_folder_outside_the_checkout_or_missing(tmp_path, monkeypatch, folder, match):
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES.replace('"yo/ping"', f'"{folder}"'))
    with pytest.raises(SystemExit, match=match):
        config.load(cfg)


@pytest.mark.parametrize("change,match", [
    ('[services.process.main]\n', "[services.process.main]\nlisten = true\n"),
    ('program = "/opt/yo/yo-services"', 'program = "../x"'),
    ('listen = true', 'properties = ["MemoryMax=1G"]'),
    ('listen = true', 'network = "any"'),
    ('listen = true', 'isolate = true'),
])
def test_rejects_a_process_that_is_not_the_standard(tmp_path, monkeypatch, change, match):
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES.replace(change, match))
    with pytest.raises(SystemExit, match=r"never main|relative path|unknown keys"):
        config.load(cfg)


def test_rejects_old_keys_no_main_and_a_missing_checkout(tmp_path, monkeypatch):
    cfg, _ = setup_services(tmp_path / "pins", monkeypatch, SERVICES + 'pins = ["x.oy-service.toml"]\n')
    with pytest.raises(SystemExit, match="unknown keys"):
        config.load(cfg)
    no_main = SERVICES.replace("[services.process.main]", "[services.process.helper]")
    cfg, _ = setup_services(tmp_path / "main", monkeypatch, no_main)
    with pytest.raises(SystemExit, match="one of them main"):
        config.load(cfg)
    with pytest.raises(SystemExit, match="not a directory"):
        config.parse({"services": {"checkout": str(tmp_path / "missing"), "app": "yo", "services": {},
                                   "process": {"main": {"program": "/x"}}}})


def test_hub_toml_keys_only_with_services_and_before_tables(tmp_path, monkeypatch):
    cfg, _ = setup_services(tmp_path, monkeypatch)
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
    cfg, checkout = setup_services(tmp_path, monkeypatch)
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
    assert 'cur=$(readlink /opt/oy-services || true)' in script and "ls -1dt" not in script
    users = by_title["service user"].script
    assert "id -u oy-svc" in users and "useradd --system --user-group" in users, "one runner user"
    units = by_title["service units"].script
    assert "service-units --mode system --node hub-3" in units and "--out /etc/systemd/system" in units
    assert "--pins /etc/oy-services" in units and '--oy "$(readlink -f /opt/yo/oy)"' in units
    assert "systemctl daemon-reload" in units and "/etc/polkit-1/rules.d/50-oy-services.rules" in units
    assert 'units.indexOf(action.lookup("unit")) >= 0' in units and '["start", "stop", "restart"]' in units
    assert 'indexOf("oy-svc-")' not in units, "no rule by a name's prefix"
    assert subprocess.run(["bash", "-n", "-c", units]).returncode == 0, "the script parses"
    assert units.index("50-oy-services.rules\n") < units.index("ln -sfn /dev/null"), "the rule first, then the masks"
    assert "rm -f" not in units, "a unit that went is masked, never removed"
    assert 'service_sandbox = "system"' in by_title["hub.toml"].stdin[1]
    assert 'service_pins = "/etc/oy-services"' in by_title["hub.toml"].stdin[1]
    assert "SupplementaryGroups=oy-svc" in by_title["systemd unit"].stdin[1], "Oy shares the runtime with the runner"
    assert release_step.stdin == ("tar", f"{Path(s.services.checkout).expanduser()}@{HEAD}")

    # One pins file, services.toml, mode 0644, root's
    pin_step = by_title["service pins"]
    assert "install -D -m 0644 -o root -g root /dev/stdin /etc/oy-services/.services.toml.new" in pin_step.script
    assert "mv -f /etc/oy-services/.services.toml.new /etc/oy-services/services.toml" in pin_step.script
    assert pin_step.stdin == ("text", s.services.text())

    # hub.toml carries the two top-level keys
    hub_text = by_title["hub.toml"].stdin[1]
    assert 'service_checkout = "/opt/oy-services"' in hub_text
    assert 'service_state = "/var/lib/yo/services"' in hub_text
    assert hub_text.index("service_checkout") < hub_text.index("[limits]")

    # addnode stage2 (node_files_from) also gets checkout, COMMIT and pins
    a = addnode.Add(s, "hub-6", dry_run=True)
    a.n.mesh = a.n.mesh_listen = "100.64.0.2:7400"
    stage2_titles = [st.title for st in a.stage2() if st.phase == "node"]
    assert {"services release", "service pins"} <= set(stage2_titles)

    # Dry-run shows all of them cleanly
    assert cli.main(["--config", cfg, "add", "--from", "hub-1", "--ssh", "root@192.0.2.30",
                     "--id", "hub-3", "--zone", "asia", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "# [node] services release -- hub-3" in out
    assert "(git archive)" in out
    assert "# [node] service pins -- hub-3" in out
    assert '/etc/oy-services/services.toml' in out
    assert '#   service_checkout = "/opt/oy-services"' in out
    assert '#   service_state = "/var/lib/yo/services"' in out

    # Without [services]: none of these steps or keys appear
    plain = config.parse(tomllib.loads(BASE_CFG))
    plain_new = cli.new_node(plain, "root@192.0.2.30", "hub-3", "asia")
    plain_plan = steps.add_plan(plain, plain.node("hub-1"), plain_new, "oy")
    plain_text = "\n".join(st.script + (st.stdin[1] if st.stdin and st.stdin[0] == "text" else "") for st in plain_plan)
    assert "/opt/oy-services" not in plain_text
    assert "services.toml" not in plain_text
    assert "service_checkout" not in plain_text and "service_state" not in plain_text


def test_pins_are_root_s_and_the_rule_names_the_node_s_user(tmp_path, monkeypatch):
    cfg, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    dev = config.Node(id="hub-1", zone="eu", ssh="root@192.0.2.10", etc="/etc/oy-dev", data="/var/lib/oy-dev",
                      run_as="yo-dev")
    plan = steps.service_files(s, dev)
    pin_step = next(st for st in plan if st.title == "service pins")
    assert "mv -f /etc/oy-services/.services.toml.new /etc/oy-services/services.toml" in pin_step.script
    assert 'subject.user == "yo-dev"' in next(st for st in plan if st.title == "service units").script
    hub = tomllib.loads(config.hub_toml(s, dev))
    assert hub["service_checkout"] == "/opt/oy-services" and hub["service_state"] == "/var/lib/oy-dev/services"
    # An existing node's hub.toml gets the same keys from `services push` itself, first (never by hand).
    assert plan[0].title == steps.HUB_SERVICE_KEYS
    assert {k: hub[k] for k in config.service_keys(dev)} == config.service_keys(dev)
    assert " service_state=/var/lib/oy-dev/services " in plan[0].script


def test_the_node_s_shared_processes_go_into_the_pins_and_nothing_else(tmp_path, monkeypatch):
    """`[services.shared.yo]` (Oy spec 4.5: one `yo serve` for every service's account): written as `[shared.yo]` of
    the pins, checked as a process; one that listens, or with a key no process has, is refused."""
    shared = ('[services.shared.yo]\nprogram = "/opt/yo/yo-svc"\n'
              'argv = ["serve", "{state}/yo.sock", "--root", "{state}/.."]\n')
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES + shared)
    pins = tomllib.loads(config.load(cfg).services.text())
    assert pins["shared"] == {"yo": {"program": "/opt/yo/yo-svc", "argv": ["serve", "{state}/yo.sock", "--root",
                                                                           "{state}/.."]}}
    assert set(pins["process"]) == {"script", "main"}
    for i, bad in enumerate(("listen = true\n", "memory = \"1G\"\n")):
        (tmp_path / str(i)).mkdir()
        cfg, _ = setup_services(tmp_path / str(i), monkeypatch, SERVICES + shared + bad)
        with pytest.raises(SystemExit, match=r"\[services\.shared\.yo\]"):
            config.load(cfg)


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



def test_a_release_switches_in_one_rename_keeps_the_one_before(tmp_path, monkeypatch):
    """The node's scripts run for real, under a temporary root: three deploys, the first over a plain directory."""
    cfg, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    root = tmp_path / "root"
    etc = root / "etc" / "oy-services"
    etc.mkdir(parents=True)
    n = config.Node(id="hub-1", zone="eu", ssh="local", etc=str(etc), data=str(root / "data"))
    (root / "opt").mkdir()
    (root / "opt" / "oy-services").mkdir()  # from before releases
    (root / "opt" / "oy-services" / "old.txt").write_text("old\n")
    (etc / "hub.toml").write_text('listen = "127.0.0.1:8080"\n\n[killswitch]\nenabled = false\n')

    def deploy(head: str) -> None:
        s.services.head = head
        for step in steps.service_files(s, n):
            if step.title in ("service user", "service units"):
                continue
            script = step.script.replace("/opt/", f"{root}/opt/")
            if step.title != steps.HUB_SERVICE_KEYS:  # its hub.toml is the node's etc, here already under root
                script = script.replace("/etc/oy-services", str(etc))
            script = script.replace("-o root -g root ", "")
            script = script.replace("install -D -m 0644 -o root -g yo ", "install -D -m 0644 ")
            data = b"" if step.stdin is None else (step.stdin[1].encode() if step.stdin[0] == "text" else tar_of("ping/run"))
            subprocess.run(["bash", "-c", "set -eu\n" + script], input=data, check=True, capture_output=True,
                           env=nounit.env(tmp_path))

    for head in ("a" * 40, "b" * 40, "c" * 40, "c" * 40):
        deploy(head)
    current = root / "opt" / "oy-services"
    assert current.is_symlink() and (current / "COMMIT").read_text() == "c" * 40 + "\n"
    releases = sorted(p.name for p in (root / "opt" / "oy-services.d").iterdir() if not p.name.startswith("."))
    assert releases == ["b" * 40, "c" * 40], "the one before stays, also when the same is pushed again"
    assert tomllib.loads((etc / "services.toml").read_text())["commit"] == "c" * 40
    hub = tomllib.loads((etc / "hub.toml").read_text())
    assert hub["service_state"] == f"{root}/data/services" and hub["killswitch"] == {"enabled": False}, \
        "the keys at the top level, written once, [killswitch] as it was"


def tar_of(name: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name)
        body = b"#!/bin/sh\n"
        info.size, info.mode = len(body), 0o755
        tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def test_the_units_rule_names_units_and_verbs_and_nothing_else():
    rule = steps.units_rule("yo")
    assert 'subject.user == "yo"' in rule and "var units = [$list];" in rule
    assert '["start", "stop", "restart"]' in rule and 'indexOf("oy-svc-")' not in rule


# --- [services.executor]: a pinned release of the services' main program --------------------------------------

FAKE_BODY = b"#!/bin/sh\necho fake executor\n"
FAKE_SHA = hashlib.sha256(FAKE_BODY).hexdigest()
EXECUTOR = f"""[services.executor]
url = "https://example.invalid/releases/download/{{version}}/executor"
version = "v0.1.0"
sha256 = "{FAKE_SHA}"
path = "/opt/yo/yo-services"
"""


def test_an_executor_is_pinned_by_version_and_sha256_and_the_pins_name_its_release(tmp_path, monkeypatch, capsys):
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES + EXECUTOR)
    s = config.load(cfg)
    e = s.services.executor
    assert e.source == "https://example.invalid/releases/download/v0.1.0/executor"
    assert e.installed == f"/opt/yo/yo-services.d/v0.1.0-{FAKE_SHA[:12]}"
    pins = tomllib.loads(s.services.text())
    assert pins["process"]["main"]["program"] == e.installed, "another release is another start: Oy restarts it"
    assert pins["process"]["script"]["program"] == "/usr/bin/python3"
    assert s.services.processes["main"]["program"] == "/opt/yo/yo-services", "the operator's config stays as it is"

    plan = steps.service_files(s, s.nodes[0])
    titles = [st.title for st in plan]
    assert titles[:2] == [steps.HUB_SERVICE_KEYS, "services executor (checksum checked on the node)"]
    assert titles.index("service pins") > 1
    step = plan[1]
    assert step.stdin == ("url", (e.source, FAKE_SHA))
    assert f'echo "{FAKE_SHA}  {e.installed}.new" | sha256sum -c --quiet -' in step.script
    assert subprocess.run(["bash", "-n", "-c", step.script]).returncode == 0

    assert cli.main(["--config", cfg, "add", "--from", "hub-1", "--ssh", "root@192.0.2.30",
                     "--id", "hub-3", "--zone", "asia", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "# [node] services executor (checksum checked on the node) -- hub-3" in out
    assert f"# stdin: {e.source} (downloaded here, sha256 {FAKE_SHA} checked)" in out


@pytest.mark.parametrize("change,match", [
    (f'sha256 = "{FAKE_SHA}"', 'sha256 = "abc"'),
    (f'sha256 = "{FAKE_SHA}"', f'sha256 = "{FAKE_SHA.upper()}"'),
    ('url = "https://', 'url = "http://'),
    ('version = "v0.1.0"', 'version = "../v1"'),
    ('path = "/opt/yo/yo-services"', 'path = "opt/yo/yo-services"'),
    ('path = "/opt/yo/yo-services"', 'path = "/opt/yo/../yo-services"'),
    ('path = "/opt/yo/yo-services"', 'path = "/opt/oy-services/x"'),
    ('path = "/opt/yo/yo-services"', 'path = "/opt/yo/other"'),
    ('path = "/opt/yo/yo-services"', 'path = "/opt/yo/yo-services"\nchecksum = "x"'),
])
def test_rejects_an_executor_that_is_not_well_pinned(tmp_path, monkeypatch, change, match):
    section = SERVICES + EXECUTOR
    assert change in section
    cfg, _ = setup_services(tmp_path, monkeypatch, section.replace(change, match))
    with pytest.raises(SystemExit, match=r"\[services.executor\]"):
        config.load(cfg)


def test_without_an_executor_nothing_is_downloaded(tmp_path, monkeypatch):
    cfg, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    assert s.services.executor is None
    assert all(not (st.stdin and st.stdin[0] == "url") for st in steps.service_files(s, s.nodes[0]))
    assert tomllib.loads(s.services.text())["process"]["main"]["program"] == "/opt/yo/yo-services"


def test_an_executor_release_switches_in_one_rename_and_a_bad_one_changes_nothing(tmp_path, monkeypatch):
    """The node's script for real, under a temporary root: over a plain file from before, then three releases."""
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES + EXECUTOR)
    s = config.load(cfg)
    root = tmp_path / "root"
    (root / "opt" / "yo").mkdir(parents=True)
    link = root / "opt" / "yo" / "yo-services"
    releases = root / "opt" / "yo" / "yo-services.d"
    link.write_bytes(b"from before\n")
    n = config.Node(id="hub-1", zone="eu", ssh="local", etc=str(root / "etc"), data=str(root / "data"))
    e = s.services.executor

    def deploy(version: str, body: bytes, sha256: str = "") -> subprocess.CompletedProcess:
        e.version, e.sha256 = version, sha256 or hashlib.sha256(body).hexdigest()
        script = steps.executor_files(e, n)[0].script.replace("/opt/", f"{root}/opt/").replace("-o root -g root ", "")
        return subprocess.run(["bash", "-c", "set -eu\n" + script], input=body, capture_output=True)

    deploy("v1", b"one\n")
    assert sorted(p.name.split("-")[0] for p in releases.iterdir() if not p.name.startswith(".")) == ["before", "v1"]
    deploy("v2", b"two\n")
    assert deploy("v3", b"three\n").returncode == 0
    assert deploy("v3", b"three\n").returncode == 0, "the same release again (a push of a new checkout)"
    assert link.is_symlink() and link.read_bytes() == b"three\n"
    assert link.resolve().name == "v3-" + hashlib.sha256(b"three\n").hexdigest()[:12]
    assert link.resolve().stat().st_mode & 0o777 == 0o755
    kept = lambda: sorted(p.name.split("-")[0] for p in releases.iterdir() if not p.name.startswith("."))
    assert kept() == ["v2", "v3"], "this one and the one before, also after the same one again"

    # A body that is not the pinned one: refused on the node, nothing switched, nothing left behind.
    r = deploy("v4", b"something else\n", "0" * 64)
    assert r.returncode != 0 and b"refused: checksum" in r.stderr
    assert link.read_bytes() == b"three\n"
    assert kept() == ["v2", "v3"]


def test_services_push_dry_run_goes_node_by_node(tmp_path, monkeypatch, capsys):
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES + EXECUTOR)
    assert cli.main(["--config", cfg, "services", "push", "--plain", "--dry-run"]) == 0
    out = capsys.readouterr().out
    first, second = out.index("services executor (checksum checked on the node) -- hub-1"), out.index("-- hub-6")
    assert first < second and out.count("# [node] service pins --") == 2
    # hub.toml only through its keys step, TOML-aware; never written whole by a push
    assert out.count("(downloaded here, sha256") == 2 and out.count(f"# [node] {steps.HUB_SERVICE_KEYS} --") == 2
    assert "hub.toml.new" not in out and "/hub.toml\n" not in out.replace('cfg=/etc/yo/hub.toml\n', '')
    plain, _ = setup_services(tmp_path / "plain", monkeypatch, "")
    with pytest.raises(SystemExit, match="no \\[services\\]"):
        cli.main(["--config", plain, "services", "push", "--plain", "--dry-run"])


def test_a_download_goes_only_with_its_sha256_and_once_per_run(monkeypatch):
    calls = []

    class Body(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(url, timeout):
        calls.append(url)
        return Body(FAKE_BODY)

    monkeypatch.setattr(run.urllib.request, "urlopen", urlopen)
    r = run.Runner(out=lambda _: None)
    n = config.Node(id="hub-1", zone="eu", ssh="local", etc="/x", data="/y")
    step = steps.Step("node", "x", n, "true\n", stdin=("url", ("https://example.invalid/e", FAKE_SHA)))
    assert r.stdin(step) == FAKE_BODY and r.stdin(step) == FAKE_BODY
    assert calls == ["https://example.invalid/e"], "one download for every node of a run"
    bad = steps.Step("node", "x", n, "true\n", stdin=("url", ("https://example.invalid/f", "0" * 64)))
    with pytest.raises(run.Failed, match="the config pins"):
        r.stdin(bad)
    with pytest.raises(run.Failed, match="https only"):
        run.download("http://example.invalid/e", FAKE_SHA)


# --- [services] commit: the nodes get that commit, not the checkout's HEAD -------------------------------------------

def _repo(tmp_path):
    """A real git checkout: commit one with yo/ping and _template, commit two (HEAD) without yo/ping."""
    repo = tmp_path / "ys"
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    (repo / "yo" / "ping").mkdir(parents=True)
    (repo / "yo" / "ping" / "ping.toml").write_text("x\n")
    (repo / "_template").mkdir()
    (repo / "_template" / "_template.toml").write_text("x\n")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "one"], check=True)
    one = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run([*git, "rm", "-q", "-r", "yo"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "two"], check=True)
    return repo, one


def _cfg(tmp_path, repo, extra: str) -> str:
    section = f"""
[services]
checkout = "{repo}"
app = "yo"
services = {{ ping = "yo/ping" }}
{extra}
[services.process.main]
program = "{{oy}}"
argv = ["service-host", "{{checkout}}/{{dir}}"]
"""
    cfg = tmp_path / "oy-deploy.toml"
    cfg.write_text(BASE_CFG + section)
    return str(cfg)


def test_a_pinned_commit_is_what_the_nodes_get_whatever_the_checkout_is_at(tmp_path):
    repo, one = _repo(tmp_path)
    # HEAD (two) has no yo/ping: without a commit pin refused, as before.
    with pytest.raises(SystemExit, match="no folder yo/ping"):
        config.load(_cfg(tmp_path, repo, ""))
    s = config.load(_cfg(tmp_path, repo, f'commit = "{one}"'))
    assert s.services.head == one and tomllib.loads(s.services.text())["commit"] == one
    release = next(st for st in steps.service_files(s, s.nodes[0]) if st.title == "services release")
    assert release.stdin == ("tar", f"{repo}@{one}") and one in release.script
    names = set(tarfile.open(fileobj=io.BytesIO(run.git_archive(f"{repo}@{one}"))).getnames())
    assert "yo/ping/ping.toml" in names, "the archive is the pinned commit's, not HEAD's"


@pytest.mark.parametrize("commit,match", [
    ("abc1234", "40 hex digits"), ("A" * 40, "40 hex digits"), ("0" * 40, "not in the checkout"), ("HEAD", "40 hex"),
])
def test_a_commit_pin_is_a_full_sha_that_the_checkout_has(tmp_path, commit, match):
    repo, _ = _repo(tmp_path)
    with pytest.raises(SystemExit, match=match):
        config.load(_cfg(tmp_path, repo, f'commit = "{commit}"'))


@pytest.mark.parametrize("folder", ["_template", "partner/_draft", "_x/ping"])
def test_a_folder_named_underscore_is_never_a_service(tmp_path, monkeypatch, folder):
    cfg, checkout = setup_services(tmp_path, monkeypatch)
    (checkout / folder).mkdir(parents=True, exist_ok=True)
    cfg_path = Path(cfg)
    cfg_path.write_text(cfg_path.read_text().replace('"yo/ping"', f'"{folder}"'))
    with pytest.raises(SystemExit, match="a folder named _… is no service"):
        config.load(cfg)


def test_a_service_named_underscore_is_refused(tmp_path, monkeypatch):
    cfg, _ = setup_services(tmp_path, monkeypatch, SERVICES.replace("ping = ", '"_template" = '))
    with pytest.raises(SystemExit, match="2 to 16"):
        config.load(cfg)


def test_a_link_to_an_underscore_folder_is_no_service_either(tmp_path, monkeypatch):
    cfg, checkout = setup_services(tmp_path, monkeypatch)
    (checkout / "_template").mkdir()
    (checkout / "yo" / "alias").symlink_to(checkout / "_template")
    cfg_path = Path(cfg)
    cfg_path.write_text(cfg_path.read_text().replace('"yo/ping"', '"yo/alias"'))
    with pytest.raises(SystemExit, match="no service .links resolved"):
        config.load(cfg)


def test_a_pinned_commit_without_the_folder_is_refused(tmp_path):
    repo, one = _repo(tmp_path)
    cfg = _cfg(tmp_path, repo, f'commit = "{one}"')
    Path(cfg).write_text(Path(cfg).read_text().replace('ping = "yo/ping"', 'ping = "yo/pong"'))
    with pytest.raises(SystemExit, match="no folder at commit"):
        config.load(cfg)


def test_an_update_writes_the_runner_s_unit_with_the_new_binary_before_the_restart(tmp_path, monkeypatch):
    """10 Dec: 0.7.0's hub would write another runner unit than 0.6.21's oy-deploy had, and started no service beside
    it; `update` had only swapped the binary. Red without it: no such step."""
    cfg, _ = setup_services(tmp_path, monkeypatch)
    s = config.load(cfg)
    ran = []
    monkeypatch.setattr(run.Runner, "run", lambda self, plan: ran.extend(plan))
    monkeypatch.setattr(run, "connector_stays", lambda *a, **k: False)
    assert cli.main(["--config", cfg, "update", "hub-1", "--binary", "oy", "--dry-run", "--plain"]) in (0, None)
    titles = [st.title for st in ran]
    swap, unit, restart = (titles.index(x) for x in ("swap binary (the one before kept as .prev)", "service units",
                                                     "restart"))
    assert titles.index(steps.SERVICE_UNITS_CHECK) < titles.index("hand leadership over (if it leads)") < swap, titles
    assert (swap, unit) == (restart - 2, restart - 1), titles
    assert "$(/opt/yo/oy service-units" in ran[unit].script, "by the binary swapped in"
    # Without [services] the node's unit is none of this config's (another service's on the same server): left alone.
    n = s.nodes[0]
    assert "service units" not in [st.title for st in steps.update_plan(n, "oy", "0" * 64, alone=False)]


@pytest.mark.parametrize("ok", [True, False])
def test_an_update_to_a_binary_that_writes_no_unit_is_refused_before_the_swap(tmp_path, ok):
    n = config.Node("hub-1", "eu", "local", bin=str(tmp_path / "oy"))
    (tmp_path / "oy").write_text("the one that runs")
    new = tmp_path / "oy.new"
    new.write_text(f"#!/bin/sh\necho oy-svc-runner.service\nexit {0 if ok else 1}\n")
    new.chmod(0o755)
    runner = run.Runner(poll=0.1)
    if ok:
        runner.run([steps.service_units_check(n, str(new))])
        return
    with pytest.raises(run.Failed, match="refused: the new oy does not write"):
        runner.run([steps.service_units_check(n, str(new))])
    assert not new.exists() and (tmp_path / "oy").read_text() == "the one that runs"


@pytest.mark.parametrize("unit, refused", [
    ("ExecStart=/opt/yo/oy service-runner --state /var/lib/oy-svc --runtime /run/oy/services\n", True),
    ("ExecStart=/opt/yo/oy service-runner --state /var/lib/oy-svc --runtime /run/oy-dev/services\n", False),
    (None, False),
])
def test_an_update_without_services_refuses_a_node_that_runs_this_hub_s(tmp_path, monkeypatch, unit, refused):
    path = tmp_path / "oy-svc-runner.service"
    if unit:
        path.write_text(unit)
    monkeypatch.setattr(steps, "RUNNER_UNIT", str(path))
    n = config.Node("hub-1", "eu", "local")
    assert steps.NO_SERVICES_CHECK in [st.title for st in steps.update_plan(n, "oy", "0" * 64, alone=False)]
    new = tmp_path / "oy.new"
    new.write_text("")
    runner = run.Runner(poll=0.1)
    if refused:
        with pytest.raises(run.Failed, match="has no .services."):
            runner.run([steps.no_services_check(n, str(new))])
    else:
        runner.run([steps.no_services_check(n, str(new))])
    assert new.exists() != refused
