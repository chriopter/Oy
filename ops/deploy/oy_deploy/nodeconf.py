"""A node's hub configuration as its unit starts the hub, read on the node (python3 -I, the standard library only;
steps.config_check and steps.hub_service_keys send this file). 8 Dec: service keys put by hand in front of [limits]
landed in [killswitch]; the running hub never read the file again, the next binary refused it 72 times.

  python3 nodeconf.py check NEW SERVICE EXEC       NEW's `oy check-config` as the unit would start it
  python3 nodeconf.py keys SERVICE EXEC K=V...     top-level keys into that hub.toml, TOML-aware

Only oy-deploy's own unit (config.unit), exactly; anything else is refused, to be checked by hand (KISS: no systemd
emulated here). EXEC is the one ExecStart line oy-deploy writes (`ExecStart=BIN --config ETC/hub.toml`); the unit as
systemd has it (`systemctl cat`, its drop-ins too) must hold exactly that one ExecStart line, no WorkingDirectory,
LoadCredential lines only as oy-deploy writes them (NAME:ETC/NAME), and an Environment (`systemctl show`) of plain
NAME=value entries. The process environment is systemd's own: a transient `systemd-run … env -0` with the unit's
Environment entries and environment files, put together by systemd (its precedence, the manager's defaults). A
refusal's reason (oy may quote a secret of the environment) goes to a root-only file on the node, never to the
output; only oy's own ok line is printed. A loaded credential
(/run/credentials/UNIT/NAME) is read from its ETC/NAME. ETC/hub.toml is the file. No unit at all (systemd says
not-found): ETC/hub.toml, nothing else; a unit that does not read: refused. Secrets only in the check's environment,
never on a command line or in what is printed.

`keys`: a key at the top level with the same value is left; with another value, or inside a table, refused (the
operator decides). The missing ones go at the start of the document (top level whatever follows), written only when
the result parses, holds them at the top level and nothing else differs (compared as TOML); through a link, to its
target; renamed over it in one step with its owner and mode."""

import os
import re
import subprocess
import sys
import tomllib

OLD_OY = "usage: oy [--config oy.toml]"  # what an oy before check-config says to it (and starts nothing)
PLAIN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=[^\s\"'\\$`]*")
NAME = re.compile(r"[A-Za-z0-9._-]+")


class Refused(Exception):
    pass


# --- the unit: oy-deploy's own, or refused ------------------------------------------------------------------------

def systemctl(*args: str) -> str:
    try:
        run = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise Refused(f"systemctl {args[0]}: {e}")
    if run.returncode != 0:
        raise Refused(f"systemctl {args[0]} {args[1]}: exit {run.returncode}")
    return run.stdout


def show(service: str) -> dict:
    """`systemctl show SERVICE`'s LoadState, WorkingDirectory, Environment and EnvironmentFiles (a list)."""
    out = {"EnvironmentFiles": []}
    for line in systemctl("show", service, "-p", "LoadState", "-p", "WorkingDirectory", "-p", "Environment",
                          "-p", "EnvironmentFiles").splitlines():
        key, _, value = line.partition("=")
        if key == "EnvironmentFiles":
            out[key].append(value)
        else:
            out[key] = value
    return out


def service_env(items: list[str], specs: list[str]) -> dict:
    """The environment systemd gives the unit's process: a transient unit with the unit's Environment entries (plain
    paths and switches, no secret: `items`) and its environment files (`specs`: `systemctl show`'s "PATH
    (ignore_errors=yes|no)"), all put together by systemd itself (its file grammar, its precedence, the manager's
    defaults)."""
    props = [arg for item in items for arg in ("-p", f"Environment={item}")]
    for spec in specs:
        m = re.fullmatch(r"(/\S+) \(ignore_errors=(yes|no)\)", spec)
        if not m:
            raise Refused("EnvironmentFiles not as oy-deploy writes them")
        props += ["-p", f"EnvironmentFile={'-' if m[2] == 'yes' else ''}{m[1]}"]
    try:
        run = subprocess.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect", *props, "/usr/bin/env", "-0"],
                             capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise Refused(f"the unit's environment: {e}")
    if run.returncode != 0:
        raise Refused(f"the unit's environment does not read (systemd-run exit {run.returncode})")
    return dict(item.split("=", 1) for item in run.stdout.decode().split("\0") if "=" in item)


def started(service: str, exec_line: str, with_env: bool = True, props: dict | None = None,
            text: str | None = None) -> tuple[str, dict]:
    """The file the unit starts the hub with, and its environment (credentials read from their source)."""
    m = re.fullmatch(r"ExecStart=/\S+ --config (/\S+)/hub\.toml", exec_line)
    if not m:
        raise Refused(f"not oy-deploy's ExecStart: {exec_line}")
    etc = m[1]
    path = f"{etc}/hub.toml"
    p = show(service) if props is None else props
    if p.get("LoadState") == "not-found":
        return path, {}
    if p.get("LoadState") != "loaded":
        raise Refused(f"unit {service}: LoadState={p.get('LoadState')}")
    lines = [line.strip() for line in (systemctl("cat", service) if text is None else text).splitlines()]
    hand = f"; check it by hand with `oy check-config`"
    if [line for line in lines if line.startswith("ExecStart=")] != [exec_line]:
        raise Refused(f"unit {service}: not exactly oy-deploy's `{exec_line}`{hand}")
    if p.get("WorkingDirectory"):
        raise Refused(f"unit {service}: a WorkingDirectory, oy-deploy's has none{hand}")
    creds = set()
    for line in lines:
        if line.startswith("LoadCredential"):
            name, sep, source = line.removeprefix("LoadCredential=").partition(":")
            if not (line.startswith("LoadCredential=") and sep and NAME.fullmatch(name) and source == f"{etc}/{name}"):
                raise Refused(f"unit {service}: a LoadCredential not as oy-deploy writes it (NAME:{etc}/NAME){hand}")
            creds.add(name)
    if not with_env:
        return path, {}
    items = p.get("Environment", "").split()
    if not all(PLAIN.fullmatch(item) for item in items):
        raise Refused(f"unit {service}: an Environment entry not plain NAME=value{hand}")
    env = service_env(items, p["EnvironmentFiles"])
    loaded = f"/run/credentials/{service if service.endswith('.service') else service + '.service'}/"

    def source(value: str) -> str:
        name = value[len(loaded):] if value.startswith(loaded) else None
        return f"{etc}/{name}" if name in creds else value  # not loaded: as the start finds it (not there)
    return path, {k: source(v) for k, v in env.items()}


# Where a refusal's reason stays, root's only, on the node: oy may quote a value of the environment it refuses (a
# secret of oy.env, whole or in part), so its words never go to the operator's terminal or logs.
REASON = os.environ.get("OY_CHECK_REASON") or "/root/oy-check-config.out"  # another only in tests


def check(new: str, service: str, exec_line: str) -> int:
    """NEW's `oy check-config` with the unit's file and environment: 0 ok (or NEW is an oy before check-config),
    1 refused (also when the unit is not oy-deploy's or does not read). Printed: oy's own ok line (paths, apps,
    services, node: from the files, nothing of the environment), never what it says to a refusal."""
    try:
        path, env = started(service, exec_line)
        run = subprocess.run([new, "check-config", "--config", path], capture_output=True, text=True, cwd="/",
                             env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **env}, timeout=120)
    except (Refused, OSError, subprocess.SubprocessError) as e:
        print(f"refused: config: {e}", file=sys.stderr)
        return 1
    if run.returncode == 0:
        print(run.stdout.strip())
        return 0
    said = (run.stdout + run.stderr).strip()
    if said.endswith(OLD_OY):
        print("skipped: this oy has no check-config (before 0.6.13)")
        return 0
    try:
        # A new file of its own (never through what is at REASON: a link, another's file), renamed over it.
        tmp = f"{REASON}.{os.getpid()}.new"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(said + "\n")
        os.replace(tmp, REASON)
        where = f"why (it may quote a secret, so only there): {REASON} on the node"
    except OSError as e:
        where = f"its reason not kept ({REASON}: {e.strerror}); run `oy check-config` on the node by hand"
    print(f"refused: config: the new oy would not start with this node's configuration; {where}", file=sys.stderr)
    return 1


# --- top-level keys into hub.toml ---------------------------------------------------------------------------------

def inside_tables(doc: dict, keys, where: str = "") -> list[str]:
    """Each of `keys` that some table holds: "KEY (in [TABLE])"."""
    out = []
    for name, value in doc.items():
        if isinstance(value, dict):
            table = f"{where}.{name}" if where else name
            out += [f"{k} (in [{table}])" for k in keys if k in value]
            out += inside_tables(value, keys, table)
    return out


def merge(text: str, keys: dict) -> tuple[str, list[str]]:
    """The file's text with the missing keys at the top level, and their names ([] when nothing is to change)."""
    old = tomllib.loads(text)
    misplaced = inside_tables(old, keys)
    if misplaced:
        raise Refused(f"inside a table, where the hub refuses them: {', '.join(misplaced)}; move them to the top "
                      f"(before the first [table]) by hand")
    other = [f"{k} = {old[k]!r} (oy-deploy: {v!r})" for k, v in keys.items() if k in old and old[k] != v]
    if other:
        raise Refused(f"another value: {', '.join(other)}")
    missing = {k: v for k, v in keys.items() if k not in old}
    if not missing:
        return text, []
    block = "# Written by oy-deploy (services).\n" + "".join(f"{k} = {string(v)}\n" for k, v in missing.items())
    new_text = block + "\n" + text
    new = tomllib.loads(new_text)
    if any(new.get(k) != v for k, v in missing.items()):
        raise Refused("the keys would not be at the top level")
    if {k: v for k, v in new.items() if k not in missing} != old:
        raise Refused("something else in the file would change")
    return new_text, list(missing)


def string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_keys(path: str, keys: dict) -> int:
    path = os.path.realpath(path)  # a link stays a link: its target is written
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        new_text, added = merge(text, keys)
    except (OSError, UnicodeDecodeError, Refused, tomllib.TOMLDecodeError) as e:
        print(f"refused: {path}: {e}", file=sys.stderr)
        return 1
    if not added:
        print(f"{path}: the service keys are there")
        return 0
    st = os.stat(path)
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.new")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(new_text)
    os.chmod(tmp, st.st_mode & 0o7777)
    if os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)
    print(f"{path}: {', '.join(added)} added at the top level; the rest unchanged")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[0] == "check":
        return check(argv[1], argv[2], argv[3])
    if len(argv) >= 4 and argv[0] == "keys" and all("=" in a for a in argv[3:]):
        try:
            path, _ = started(argv[1], argv[2], with_env=False)
        except Refused as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
        return write_keys(path, dict(a.split("=", 1) for a in argv[3:]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
