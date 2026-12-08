"""A node's hub configuration as its unit starts the hub, read on the node (python3 -I, the standard library only;
steps.config_check and steps.hub_service_keys send this file). 8 Dec: service keys put by hand in front of [limits]
landed in [killswitch]; the running hub never read the file again, the next binary refused it 72 times.

  python3 nodeconf.py check NEW SERVICE FALLBACK      NEW's `oy check-config` as the unit would start it
  python3 nodeconf.py keys SERVICE FALLBACK K=V...    top-level keys into that hub.toml, TOML-aware

What the unit starts the hub with comes from systemd itself, never from parsing unit files here: `systemctl show`
(its ExecStart, Environment with specifiers expanded, EnvironmentFiles; drop-ins applied), and the environment files
read by systemd (a transient `systemd-run … env -0`). The unit must start oy as oy-deploy writes it, `BIN --config
FILE` with an absolute FILE (a directory: its oy.toml, else hub.toml); anything else is refused, to be checked by hand.
A credential (/run/credentials/UNIT/NAME) is read from where oy-deploy's unit loads it, the config's directory
(LoadCredential=NAME:ETC/NAME). FALLBACK only when systemd says there is no such unit; any other failure to read the
unit refuses. Secrets only in the check's environment, never on a command line or in what is printed.

`keys`: a key at the top level with the same value is left; with another value, or inside a table, refused (the
operator decides). The missing ones go at the start of the document (top level whatever follows), written only when
the result parses, holds them at the top level and nothing else differs (compared as TOML); through a link, to its
target; renamed over it in one step with its owner and mode."""

import os
import re
import shlex
import subprocess
import sys
import tomllib

OLD_OY = "usage: oy [--config oy.toml]"  # what an oy before check-config says to it (and starts nothing)


class Refused(Exception):
    pass


# --- the unit, as systemd has it ----------------------------------------------------------------------------------

def show(service: str) -> dict:
    """`systemctl show SERVICE`'s LoadState, ExecStart, Environment and EnvironmentFiles (a list)."""
    try:
        run = subprocess.run(["systemctl", "show", service, "-p", "LoadState", "-p", "ExecStart", "-p", "Environment",
                              "-p", "EnvironmentFiles"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise Refused(f"systemctl show {service}: {e}")
    if run.returncode != 0:
        raise Refused(f"systemctl show {service}: {run.stderr.strip()[:200]}")
    out = {"EnvironmentFiles": []}
    for line in run.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key == "EnvironmentFiles":
                out[key].append(value)
            else:
                out[key] = value
    return out


def env_files(specs: list[str]) -> dict:
    """The environment files as systemd reads them (its grammar, its globs, `-` optional): a transient unit that
    prints its environment. `specs`: `systemctl show`'s "PATH (ignore_errors=yes|no)"."""
    if not specs:
        return {}
    props = []
    for spec in specs:
        m = re.fullmatch(r"(.*) \(ignore_errors=(yes|no)\)", spec)
        if not m:
            raise Refused(f"EnvironmentFiles: {spec!r} not understood")
        props += ["-p", f"EnvironmentFile={'-' if m[2] == 'yes' else ''}{m[1]}"]
    try:
        run = subprocess.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect", *props, "/usr/bin/env", "-0"],
                             capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise Refused(f"the unit's environment files: {e}")
    if run.returncode != 0:
        raise Refused(f"the unit's environment files do not read (systemd-run exit {run.returncode})")
    return dict(item.split("=", 1) for item in run.stdout.decode().split("\0") if "=" in item)


def started(service: str, fallback: str, with_env: bool = True, props: dict | None = None) -> tuple[str, dict]:
    """The file the unit starts the hub with, and its environment (credentials read from their source)."""
    p = show(service) if props is None else props
    state = p.get("LoadState")
    if state == "not-found":
        return fallback, {}
    if state != "loaded":
        raise Refused(f"unit {service}: LoadState={state}")
    m = re.search(r"argv\[\]=(.*?) ;", p.get("ExecStart", ""))
    argv = m[1].split(" ") if m else []
    if len(argv) != 3 or argv[1] != "--config" or not argv[2].startswith("/"):
        raise Refused(f"unit {service} does not start oy as oy-deploy writes it (BIN --config FILE): ExecStart "
                      f"{' '.join(argv) or '(none)'}; check it by hand with `oy check-config`")
    path = argv[2]
    if os.path.isdir(path):
        oy = os.path.join(path, "oy.toml")
        path = oy if os.path.isfile(oy) else os.path.join(path, "hub.toml")
    if not with_env:
        return path, {}
    try:
        env = dict(item.split("=", 1) for item in shlex.split(p.get("Environment", "")) if "=" in item)
    except ValueError as e:
        raise Refused(f"unit {service}: Environment not understood: {e}")
    env.update(env_files(p["EnvironmentFiles"]))
    unit = service if service.endswith(".service") else service + ".service"
    creds, etc = f"/run/credentials/{unit}/", os.path.dirname(path)
    return path, {k: os.path.join(etc, v[len(creds):]) if v.startswith(creds) else v for k, v in env.items()}


def check(new: str, service: str, fallback: str) -> int:
    """NEW's `oy check-config` with the unit's file and environment: 0 ok (or NEW is an oy before check-config),
    1 refused (also when the unit cannot be read)."""
    try:
        path, env = started(service, fallback)
        run = subprocess.run([new, "check-config", "--config", path], capture_output=True, text=True, cwd="/",
                             env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **env}, timeout=120)
    except (Refused, OSError, subprocess.SubprocessError) as e:
        print(f"refused: config: {e}", file=sys.stderr)
        return 1
    said = (run.stdout + run.stderr).strip()
    if run.returncode == 0:
        print(said)
        return 0
    if said.endswith(OLD_OY):
        print("skipped: this oy has no check-config (before 0.6.13)")
        return 0
    print(f"refused: config: {said}", file=sys.stderr)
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
