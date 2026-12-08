"""A node's hub configuration as its unit starts the hub, read on the node (python3 -I, the standard library only;
steps.config_check and steps.hub_service_keys send this file). 8 Dec: service keys put by hand in front of [limits]
landed in [killswitch]; the running hub never read the file again, the next binary refused it 72 times.

  python3 nodeconf.py check NEW SERVICE FALLBACK      NEW's `oy check-config` as the unit would start it
  python3 nodeconf.py keys SERVICE FALLBACK K=V...    top-level keys into that hub.toml, TOML-aware

The unit (`systemctl cat SERVICE`, its drop-ins too): ExecStart's --config, against its WorkingDirectory, else
YO_CONFIG from its environment, else the working directory's oy.toml or hub.toml (a directory: its oy.toml, else
hub.toml), as `oy` resolves it; its Environment= and EnvironmentFile= values, a credential path (%d/NAME,
/run/credentials/UNIT/NAME) read from the file its LoadCredential= names. FALLBACK: the file when there is no unit.
Secrets only in the environment of the check, never on a command line.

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


class Refused(Exception):
    pass


# --- the unit ----------------------------------------------------------------------------------------------------

def unit_text(service: str) -> str:
    try:
        run = subprocess.run(["systemctl", "cat", service], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return ""
    return run.stdout if run.returncode == 0 else ""


def settings(text: str) -> dict:
    """[Service]'s settings of a unit's text (every file `systemctl cat` shows, in order): the last ExecStart, the
    last WorkingDirectory, every Environment, EnvironmentFile and LoadCredential (an empty assignment resets)."""
    out = {"exec": None, "workdir": None, "env": [], "env_files": [], "creds": {}}
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section != "Service" or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key == "ExecStart":
            out["exec"] = value or None
        elif key == "WorkingDirectory":
            out["workdir"] = value.lstrip("-") or None
        elif key == "Environment":
            out["env"] = [] if not value else out["env"] + shlex.split(value)
        elif key == "EnvironmentFile":
            out["env_files"] = [] if not value else out["env_files"] + [value]
        elif key == "LoadCredential" and ":" in value:
            name, path = value.split(":", 1)
            out["creds"][name] = path
    return out


def env_file(path: str) -> list[str]:
    """KEY=VALUE lines of a systemd environment file (comments, `export`, quotes)."""
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.removeprefix("export ").strip(), value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            out.append(f"{key}={value}")
    return out


def started(service: str, fallback: str, text: str | None = None) -> tuple[list[str], dict, str]:
    """What the unit starts the hub with: (its arguments after the binary, its environment, its working directory)."""
    s = settings(unit_text(service) if text is None else text)
    workdir = s["workdir"] or "/"
    if s["exec"] is None:
        return ["--config", fallback], {}, workdir
    args = shlex.split(s["exec"].lstrip("@-:+!"))[1:]
    assigned = list(s["env"])
    for item in s["env_files"]:
        optional, path = item.startswith("-"), item.lstrip("-")
        try:
            assigned += env_file(path)
        except OSError:
            if not optional:
                raise Refused(f"EnvironmentFile {path} does not read")
    creds = s["creds"]
    unit = service if service.endswith(".service") else service + ".service"

    def resolved(value: str) -> str:
        for prefix in ("%d/", f"/run/credentials/{unit}/"):
            if value.startswith(prefix) and value[len(prefix):] in creds:
                return creds[value[len(prefix):]]
        return value.replace("%%", "%")

    env = {}
    for item in assigned:
        if "=" in item:
            key, value = item.split("=", 1)
            env[key] = resolved(value)
    return args, env, workdir


def config_file(args: list[str], env: dict, workdir: str) -> str:
    """The file `oy` reads: --config, else YO_CONFIG, else the working directory's; a directory: oy.toml, else
    hub.toml in it (main.rs hub_config_path)."""
    named = args[args.index("--config") + 1] if "--config" in args[:-1] else env.get("YO_CONFIG")
    path = os.path.join(workdir, named) if named else workdir
    if os.path.isdir(path):
        oy = os.path.join(path, "oy.toml")
        path = oy if os.path.isfile(oy) else os.path.join(path, "hub.toml")
    return path


def check(new: str, service: str, fallback: str) -> int:
    """NEW's `oy check-config` with the unit's file, environment and working directory: 0 ok (or NEW has no
    check-config, an oy before 0.6.13), 1 refused."""
    try:
        args, env, workdir = started(service, fallback)
    except Refused as e:
        print(f"refused: config: {e}", file=sys.stderr)
        return 1
    path = config_file(args, env, workdir)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **env}
    run = subprocess.run([new, "check-config", "--config", path], capture_output=True, text=True, env=env,
                         cwd=workdir if os.path.isdir(workdir) else "/", timeout=120)
    said = (run.stdout + run.stderr).strip()
    if run.returncode == 0:
        print(said)
        return 0
    if "usage: oy [--config" in said:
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
            args, env, workdir = started(argv[1], argv[2])
        except Refused as e:
            print(f"refused: {e}", file=sys.stderr)
            return 1
        return write_keys(config_file(args, env, workdir), dict(a.split("=", 1) for a in argv[3:]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
