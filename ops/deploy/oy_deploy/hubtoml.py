"""Top-level keys into a node's existing hub.toml, TOML-aware: oy-deploy's service keys (8 Dec: keys put by hand in
front of [limits] landed in [killswitch], and the next start refused, 72 times). Runs on the node (python3 -I, the
standard library only; steps.service_keys sends this file):

  python3 hubtoml.py FILE KEY=VALUE...      (values are strings)

A key at the top level with the same value: nothing to do. With another value, or inside a table: refused, nothing
written (the operator decides). The missing keys go before the first table header; written only when the result
parses, holds them at the top level and nothing else differs (compared as TOML), renamed over the file in one step
with its owner and mode."""

import os
import re
import sys
import tomllib


class Refused(Exception):
    pass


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
    first = re.search(r"(?m)^[ \t]*\[", text)
    at = first.start() if first else len(text)
    head = text[:at] if not text[:at] or text[:at].endswith("\n") else text[:at] + "\n"
    block = "".join(f"{k} = {string(v)}\n" for k, v in missing.items())
    new_text = head + block + ("\n" if first else "") + text[at:]
    new = tomllib.loads(new_text)
    if any(new.get(k) != v for k, v in missing.items()):
        raise Refused("the keys would not be at the top level")
    if {k: v for k, v in new.items() if k not in missing} != old:
        raise Refused("something else in the file would change")
    return new_text, list(missing)


def string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main(argv: list[str]) -> int:
    if len(argv) < 2 or any("=" not in a for a in argv[1:]):
        print(__doc__, file=sys.stderr)
        return 2
    path, keys = argv[0], dict(a.split("=", 1) for a in argv[1:])
    with open(path) as f:
        text = f.read()
    try:
        new_text, added = merge(text, keys)
    except (Refused, tomllib.TOMLDecodeError) as e:
        print(f"refused: {path}: {e}", file=sys.stderr)
        return 1
    if not added:
        print(f"{path}: the service keys are there")
        return 0
    st = os.stat(path)
    tmp = os.path.join(os.path.dirname(path) or ".", f".{os.path.basename(path)}.new")
    with open(tmp, "w") as f:
        f.write(new_text)
    os.chmod(tmp, st.st_mode & 0o7777)
    if os.geteuid() == 0:
        os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, path)
    print(f"{path}: {', '.join(added)} added at the top level; the rest unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
