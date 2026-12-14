#!/usr/bin/env python3
"""An Oy node's status for the admin page, in the files the page reads for an environment (its status_dir:
status.json, version): the hub's `oy status --json` every few seconds, as the hub's own user (its admin socket
answers only that user). Python's standard library only. Unit: oy-admin-status.service (oy-deploy admin).

The Mesh card shows this node and the mesh's other members, each line up when the member is reachable from here
(Murmur's own liveness: no round trips are measured, so the lines carry none). Members are named by their zone
(cdg, nbg1, ...), the card's short labels; a zone with more than one member names them zone/id.

  oy_status.py OUT_DIR       writes OUT_DIR/status.json and OUT_DIR/version, until stopped
  oy_status.py --once DIR    one round, for a check by hand
"""

import json
import os
import re
import subprocess
import sys
import time

OY = os.environ.get("OY_BIN", "/opt/yo/oy")
CONFIG = os.environ.get("OY_HUB_CONFIG", "/etc/oy/hub.toml")
EVERY = float(os.environ.get("OY_STATUS_EVERY", "3"))
# While nobody looks at the page (its marker, touched by the page on every look, older than VIEWED_FOR): every
# EVERY_IDLE only. A small node runs this for each environment; `oy status` asks the leader each time.
EVERY_IDLE = float(os.environ.get("OY_STATUS_EVERY_IDLE", "30"))
VIEWED = os.environ.get("OY_STATUS_VIEWED", "/run/yo-admin-request/viewed")
VIEWED_FOR = 120


def viewed(now: float | None = None) -> bool:
    try:
        return (time.time() if now is None else now) - os.stat(VIEWED).st_mtime < VIEWED_FOR
    except OSError:
        return False


def pause(started: float) -> None:
    """Until the next round: EVERY while the page is looked at, else EVERY_IDLE (a look ends the wait within 1 s)."""
    while True:
        waited = time.monotonic() - started
        if waited >= EVERY_IDLE or (waited >= EVERY and viewed()):
            return
        time.sleep(min(1.0, max(0.1, EVERY - waited)))
VERSION = re.compile(r"oy (\S+) \(oy (\S+)\) murmur (\S+)")


def write(path: str, data: str) -> None:
    tmp = path + ".new"
    with open(tmp, "w") as f:
        f.write(data)
    os.chmod(tmp, 0o644)  # node names and zones only: the admin page's user reads them
    os.replace(tmp, path)


def version() -> str | None:
    """"REV (oy VERSION, murmur REV)": the admin's footer shows the first word, as it did for the legacy hub."""
    try:
        out = subprocess.run([OY, "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = VERSION.search(out)
    return f"{m[2]} (oy {m[1]}, murmur {m[3]})" if m else out or None


class Version:
    """The oy version in OUT_DIR/version, read again whenever the binary changed: an upgrade replaces it (another inode,
    time or size), so the page never shows the release the unit started with. Only a stat per round otherwise."""

    def __init__(self, out_dir: str):
        self.path = os.path.join(out_dir, "version")
        self.key = None
        self.rev = None

    def current(self) -> str | None:
        try:
            st = os.stat(OY)
            key = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            key = None
        if key is not None and key == self.key:
            return self.rev
        rev = version()
        if rev:
            if rev != self.rev:
                write(self.path, rev + "\n")
            self.key, self.rev = key, rev  # not taken while it fails (mid-replace): tried again next round
        return self.rev


def names(members: list) -> dict:
    """Member id -> the card's name: its zone, or zone/id where a zone has more than one member."""
    zones = {}
    for m in members:
        zones.setdefault(m.get("zone") or m.get("id"), []).append(m.get("id"))
    return {m.get("id"): (m.get("zone") or m.get("id")) if len(zones[m.get("zone") or m.get("id")]) == 1
            else f"{m.get('zone')}/{m.get('id')}" for m in members}


def mesh(status: dict, now_ms: int, last_ok: dict, rev: str | None) -> dict:
    """The mesh status the page reads: {node, at_ms, version, peers: {name: {online, rtt_ms, last_ok_ms,
    error}}}, plus the hub's own role and lag."""
    members = status.get("members") or []
    me = status.get("id")
    if not any(m.get("id") == me for m in members):
        members = members + [{"id": me, "zone": status.get("zone") or me}]
    label = names(members)
    peers = {}
    for m in members:
        if m.get("id") == me:
            continue
        online = bool(m.get("reachable")) and not m.get("retired")
        if online:
            last_ok[m["id"]] = now_ms
        error = None if online else "retired" if m.get("retired") else "not reachable from here"
        peers[label[m["id"]]] = {"online": online, "rtt_ms": None, "last_ok_ms": last_ok.get(m["id"]), "error": error,
                                 "id": m["id"], "zone": m.get("zone")}
    return {"node": label[me], "at_ms": now_ms, "version": rev, "peers": peers,
            "id": me, "role": status.get("role"), "lag": status.get("lag")}


TABLE_LINE = re.compile(r"^(?P<name>[^:\s]+): (?P<type>\w+)(?: \((?P<how>[^)]*)\))?"
                        r"(?:, parity (?P<copies>\d+) nodes? in (?P<zones>\d+) zones?)?")


def tables(status: dict) -> dict:
    """The tables' types as Murmur runs them (`oy status`'s "tables", one line each: "message: stray (listed,
    stray.db), parity 2 nodes in 2 zones, ..."): {name: {type, file, copies, zones}}; the page's Database widget."""
    out = {}
    for line in status.get("tables") or []:
        m = TABLE_LINE.match(str(line))
        if not m:
            continue
        how = [x.strip() for x in (m["how"] or "").split(",")]
        out[m["name"]] = {"type": m["type"], "file": next((x for x in how if x.endswith(".db")), None),
                          **({"copies": int(m["copies"]), "zones": int(m["zones"])} if m["copies"] else {})}
    return out


def once(out_dir: str, last_ok: dict, rev: str | None) -> bool:
    status, why = None, ""
    try:
        run = subprocess.run([OY, "status", "--json", "--config", CONFIG], capture_output=True, text=True, timeout=15)
        why = run.stderr.strip()[:200]
        status = json.loads(run.stdout) if run.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError) as e:
        why = str(e)[:200]
    if not isinstance(status, dict) or not status.get("id"):
        # No answer: the file is left as it was, and the page turns the card red once it is 10 s old.
        print(f"oy-admin-status: no status from {OY}: {why}", file=sys.stderr, flush=True)
        return False
    write(os.path.join(out_dir, "status.json"), json.dumps(mesh(status, int(time.time() * 1000), last_ok, rev)))
    if status.get("tables"):
        write(os.path.join(out_dir, "tables.json"), json.dumps(tables(status)))
    return True


def main(argv: list) -> int:
    loop = not (argv and argv[0] == "--once")
    args = argv[1:] if not loop else argv
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out_dir = args[0]
    ver = Version(out_dir)
    last_ok = {}
    if not loop:
        return 0 if once(out_dir, last_ok, ver.current()) else 1
    while True:
        started = time.monotonic()
        once(out_dir, last_ok, ver.current())
        pause(started)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
