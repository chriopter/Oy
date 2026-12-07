"""The off-site copy ([backup] offsite): its credentials (from the operator's command, kept in memory or in a private
temporary file for rclone here) and `backup fetch --offsite`: the mesh's newest synced-state archive (the leader's,
OFFSITE/synced/), decrypted into the layout `oy backup export` reads (snapshot/app.db, no photos, no envelopes)."""

from __future__ import annotations

import os
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .config import Backup


class Failed(Exception):
    pass


def conf(b: Backup) -> str:
    """The off-site remote's rclone.conf, as the operator's command prints it (never written by oy-deploy)."""
    if not b.offsite_conf_command:
        raise Failed("[backup] offsite_conf_command: the command that prints the off-site rclone.conf is not set")
    r = subprocess.run(b.offsite_conf_command, capture_output=True, text=True, check=False)
    if r.returncode != 0 or not r.stdout.strip():
        raise Failed(f"offsite_conf_command failed (exit {r.returncode}): {r.stderr.strip()[-200:]}")
    return r.stdout if r.stdout.endswith("\n") else r.stdout + "\n"


@contextmanager
def rclone_env(b: Backup):
    """An environment for rclone here with the off-site credentials in a 0600 file of a 0700 temporary directory,
    deleted on the way out."""
    with tempfile.TemporaryDirectory(prefix="oy-offsite-") as d:
        path = Path(d) / "rclone.conf"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(conf(b))
        yield {**os.environ, "RCLONE_CONFIG": str(path)}


def rclone(env, *args) -> str:
    r = subprocess.run(["rclone", *args], env=env, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise Failed(f"rclone {args[0]}: exit {r.returncode}: {r.stderr.strip()[-300:]}")
    return r.stdout


def decrypt(identity: str, src: Path, dst: Path) -> None:
    with open(dst, "wb") as out:
        r = subprocess.run(["age", "-d", "-i", identity, str(src)], stdout=out, stderr=subprocess.PIPE, check=False)
    if r.returncode != 0:
        raise Failed(f"{src.name}: does not decrypt: {r.stderr.decode(errors='replace').strip()[-200:]}")


def newest(names: list[str]) -> str | None:
    """The newest archive of a listing: the names carry their UTC time first (oy-synced-<time>-<node>)."""
    names = sorted(n for n in names if n.startswith("oy-synced-") and n.endswith(".tar.zst.age"))
    return names[-1] if names else None


def fetch(b: Backup, dest: Path, name: str | None = None, say=print) -> dict:
    """The mesh's newest (or `name`) synced-state archive off site, decrypted into dest: etc/, snapshot/ (app.db, its
    manifest and marker). Whichever node led the mesh wrote it."""
    identity = str(Path(b.identity).expanduser())
    off = f"{b.offsite.rstrip('/')}/synced"
    with rclone_env(b) as env:
        if not name:
            name = newest(rclone(env, "lsf", "--files-only", off).split())
            if not name:
                raise Failed(f"no synced-state archive in {off}")
        rclone(env, "copyto", f"{off}/{name}", str(dest / name))
    with subprocess.Popen(["age", "-d", "-i", identity, str(dest / name)], stdout=subprocess.PIPE) as dec, \
            subprocess.Popen(["zstd", "-d", "-q"], stdin=dec.stdout, stdout=subprocess.PIPE) as unz:
        dec.stdout.close()
        tar = subprocess.run(["tar", "-x", "-C", str(dest)], stdin=unz.stdout, check=False)
    (dest / name).unlink()
    if dec.returncode or unz.returncode or tar.returncode:
        raise Failed(f"{name}: could not decrypt (age {dec.returncode}, zstd {unz.returncode}, tar {tar.returncode})")
    if not (dest / "snapshot" / "app.db").is_file() or not (dest / "etc").is_dir():
        raise Failed(f"{name}: no snapshot/app.db or etc/ in it")
    say(f"{name} -> {dest}/etc, {dest}/snapshot (synced state only: no photos, no waiting envelopes)")
    return {"name": name}
