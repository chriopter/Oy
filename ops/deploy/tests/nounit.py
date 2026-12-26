"""A `systemctl` that knows no unit (`show`: LoadState=not-found), for the steps that run nodeconf.py for real: a test
needs no system manager (a container or sandbox without one)."""

import os
from pathlib import Path


def env(tmp_path: Path) -> dict:
    """The environment for a step's `bash -c`: PATH with the stub first."""
    stub = tmp_path / "nounit-bin"
    stub.mkdir(exist_ok=True)
    (stub / "systemctl").write_text('#!/bin/sh\ncase "$1" in show) echo LoadState=not-found ;; *) exit 1 ;; esac\n')
    (stub / "systemctl").chmod(0o755)
    return {**os.environ, "PATH": f"{stub}:{os.environ['PATH']}"}


def write(path, text: str) -> None:
    """A program at `path`."""
    path.write_text(text)
    path.chmod(0o755)
