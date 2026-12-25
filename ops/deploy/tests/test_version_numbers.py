"""0.10.0 comes after 0.9.2, though not as text: what looks at a version compares numbers, or none at all."""
import importlib.util
import subprocess
from pathlib import Path

import pytest

from oy_deploy import run, steps

NINE = "oy 0.9.2 (oy " + "a" * 40 + ") murmur " + "1" * 40 + " wire 2"
TEN = "oy 0.10.0 (oy " + "b" * 40 + ") murmur " + "2" * 40 + " wire 2"


def test_the_version_is_shown_whole():
    assert run.version(TEN) == "0.10.0 (bbbbbbb)"
    assert run.version(NINE) == "0.9.2 (aaaaaaa)"


@pytest.mark.parametrize("old, new, allowed", [
    (NINE, TEN, True), (TEN, NINE, True),
    # The wire version is a number of its own, compared whole.
    (NINE, TEN.replace("wire 2", "wire 20"), False),
])
def test_the_wire_version_decides_who_runs_beside_whom(tmp_path, old, new, allowed):
    for name, text in (("old", old), ("new", new)):
        (tmp_path / name).write_text(f"#!/bin/sh\necho '{text}'\n")
        (tmp_path / name).chmod(0o755)
    script = "set -eu\n" + steps.same_wire(str(tmp_path / "old"), str(tmp_path / "new"))
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert (done.returncode == 0) == allowed, done.stderr


def test_murmurs_newest_release_is_the_highest_number(monkeypatch):
    path = Path(__file__).resolve().parents[3] / "dev" / "watch-pins.py"
    spec = importlib.util.spec_from_file_location("watch_pins", path)
    pins = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pins)
    tags = ["v0.9.2", "v0.10.0", "v0.9.10", "v0.10.0-rc1"]
    monkeypatch.setattr(pins, "remote", lambda *_: [["0" * 40, "refs/tags/" + t] for t in tags])
    assert pins.newest_tag("https://example.org/x") == "v0.10.0"
