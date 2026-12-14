#!/usr/bin/env python3
"""The collector's (users.py) cost on a data dir made by bench_data.py: CPU seconds and peak memory of each run, as
the timer runs it, and with ADMIN_PROFILE=1 the slowest parts.

  bench_collector.py BENCH_DIR [--runs 3] [--users users.py]"""

import argparse
import os
import resource
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("bench")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--users", default=str(HERE.parent / "users.py"))
    ap.add_argument("--env", action="append", default=[], help="NAME=VALUE for the collector")
    a = ap.parse_args()
    bench = Path(a.bench).resolve()
    (bench / "run").mkdir(exist_ok=True)
    (bench / "state").mkdir(exist_ok=True)
    env = {**os.environ, "ADMIN_CONFIG": str(bench / "admin.toml"), "ADMIN_USERS_FILE": str(bench / "run" / "users.json"),
           "ADMIN_LEVELS_DIR": str(bench / "state"), "ADMIN_REQUEST_FILE": str(bench / "run" / "want"),
           "ADMIN_UPDATES_APT_COMMAND": "true", "ADMIN_UPDATES_UNAME_COMMAND": "true",
           "ADMIN_UPDATES_UPGRADE_TIMER_COMMAND": "true", "STATE_DIRECTORY": str(bench / "state")}
    env.update(dict(x.split("=", 1) for x in a.env))
    for i in range(a.runs):
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        t = time.monotonic()
        r = subprocess.run([sys.executable, "-I", a.users], env=env, capture_output=True, text=True)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime)
        print(f"run {i + 1}: {time.monotonic() - t:.2f} s wall, {cpu:.2f} s CPU, peak RSS {after.ru_maxrss / 1024:.0f} MB"
              f" (of all runs so far), exit {r.returncode}")
        if r.stderr.strip():
            print(r.stderr.strip()[-2000:])
    out = bench / "run" / "users.json"
    print(f"users.json {out.stat().st_size / 1e3:.0f} KB" if out.exists() else "no users.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
