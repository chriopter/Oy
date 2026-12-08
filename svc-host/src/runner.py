"""One process per bot, started once: `python3 -I -B runner.py yo/ping/ping.py`, its listening socket from systemd
(fd 3, `Accept=no`). The script is read and its modules imported once; every event is answered by a fork of this
process, so each still starts clean, remembers nothing, and dies alone, but without a Python of its own to start.
One connection is one event: a JSON object in, until the other side stops writing; the script's JSON list out."""
import ast
import builtins
import importlib
import io
import os
import signal
import socket
import sys
import time
from pathlib import Path

# As a script started for one connection was bounded (RuntimeMaxSec=45s, LimitCPU=5): a fork lives 45 s at most,
# from the connection on (one is started ahead and used within 30 s), and takes 5 s of the processor at most.
TIME = float(sys.argv[2]) if len(sys.argv) > 2 else 45.0
CPU = 5.0
TICK = os.sysconf("SC_CLK_TCK")
# Forks at once: the executor asks with 16 at most, one more is started ahead; more wait in the backlog.
AT_ONCE = 24


def preload(source):
    """The modules the script imports at its top, imported here once: every fork has them."""
    for node in ast.parse(source).body:
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names = [node.module]
        for name in names:
            try:
                importlib.import_module(name)
            except Exception:
                pass  # the fork fails as the script would have


def used(pid):
    """Seconds of the processor a fork has taken, 0 once it is gone."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return 0.0
    return (int(fields[11]) + int(fields[12])) / TICK


def answer(connection, listener, code, path):
    """In the fork: the event as stdin, the answer to stdout, the script run as `__main__`. Never returns."""
    status = 1
    try:
        listener.close()
        fd = connection.detach()
        os.dup2(fd, 0)
        os.dup2(fd, 1)
        os.close(fd)
        # What a script says beside its answer goes nowhere (the runner's own errors go to the journal).
        nothing = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nothing, 2)
        os.close(nothing)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        try:
            # Short of memory, a fork goes first, not the runner.
            Path("/proc/self/oom_score_adj").write_text("1000")
        except OSError:
            pass
        sys.stdin = io.TextIOWrapper(io.FileIO(0, "r", closefd=False), encoding="utf-8")
        sys.stdout = io.TextIOWrapper(io.FileIO(1, "w", closefd=False), encoding="utf-8")
        sys.argv = [str(path)]
        try:
            exec(code, {"__name__": "__main__", "__file__": str(path), "__builtins__": builtins})
            status = 0
        except SystemExit as end:
            status = end.code if isinstance(end.code, int) else (0 if end.code is None else 1)
        sys.stdout.flush()
    except BaseException:
        status = 1
    finally:
        os._exit(status)


def main():
    path = Path(sys.argv[1]).resolve()
    source = path.read_text()
    code = compile(source, str(path), "exec")
    preload(source)
    if os.environ.get("LISTEN_FDS") != "1":
        sys.exit("no socket from systemd (LISTEN_FDS=1, fd 3)")
    # Family, type and protocol given: nothing is asked of the socket that the sandbox forbids.
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM, 0, fileno=3)
    listener.settimeout(1)
    forks = {}
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    def reap():
        while forks:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                forks.clear()
                return
            if pid == 0:
                break
            forks.pop(pid, None)
        now = time.monotonic()
        for pid, until in list(forks.items()):
            if now > until or used(pid) > CPU:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                forks[pid] = now + 60  # reaped once it is gone

    while True:
        reap()
        if len(forks) >= AT_ONCE:
            time.sleep(0.01)
            continue
        try:
            connection, _ = listener.accept()
        except TimeoutError:
            continue
        except InterruptedError:
            continue
        pid = os.fork()
        if pid == 0:
            answer(connection, listener, code, path)
        connection.close()
        forks[pid] = time.monotonic() + TIME


if __name__ == "__main__":
    main()
