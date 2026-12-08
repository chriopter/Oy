"""`python3 -m unittest svc-host/test_runner.py`: a service's script as `oy service-script` runs it (src/runner.py, spec
4.5): loaded once, each event in a fork of it, as if started anew; one that fails, loops or eats the processor ends
alone. With OY_BIN (an oy), through `oy service-script` itself; else runner.py directly."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parent / "src" / "runner.py"
OY = os.environ.get("OY_BIN")


class Runner:
    """A listening socket as fd 3, as the node's runner gives it. Asked as `oy service-host` asks: a connection, the
    event, the end of writing, the answer up to the end."""

    def __init__(self, path, *more):
        self.folder = tempfile.TemporaryDirectory()
        self.socket = str(Path(self.folder.name) / "script.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(self.socket)
        listener.listen(64)
        fd = listener.fileno()
        command = [OY, "service-script"] if OY else [sys.executable, "-I", "-B", str(RUNNER)]
        self.process = subprocess.Popen(
            [*command, str(path), *more], pass_fds=[fd], preexec_fn=lambda: os.dup2(fd, 3),
            env={"LISTEN_FDS": "1", "OY_SVC_PYTHON": sys.executable}, stderr=subprocess.DEVNULL)
        listener.close()

    def ask(self, event, end=True, timeout=30):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(self.socket)
            said = b""
            # A script need not read what it is asked: it may end before, and that is the end.
            try:
                connection.sendall(json.dumps(event).encode() + b"\n")
                if end:
                    connection.shutdown(socket.SHUT_WR)
            except (BrokenPipeError, ConnectionResetError):
                pass
            try:
                while chunk := connection.recv(1 << 16):
                    said += chunk
            except ConnectionResetError:
                pass
            return said

    def close(self):
        self.process.terminate()
        self.process.wait(10)
        self.folder.cleanup()


class TheRunner(unittest.TestCase):
    def runner(self, path, *more):
        runner = Runner(path, *more)
        self.addCleanup(runner.close)
        return runner

    def script(self, code):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "x.py"
        path.write_text(code)
        return path

    def test_each_event_is_answered(self):
        runner = self.runner(self.script(
            "import json, sys\nevent = json.load(sys.stdin)\nprint(json.dumps([{'send': event['kind']}]))\n"))
        self.assertEqual([json.loads(runner.ask({"kind": k})) for k in ("yo", "picture")],
                         [[{"send": "yo"}], [{"send": "picture"}]])

    def test_nothing_is_remembered_from_one_event_to_the_next(self):
        runner = self.runner(self.script(
            "import json, random, sys\nevent = json.load(sys.stdin)\n"
            "random.seen = getattr(random, 'seen', 0) + 1\nprint(json.dumps([random.seen]))\n"))
        self.assertEqual([json.loads(runner.ask({})) for _ in range(5)], [[1]] * 5)

    def test_a_script_that_fails_fails_alone(self):
        runner = self.runner(self.script(
            "import json, sys\nevent = json.load(sys.stdin)\nif event['kind'] == 'crash':\n    1 / 0\n"
            "if event['kind'] == 'exit':\n    print('[1]')\n    sys.exit(3)\nprint('[]')\n"))
        self.assertEqual(runner.ask({"kind": "crash"}), b"")
        self.assertEqual(runner.ask({"kind": "exit"}), b"[1]\n")
        self.assertEqual(runner.ask({"kind": "yo"}), b"[]\n")

    def test_a_fork_is_ended_in_time(self):
        runner = self.runner(self.script(
            "import json, sys\nevent = json.load(sys.stdin)\nx = 1\nwhile x:\n    x += 1\n"), "2")
        start = time.monotonic()
        self.assertEqual(runner.ask({}, end=False), b"")  # never told the end: ended after 2 s
        self.assertLess(time.monotonic() - start, 5)
        start = time.monotonic()
        self.assertEqual(runner.ask({}), b"")  # endless: ended after 2 s, or 5 s of the processor
        self.assertLess(time.monotonic() - start, 5)
        self.assertIsNone(runner.process.poll())

    def test_a_fork_takes_5_seconds_of_the_processor_at_most(self):
        runner = self.runner(self.script("x = 1\nwhile x:\n    x += 1\n"), "60")
        start = time.monotonic()
        self.assertEqual(runner.ask({}), b"")
        self.assertLess(time.monotonic() - start, 9)
        self.assertIsNone(runner.process.poll())


if __name__ == "__main__":
    unittest.main()
