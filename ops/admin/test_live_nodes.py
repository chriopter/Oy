"""The page's live stream with every node's Yos: the other members' through their oy-node-stats (/live, the read
key), whole events beside this hub's, each naming its node; a member that cannot be reached adds none."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_help import load
from testing import write_config

KEY = "ab" * 32


class Member(BaseHTTPRequestHandler):
    """A member's oy-node-stats: its keep-alive, then a Yo of hub-14, then holds the stream open."""
    keys = []
    hold = threading.Event()

    def log_message(self, *_):
        pass

    def do_GET(self):
        Member.keys.append((self.path, self.headers.get("Authorization")))
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.write(b':\n\ndata: {"k":"yo","n":"hub-14"}\n\n')
        self.wfile.flush()
        Member.hold.wait(5)


class LiveNodesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.member = ThreadingHTTPServer(("127.0.0.1", 0), Member)
        threading.Thread(target=self.member.serve_forever, daemon=True).start()
        self.addCleanup(self.member.server_close)
        self.addCleanup(self.member.shutdown)
        self.addCleanup(Member.hold.set)
        with open(os.path.join(self.tmp.name, "stats-read-live"), "w") as f:
            f.write(KEY + "\n")
        nodes = [{"id": "hub-12", "zone": "a", "stats": "local"}, {"id": "hub-14", "zone": "b", "stats": "127.0.0.1:%d" % self.member.server_address[1]},
                 {"id": "hub-15", "zone": "c", "stats": "127.0.0.1:9"}]
        env = patch.dict(os.environ, {"ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00",
                                      "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test", "STATE_DIRECTORY": self.tmp.name,
                                      "CREDENTIALS_DIRECTORY": self.tmp.name,
                                      "ADMIN_CONFIG": write_config(self.tmp.name, live={"nodes": nodes}, dev={"nodes": nodes})})
        env.start()
        self.addCleanup(env.stop)
        self.admin = load("admin")

    def test_each_other_members_yos_with_the_read_key_one_unreachable_adds_none(self):
        got, lock, gone, came = [], threading.Lock(), threading.Event(), threading.Event()
        self.addCleanup(gone.set)

        def write(b):
            got.append(b)
            came.set()
        self.assertEqual(self.admin.live_members("live", write, lock, gone), 2, "hub-14 and hub-15; this node's is its hub's")
        self.assertTrue(came.wait(5))
        self.assertEqual(got, [b'data: {"k":"yo","n":"hub-14"}\n\n'], "whole, the member's keep-alive left out")
        self.assertEqual(Member.keys, [("/live", f"Bearer {KEY}")])

    def test_none_without_the_read_key(self):
        os.remove(os.path.join(self.tmp.name, "stats-read-live"))
        self.assertEqual(self.admin.live_members("live", lambda b: None, threading.Lock(), threading.Event()), 0)

    def test_this_hubs_events_go_whole_its_keep_alive_a_ping(self):
        out = []
        self.admin.live_relay(io.BytesIO(b'data: {"k":"yo","n":"hub-12"}\n\n:\n\n'), out.append, threading.Lock())
        self.assertEqual(out, [b'data: {"k":"yo","n":"hub-12"}\n\n', self.admin.LIVE_PING + b"\n"])


if __name__ == "__main__":
    unittest.main()
