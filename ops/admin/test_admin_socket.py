"""The hub's local admin socket (YO_ADMIN_SOCKET, issue #20): an environment with admin_socket sends its admin routes
through it and needs no token; without, the token as before."""
from http.server import BaseHTTPRequestHandler
import os
import socketserver
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_help import load
from testing import write_config


class FakeHub(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *_):
        pass

    def do_GET(self):
        FakeHub.seen.append((self.path, self.headers.get("Yo-Admin-Token")))
        body = b'[{"name":"Support"}]' if self.path.startswith("/v1/admin/reserved") else b'data: {"k":"yo"}\n\n'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class UnixHub(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        request, _ = super().get_request()
        return request, ("local", 0)


class AdminSocketTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "admin.sock")
        env = patch.dict(os.environ, {"ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00",
                                      "ACCESS_TEAM": "invalid", "ACCESS_AUD": "test", "STATE_DIRECTORY": self.dir.name,
                                      "OY_ADMIN_TOKEN_LIVE": "", "OY_ADMIN_TOKEN_DEV": "",
                                      "ADMIN_CONFIG": write_config(self.dir.name, live={"admin_socket": self.path})})
        env.start()
        self.addCleanup(env.stop)
        self.admin = load("admin")
        self.hub = UnixHub(self.path, FakeHub)
        self.addCleanup(self.hub.server_close)
        self.addCleanup(self.hub.shutdown)
        threading.Thread(target=self.hub.serve_forever, daemon=True).start()
        FakeHub.seen.clear()

    def test_through_the_socket_without_a_token(self):
        admin = self.admin
        self.assertEqual(admin.reserved_request("live"), [{"name": "Support"}])
        stream = admin.live_stream("live")
        self.assertEqual(stream.readline(), b'data: {"k":"yo"}\n')
        self.assertEqual(FakeHub.seen, [("/v1/admin/reserved", None), ("/v1/admin/live", None)])

    def test_a_socket_out_of_reach_falls_back_to_the_token_during_the_change(self):
        """A hub not yet restarted with oy-deploy's drop-in: its socket is there but not the page's to open (or not
        there at all); the page uses the token while the hub still has one, and the socket once it may."""
        admin = self.admin
        with patch.object(admin.os, "access", lambda path, mode: False):
            with self.assertRaises(ValueError):
                admin.hub_admin("live")  # no token left either: says so
            with patch.dict(os.environ, {"OY_ADMIN_TOKEN_LIVE": "secret"}):
                self.assertEqual(admin.hub_admin("live")[1], {"Yo-Admin-Token": "secret"})
                self.assertEqual(admin.hub_socket("http://localhost:8080"), "")
        self.assertEqual(admin.hub_admin("live")[1], {})
        self.assertEqual(admin.hub_socket("http://localhost:8080"), self.path)

    def test_without_a_socket_the_token_is_still_needed(self):
        admin = self.admin
        with self.assertRaises(ValueError):
            admin.reserved_request("dev")
        with patch.dict(os.environ, {"OY_ADMIN_TOKEN_DEV": "secret"}):
            self.assertEqual(admin.hub_admin("dev"), ("http://localhost:8090/v1/admin/", {"Yo-Admin-Token": "secret"}))


if __name__ == "__main__":
    unittest.main()
