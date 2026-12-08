import os
import stat
import tempfile
import unittest
from unittest import mock

import oy_status

STATUS = {"id": "hub-1", "zone": "cdg", "role": "leader", "lag": 0, "members": [
    {"id": "hub-1", "zone": "cdg", "reachable": True, "retired": False},
    {"id": "hub-12", "zone": "nbg1", "reachable": True, "retired": False},
    {"id": "hub-3", "zone": "hel1", "reachable": False, "retired": False},
    {"id": "hub-14", "zone": "ams", "reachable": True, "retired": False},
    {"id": "hub-15", "zone": "ams", "reachable": True, "retired": True}]}


class OyStatusTest(unittest.TestCase):
    def test_members_as_the_mesh_cards_peers(self):
        last_ok = {"hub-3": 500}
        m = oy_status.mesh(STATUS, 1000, last_ok, "abc1234 (oy 0.1.0, murmur fc12556)")
        self.assertEqual((m["node"], m["at_ms"], m["version"], m["role"]), ("cdg", 1000, "abc1234 (oy 0.1.0, murmur fc12556)", "leader"))
        self.assertEqual(sorted(m["peers"]), ["ams/hub-14", "ams/hub-15", "hel1", "nbg1"])
        self.assertEqual(m["peers"]["nbg1"]["online"], True)
        self.assertEqual(m["peers"]["nbg1"]["last_ok_ms"], 1000)
        # Down: since when it was last seen up, and why.
        self.assertEqual((m["peers"]["hel1"]["online"], m["peers"]["hel1"]["last_ok_ms"]), (False, 500))
        self.assertEqual(m["peers"]["hel1"]["error"], "not reachable from here")
        self.assertEqual((m["peers"]["ams/hub-15"]["online"], m["peers"]["ams/hub-15"]["error"]), (False, "retired"))

    def test_a_node_no_longer_in_its_member_list(self):
        m = oy_status.mesh({"id": "hub-9", "zone": "x", "members": []}, 1, {}, None)
        self.assertEqual((m["node"], m["peers"]), ("x", {}))

    def test_an_upgraded_oy_shows_its_new_version_in_the_next_round(self):
        """After an oy upgrade the page showed the version the unit started with until the unit was restarted."""
        with tempfile.TemporaryDirectory() as d:
            oy = os.path.join(d, "oy")

            def install(ver: str):  # as an upgrade does: a new file moved over the old one
                new = oy + ".new"
                with open(new, "w") as f:
                    f.write(f"#!/bin/sh\necho 'oy {ver} (oy abc{ver.replace('.', '')}) murmur f369b91 wire 2'\n")
                os.chmod(new, stat.S_IRWXU)
                os.replace(new, oy)

            def shown() -> str:
                with open(os.path.join(d, "version")) as f:
                    return f.read().strip()

            install("0.6.10")
            with mock.patch.object(oy_status, "OY", oy):
                ver = oy_status.Version(d)
                self.assertEqual(ver.current(), "abc0610 (oy 0.6.10, murmur f369b91)")
                self.assertEqual(shown(), "abc0610 (oy 0.6.10, murmur f369b91)")
                with mock.patch.object(oy_status, "version", wraps=oy_status.version) as run:
                    ver.current()
                    run.assert_not_called()  # unchanged binary: a stat only, no `oy --version` every round
                install("0.6.11")
                self.assertEqual(ver.current(), "abc0611 (oy 0.6.11, murmur f369b91)")
                self.assertEqual(shown(), "abc0611 (oy 0.6.11, murmur f369b91)")
                os.remove(oy)  # mid-replace: the last version stays, and it is tried again next round
                self.assertEqual(ver.current(), "abc0611 (oy 0.6.11, murmur f369b91)")
                install("0.6.12")
                self.assertEqual(ver.current(), "abc0612 (oy 0.6.12, murmur f369b91)")


if __name__ == "__main__":
    unittest.main()
