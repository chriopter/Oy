import unittest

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


if __name__ == "__main__":
    unittest.main()
