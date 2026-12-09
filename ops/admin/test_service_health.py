"""The services' health (users.py service_health): per service and node its instance, the Yos to it answered and
not in 24 hours, per hour; fine, degraded or not answering; counts only."""
import sqlite3
import unittest

import users

NOW = 1_800_000_000_000
H = 3_600_000
SCHEMA = """CREATE TABLE service (name TEXT PRIMARY KEY, app TEXT, args TEXT, enabled INTEGER, changed_at INTEGER);
CREATE TABLE service_instance (service TEXT, node TEXT, device INTEGER, link TEXT, link_until INTEGER, seen_at INTEGER);
CREATE TABLE service_claim (service TEXT, id TEXT, node TEXT, round INTEGER, lease INTEGER, until INTEGER, done INTEGER);"""


def db(instances, claims, services=("ping",)):
    c = sqlite3.connect(":memory:")
    c.executescript(SCHEMA)
    c.executemany("INSERT INTO service VALUES (?, 'yo', '[]', 1, 0)", [(s,) for s in services])
    c.execute("INSERT INTO service VALUES ('off', 'yo', '[]', 0, 0)")
    c.executemany("INSERT INTO service_instance VALUES (?, ?, ?, ?, NULL, ?)", instances)
    c.executemany("INSERT INTO service_claim VALUES (?, ?, 'hub-2', 1, 0, ?, ?)", claims)
    return c


UP = [("ping", n, 1, None, NOW - 5000) for n in ("hub-2", "hub-4", "hub-5")]


class HealthTests(unittest.TestCase):
    def test_fine_everywhere(self):
        out = users.service_health(db(UP, [("ping", "a", NOW - 90 * 60_000, 1), ("ping", "b", NOW - 30 * H, 1)]), NOW,
                                   ["hub-2", "hub-4", "hub-5"])
        self.assertEqual((out["fine"], out["total"], out["state"]), (1, 1, "ok"))
        s = out["services"][0]
        self.assertEqual([n["state"] for n in s["nodes"]], ["up", "up", "up"])
        self.assertEqual((s["answered"], s["unanswered"]), (1, 0), "a day back only")
        self.assertEqual(s["hours"][21], [1, 0], "the hour before last (NOW starts an hour; by its lease's start)")
        self.assertNotIn("id", str(s.keys()))

    def test_a_node_down_or_linking_or_a_yo_unanswered_degrades(self):
        down = [UP[0], UP[1], ("ping", "hub-5", 1, None, NOW - 200_000)]
        self.assertEqual(users.service_health(db(down, []), NOW, ["hub-2", "hub-4", "hub-5"])["services"][0]["state"], "warn")
        linking = [UP[0], UP[1], ("ping", "hub-5", None, "code", NOW - 1000)]
        out = users.service_health(db(linking, []), NOW, ["hub-2", "hub-4", "hub-5"])
        self.assertEqual([n["state"] for n in out["services"][0]["nodes"]][2], "linking")
        self.assertEqual(out["state"], "warn")
        missed = users.service_health(db(UP, [("ping", "a", NOW - 10 * 60_000, 0)]), NOW, ["hub-2", "hub-4", "hub-5"])
        self.assertEqual((missed["state"], missed["services"][0]["unanswered"]), ("warn", 1))
        old = users.service_health(db(UP, [("ping", "a", NOW - 5 * H, 0)]), NOW, ["hub-2", "hub-4", "hub-5"])
        self.assertEqual(old["state"], "ok", "an unanswered Yo hours ago: counted, not degraded now")
        pending = users.service_health(db(UP, [("ping", "a", NOW + 20_000, 0)]), NOW)
        self.assertEqual((pending["services"][0]["open"], pending["services"][0]["unanswered"]), (1, 0))

    def test_nothing_answers_and_a_node_without_its_instance(self):
        out = users.service_health(db([], [], ("ping", "bot")), NOW, ["hub-2"])
        self.assertEqual((out["fine"], out["total"], out["state"]), (0, 2, "bad"))
        self.assertEqual(out["services"][0]["nodes"], [{"node": "hub-2", "seen_at": None, "state": "down"}])

    def test_no_services(self):
        self.assertIsNone(users.service_health(sqlite3.connect(":memory:"), NOW))
        c = sqlite3.connect(":memory:")
        c.executescript(SCHEMA)
        self.assertIsNone(users.service_health(c, NOW))


if __name__ == "__main__":
    unittest.main()
