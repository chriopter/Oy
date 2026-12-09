"""The Status card's services (admin.py service_units): with the services' runner loaded, the runner and the
configured units but the per-bot ones it replaced (a stopped fallback is never a service down); without it, as before."""
import tempfile
import unittest
from unittest.mock import patch

from test_detail import load_admin


class UnitsTests(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as d:
            self.admin = load_admin(d)

    def test_the_runner_in_place_of_the_bots_units(self):
        seen = []
        fake = lambda name: seen.append(name) or {"load": "loaded", "state": "active", "sub": "running"}  # noqa: E731
        configured = [{"label": "YoGPT", "unit": "yo-service@yogpt.service"}, {"label": "Other", "unit": "other.service"}]
        with patch.object(self.admin, "unit", fake):
            out = self.admin.service_units(configured, {"load": "loaded", "state": "active", "sub": "running"})
        self.assertEqual([u["label"] for u in out], ["Services runner", "Other"])
        self.assertTrue(out[0]["runner"])
        self.assertEqual(seen, ["other.service"], "the stopped fallback not even asked")

    def test_without_the_runner_the_units_as_before(self):
        fake = lambda name: {"load": "loaded", "state": "active", "sub": "running"}  # noqa: E731
        configured = [{"label": "YoGPT dev", "unit": "yo-service@yogptdev.service"}]
        with patch.object(self.admin, "unit", fake):
            for runner in ({"load": "not-found", "state": "inactive"}, None):
                out = self.admin.service_units(configured, runner)
                self.assertEqual([u["label"] for u in out], ["YoGPT dev"])


if __name__ == "__main__":
    unittest.main()
