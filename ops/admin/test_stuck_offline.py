"""Problems: the apps' stuck "Offline" reports (domain StuckOffline) under a title of their own, their trail readable."""
import json
import re
import subprocess
import unittest
from pathlib import Path

SRC = Path(__file__).with_name("app.js").read_text()


def node(js):
    return json.loads(subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout)


class StuckOfflineTests(unittest.TestCase):
    def test_title(self):
        start = SRC.index("const diagPayload")
        fn = SRC[start:SRC.index("// @diag-trail")]
        rows = [{"kind": "error", "payload": json.dumps({"domain": "StuckOffline", "code": "relaunched"})},
                {"kind": "error", "payload": json.dumps({"domain": "StuckOffline", "code": "running"})}]
        titles = node(fn + f"console.log(JSON.stringify({json.dumps(rows)}.map((d) => diagInfo(d))))")
        self.assertEqual([t["title"] for t in titles], ["Stuck offline (relaunched)", "Stuck offline (running)"])
        self.assertFalse(any(t["expected"] for t in titles), "a problem, not a count")

    def test_trail_readable(self):
        fn = re.search(r"// @diag-trail\n(.*?)// @end", SRC, re.S).group(1)
        details = "running: Offline 35 s on screen since 2027-01-15T08:00:02Z · opened: notification tap\n" \
                  "  -12.0 s phase active (back in front)\n   -3.1 s GET v1/inbox wait=0 [signed,ohttp] → 200 0.4 s"
        payloads = [{"domain": "StuckOffline", "code": "running", "app": "ios/202612071200", "os": "iOS 27.2",
                     "model": "iPhone18,1", "details": details},
                    {"domain": "HTTP", "code": "500", "details": "not a trail"}]
        text = node(fn + f"console.log(JSON.stringify(diagTrail({json.dumps(payloads)})))")
        lines = text.split("\n")
        self.assertEqual(lines[0], "running · ios/202612071200 · iOS 27.2 · iPhone18,1")
        self.assertEqual(lines[2], "  -12.0 s phase active (back in front)", "one event a line, not an escaped string")
        self.assertNotIn("not a trail", text)
        self.assertEqual(node(fn + "console.log(JSON.stringify(diagTrail([{domain: 'HTTP', code: '500'}])))"), "")


if __name__ == "__main__":
    unittest.main()
