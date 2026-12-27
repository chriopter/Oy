"""Every node's own numbers for the Mesh card: oy_node_stats.py (counts from local.db, the probes' slots, the
read-only socket), admin.py's fetch of all of them, and the card's pure view (app.js, run in node)."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import urllib.request
from unittest.mock import patch

from testing import write_config

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("oy_node_stats", HERE / "oy_node_stats.py")
ns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ns)
HOUR = 500_000
NOW = HOUR * 3_600_000 + 1_800_000


APT_OUT = """Listing...
libc6/noble-updates,noble-security 2.39-0ubuntu8.7 amd64 [upgradable from: 2.39-0ubuntu8.6]
dbus/noble-security 1.14.10-4ubuntu4.2 amd64 [upgradable from: 1.14.10-4ubuntu4.1]
snapd/noble-updates 2.68 amd64 [upgradable from: 2.67]
"""


class UpdatesTests(unittest.TestCase):
    def test_security_ones_from_apt_list(self):
        self.assertEqual(ns.upgradable(APT_OUT), {"libc6": True, "dbus": True, "snapd": False})

    def test_first_seen_kept_new_now_installed_gone(self):
        self.assertEqual(ns.first_seen({"libc6": True, "dbus": True, "snapd": False}, {"libc6": 100.0, "openssl": 50.0}, 900.0),
                         {"libc6": 100.0, "dbus": 900.0})

    def test_the_oldest_pending_age_kept_across_restarts_and_cleared_when_installed(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "apt.txt")
            with open(out, "w") as f:
                f.write(APT_OUT)
            state = os.path.join(d, "updates-seen.json")
            with patch.object(ns, "APT_LIST", ["cat", out]), patch.object(ns, "REBOOT_FILE", os.path.join(d, "none")):
                r = ns.Updates(state).report(1000.0, background=False)
                self.assertEqual((r["packages"], r["security"], r["oldest_s"], r["reboot_s"]), (3, 2, 0, None))
                u = ns.Updates(state)  # a restart: the first sightings from its file
                with patch.object(ns, "UPDATES_EVERY", 1800):
                    self.assertEqual(u.report(1000.0 + 3 * 3600, background=False)["oldest_s"], 3 * 3600)
                with open(out, "w") as f:
                    f.write("Listing...\n")
                self.assertEqual(u.report(1000.0 + 3 * 3600 + 600, background=False)["oldest_s"], 3 * 3600 + 600, "not due yet: the same, older")
                with patch.object(ns, "UPDATES_EVERY", 0):
                    r = u.report(1000.0 + 5 * 3600, background=False)
                self.assertEqual((r["security"], r["oldest_s"]), (0, None))
                with open(state) as f:
                    self.assertEqual(json.load(f), {})

    def test_a_failed_check_says_so(self):
        with tempfile.TemporaryDirectory() as d, patch.object(ns, "APT_LIST", ["false"]):
            r = ns.Updates(os.path.join(d, "s.json")).report(1000.0, background=False)
            self.assertIn("error", r)
            self.assertEqual(r["security"], 0)


class EventsTests(unittest.TestCase):
    """What the journal says of outages (Events), with a stand-in for journalctl."""

    def entry(self, s, message, unit="oy.service", pid="77", of=None, boot="b1"):
        return json.dumps({"__REALTIME_TIMESTAMP": str(int(s * 1_000_000)), "MESSAGE": message, "_SYSTEMD_UNIT": unit, "_PID": pid,
                           "_BOOT_ID": boot, **({"UNIT": of} if of else {})})

    def read(self, *rounds, tunnel=""):
        members = {0x1122334455667788: "hub-15", 0x2233445566778899: "hub-14"}
        with tempfile.TemporaryDirectory() as d, patch.dict(ns._member_names, members):
            log = os.path.join(d, "log")
            for now, lines in rounds:
                with open(log, "a") as f:
                    f.write("".join(line + "\n" for line in lines))
                with patch.object(ns, "JOURNALCTL", ["sh", "-c", f"cat {log}"]):
                    e = ns.Events(os.path.join(d, "events.json"), "oy.service", tunnel)  # a restart each: what it kept
                    e.read(now)
            return [[at / 1000, kind, detail, last / 1000] for at, kind, detail, last in e.events]

    def test_a_leader_lost_between_two_rounds(self):
        first = [self.entry(1005, 'oy: read barrier: no read point within 5 s: the leader 1122334455667788 gave no read point in time'),
                 self.entry(1006, 'oy: database: code: "x", message: "no majority answers the leader; the outcome is unknown"'),
                 self.entry(1007, f"2026-06-01T10:16:11Z  INFO murmur::node: leader changed leader=Some({0x2233445566778899})"),
                 self.entry(1008, "2026-06-01T10:16:11Z  INFO murmur::node: leader changed leader=Some(1)")]  # none of the mesh's
        self.assertEqual(self.read((1060, first), (1120, [])),
                         [[1005, "noread", "hub-15", 1005], [1006, "noread", "", 1006], [1007, "leader", "hub-14", 1007]], "once, however often read")

    def test_units_boots_and_what_is_none_of_it(self):
        systemd = lambda s, m, of="oy.service", boot="b1": self.entry(s, m, "init.scope", "1", of, boot)  # noqa: E731
        lines = [systemd(1, "Stopping oy.service - Oy..."), systemd(2, "Started oy.service - Oy."), systemd(3, "Stopping other.service", "other.service"),
                 systemd(50, "oy.service: Failed with result 'oom-kill'."), systemd(52, "Started oy.service - Oy."), systemd(90, "Started oy.service - Oy.", boot="b2"),
                 self.entry(91, "2026  WARN openraft::core::heartbeat: heartbeat failed"), self.entry(92, "oy: 204 POST /v1/inbox"),
                 self.entry(93, f"murmur::node::handoff: handing leadership over next={0x1122334455667788} behind=0")]
        self.assertEqual([e[:3] for e in self.read((200, lines))], [[1, "stop", ""], [2, "start", ""], [50, "crash", "oom-kill"], [52, "start", ""],
                                                                    [90, "boot", ""], [90, "start", ""], [93, "handoff", "hub-15"]])

    def test_a_service_asleep_is_up_one_stopped_is_down(self):
        run = lambda s, m: self.entry(s, "oy-runner: " + m, ns.SERVICES_RUNNER)  # noqa: E731
        lines = [run(1, "ping/main: started (pid 1)"), run(60, "ping/main (err): asleep after 60 s without work"), run(60.2, "ping: stopping"),
                 run(90, "ping/main: started (pid 2)"), run(100, "ping: stopping"), self.entry(101, "oy: service ping: not started: the unit is wrong"),
                 self.entry(131, "oy: service ping: not started: the unit is wrong"), run(160, "ping/main: started (pid 3)"), run(170, "ping/main: started (pid 4)")]
        self.assertEqual(self.read((200, lines)), [[100, "svc-down", "ping", 100], [101, "svc-why", "ping: the unit is wrong", 131], [160, "svc-up", "ping", 160]])

    def test_a_service_asleep_over_the_runners_restart_stays_up(self):
        run = lambda s, m: self.entry(s, "oy-runner: " + m, ns.SERVICES_RUNNER)  # noqa: E731
        stop = lambda s: self.entry(s, f"Stopping {ns.SERVICES_RUNNER} - Oy services...", "init.scope", "1", ns.SERVICES_RUNNER)  # noqa: E731
        slept = [run(1, "ifttt/main: started (pid 1)"), run(2, "ping/main: started (pid 2)"),
                 run(60, "ifttt/main (err): asleep after 60 s without work"), run(60.5, "ifttt: stopping")]
        ping = [[110, "svc-down", "ping", 110], [111, "svc-up", "ping", 111]]
        # Asleep since a round before: the hub keeps it asleep and says nothing, one that ran is down until it starts.
        restarted = [stop(110), run(111, "ping/main: started (pid 3)")]
        self.assertEqual(self.read((100, slept), (200, restarted)), ping)
        # Woken later, then stopped with the runner as any that runs.
        woken = [run(300, "ifttt/main: started (pid 4)"), stop(310)]
        self.assertEqual(self.read((100, slept), (200, restarted), (400, woken)),
                         [*ping, [310, "svc-down", "ifttt", 310], [310, "svc-down", "ping", 310]])
        # Something came for it and it does not start: down from then on, till it does.
        refused = [self.entry(300, "oy: service ifttt: not started: the unit is wrong"), run(400, "ifttt/main: started (pid 5)")]
        self.assertEqual(self.read((100, slept), (200, restarted), (500, refused)),
                         [*ping, [300, "svc-down", "ifttt", 300], [300, "svc-why", "ifttt: the unit is wrong", 300], [400, "svc-up", "ifttt", 400]])

    def test_a_service_that_never_started_is_logged_as_down(self):
        run = lambda s, m: self.entry(s, "oy-runner: " + m, ns.SERVICES_RUNNER)  # noqa: E731
        lines = [self.entry(10, "oy: service bot: not started: missing pin"), run(100, "bot/main: started (pid 9)")]
        self.assertEqual(self.read((200, lines)), [[10, "svc-down", "bot", 10], [10, "svc-why", "bot: missing pin", 10], [100, "svc-up", "bot", 100]])

    def test_tunnel_events_and_same_timestamp(self):
        systemd = lambda s, m, of="cloudflared-oy.service": self.entry(s, m, "init.scope", "1", of)  # noqa: E731
        lines = [systemd(10, "cloudflared-oy.service: Failed with result 'exit-code'."),
                 systemd(10, "Started cloudflared-oy.service - Cloudflare."),  # same timestamp: not dropped
                 systemd(50, "Stopping cloudflared-oy.service - Cloudflare..."),
                 systemd(51, "cloudflared-oy.service: Failed with result 'exit-code'."),
                 systemd(55, "Started cloudflared-oy.service - Cloudflare.")]
        self.assertEqual([e[:3] for e in self.read((120, lines), tunnel="cloudflared-oy.service")],
                         [[10, "tunnel-crash", "exit-code"], [10, "tunnel-start", ""],
                          [50, "tunnel-stop", ""], [51, "tunnel-crash", "exit-code"], [55, "tunnel-start", ""]])

    def test_eight_days_kept(self):
        old = [self.entry(1000, "oy: read barrier: no majority answers")]
        self.assertEqual(self.read((1060, old), (1000 + 9 * 86400, [])), [])


class CountsTests(unittest.TestCase):
    def test_last_24_hours_per_kind_the_running_hour_last(self):
        with tempfile.TemporaryDirectory() as d:
            db = sqlite3.connect(os.path.join(d, "local.db"))
            db.execute("CREATE TABLE stat (metric TEXT, key TEXT, hour INTEGER, value INTEGER)")
            db.executemany("INSERT INTO stat VALUES (?, ?, ?, ?)", [
                ("rtt-as-3", "", HOUR, 2), ("rtt-as-3", "", HOUR - 23, 1), ("rtt-as-3", "", HOUR - 24, 9),
                ("http", "", HOUR, 100), ("http", "x", HOUR, 7), ("yo-in", "", HOUR, 5)])
            db.commit()
            db.close()
            c = ns.counts(NOW, d)
        self.assertEqual(set(c), {"rtt-as-3", "http", "yo-in"})
        self.assertEqual((c["rtt-as-3"][0], c["rtt-as-3"][23], sum(c["rtt-as-3"])), (1, 2, 3))
        self.assertEqual(c["http"][23], 100)

    def test_units_states_and_a_unit_that_is_not_there(self):
        shows = {"oy.service": "LoadState=loaded\nActiveState=active\nSubState=running\nActiveEnterTimestamp=@1700000000\nNRestarts=2\nResult=success\n",
                 "gone.service": "LoadState=not-found\nActiveState=inactive\nSubState=dead\nActiveEnterTimestamp=\nNRestarts=0\n",
                 # stopped by its start limit after a restart loop (the unit's StartLimitBurst)
                 "loop.service": "LoadState=loaded\nActiveState=failed\nSubState=failed\nActiveEnterTimestamp=@1700000000\nNRestarts=10\nResult=start-limit-hit\n"}
        run = lambda args, **kw: type("R", (), {"stdout": shows[args[2]]})  # noqa: E731
        with patch.object(ns.subprocess, "run", run):
            u = ns.units("oy.service gone.service loop.service")
        self.assertEqual(u["oy.service"], {"state": "active", "sub": "running", "since": 1700000000, "restarts": 2,
                                           "result": "success"})
        self.assertEqual((u["loop.service"]["state"], u["loop.service"]["result"]), ("failed", "start-limit-hit"))
        self.assertEqual(u["gone.service"]["state"], "not-found")
        self.assertEqual(ns.units(""), {})

    def test_a_connector_stopped_out_of_rotation_is_off_not_down(self):
        """The units after the hub's are its tunnel connector: stopped while oy-deploy's rotation-off marker is there,
        "off" (grey on the page); without the marker, or the hub itself stopped, as it is (down)."""
        stopped = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nActiveEnterTimestamp=\nNRestarts=0\n"
        run = lambda args, **kw: type("R", (), {"stdout": stopped})  # noqa: E731
        with tempfile.TemporaryDirectory() as d, patch.object(ns.subprocess, "run", run):
            marker = os.path.join(d, "rotation-off")
            with patch.object(ns, "ROTATION_OFF", marker):
                self.assertNotIn("off", ns.units("oy.service cloudflared-oy.service")["cloudflared-oy.service"])
                Path(marker).write_text("2026-12-05T11:27:51Z\n")
                u = ns.units("oy.service cloudflared-oy.service")
        self.assertEqual(u["cloudflared-oy.service"]["off"], "off: not in rotation")
        self.assertNotIn("off", u["oy.service"])

    def test_peers_from_the_environment(self):
        self.assertEqual(ns.peers("hub-1=100.64.0.1:7400 bad hub-14=100.64.0.14:7400"),
                         {"hub-1": ("100.64.0.1", 7400), "hub-14": ("100.64.0.14", 7400)})


class HealthTests(unittest.TestCase):
    def test_disk_of_the_data_and_root_once_per_filesystem(self):
        with tempfile.TemporaryDirectory() as d:
            out = ns.disk((d, d, "/no/such/dir"))
        self.assertEqual(len(out), 2)
        self.assertTrue(0 <= out[0]["used_pct"] <= 100 and out[0]["free"] >= 0, out)
        self.assertIn("error", out[1])

    def test_offset_from_timesyncd_in_its_units(self):
        status = "       Server: 185.125.190.56 (ntp.ubuntu.com)\n       Offset: {}\n        Delay: 21.4ms\n"
        for text, ms in (("-312us", -0.312), ("+1.234ms", 1.234), ("+2.5s", 2500.0), ("-5min 3s", -303000.0), ("-5min", -300000.0), ("soon", None)):
            self.assertEqual(ns.offset_ms(status.format(text)), ms, text)
        self.assertIsNone(ns.offset_ms("Server: x\n"))

    def run_with(self, outputs):
        """subprocess.run answering each command (by its first two words) from `outputs`; missing: not installed."""
        def run(args, **kw):
            key = " ".join(args[:2])
            if key not in outputs:
                raise FileNotFoundError(args[0])
            return type("R", (), {"returncode": 0, "stdout": outputs[key]})
        return patch.object(ns.subprocess, "run", run)

    def test_clock_from_timesyncd_then_chrony(self):
        with self.run_with({"timedatectl show": "yes\n", "timedatectl timesync-status": "  Offset: -40.5ms\n"}):
            self.assertEqual(ns.clock(), {"synced": True, "offset_ms": -40.5, "source": "timesyncd"})
        chrony = "A9FEA97B,169.254.169.123,3,1733300000.1,-2.000012,0.0001,0.0002,1.2,-0.01,0.05,0.0003,0.0004,64.0,Normal\n"
        with self.run_with({"timedatectl show": "no\n", "chronyc -c": chrony}):
            self.assertEqual(ns.clock(), {"synced": False, "offset_ms": -2000.012, "source": "chrony"})
        with self.run_with({}):
            self.assertEqual(ns.clock(), {"synced": None, "offset_ms": None, "source": None})

    def test_warnings_over_80_percent_unsynced_or_more_than_a_second_off(self):
        G = 1 << 30
        ok_disk = [{"path": "/var/lib/oy/murmur", "used_pct": 80.0, "free": 10 * G, "size": 50 * G}]
        self.assertEqual(ns.warnings(ok_disk, {"synced": True, "offset_ms": -999.0}), [])
        self.assertEqual(ns.warnings(ok_disk, {"synced": None, "offset_ms": None}), [], "unknown is no warning")
        full = [{"path": "/", "used_pct": 91.5, "free": int(2.1 * G), "size": int(24.6 * G)}, {"path": "/x", "error": "gone"}]
        self.assertEqual(ns.warnings(full, {"synced": False, "offset_ms": 300_000.0}),
                         ["disk / 91.5 % used: 2.1 of 24.6 GiB free (the whole filesystem, backups included; uploads stop "
                          "below 4 GiB free)", "clock not NTP-synchronized", "clock +300.0 s off"])

    def test_disk_warning_says_what_it_counts_and_comes_before_uploads_stop(self):
        # 9 Dec: "80.2 % full" read as a media budget; it is the filesystem (the hourly backup's peak). Uploads stop
        # (507) below the hub's floor (YO_BLOB_MIN_FREE_MB, 4 GiB): warned once less than 2 GiB stay above it, also
        # under 80 %.
        G = 1 << 30
        near = [{"path": "/var/lib/yo/murmur", "used_pct": 75.0, "free": int(5.5 * G), "size": 22 * G}]
        self.assertEqual(ns.warnings(near, {"synced": True, "offset_ms": 0.0}),
                         ["disk /var/lib/yo/murmur 75 % used: 5.5 of 22.0 GiB free (the whole filesystem, backups "
                          "included; uploads stop below 4 GiB free)"])
        with patch.object(ns, "UPLOAD_FLOOR", 2 * G):
            self.assertEqual(ns.warnings(near, {"synced": True, "offset_ms": 0.0}), [], "a lower floor: room enough")
        roomy = [{"path": "/", "used_pct": 50.0, "free": 40 * G, "size": 80 * G}]
        self.assertEqual(ns.warnings(roomy, {"synced": True, "offset_ms": 0.0}), [])

    def test_disk_reports_the_filesystems_size(self):
        d = ns.disk(("/",))
        self.assertGreater(d[0]["size"], d[0]["free"])

    def test_health_in_each_round_and_a_change_in_the_journal(self):
        with patch.object(ns, "disk", lambda: [{"path": "/", "used_pct": 85.0, "free": 3 << 30, "size": 20 << 30}]), \
             patch.object(ns, "clock", lambda: {"synced": True, "offset_ms": 1.0, "source": "timesyncd"}), \
             patch.object(ns, "_warned", {"last": []}), patch("sys.stderr") as err:
            h = ns.health()
            ns.health()
        self.assertEqual(h["warnings"], ["disk / 85 % used: 3.0 of 20.0 GiB free (the whole filesystem, backups included; "
                                         "uploads stop below 4 GiB free)"])
        self.assertEqual("".join(c.args[0] for c in err.write.call_args_list if c.args[0].strip()).count("85 % used"), 1)


class HistoryTests(unittest.TestCase):
    def test_ten_minute_slots_average_and_failures_kept_across_a_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "probes.json")
            h = ns.History(path)
            end = 1000 * 60 + 5
            h.add(end - 2000, {"edge": 1, "mesh": {}})  # older than 24 h: dropped
            h.add(end - 1, {"edge": 10, "cold": 30, "mesh": {"hub-1": 200}})
            h.add(end, {"edge": 20, "cold": None, "mesh": {"hub-1": None}})
            s = ns.History(path).slots(end)
        self.assertEqual(len(s["edge"]), ns.SLOTS)
        self.assertEqual(s["start_min"] + (ns.SLOTS - 1) * ns.STEP, end - end % ns.STEP)
        self.assertEqual(s["edge"][-1], [15.0, 0])
        self.assertEqual(s["cold"][-1], [30.0, 1])
        self.assertEqual(s["mesh"], {"hub-1": [[None, 0]] * (ns.SLOTS - 1) + [[200.0, 1]]})
        self.assertEqual(s["edge"][0], [None, 0])


KEY = "ab" * 32
BEFORE = "ef" * 32  # the key of before (Oy v0.6.0 to v0.6.2), accepted beside the new one during the change


class ServeTests(unittest.TestCase):
    def setUp(self):
        from http.server import ThreadingHTTPServer
        patcher = patch.object(ns, "_keys", [KEY.encode()])
        patcher.start()
        self.addCleanup(patcher.stop)
        server = ThreadingHTTPServer(("127.0.0.1", 0), ns.Serve)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_address[1]}"

    def get(self, path, key=KEY):
        headers = {"Authorization": f"Bearer {key}"} if key is not None else {}
        return urllib.request.urlopen(urllib.request.Request(self.base + path, headers=headers), timeout=5)

    def status(self, path, key=KEY):
        try:
            with self.get(path, key) as r:
                return r.status
        except urllib.error.HTTPError as e:
            e.close()
            return e.code

    def test_serves_node_json_and_stray_json_with_the_key(self):
        ns._body = b'{"id":"hub-14"}'
        with self.get("/node.json") as r:
            self.assertEqual(json.load(r), {"id": "hub-14"})
        ns._stray_body = b'{"id":"hub-14","messages":{"n":3}}'
        with self.get("/stray.json") as r:
            self.assertEqual(json.load(r)["messages"], {"n": 3})
        self.assertEqual(self.status("/other"), 404)

    def test_every_endpoint_refused_without_the_key(self):
        for path in ("/node.json", "/stray.json", "/live", "/other"):
            for key in (None, "", "cd" * 32, KEY[:-1], KEY + "0"):
                self.assertEqual(self.status(path, key), 401, (path, key))
        self.assertFalse(ns.admitted(f"Basic {KEY}", [KEY.encode()]))
        self.assertTrue(ns.admitted(f"bearer {KEY}", [KEY.encode()]))
        with patch.object(ns, "_keys", []):  # no key on this node: nothing at all, not even with an empty token
            self.assertEqual(self.status("/node.json", ""), 401)
            self.assertEqual(self.status("/node.json"), 401)

    def test_the_key_from_the_credential(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "stats-read").write_text(KEY + "\n")
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": d}):
                self.assertEqual(ns.read_keys(), [KEY.encode()])
            # During the change to oy/stats-read/vN: the key of before in a file of its own, accepted too; empty after.
            Path(d, "stats-read-next").write_text(BEFORE + "\n")
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": d}):
                self.assertEqual(ns.read_keys(), [KEY.encode(), BEFORE.encode()])
            Path(d, "stats-read-next").write_text("\n")
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": d}):
                self.assertEqual(ns.read_keys(), [KEY.encode()])
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": os.path.join(d, "none")}):
                self.assertEqual(ns.read_keys(), [])

    def test_both_keys_during_the_change_and_only_the_new_after(self):
        with patch.object(ns, "_keys", [KEY.encode(), BEFORE.encode()]):
            self.assertEqual(self.status("/node.json", KEY), 200)
            self.assertEqual(self.status("/node.json", BEFORE), 200)
            self.assertEqual(self.status("/node.json", "cd" * 32), 401)
        self.assertEqual(self.status("/node.json", BEFORE), 401, "the key of before no longer once the change ended")

    def test_live_relays_the_hubs_live_socket_and_503_without_it(self):
        import socket as sk
        with patch.object(ns, "LIVE_SOCKET", "/nonexistent/live.sock"):
            self.assertEqual(self.status("/live"), 503)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "live.sock")
            hub = sk.socket(sk.AF_UNIX, sk.SOCK_STREAM)
            hub.bind(path)
            hub.listen(1)
            asked = []

            def answer():
                conn, _ = hub.accept()
                asked.append(conn.recv(4096).split(b"\r\n")[0])
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                             b':\n\ndata: {"k":"yo","n":"hub-14"}\n\n')
                conn.close()
            threading.Thread(target=answer, daemon=True).start()
            with patch.object(ns, "LIVE_SOCKET", path), self.get("/live") as r:
                self.assertEqual(r.headers["Content-Type"], "text/event-stream")
                self.assertEqual(r.read(), b':\n\ndata: {"k":"yo","n":"hub-14"}\n\n')
            hub.close()
            self.assertEqual(asked, [b"GET /v1/admin/live HTTP/1.1"])


class AdminFetchTests(unittest.TestCase):
    def test_the_read_key_goes_with_every_fetch(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = []

        class Node(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                body = b'{"id":"hub-9","messages":{"n":1}}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        addr = "127.0.0.1:%d" % server.server_address[1]
        self.assertEqual(self.admin.fetch_node("hub-9", addr, "", [KEY])["id"], "hub-9")
        self.assertEqual(self.admin.fetch_stray("hub-9", addr, "", [KEY])["messages"], {"n": 1})
        self.assertEqual(seen, [("/node.json", f"Bearer {KEY}"), ("/stray.json", f"Bearer {KEY}")])
        with tempfile.TemporaryDirectory() as d:
            Path(d, "stats-read-live").write_text(KEY + "\n")
            Path(d, "stats-read-live-next").write_text(BEFORE + "\n")
            with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": d}):
                self.assertEqual((self.admin.stats_key("live"), self.admin.stats_key("dev")), ([KEY, BEFORE], []))

    def test_a_node_still_on_the_key_of_before_is_asked_with_it(self):
        """During the change the page sends the new key first; a member not yet restarted with it (401) is asked again
        with the key of before. A member that refuses both is unreachable, as before."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = []

        class Node(BaseHTTPRequestHandler):
            accepted = f"Bearer {BEFORE}"

            def log_message(self, *_):
                pass

            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                if self.headers.get("Authorization") != Node.accepted:
                    self.send_error(401)
                    return
                body = b'{"id":"hub-9"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        addr = "127.0.0.1:%d" % server.server_address[1]
        self.assertEqual(self.admin.fetch_node("hub-9", addr, "", [KEY, BEFORE])["id"], "hub-9")
        self.assertEqual(seen, [f"Bearer {KEY}", f"Bearer {BEFORE}"])
        Node.accepted = "none"
        self.assertIn("unreachable", self.admin.fetch_node("hub-9", addr, "", [KEY, BEFORE]))
        self.assertIn("unreachable", self.admin.fetch_node("hub-9", addr, "", [KEY]))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name, "node.json")
        env = patch.dict(os.environ, {
            "ADMIN_USER": "test", "ADMIN_PASSWORD_HASH": "unused", "ADMIN_SESSION_KEY": "00", "ACCESS_TEAM": "invalid",
            "ACCESS_AUD": "test", "STATE_DIRECTORY": tmp.name,
            "ADMIN_CONFIG": write_config(tmp.name, live={"node_stats": str(self.file), "nodes": [
                {"id": "hub-1", "zone": "cdg", "stats": "local"}, {"id": "hub-9", "zone": "x", "stats": "127.0.0.1:9"}]},
                dev={"nodes": [{"id": "hub-1", "zone": "cdg"}]})})
        env.start()
        self.addCleanup(env.stop)
        spec = importlib.util.spec_from_file_location("admin", HERE / "admin.py")
        self.admin = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.admin)

    def test_this_node_from_its_file_the_others_listed_with_their_error(self):
        self.assertEqual(self.admin._nodes("live", 1), [])  # none answers: the card as before
        self.file.write_text(json.dumps({"id": "hub-1", "role": "leader"}))
        nodes = self.admin._nodes("live", 2)
        self.assertEqual([(n["name"], n.get("role")) for n in nodes], [("hub-1", "leader"), ("hub-9", None)])
        self.assertIn("unreachable", nodes[1])

    def test_the_mesh_lines_get_every_nodes_own_round_trips_learner_to_learner_too(self):
        now = 10_000_000
        status = {"node": "cdg", "id": "hub-1", "at_ms": now, "peers": {
            "icn": {"online": True, "rtt_ms": None, "id": "hub-14"}, "ewr": {"online": True, "rtt_ms": None, "id": "hub-15"}}}
        probe = lambda mesh: {"last": {"mesh": mesh}}  # noqa: E731
        nodes = [{"id": "hub-1", "at_ms": now, "probe": probe({"hub-14": 252.0, "hub-15": 109.0})},
                 {"id": "hub-14", "at_ms": now, "probe": probe({"hub-1": 251.0, "hub-15": 145.0})},
                 {"id": "hub-15", "at_ms": now - 600_000, "probe": probe({"hub-1": 108.0, "hub-14": None})}]  # stale
        m = self.admin.mesh_with_probes(status, nodes, now)
        self.assertEqual((m["peers"]["icn"]["rtt_ms"], m["peers"]["ewr"]["rtt_ms"]), (252.0, 109.0))
        self.assertEqual(m["peers"]["icn"]["view"]["ewr"], {"online": True, "rtt_ms": 145.0, "last_ok_ms": now, "error": None})
        self.assertEqual(m["peers"]["icn"]["view"]["cdg"]["rtt_ms"], 251.0)
        self.assertNotIn("view", m["peers"]["ewr"])
        nodes[2]["at_ms"] = now
        self.assertFalse(self.admin.mesh_with_probes(status, nodes, now)["peers"]["ewr"]["view"]["icn"]["online"])
        self.assertIs(self.admin.mesh_with_probes(status, [], now), status)
        self.assertIsNone(self.admin.mesh_with_probes(None, nodes, now))

    def test_nothing_without_node_stats_anywhere(self):
        self.assertEqual(self.admin._nodes("dev", 3), [])  # its members have no stats
        self.assertEqual(self.admin._nodes("other", 3), [])


def node(id, zone, role, hour, counts, mesh=None, at=None):
    return {"id": id, "zone": zone, "role": role, "hour": hour, "at_ms": at if at is not None else hour * 3_600_000,
            "lag": 0, "counts": counts, "probe": {"step": 10, "start_min": 0, "edge": [[20, 0], [None, 1], [18, 0]],
            "mesh": mesh or {}, "last": {"warm": 18, "cold": 60, "colo": "ICN", "mesh": {k: v[-1][0] for k, v in (mesh or {}).items()}}}}


@unittest.skipUnless(shutil.which("node"), "node not installed")
class ViewTests(unittest.TestCase):
    def view(self, nodes, now):
        source = (HERE / "app.js").read_text()
        fn = source[source.index("// <mesh-view>"):source.index("// </node-stats-view>")]
        script = fn + "\nconst c = JSON.parse(process.argv[1]);\nconsole.log(JSON.stringify(nodeStatsView(c.nodes, c.now)));\n"
        out = subprocess.run(["node", "-e", script, json.dumps({"nodes": nodes, "now": now})], capture_output=True, text=True, check=True)
        return json.loads(out.stdout)

    def test_continents_over_all_nodes_and_per_node_with_probes_to_the_leader(self):
        seoul_as = [0] * 23 + [4]
        nodes = [node("hub-1", "cdg", "leader", 100, {"rtt-eu-0": [0] * 23 + [9], "rtt-eu-3": [0] * 23 + [1],
                                                       "rtt-as-4": [0] * 23 + [1], "http": [10] * 24, "http-5xx": [1] + [0] * 23}),
                 # an hour behind: its last hour is the leader's hour 22
                 node("hub-14", "icn", "learner", 99, {"rtt-as-1": seoul_as, "http": [1] * 24},
                      mesh={"hub-1": [[250, 0], [None, 2], [248, 0]]}, at=100 * 3_600_000),
                 {"name": "hub-15", "id": "hub-15", "unreachable": "timed out"}]
        v = self.view(nodes, 100 * 3_600_000 + 60_000)
        self.assertEqual(v["end"], 100)
        asia = next(r for r in v["regions"] if r["region"] == "as")
        self.assertEqual((asia["reports"], round(asia["share"])), (5, 80))
        self.assertEqual(asia["hours"][22], [0, 4, 0, 0, 0])
        self.assertEqual(asia["hours"][23], [0, 0, 0, 0, 1])
        eu = next(r for r in v["regions"] if r["region"] == "eu")
        self.assertEqual((eu["reports"], eu["share"]), (10, 90))
        cdg, icn, ewr = v["nodes"]
        self.assertEqual((cdg["label"], cdg["requests"], cdg["e5xx"], cdg["mesh"]), ("Paris", 240, 1, None))
        self.assertEqual([r["region"] for r in cdg["regions"]], ["eu", "as"])
        self.assertEqual((icn["label"], icn["requests"], icn["mesh"]["to"], icn["mesh"]["last"]), ("Seoul", 23, "Paris", 248))
        self.assertEqual((icn["mesh"]["slots"], icn["mesh"]["fails"]), ([250, None, 248], 2))
        self.assertEqual((icn["edge"]["last"], icn["edge"]["slots"], icn["edge"]["fails"]), (18, [20, None, 18], 1))
        self.assertTrue(icn["stale"] is False)
        self.assertEqual((ewr["label"], ewr["unreachable"]), ("HUB-15", "timed out"))

    def test_each_fresh_nodes_own_warnings_for_the_status(self):
        source = (HERE / "app.js").read_text()
        fn = source[source.index("// <mesh-view>"):source.index("// </node-stats-view>")]
        now = 100 * 3_600_000
        nodes = [{**node("hub-1", "cdg", "leader", 100, {}), "health": {"warnings": []}},
                 {**node("hub-14", "icn", "learner", 100, {}), "health": {"warnings": ["disk / 85 % full", "clock +2.0 s off"]}},
                 {**node("hub-15", "ewr", "learner", 90, {}), "health": {"warnings": ["clock not NTP-synchronized"]}},  # stale
                 {"id": "hub-6", "name": "hub-6", "unreachable": "timed out"}, node("hub-7", "cdg", "learner", 100, {})]
        script = fn + "\nconst c = JSON.parse(process.argv[1]);\nconsole.log(JSON.stringify([nodeWarnings(c.nodes, c.now), nodeWarnings(null, 0)]));\n"
        out = subprocess.run(["node", "-e", script, json.dumps({"nodes": nodes, "now": now})], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(out.stdout), [[{"label": "Seoul", "text": "disk / 85 % full"},
                                                   {"label": "Seoul", "text": "clock +2.0 s off"}], []])

    def test_the_header_dials_the_busiest_node_and_the_whole_network(self):
        source = (HERE / "app.js").read_text()
        fn = source[source.index("// <mesh-view>"):source.index("// </node-stats-view>")]
        now = 100 * 3_600_000
        sys = lambda cpu, used, disk, rx: {"cpu": cpu, "rx_per_s": rx, "tx_per_s": rx / 2, "load": [0.5, 0.4, 0.3],  # noqa: E731
                                           "memory": {"total": 100, "available": 100 - used}, "disk": {"total": 10, "used": disk}}
        nodes = [{**node("hub-1", "cdg", "leader", 100, {}), "system": sys(10, 30, 2, 1000)},
                 {**node("hub-14", "icn", "learner", 100, {}), "system": sys(70, 20, 9, 3000)},
                 {**node("hub-15", "ewr", "learner", 90, {}), "system": sys(99, 99, 10, 9999)},  # not heard from: out
                 {"id": "hub-6", "name": "hub-6", "unreachable": "timed out"}]
        script = fn + ("\nconst c = JSON.parse(process.argv[1]); const m = meshSystem(c.nodes, c.now);"
                       "\nconsole.log(JSON.stringify([m.cpu.label, m.mem.label, m.disk.label, m.rx, m.tx, m.rows.length,"
                       " meshSystem([], 0)]));\n")
        out = subprocess.run(["node", "-e", script, json.dumps({"nodes": nodes, "now": now})], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(out.stdout), ["Seoul", "Paris", "Seoul", 4000, 2000, 2, None])

    def test_each_round_has_the_servers_own_figures(self):
        first, second = ns.system(), ns.system()
        self.assertIn("memory", second)
        self.assertIn("disk", second)
        self.assertGreaterEqual(second.get("cpu", 0), 0)
        self.assertNotIn("error", first)

    def test_none_without_nodes(self):
        self.assertIsNone(self.view([], 0))
        self.assertIsNone(self.view(None, 0))


if __name__ == "__main__":
    unittest.main()


class ScanEveryTests(unittest.TestCase):
    def test_the_stray_scans_go_every_ten_minutes_the_rest_each_minute(self):
        """holding's row counts and stray's rows read all of stray.db: every SCAN_EVERY minutes, node.json keeps the
        last ones between; status, counts and the probes stay each minute."""
        calls = {"holding": 0, "stray": 0, "status": 0}

        def count(name, value):
            def f(*_a, **_k):
                calls[name] += 1
                return value
            return f

        stray_rows = {"messages": {"n": 1, "oldest": None, "ages": [], "devices": {}}, "blobs": {"n": 0, "bytes": 0},
                      "orphans": {"messages": [], "blobs": []}, "reports": []}
        with tempfile.TemporaryDirectory() as d, \
                patch.object(ns, "_scans", {"minute": None, "holding": None}, create=True), \
                patch.object(ns, "status", count("status", {"id": "hub-4"})), \
                patch.object(ns, "counts", lambda _now: {}), patch.object(ns, "units", lambda _n: {}), \
                patch.object(ns, "health", lambda: {}), patch.object(ns, "system", lambda: {}), \
                patch.object(ns, "holding", count("holding", {"rows": {"message": 7}})), \
                patch.object(ns, "stray", count("stray", stray_rows)), patch.object(ns, "PROBE_URL", ""):
            history = ns.History(os.path.join(d, "probes.json"))
            seen = []
            for minute in range(21):
                with patch.object(ns.time, "time", return_value=(NOW + minute * 60_000) / 1000):
                    out = ns.round_once(d, history, {})
                seen.append(out["holding"])
        self.assertEqual(calls, {"holding": 3, "stray": 3, "status": 21}, "minutes 0, 10 and 20")
        self.assertTrue(all(h == {"rows": {"message": 7}} for h in seen), "every node.json has the last holding")
