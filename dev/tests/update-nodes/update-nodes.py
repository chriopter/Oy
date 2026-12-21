#!/usr/bin/env python3
"""Release gate: real nodes of the release before, with a service, updated one by one by this checkout's oy-deploy, and
after each update that node's OWN instance of the service answers.

Three containers, each its own systemd (Dockerfile; Docker, rootless will do): set up by the release before's oy-deploy
and oy (hub unit, the services' runner unit, pins, joins), so what is on them is what that release left on a server.
Then `oy-deploy update NODE` of this checkout with the new oy, the real command; ssh is `docker exec` (a stand-in on
PATH). The service is oy-client's bot: a message sent through a node is answered by that node's instance, which says so
("echo: … (hub-2)"); another node's answer, or none, fails.

10 Dec 2026, why: 0.7.0's hub refused the runner unit 0.6.21 had written, and no service of an updated node started.
Nothing saw it: in a local mesh the hub writes that unit itself (`service_sandbox = "user"`), and the bots went on
answering, from the nodes not updated yet, until the last one was.

  update-nodes.py --old DIR --new-oy OY [--base IMAGE] [--no-drift] [--oy-deploy DIR] [--keep]

DIR holds the release's assets: oy, oy-client, oy_deploy-VERSION-py3-none-any.whl (gh release download). Unless
--no-drift, the nodes' runner unit is also changed before the updates (TasksMax), as one written by a release whose unit
differs: the gate tells also where the two releases' units happen to be the same. --oy-deploy: another oy_deploy
package's parent (to show the gate red)."""
import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
NODES = ("hub-1", "hub-2", "hub-3")
UNIT = "/etc/systemd/system/oy-svc-runner.service"

# Run with the release before's oy_deploy: its own steps set the nodes up.
SETUP = r"""
import sys
from oy_deploy import config, steps, run
from oy_deploy.config import Node
s = config.load(sys.argv[1])
key = open(sys.argv[2]).read().strip()
r = run.Runner({"operator-key": key}, poll=1, timeout=90, voters=3)
Step, put, q = steps.Step, steps.put, steps.q
first = s.nodes[0]
for n in s.nodes:
    r.run([
        Step("node", "users and directories", n, "id -u yo >/dev/null 2>&1 || useradd --system --user-group "
             "--home-dir /var/lib/yo --shell /usr/sbin/nologin yo\ninstall -d -m 0750 -o root -g yo /etc/yo /etc/yo/demo\n"
             "install -d -m 0750 -o yo -g yo /var/lib/yo\n"
             f"for f in {' '.join([*config.KEYS, *s.credentials])}; do install -m 0600 /root/keys/$f /etc/yo/$f; done\n"
             "for f in server.cert zk.params; do install -m 0640 -g yo /root/keys/$f /etc/yo/demo/$f; done\n"),
        Step("node", "hub.toml", n, put(f"{n.etc}/hub.toml"), stdin=("text", steps.hub_toml(s, n))),
        Step("node", "murmur.toml", n, put(f"{n.etc}/murmur.toml"), stdin=("text", steps.murmur_toml(s, n, s.nodes))),
        Step("node", "unit", n, put(f"/etc/systemd/system/{n.service}.service", "0644", "root")
             + f"\nsystemctl daemon-reload\nsystemctl enable {n.service}\n", stdin=("text", steps.unit(n, s))),
        steps.unit_settings(n),
        *steps.service_files(s, n),
    ])
r.run([
    Step("join", "new mesh", first, "install -d -m 0700 /run/oy-deploy\necho YO_MURMUR_NEW_MESH=1 > /run/oy-deploy/join.env\n"
         f"systemctl start {first.service}\n"),
    Step("online", "online", first, wait="online"),
    Step("join", "used", first, "rm -f /run/oy-deploy/join.env\n"),
])
for n in s.nodes[1:]:
    r.run(steps.join(s, first, n))
"""

SSH = r"""#!/usr/bin/env python3
# ssh for update-nodes.py: root@NODE is the container PREFIX-NODE
import os, sys
args = sys.argv[1:]
while args and args[0].startswith("-"):
    if args[0] == "-O":
        sys.exit(0)
    args = args[2:] if args[0] in ("-o", "-F") else args[1:]
os.execvp("docker", ["docker", "exec", "-i", os.environ["UPDATE_NODES_PREFIX"] + args[0].split("@")[-1], "sh", "-c", " ".join(args[1:])])
"""


def say(*what) -> None:
    print("UPDATE", time.strftime("%T"), *what, flush=True)


class Gate:
    def __init__(self, a):
        self.a = a
        self.tmp = Path(tempfile.mkdtemp(prefix="oyun", dir="/tmp"))
        self.prefix = f"oyun-{secrets.token_hex(3)}-"
        self.old = Path(a.old).resolve()
        (self.tmp / "bin").mkdir()
        (self.tmp / "home" / ".ssh").mkdir(parents=True)
        ssh = self.tmp / "bin" / "ssh"
        ssh.write_text(SSH)
        ssh.chmod(0o755)
        # Docker's own settings stay the user's; the rest of the home is the gate's.
        self.env = {**os.environ, "PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "UPDATE_NODES_PREFIX": self.prefix,
                    "DOCKER_CONFIG": os.environ.get("DOCKER_CONFIG", str(Path.home() / ".docker"))}

    def run(self, *cmd, check=True, stdin=None, env=None, timeout=900, cwd=None) -> str:
        r = subprocess.run([str(c) for c in cmd], input=stdin, capture_output=True, text=True, env=env or self.env,
                           timeout=timeout, cwd=cwd)
        if check and r.returncode != 0:
            raise SystemExit(f"{' '.join(str(c) for c in cmd)[:200]}: exit {r.returncode}\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
        return r.stdout

    def on(self, node: str, script: str, check=True, timeout=120) -> str:
        return self.run("docker", "exec", self.prefix + node, "sh", "-c", script, check=check, timeout=timeout)

    def oy(self, node: str, *args: str) -> str:
        return self.on(node, "runuser -u yo -- env YO_CONFIG=/etc/yo/hub.toml MURMUR_CONFIG=/etc/yo/murmur.toml "
                             "/opt/yo/oy " + " ".join(args))

    def deploy(self, package: Path, *args: str) -> None:
        r = subprocess.run([sys.executable, "-m", "oy_deploy", "--config", str(self.tmp / "oy-deploy.toml"), *args],
                           env={**self.env, "PYTHONPATH": str(package)}, timeout=900, capture_output=True, text=True)
        (self.tmp / "deploy.log").open("a").write(r.stdout + r.stderr)
        if r.returncode != 0:
            raise SystemExit(f"oy-deploy {' '.join(args)}: exit {r.returncode}\n{r.stdout[-4000:]}\n{r.stderr[-2000:]}")

    # --- the nodes of the release before ---

    def up(self) -> None:
        tag = "oy-update-nodes:" + self.a.base.replace(":", "-").replace("/", "-")
        self.run("docker", "build", "-q", "--build-arg", f"BASE={self.a.base}", "-t", tag, HERE)
        self.run("docker", "network", "create", self.prefix + "net")
        k = self.tmp / "keys"
        k.mkdir()
        oy = self.old / "oy"
        oy.chmod(0o755)
        self.run(oy, "trust-root", "new", "root.key", cwd=k)
        pin = self.run(oy, "operator-key", "new", "operator.key", cwd=k).strip()
        (k / "hub.key").write_bytes(secrets.token_bytes(32))  # for a release that still reads one (v0.7.9 and before)
        self.run(oy, "trust-root", "server", "root.key", "1", "server.cert", cwd=k)
        self.run(oy, "zk", "new", "zk.params", cwd=k)
        self.run(oy, "ohttp", "new", "ohttp.key", "1", cwd=k)
        self.run(oy, "ohttp", "new", "ohttp-pq.key", "3", cwd=k)
        self.ohttp = self.run(oy, "ohttp", "public", "ohttp-pq.key", "3", "--mlkem1024", cwd=k).strip()
        # The services checkout: oy-client as a service (its bot).
        co = self.tmp / "services"
        (co / "bin").mkdir(parents=True)
        shutil.copy2(self.old / "oy-client", co / "bin" / "oy-client")
        (co / "bin" / "oy-client").chmod(0o755)
        (co / "bin" / "bin.toml").write_text('names = ["BIN"]\nabout = "a"\ntriggers = ["yo"]\n')
        for cmd in (["init", "-q"], ["add", "."], ["-c", "user.name=gate", "-c", "user.email=gate@localhost", "-c",
                                                  "commit.gpgsign=false", "commit", "-qm", "services"]):
            self.run("git", "-C", co, *cmd)
        (self.tmp / "demo.toml").write_text("link = true\n")
        (self.tmp / "oy-deploy.toml").write_text(
            f'mesh_name = "gate"\noperator_keys = ["{pin}"]\nmesh_port = 7400\nbinary = "{oy}"\n'
            f'local_binary = "{oy}"\ntrust_cloudflare = false\ncredentials = ["ohttp-pq.key"]\n'
            '[limits]\naccounts_per_ip_per_day = 1000\n[modules]\nmail = true\n'
            + "".join(f'[[node]]\nid = "{n}"\nzone = "z{i}"\nssh = "root@{n}"\nmesh = "{n}:7400"\n'
                      'listen = "0.0.0.0:8080"\n' for i, n in enumerate(NODES))
            + f'[[app]]\nname = "demo"\nsection = "demo.toml"\nkeys = "{k}"\n'
            '[services]\ncheckout = "services"\napp = "demo"\nservices = { bot = "bin" }\n'
            '[services.process.main]\nprogram = "{dir}/oy-client"\nargv = ["serve"]\n'
            f'env = {{ OY_OHTTP_KEYS = "{self.ohttp}" }}\n')
        for n in NODES:
            self.run("docker", "run", "-d", "--name", self.prefix + n, "--hostname", n, "--network",
                     self.prefix + "net", "--network-alias", n, "--privileged", "--cgroupns=private", "--tmpfs", "/run",
                     "--tmpfs", "/tmp", tag)
            self.on(n, "mkdir -p /opt/yo /root/keys")
            self.run("docker", "cp", oy, f"{self.prefix}{n}:/opt/yo/oy")
            self.run("docker", "cp", self.old / "oy-client", f"{self.prefix}{n}:/opt/yo/oy-client")
            for f in ("hub.key", "server.cert", "zk.params", "ohttp.key", "ohttp-pq.key"):
                self.run("docker", "cp", k / f, f"{self.prefix}{n}:/root/keys/{f}")
            self.on(n, "chown root:root /opt/yo/* /root/keys/*; chmod 0755 /opt/yo/*")
        old_package = self.tmp / "old-deploy"
        wheel, = self.old.glob("oy_deploy-*.whl")
        zipfile.ZipFile(wheel).extractall(old_package)
        say("setting up three nodes with", wheel.name)
        out = self.run(sys.executable, "-c", SETUP, self.tmp / "oy-deploy.toml", k / "operator.key",
                       env={**self.env, "PYTHONPATH": str(old_package)})
        (self.tmp / "setup.log").write_text(out)
        # The service's first account, by hand as OPERATING.md says; the other nodes' instances link themselves.
        self.on("hub-1", "install -d -m 0700 -o oy-svc -g oy-svc /var/lib/oy-svc /var/lib/oy-svc/bot\n"
                f"runuser -u oy-svc -- env OY_OHTTP_KEYS={self.ohttp} /opt/yo/oy-client --hub http://127.0.0.1:8080 --state /var/lib/oy-svc/bot/client "
                "register bot")
        self.oy("hub-1", "service", "add", "bot", "demo")
        end = time.monotonic() + 180
        while len(linked := [x for x in self.service("hub-1")["instances"] if x["device"] is not None]) < 3:
            if time.monotonic() > end:
                raise SystemExit(f"not three instances: {linked}\n" + self.logs())
            time.sleep(2)
        self.client("hub-1", "register")

    def service(self, node: str) -> dict:
        return json.loads(self.oy(node, "service", "list"))["services"][0]

    # --- one node's own instance ---

    def client(self, node: str, *args: str) -> dict:
        """The user alice (her state on hub-1), through `node`'s hub."""
        out = self.on("hub-1", f"OY_STATE=/root/alice OY_OHTTP_KEYS={self.ohttp} /opt/yo/oy-client --hub http://{node}:8080 alice " + " ".join(args),
                      check=False)
        return json.loads(out or "{}")

    def own(self, node: str, what: str, timeout: float = 90) -> None:
        """`node`'s own instance runs and answers what comes in at `node`, three times in a row: no other node's does."""
        end, said, here = time.monotonic() + timeout, None, None
        while time.monotonic() < end:
            here = self.service(node)["here"] or {}
            if here.get("running"):
                break
            time.sleep(2)
        else:
            raise SystemExit(f"RED {what}: {node} runs no instance of its own after {timeout:.0f} s: {here}\n" + self.logs(node))
        row = 0
        while row < 3:
            word = "t" + secrets.token_hex(4)
            sent = self.client(node, "send", "bot", word)
            answer, till = None, time.monotonic() + 30
            while sent.get("ok") and answer is None and time.monotonic() < till:
                for e in self.client(node, "sync", "3").get("events", []):
                    text = (e.get("content") or {}).get("text") or ""
                    if text.startswith(f"echo: {word}"):
                        answer = text
            said = answer or sent
            row = row + 1 if answer and answer.endswith(f"({node})") else 0
            if row == 0 and time.monotonic() > end:
                raise SystemExit(f"RED {what}: a message at {node} was answered by {said!r}, not by {node}\n" + self.logs(node))
        say(f"{what}: {node}'s own instance answers")

    def logs(self, node: str = "hub-1") -> str:
        return self.on(node, "journalctl -u oy -u oy-svc-runner --no-pager -n 30 -o cat; oy=/opt/yo/oy; $oy --version", check=False)

    # --- the update ---

    def safe(self, node: str) -> None:
        """Until the mesh says an update is safe (Murmur: 5 minutes after the last join)."""
        end = time.monotonic() + 480
        while not (up := json.loads(self.oy(node, "status", "--json")).get("upgrade") or {}).get("safe"):
            if time.monotonic() > end:
                raise SystemExit(f"{node}: not safe to update: {up}")
            time.sleep(5)

    def gate(self) -> None:
        for n in NODES:
            self.own(n, "before")
        if not self.a.no_drift:
            for n in NODES:
                self.on(n, f"grep -q ^TasksMax= {UNIT} && sed -i 's/^TasksMax=.*/TasksMax=777/' {UNIT} && systemctl daemon-reload")
        package = Path(self.a.oy_deploy).resolve()
        for n in NODES:
            self.safe(n)
            say("oy-deploy update", n)
            self.deploy(package, "update", n, "--binary", str(Path(self.a.new_oy).resolve()), "--plain")
            say(n, self.on(n, "/opt/yo/oy --version").strip())
            self.own(n, "updated")
        for n in NODES:
            self.own(n, "all updated")

    def down(self) -> None:
        if self.a.keep:
            say("kept:", self.prefix, self.tmp)
            return
        for n in NODES:
            self.run("docker", "rm", "-f", "-v", self.prefix + n, check=False)
        self.run("docker", "network", "rm", self.prefix + "net", check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--old", required=True)
    p.add_argument("--new-oy", required=True)
    p.add_argument("--base", default="ubuntu:24.04")
    p.add_argument("--no-drift", action="store_true")
    p.add_argument("--oy-deploy", default=str(REPO / "ops" / "deploy"))
    p.add_argument("--keep", action="store_true")
    g = Gate(p.parse_args())
    try:
        g.up()
        g.gate()
        say("GREEN")
    finally:
        g.down()


if __name__ == "__main__":
    main()
