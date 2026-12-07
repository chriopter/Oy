"""Servers from a provider's API: create one with cloud-init, find it again by its label, delete it.

Vultr only for now (Hetzner later, same three calls). The API token comes from `token_command` (a password manager's
CLI) or `token_file`, is held in memory and sent to the API only. Every server oy-deploy makes is labelled
`<label_prefix><node id>` and carries the network's `tags`; a production network refuses the test tag `load-test`
(the test budget's kill switch deletes every server that carries it).
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

TEST_TAG = "load-test"
VULTR = "https://api.vultr.com/v2"


@dataclass
class Provider:
    """`[provider.NAME]` of the network config (no secrets: how to get the token, not the token)."""
    name: str
    token_command: list = field(default_factory=list)
    token_file: str = ""
    os_id: int = 2284  # Vultr: Ubuntu 24.04 LTS x64
    tags: list = field(default_factory=list)
    label_prefix: str = "oy-"
    ipv6: bool = True
    throwaway: bool = False  # a rehearsal's servers: the test tag allowed (and expected)

    def check(self) -> None:
        if self.name != "vultr":
            raise SystemExit(f"oy-deploy: provider {self.name!r}: only vultr is supported")
        if TEST_TAG in self.tags and not self.throwaway:
            raise SystemExit(f"oy-deploy: provider {self.name}: tag {TEST_TAG!r} is the test fleet's (the budget kill "
                             "switch deletes those servers); a production server never carries it")
        if not self.tags:
            raise SystemExit(f"oy-deploy: provider {self.name}: set tags = [\"...\"] (e.g. \"oy-prod\")")

    def token(self) -> str:
        if self.token_command:
            r = subprocess.run(self.token_command, capture_output=True, text=True, timeout=120)
            if r.returncode != 0:
                raise SystemExit(f"oy-deploy: provider {self.name}: token_command: exit {r.returncode}")
            return r.stdout.strip().splitlines()[0].strip()
        if self.token_file:
            return Path(self.token_file).expanduser().read_text().strip()
        raise SystemExit(f"oy-deploy: provider {self.name}: set token_command or token_file")


@dataclass
class Server:
    id: str
    label: str
    ip: str
    ipv6: str
    status: str
    region: str
    plan: str
    tags: list


class Vultr:
    def __init__(self, p: Provider, token: str | None = None, log=print, dry_run: bool = False):
        p.check()
        self.p, self.log, self.dry_run = p, log, dry_run
        self._token = token

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        if self._token is None:
            self._token = self.p.token()
        req = urllib.request.Request(VULTR + path, method=method, data=json.dumps(body).encode() if body else None,
                                     headers={"Authorization": f"Bearer {self._token}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                text = r.read()
                return json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            raise SystemExit(f"oy-deploy: vultr {method} {path}: {e.code} {e.read().decode()[:300]}") from None

    def label(self, node_id: str) -> str:
        return f"{self.p.label_prefix}{node_id}"

    def find(self, node_id: str) -> Server | None:
        label, cursor = self.label(node_id), ""
        while True:
            r = self.call("GET", "/instances?per_page=100&label=" + urllib.request.quote(label)
                          + (f"&cursor={cursor}" if cursor else ""))
            for i in r.get("instances", []):
                if i["label"] == label:
                    return server(i)
            cursor = r.get("meta", {}).get("links", {}).get("next") or ""
            if not cursor:
                return None

    def create(self, node_id: str, region: str, plan: str, user_data: str) -> Server:
        """The server for `node_id`: the one with its label if it exists (a re-run), else a new one. Waits until it
        has its address and runs."""
        found = self.find(node_id)
        if found:
            if TEST_TAG in found.tags and not self.p.throwaway:
                raise SystemExit(f"oy-deploy: {found.label} carries the test tag {TEST_TAG!r}: not for production")
            self.log(f"{found.label}: exists ({found.region}, {found.plan}, {found.ip or 'no address yet'})")
        else:
            body = {"region": region, "plan": plan, "os_id": self.p.os_id, "label": self.label(node_id),
                    "hostname": node_id, "tags": list(self.p.tags), "enable_ipv6": self.p.ipv6,
                    "backups": "disabled", "user_data": _b64(user_data)}
            if self.dry_run:
                self.log(f"POST {VULTR}/instances {json.dumps({**body, 'user_data': '<cloud-init>'})}")
                return Server("dry-run", self.label(node_id), "192.0.2.1", "", "active", region, plan, self.p.tags)
            created = self.call("POST", "/instances", body)["instance"]
            self.log(f"{created['label']}: created, id {created['id']} ({region}, {plan}, tags {', '.join(self.p.tags)})")
        for _ in range(120):
            s = self.find(node_id)
            if s and s.ip not in ("", "0.0.0.0") and s.status == "active":
                return s
            time.sleep(5)
        raise SystemExit(f"oy-deploy: {self.label(node_id)}: not active with an address after 10 min")

    def delete(self, node_id: str) -> bool:
        s = self.find(node_id)
        if not s:
            return False
        if self.dry_run:
            self.log(f"DELETE {VULTR}/instances/{s.id} ({s.label})")
            return True
        self.call("DELETE", f"/instances/{s.id}")
        return True

    def monthly(self, plan: str) -> float | None:
        for p in self.call("GET", "/plans?per_page=500").get("plans", []):
            if p["id"] == plan:
                return float(p["monthly_cost"])
        return None


def prices() -> dict[str, float]:
    """Every Vultr plan's monthly price (USD): one call to the public plan list, no token, nothing kept."""
    from . import api
    r = api.call("GET", VULTR + "/plans?per_page=500")
    return {p["id"]: float(p["monthly_cost"]) for p in r.get("plans", []) if "monthly_cost" in p}


def server(i: dict) -> Server:
    return Server(i["id"], i["label"], i.get("main_ip", ""), i.get("v6_main_ip", ""), i.get("status", ""),
                  i.get("region", ""), i.get("plan", ""), i.get("tags", []))


def _b64(text: str) -> str:
    import base64
    return base64.b64encode(text.encode()).decode()


def cloud_init(ssh_keys: list[str], swap_mb: int = 1024) -> str:
    """The server's first boot: root's SSH keys (the operator's, public), no password login, a firewall that admits
    SSH and Tailscale only, unattended security upgrades, NTP, swap, a few sysctls, everything upgraded. oy-deploy's own
    `base` steps then make sure of the same (idempotent), so an adopted server ends up alike."""
    keys = "\n".join(f"      {k.strip()}" for k in ssh_keys if k.strip())
    return f"""#cloud-config
disable_root: false
ssh_pwauth: false
package_update: true
package_upgrade: true
packages: [curl, ca-certificates, ufw, unattended-upgrades, jq, python3, systemd-timesyncd]
swap:
  filename: /swapfile
  size: {int(swap_mb) * 1024 * 1024}
write_files:
  - path: /root/.ssh/authorized_keys
    permissions: "0600"
    append: true
    content: |
{keys}
  - path: /etc/sysctl.d/60-oy.conf
    content: |
      vm.swappiness = 10
      net.core.somaxconn = 4096
      net.ipv4.tcp_congestion_control = bbr
      net.core.default_qdisc = fq
  - path: /etc/ssh/sshd_config.d/05-oy-deploy.conf
    content: |
      PasswordAuthentication no
      KbdInteractiveAuthentication no
      PermitRootLogin prohibit-password
runcmd:
  - [sysctl, --system]
  - [timedatectl, set-ntp, "true"]
  - [ufw, default, deny, incoming]
  - [ufw, default, allow, outgoing]
  - [ufw, allow, 22/tcp]
  - [ufw, allow, 41641/udp]
  - [ufw, --force, enable]
  - [systemctl, enable, --now, unattended-upgrades]
"""
