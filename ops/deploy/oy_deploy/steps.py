"""The plans: lists of idempotent shell snippets, each run on one node over SSH.

A step's stdin is ("text", str), ("file", path), ("tar", dir), ("url", (url, sha256)), ("secret", name) or ("value", name):
a download is checked against its SHA-256 before it goes anywhere; a secret comes from the
operator (never written to disk), a value from an earlier step's captured output; ("lines", [(kind, name), ...])
is several of those, one per line. Nothing secret is ever part of a command line.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

from .config import (
    BACKUP_SCRIPT,
    HUB_N,
    DATA,
    ENV_FILE,
    KEYS,
    LEGACY_APP_FILES,
    LEGACY_CREDENTIALS,
    LEGACY_ENV,
    LEGACY_KEYS,
    LEGACY_UNIT,
    SERVICE_CHECKOUT,
    SERVICE_PINS,
    SERVICES_FILE,
    SERVICE_UNIT,
    TABLES_START,
    App,
    Executor,
    Node,
    Services,
    Settings,
    admin_socket,
    live_socket,
    backup_units,
    RESTART_DROPIN,
    exec_start,
    restart_dropin,
    hub_toml,
    murmur_toml,
    service_keys,
    source,
    trust,
    unit,
)

SERVICE = "oy"


@dataclass
class Step:
    phase: str
    title: str
    node: Node
    script: str = ""
    stdin: tuple[str, object] | None = None
    capture: str | None = None  # keep stdout under this name (in memory only)
    wait: str | None = None  # "online", "sync" or "media": poll the node's status until done


def q(s: str) -> str:
    return shlex.quote(s)


def mesh_cmd(n: Node, *args: str) -> str:
    """A command to the node's running hub (its Murmur admin socket), as the hub's user."""
    env = f"env YO_CONFIG={q(n.etc + '/hub.toml')} MURMUR_CONFIG={q(n.etc + '/murmur.toml')}"
    user = f"runuser -u {q(n.run_as)} -- " if n.run_as else ""
    return f"{user}{env} {q(n.bin)} " + " ".join(q(a) for a in args)


def status_script(n: Node, ingress_unit: str = "") -> str:
    """One JSON line: {"healthy": bool, "status": <the hub's own `status --json`, or {}>, "version": <`oy --version`>};
    with `ingress_unit` also "rotation": "on" (the connector runs), "off" (the operator's marker) or "down" (the
    connector stopped: unhealthy, or not started yet)."""
    rotation = "" if not ingress_unit else (
        f'r=down; systemctl is-active --quiet {q(ingress_unit)} && r=on; [ -e {ROTATION_OFF} ] && r=off\n')
    field = ',"rotation":"%s"' if ingress_unit else ""
    arg = ' "$r"' if ingress_unit else ""
    return f"""s=$({mesh_cmd(n, "status", "--json")} 2>/dev/null) || s='{{}}'
[ -n "$s" ] || s='{{}}'
h=false; curl --noproxy '*' -fsS --max-time 2 http://{n.listen}/ >/dev/null 2>&1 && h=true
v=$({q(n.bin)} --version 2>/dev/null | head -1 | tr -d '"\\\\') || v=""
{rotation}printf '{{"healthy":%s,"status":%s,"version":"%s"{field}}}\\n' "$h" "$s" "$v"{arg}
"""


def put(path: str, mode: str = "0640", group: str = "yo") -> str:
    return f"install -D -m {mode} -o root -g {group} /dev/stdin {q(path)}"


UNIT_SETTINGS = "unit settings oy-deploy owns (its drop-in)"


# A line systemd reads as one of the owned settings, a comment (# or ;), a section header or blank: anything else in a
# drop-in of that name is refused (unit_settings).
OWNED = (r"^[[:space:]]*($|[#;]|\[(Unit|Service)\][[:space:]]*$"
         r"|(StartLimitIntervalSec|StartLimitBurst|RestartSteps|RestartMaxDelaySec)[[:space:]]*="
         r"|(After|Wants)=tailscaled\.service[[:space:]]*$"
         r"|ExecStartPre=-\+/usr/bin/timeout 60 /usr/bin/tailscale wait[[:space:]]*$)")


def unit_settings(n: Node, new: str = "") -> Step:
    """oy-deploy's drop-in over the hub unit (config.restart_dropin), written anew, renamed over one of the same name
    (also one written there by hand: taken over, never a second), then daemon-reload. The base unit is left as it is;
    systemd takes the settings at the hub's next start. One of that name holding anything but those settings (an
    Environment=, a credential …) is refused, never dropped: the hub may need it to start; in an update the new binary
    `new` is then removed and nothing changed."""
    path = f"/etc/systemd/system/{n.service}.service.d/{RESTART_DROPIN}"
    drop = f"rm -f {new}; " if new else ""
    return Step("node", UNIT_SETTINGS, n,
                f"if [ -e {q(path)} ] && grep -qvE {q(OWNED)} {q(path)}; then\n"
                f"  {drop}echo \"refused: {path} holds more than oy-deploy's unit settings: move the rest to a drop-in \""
                f"\"of its own name by hand (only the start limit and restart delay stay in this one)\" >&2; exit 1\n"
                f"fi\n"
                f"{put(path + '.new', '0644', 'root')}\nmv -f {q(path + '.new')} {q(path)}\nsystemctl daemon-reload\n",
                stdin=("text", restart_dropin(n)))


# --- add: a bare Ubuntu server, end to end -----------------------------------------------------------------------

def base(s: Settings, n: Node) -> list[Step]:
    packages = f"""export DEBIAN_FRONTEND=noninteractive
command -v cloud-init >/dev/null && timeout 900 cloud-init status --wait >/dev/null 2>&1 || true
apt-get -o DPkg::Lock::Timeout=900 update -q
apt-get -o DPkg::Lock::Timeout=900 install -yq curl ca-certificates ufw unattended-upgrades jq
apt-get -o DPkg::Lock::Timeout=900 purge -yq snapd >/dev/null 2>&1 || true
timedatectl set-timezone {q(s.timezone)}
"""
    users = f"""id -u yo >/dev/null 2>&1 || useradd --system --home-dir {q(n.data)} --shell /usr/sbin/nologin yo
install -d -m 0755 {q(n.bin.rsplit('/', 1)[0])}
install -d -m 0750 -o root -g yo {q(n.etc)}
"""
    ssh = """cat > /etc/ssh/sshd_config.d/05-oy-deploy.conf <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
sshd -t && systemctl reload ssh
"""
    public = "ufw allow 22/tcp" if s.public_ssh or not s.tailscale else "ufw delete allow 22/tcp >/dev/null 2>&1 || true"
    if s.tailscale:
        mesh = "ufw allow in on tailscale0\nufw allow 41641/udp"
    else:  # the mesh port from the other nodes' mesh hosts only (Murmur: mutual TLS by node key on top)
        hosts = sorted({p.mesh.rsplit(":", 1)[0] for p in s.nodes if p.id != n.id})
        mesh = "\n".join(f"ufw allow proto tcp from {q(h)} to any port {s.mesh_port}" for h in hosts) or "true"
    firewall = f"""ufw default deny incoming
ufw default allow outgoing
{mesh}
{public}
ufw --force enable
"""
    return [
        Step("base", "packages", n, packages),
        Step("base", "user yo and directories", n, users),
        Step("base", "SSH by key only", n, ssh),
        Step("base", "SSH: post-quantum key exchange only", n, pq_kex()),
        Step("base", "firewall: tailnet only" if s.tailscale else "firewall: mesh port from the nodes only", n, firewall),
        unattended(n),
    ]


# Every origin's updates installed daily, never a reboot by itself: `oy-deploy reboot` reboots the nodes that need one,
# one at a time, the leader last (reboot.py). A weekly reboot timer of the hub before Oy (yo-reboot.timer) goes off too.
UNATTENDED = """cat > /etc/apt/apt.conf.d/52oy-deploy <<'EOF'
Unattended-Upgrade::Origins-Pattern { "origin=*"; };
Unattended-Upgrade::Automatic-Reboot "false";
EOF
printf 'APT::Periodic::Update-Package-Lists "1";\\nAPT::Periodic::Unattended-Upgrade "1";\\n' \\
  > /etc/apt/apt.conf.d/20auto-upgrades
systemctl enable --now unattended-upgrades
systemctl disable --now yo-reboot.timer 2>/dev/null || true
"""


def unattended(n: Node) -> Step:
    return Step("base", "unattended upgrades, no automatic reboot (oy-deploy reboot)", n, UNATTENDED)


# The post-quantum hybrid key exchanges sshd may offer, best first: ML-KEM (OpenSSH 9.9+), then sntrup761 (9.0+).
PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
PQ_KEX_FILE = "10-pq-kex.conf"


def pq_kex(conf_dir: str = "/etc/ssh/sshd_config.d") -> str:
    """sshd offers only post-quantum hybrid key exchanges: those of PQ_KEX this OpenSSH knows (`ssh -Q kex`, the same
    build as sshd), in a drop-in. Unchanged: nothing happens. Changed: `sshd -t` first (refused: the old drop-in back,
    exit 1), then `systemctl reload ssh`, which keeps every open session (oy-deploy's own connection included). An
    OpenSSH without any of them (before 9.0) stops the plan: upgrade it, then run again."""
    f = q(f"{conf_dir}/{PQ_KEX_FILE}")
    return f"""k=""
for a in {" ".join(PQ_KEX)}; do ssh -Q kex | grep -qxF "$a" && k="${{k:+$k,}}$a"; done
[ -n "$k" ] || {{ echo "this OpenSSH offers no post-quantum key exchange (needs 9.0 or later)" >&2; exit 1; }}
new=$(mktemp); trap 'rm -f "$new" "$new.old"' EXIT
printf '# oy-deploy: post-quantum hybrid key exchange only\\nKexAlgorithms %s\\n' "$k" > "$new"
if cmp -s "$new" {f}; then echo "unchanged: $k"; exit 0; fi
had=false; [ -f {f} ] && cp -p {f} "$new.old" && had=true
install -D -m 0644 "$new" {f}
if ! sshd -t; then
  if $had; then cp -p "$new.old" {f}; else rm -f {f}; fi
  echo "sshd -t refused the key exchange; left as it was" >&2; exit 1
fi
systemctl reload ssh
echo "KexAlgorithms $k"
"""


def tailscale(s: Settings, n: Node) -> list[Step]:
    if not s.tailscale:
        return []
    tags = f" --advertise-tags={q(s.tailscale_tags)}" if s.tailscale_tags else ""
    install = "command -v tailscale >/dev/null || curl -fsSL https://tailscale.com/install.sh | sh\n"
    up = f"""if tailscale status >/dev/null 2>&1; then echo "tailscale already up"; cat >/dev/null; exit 0; fi
f=$(mktemp -p /run); trap 'rm -f "$f"' EXIT
cat > "$f"
tailscale up --auth-key="file:$f" --hostname={q(s.tailscale_hostname_prefix + n.id)}{tags}
"""
    # A node of the mesh must not vanish from the tailnet when it is offline for a while (an ephemeral key would do
    # that), and its key must not expire (a tagged node's does not).
    check = """tailscale status --self --json | python3 -I -c '
import json, sys
s = json.load(sys.stdin)["Self"]
print("tailnet: %s %s, tags %s, online %s" % (s.get("HostName"), (s.get("TailscaleIPs") or ["?"])[0], s.get("Tags"), s.get("Online")))
if s.get("Ephemeral"):  # not reported to the node by Tailscale 1.9x: check the admin console once per auth key
    sys.exit("refused: this node joined the tailnet as EPHEMERAL (the auth key is ephemeral): it would vanish when offline")
if not s.get("Tags"):
    print("note: an untagged node: its key expires (Tailscale default 180 days) unless key expiry is disabled")
'
"""
    return [
        Step("tailscale", "install", n, install),
        Step("tailscale", "up", n, up, stdin=("secret", "tailscale-auth-key")),
        Step("tailscale", "not ephemeral, tagged", n, check),
    ]


def nodeconf(n: Node, args: str) -> str:
    """Shell: nodeconf.py on the node (python3 -I, its source in a quoted heredoc) for the node's unit, which must be
    exactly oy-deploy's (config.exec_start)."""
    code = (Path(__file__).parent / "nodeconf.py").read_text()
    assert "\nEOF\n" not in code
    return f"python3 -I - {args} <<'EOF'\n{code}EOF\n"


HUB_SERVICE_KEYS = "service keys in hub.toml (top level, TOML-aware)"


def hub_service_keys(n: Node, svc: Services | None = None) -> Step:
    """[services]' keys into the hub.toml the node's unit starts with, written by oy-deploy and never by hand
    (nodeconf.py keys: at the top, refused when one sits in a table or has another value). The running hub reads them
    at its next start; an update checks that start first (config_check)."""
    pairs = " ".join(q(f"{k}={v}") for k, v in service_keys(n, svc).items())
    return Step("node", HUB_SERVICE_KEYS, n,
                nodeconf(n, f"keys {q(n.service)} {q(exec_start(n))} {pairs}"))


def service_files(s: Settings, n: Node) -> list[Step]:
    """The services checkout at the pinned commit (`git archive`, nothing of the working tree) as a release of its
    own, `/opt/oy-services.d/COMMIT` with its `COMMIT` file in it, then `/opt/oy-services` switched to it in one
    rename (the release before is kept, for a step back); then the pins file, the runner's user and unit. Empty
    without [services]."""
    if not s.services:
        return []
    svc = s.services
    dest, releases = SERVICE_CHECKOUT, SERVICE_CHECKOUT + ".d"
    release = f"{releases}/{svc.head}"
    out = [hub_service_keys(n, svc)]
    out += executor_files(svc.executor, n) if svc.executor else []
    out += [
        Step("node", "services release", n,
             f"install -d -m 0755 -o root -g root {q(releases)}\n"
             f"if [ ! -d {q(release)} ]; then\n"
             f"  rm -rf {q(release + '.new')}\n"
             f"  install -d -m 0755 -o root -g root {q(release + '.new')}\n"
             f"  tar --no-same-owner -x -C {q(release + '.new')}\n"
             f"  printf '%s\\n' {q(svc.head)} > {q(release + '.new/COMMIT')}\n"
             f"  chmod -R go-w {q(release + '.new')}\n"
             f"  mv {q(release + '.new')} {q(release)}\n"
             f"fi\n"
             # The release before: what the link names now, or a directory there from before releases, moved aside.
             + keep_previous(dest, releases, release) +
             f"ln -sfn {q(release)} {q(dest + '.next')}\n"
             f"mv -Tf {q(dest + '.next')} {q(dest)}\n"
             # This release and the one before stay; every other goes.
             f"for d in {q(releases)}/*; do\n"
             f"  [ \"$d\" = {q(release)} ] || [ \"$d\" = \"$prev\" ] || rm -rf \"$d\"\n"
             f"done\n",
             stdin=("tar", f"{Path(svc.checkout).expanduser()}@{svc.head}")),
    ]
    # The pins file, root's, where Oy and the runner read it (Oy's user owns none of it); written beside it and renamed
    # over it in one step (a reader never sees it half or gone).
    pins, new = f"{SERVICE_PINS}/{SERVICES_FILE}", f"{SERVICE_PINS}/.{SERVICES_FILE}.new"
    out.append(Step("node", "service pins", n,
                    f"install -d -m 0755 -o root -g root {q(SERVICE_PINS)}\n"
                    + put(new, "0644", "root") + f"\nmv -f {q(new)} {q(pins)}\n",
                    stdin=("text", svc.text())))
    # The runner runs as oy-svc; Oy's unit is in its group (SupplementaryGroups=oy-svc): they share the runtime
    # directory through it.
    out.append(Step("node", "service user", n,
                    "id -u oy-svc >/dev/null 2>&1 || useradd --system --user-group --no-create-home "
                    "--shell /usr/sbin/nologin oy-svc\n"))
    out.append(service_units(n))
    return out


def write_service_units(n: Node, oy: str, out: str) -> str:
    """Shell: the oy at `oy` (quoted) writes the runner's unit for this node into `out`, its name on stdout."""
    return (f"{oy} service-units --mode system --node {q(n.id)} --oy \"$(readlink -f {q(n.bin)})\" "
            f"--pins {q(SERVICE_PINS)} --checkout {q(SERVICE_CHECKOUT)} "
            f"--runtime {q(f'/run/{n.service}/services')} --out {out}")


def service_units(n: Node) -> Step:
    """The unit, root's, written by oy itself ('oy service-units', the same text Oy checks for): the runner's, which
    runs every service. Oy's user may start, stop and restart exactly this unit, nothing else: no unit of its own
    (systemd refuses a transient unit of a name that has a unit file), no property. The rule first, naming only
    today's; a unit that went is stopped and masked (a link to /dev/null, kept): its name never lacks a unit file."""
    rule = units_rule(n.run_as or "yo")
    return Step("node", "service units", n,
                    f"names=$({write_service_units(n, q(n.bin), '/etc/systemd/system')})\n"
                    f"list=$(printf '\"%s\",' $names)\n"
                    f"install -d -m 0755 /etc/polkit-1/rules.d\n"
                    f"cat > /etc/polkit-1/rules.d/50-oy-services.rules.new <<EOF\n{rule}EOF\n"
                    f"chmod 0644 /etc/polkit-1/rules.d/50-oy-services.rules.new\n"
                    f"mv /etc/polkit-1/rules.d/50-oy-services.rules.new /etc/polkit-1/rules.d/50-oy-services.rules\n"
                    f"for f in /etc/systemd/system/oy-svc-*.service /etc/systemd/system/oy-svc-*.socket; do\n"
                    f"  [ -e \"$f\" ] && [ ! -L \"$f\" ] || continue\n"
                    f"  case \" $(echo $names) \" in *\" ${{f##*/}} \"*) ;; "
                    f"*) systemctl stop \"${{f##*/}}\" || true; ln -sfn /dev/null \"$f\" ;; esac\n"
                    f"done\n"
                    f"systemctl daemon-reload\n")


RUNNER_UNIT = "/etc/systemd/system/oy-svc-runner.service"
NO_SERVICES_CHECK = "this hub runs no services here (the config has no [services])"


def no_services_check(n: Node, new: str) -> Step:
    """An update without [services] in the config: refused where the node's runner unit is this hub's (its runtime
    directory), as this update would not write it anew and the new hub may start no service beside it. Another hub's
    on the same server (a dev hub beside the live one) is none of it."""
    return Step("update", NO_SERVICES_CHECK, n,
                f"if [ -f {q(RUNNER_UNIT)} ] && grep -qE -- {q(f' --runtime /run/{n.service}/services( |$)')} {q(RUNNER_UNIT)}; then\n"
                f"  rm -f {new}\n"
                f"  echo 'refused: {n.id} runs services (oy-svc-runner.service), this config has no [services]: the update '"
                f"'would not write that unit anew and the new oy might start none of them; update with the config that has '"
                f"'them' >&2; exit 1\n"
                f"fi\n")


SERVICE_UNITS_CHECK = "the new binary writes the services' runner unit (else nothing is swapped or restarted)"


def service_units_check(n: Node, new: str) -> Step:
    """Before an update swaps `new` (quoted) in: it can write the runner's unit, which the update installs with it."""
    return Step("update", SERVICE_UNITS_CHECK, n,
                f"d=$(mktemp -d)\n"
                f"if ! {write_service_units(n, new, chr(34) + '$d' + chr(34))} >/dev/null; then\n"
                f"  rm -rf \"$d\"; rm -f {new}\n"
                f"  echo 'refused: the new oy does not write the services runner unit (oy service-units): with it no '"
                f"'service of this node would start; nothing changed' >&2; exit 1\n"
                f"fi\nrm -rf \"$d\"\n")


def executor_files(e: Executor, n: Node) -> list[Step]:
    """[services.executor]: the pinned release, downloaded and checked by oy-deploy, uploaded beside where it goes, its
    SHA-256 checked again on the node, then renamed into `PATH.d/VERSION-SHA` (root's, never written again in place)
    and `PATH` switched to it in one rename. This one and the one before stay (a plain file at `PATH` from before is
    kept as `before`); every other goes. Before the pins name it."""
    dest, releases, file = e.path, e.path + ".d", e.installed
    new = file + ".new"
    return [Step("node", "services executor (checksum checked on the node)", n,
                 f"install -d -m 0755 -o root -g root {q(releases)}\n"
                 f"rm -f {q(new)}\n"
                 f"install -m 0755 -o root -g root /dev/stdin {q(new)}\n"
                 f'echo "{e.sha256}  {new}" | sha256sum -c --quiet - || '
                 f'{{ rm -f {q(new)}; echo "refused: checksum" >&2; exit 1; }}\n'
                 f"mv -f {q(new)} {q(file)}\n"
                 + keep_previous(dest, releases, file) +
                 f"ln -sfn {q(file)} {q(dest + '.next')}\n"
                 f"mv -Tf {q(dest + '.next')} {q(dest)}\n"
                 f"for f in {q(releases)}/*; do\n"
                 f"  [ \"$f\" = {q(file)} ] || [ \"$f\" = \"$prev\" ] || rm -f \"$f\"\n"
                 f"done\n",
                 stdin=("url", (e.source, e.sha256)))]


def keep_previous(dest: str, releases: str, new: str) -> str:
    """Shell: `$prev`, the release to keep beside `new` (for a step back), recorded in RELEASES/.prev: what `dest`
    names now, or a plain file or directory there from before releases (moved aside as `before`); the same release
    pushed again keeps the one recorded."""
    rec = q(releases + "/.prev")
    return (f"cur=$(readlink {q(dest)} || true)\n"
            f"if [ -e {q(dest)} ] && [ ! -L {q(dest)} ]; then\n"
            f"  rm -rf {q(releases + '/before')}\n"
            f"  mv {q(dest)} {q(releases + '/before')}\n"
            f"  prev={q(releases + '/before')}\n"
            f"elif [ \"$cur\" = {q(new)} ]; then\n"
            f"  prev=$(cat {rec} 2>/dev/null || true)\n"
            f"else\n"
            f"  prev=$cur\n"
            f"fi\n"
            f"printf '%s\\n' \"$prev\" > {rec}.new && mv -f {rec}.new {rec}\n")


def units_rule(user: str) -> str:
    """The polkit rule (in a here-document: $list is the units' names, each quoted, a comma after each): Oy's user
    may start, stop and restart its services' units, exactly those (Oy spec 4.5)."""
    return (f"// Written by oy-deploy: {user} starts, stops and restarts its services' units, these and no other.\n"
            "polkit.addRule(function(action, subject) {\n"
            "    var units = [$list];\n"
            f'    if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "{user}" &&\n'
            '        units.indexOf(action.lookup("unit")) >= 0 &&\n'
            '        ["start", "stop", "restart"].indexOf(action.lookup("verb")) >= 0) {\n'
            "        return polkit.Result.YES;\n"
            "    }\n"
            "});\n")


def node_files(s: Settings, n: Node, peers: list[Node], binary: str) -> list[Step]:
    """A new node's files, its murmur.toml in today's form (`[tables] default`): refused for an oy that cannot read
    it (one whose --version names no Murmur wire version, release-8's and before)."""
    new = q(n.bin + ".new")
    reads = (f'{new} --version | grep -q " wire [0-9]" || {{ rm -f {new}; echo "refused: this oy-deploy writes a '
             f'murmur.toml that this oy cannot read (no Murmur wire version in oy --version): an oy of release-9 or '
             f'later" >&2; exit 1; }}\n')
    return [
        Step("node", "hub binary", n, f"cat > {new}\nchmod 0755 {new}\n{reads}mv -f {new} {q(n.bin)}\n",
             stdin=("file", binary)),
        Step("node", "hub.toml", n, put(f"{n.etc}/hub.toml"), stdin=("text", hub_toml(s, n))),
        Step("node", "murmur.toml", n, put(f"{n.etc}/murmur.toml"),
             stdin=("text", murmur_toml(s, n, peers))),
        Step("node", "systemd unit", n, put(f"/etc/systemd/system/{n.service}.service", "0644", "root")
             + f"\nsystemctl daemon-reload\nsystemctl enable {n.service}\n", stdin=("text", unit(n, s))),
        unit_settings(n),
    ] + service_files(s, n)


def copy_value(src: Node, n: Node, name: str, read: str, write_path: str, mode: str, group: str,
               optional: bool = False) -> list[Step]:
    """A secret from `src` to `n` through memory: `read` prints it on src (base64 here), never shown or logged."""
    absent = "exit 0" if optional else f"echo {q(name + ': missing on ' + src.id)} >&2; exit 1"
    write = f"""v=$(cat)
if [ -z "$v" ]; then {absent}; fi
printf '%s' "$v" | base64 -d | {put(write_path, mode, group)}
"""
    return [Step("node", f"read {name}", src, read, capture=f"key:{name}"),
            Step("node", f"write {name}", n, write, stdin=("value", f"key:{name}"))]


def read_file(path: str, optional: bool = False) -> str:
    """Prints a file base64, or nothing for an optional one that is not there."""
    if optional:
        return f"if [ -f {q(path)} ]; then base64 -w0 {q(path)}; fi\n"
    return f"base64 -w0 {q(path)}\n"


def server_files(s: Settings, src: Node, n: Node) -> list[Step]:
    """oy.env and the further credentials (root only), from an existing node."""
    out = copy_value(src, n, ENV_FILE, read_file(f"{src.etc}/{ENV_FILE}", True), f"{n.etc}/{ENV_FILE}", "0600",
                     "root", optional=True)
    for c in s.credentials:
        out += copy_value(src, n, c, read_file(f"{src.etc}/{c}"), f"{n.etc}/{c}", "0600", "root")
    return out


def keys(src: Node, n: Node) -> list[Step]:
    """The hub's keys, from the existing node straight to the new one (held in memory, never on the operator's disk)."""
    out = []
    for k in KEYS:
        out.append(Step("node", f"read {k}", src, f"base64 -w0 {q(src.etc + '/' + k)}", capture=f"key:{k}"))
        out.append(Step("node", f"write {k}", n, f"base64 -d | {put(n.etc + '/' + k, '0600', 'root')}",
                        stdin=("value", f"key:{k}")))
    return out


def app_keys(s: Settings, src: Node, n: Node) -> list[Step]:
    """Each app's key files, from the existing node to the new one, as the hub's keys (in memory only)."""
    out = []
    for app in s.apps:
        for name in app.files():
            path = f"{app.name}/{name}"
            out.append(Step("node", f"read {path}", src, f"base64 -w0 {q(src.etc + '/' + path)}", capture=f"key:{path}"))
            out.append(Step("node", f"write {path}", n, f"base64 -d | {put(n.etc + '/' + path)}",
                            stdin=("value", f"key:{path}")))
    return out


# A lost or restored node never comes back: it is removed (`oy remove NAME` on a member) and joins anew with a NEW
# key and an EMPTY data dir. The hub refuses the rest at start (exit 78); the join refuses it before asking for anything.
REFUSE_JOIN = "refused: {why}; remove the old member (oy remove {id} on the node that leads), delete {state} entirely " \
    "(node.key included) and add the node again"

# The operator's machine, where a join authorization is signed with the operator key (from the password manager,
# held in memory): never a server.
OPERATOR = Node(id="operator", zone="-", ssh="local", run_as="")


def node_key(n: Node) -> str:
    """The new node's Murmur key, made on it (`oy node-key new`, as the hub's user): its key id on stdout. A key there
    already (a join tried before) is kept; if it was a member's (a lost disk with the key kept), the mesh's leader
    refuses the join ("was a member") and the hub exits 78."""
    state = f"{n.data}/murmur"
    refuse = lambda why: q(REFUSE_JOIN.format(why=why, id=n.id, state=state))  # noqa: E731
    owner = f" -o {q(n.run_as)} -g {q(n.run_as)}" if n.run_as else ""
    return f"""for m in {q(state + '/restored-from-backup')} {q(n.data + '/restored-from-backup')}; do
  if [ -e "$m" ]; then echo {refuse("the data dir was restored from a backup")} >&2; exit 78; fi
done
install -d -m 0750{owner} {q(n.data)}
if [ -e {q(state + '/node.key')} ]; then {mesh_cmd(n, "node-key", "public")}; else {mesh_cmd(n, "node-key", "new")}; fi
"""


def json_field(expr: str) -> str:
    """A pipe stage that prints one value of the JSON on stdin (python3, on every Ubuntu; jq is not everywhere: an
    in-place node was not provisioned by oy-deploy). `expr` is Python over `s`, the parsed JSON."""
    return "python3 -I -c " + q('import json,sys; s=json.load(sys.stdin); v=' + expr + '; print("" if v is None else v)')


KEY_ID = json_field('s.get("key_id")')
SAFE = json_field('str((s.get("upgrade") or {}).get("safe")).lower()')
BLOCKERS = json_field('chr(10).join((s.get("upgrade") or {}).get("blockers") or '
                      '["the hub names no upgrade state (too old?)"])')


def contact(src: Node) -> str:
    """`HOST:PORT=KEYID` of the member to join through: its mesh address and its key id from its running hub."""
    return f"""s=$({mesh_cmd(src, "status", "--json")}) || {{ echo {q("refused: no status from " + src.id)} >&2; exit 1; }}
k=$(printf '%s' "$s" | {KEY_ID})
[ -n "$k" ] || {{ echo {q("refused: " + src.id + " names no key id (a hub before Murmur's join authorizations?)")} >&2; exit 1; }}
printf '%s=%s\\n' {q(src.mesh)} "$k"
"""


def local_oy(s: Settings) -> str:
    """The oy that signs here: `local_binary`, else `binary`; a file there (`binary = "oy"`: the one in the current
    directory) by its absolute path, as a bare name would be looked up on PATH instead (where there is none)."""
    path = s.local_binary or s.binary
    return os.path.abspath(path) if os.path.isfile(path) else path


def sign(s: Settings, n: Node) -> str:
    """On the operator's machine: a join authorization for the new node's key, signed with the operator key (stdin's
    first line; then the node's key id and the contact). `--pin`: only an operator key the mesh pins signs. `--role`:
    the node's role, signed into its member record (Murmur never makes a learner a voter)."""
    oy = q(local_oy(s))
    pins = "".join(f" --pin {q(p)}" for p in s.operator_keys)
    return f"""IFS= read -r op; IFS= read -r node; IFS= read -r via
printf '%s\\n' "$op" | {oy} authorize --operator-key - --node-pub "$node" --name {q(n.id)} --mesh {q(s.mesh_name)} \\
  --via "$via" --role {q(n.role)} --valid {q(s.authorization_valid)}{pins}
"""


def grant(s: Settings, n: Node, role: str, at: Node) -> list[Step]:
    """Member `n`'s role (`oy grant`): its key id (from `n` itself) and its markers (as `at` knows them: a grant
    replaces both, so they go along unchanged), a role change signed here with the operator key, applied on member
    `at`, whose hub checks the seats (never fewer voters than `[cluster] voters`, never one zone holding the majority)
    and hands it to Murmur. The same role again is done already."""
    key, markers, signed = f"grant-{n.id}-key", f"grant-{n.id}-markers", f"grant-{n.id}-{role}"
    pins = "".join(f" --pin {q(p)}" for p in s.operator_keys)
    find = f'next((m.get("markers") or [] for m in s["members"] if m["id"] == {n.id!r}), None)'
    return [
        Step("grant", f"{n.id}'s key id", n, f"{mesh_cmd(n, 'status', '--json')} | {KEY_ID}\n", capture=key),
        Step("grant", f"{n.id}'s markers (as {at.id} knows them)", at,
             f"{mesh_cmd(at, 'status', '--json')} | "
             + json_field(f'(lambda m: "-" if m is None else " ".join(m) or ".")({find})')
             + f"\n", capture=markers),
        Step("grant", f"sign: {n.id} {role} (here, operator key)", OPERATOR, f"""IFS= read -r op; IFS= read -r node; IFS= read -r markers
[ "$markers" != - ] || {{ echo {q(f"refused: {n.id} is no member (as {at.id} knows them)")} >&2; exit 1; }}
m=""; [ "$markers" = . ] || for x in $markers; do m="$m --marker $x"; done
printf '%s\\n' "$op" | {q(local_oy(s))} grant {q(n.id)} {q(role)} --operator-key - --node-pub "$node" \\
  --mesh {q(s.mesh_name)} --valid 10m{pins} $m
""", stdin=("lines", [("secret", "operator-key"), ("value", key), ("value", markers)]), capture=signed),
        Step("grant", f"{n.id} {role}, applied on {at.id}", at, f"{mesh_cmd(at, 'grant', '--apply', '-')}\n",
             stdin=("value", signed)),
    ]


def promote_plan(s: Settings, n: Node, old: Node | None, at: Node) -> list[Step]:
    """`oy-deploy promote N [--replace OLD]`: N made a `voter` (it takes a free seat, else the next one); with OLD, OLD
    made a `learner` right after, and its seat goes to N in the same change (Murmur's), never fewer voters. Applied on
    `at`; the final check reads the seats there."""
    plan = grant(s, n, "voter", at)
    if old is not None:
        plan += grant(s, old, "learner", at)
    seats = json_field('"voters " + ", ".join("%s/%s" % (v["id"], v["zone"]) for v in s["seats"]["voters"]) + '
                       '"; survives the loss of a zone: %s" % s["seats"]["survives_zone_loss"]')
    plan.append(Step("check", "the seats", at, f"{mesh_cmd(at, 'status', '--json')} | {seats}\n"))
    return plan


def join(s: Settings, src: Node, n: Node) -> list[Step]:
    """The new node makes its key; the operator's machine signs a join authorization for exactly that key (operator
    key from the password manager, in memory), through `src`; the authorization goes to the new node over SSH
    stdin (/run/oy-deploy/join.env, YO_MURMUR_JOIN) and the hub joins with it."""
    trust(s)
    state = f"{n.data}/murmur"
    start = f"""if [ -e {q(state + '/synchronized.db')} ] && [ -e {q(n.data + '/murmur.last-run')} ]; then
  echo "already a member"; cat >/dev/null; systemctl start {n.service}; exit 0
fi
install -d -m 0700 /run/oy-deploy
umask 077; {{ printf 'YO_MURMUR_JOIN='; cat; echo; }} > /run/oy-deploy/join.env
systemctl restart {n.service}
"""
    return [
        Step("join", f"node key on {n.id}", n, node_key(n), capture="node-key"),
        Step("join", f"contact: {src.id}'s address and key id", src, contact(src), capture="contact"),
        Step("join", "sign the join authorization (here, operator key)", OPERATOR, sign(s, n),
             stdin=("lines", [("secret", "operator-key"), ("value", "node-key"), ("value", "contact")]),
             capture="authorization"),
        Step("join", f"join on {n.id}", n, start, stdin=("value", "authorization")),
        Step("online", "bring online", n, wait="online"),
        Step("online", "drop the used authorization", n, "rm -f /run/oy-deploy/join.env\n"),
        Step("sync", "main sync", n, wait="sync"),
        Step("media", "media distribution", n, wait="media"),
    ]


def copies_no_data_dir(plan: list[Step], new: Node) -> list[Step]:
    """A node's Murmur state (its data dir, node.key in it) is its own: a copy is a second node with the same
    identity, or an older copy of the first. Refuses a plan with any step that reads another node's data dir or
    node.key, or that writes a node.key."""
    for st in plan:
        text = st.script + (st.stdin[1] if st.stdin and st.stdin[0] == "text" else "")
        if st.node.id != new.id and (st.node.data in text or "node.key" in text):
            raise ValueError(f"refused: step '{st.title}' on {st.node.id} would copy a node's Murmur state")
    if any("node.key" in k for k in KEYS):
        raise ValueError("refused: node.key is the node's own, never copied from another")
    return plan


def add_plan(s: Settings, src: Node, n: Node, binary: str) -> list[Step]:
    peers = [p for p in s.nodes if p.id != n.id] + [n]
    plan = base(s, n) + tailscale(s, n) + node_files(s, n, peers, binary) + keys(src, n) + app_keys(s, src, n)
    plan += server_files(s, src, n)
    if not s.tailscale:  # the members' firewalls admit the new node's mesh host before it dials them
        host = q(n.mesh.rsplit(":", 1)[0])
        # A node of the config not provisioned yet has no firewall: its own base step admits every listed node.
        plan += [Step("join", f"firewall on {p.id}: mesh port from {n.id}", p,
                      f"if command -v ufw >/dev/null; then ufw allow proto tcp from {host} to any port {s.mesh_port}; fi\n")
                 for p in s.nodes if p.id != n.id]
    plan += join(s, src, n)
    plan += backup_plan(s, n) if s.backup else []
    return copies_no_data_dir(plan, n)


# --- found: the first node of a new network, from a server from before Oy (Yo's single hub) -------------------

def legacy_read(legacy: Node, source: tuple[str, str], optional: bool = False) -> str:
    """The script that prints one legacy secret base64 on the legacy server, writing nothing there."""
    kind, name = source
    if kind == "file":
        return read_file(f"{legacy.etc}/{name}", optional)
    return f"""python3 -I - {q(name)} {q(legacy.etc + '/hub.env')} <<'EOF'
import base64, sys
var, path = sys.argv[1:]
value = None
for line in open(path):
    line = line.strip()
    if line.startswith(var + "="):
        value = line[len(var) + 1:]
if value and len(value) >= 2 and value[0] == value[-1] and value[0] in "\\"'":
    value = value[1:-1]
if value:
    sys.stdout.write(base64.b64encode(value.encode()).decode())
EOF
"""


def legacy_env(legacy: Node, whole: bool = True) -> str:
    """oy.env from the legacy hub.env, nothing written there. whole (the legacy configuration): every line, its
    credential paths turned from the legacy unit's to this one's. Else (with [[app]]): the server's lines only."""
    env = q(legacy.etc + "/hub.env")
    if whole:
        old, new = f"/run/credentials/{LEGACY_UNIT}/", f"/run/credentials/{SERVICE_UNIT}/"
        return f"sed 's#{old}#{new}#g' {env} | base64 -w0\n"
    names = "|".join(LEGACY_ENV)
    return f"{{ grep -E '^({names})=' {env} || true; }} | base64 -w0\n"


def found_plan(s: Settings, legacy: Node, n: Node, binary: str) -> list[Step]:
    """A bare server made the first node of a new network from a legacy hub: base, tailscale, the hub's files (no
    seeds: `oy migrate` takes only a first node), every key and the server's settings from the legacy /etc/yo, and an
    empty data dir. It starts nothing: the data comes next (`oy migrate`), then `systemctl start oy`."""
    trust(s)  # the operator keys pinned from the start: every later node joins with an authorization they sign
    plan = base(s, n) + tailscale(s, n) + node_files(s, n, [n], binary)
    for name, source in LEGACY_KEYS.items():
        plan += copy_value(legacy, n, name, legacy_read(legacy, source), f"{n.etc}/{name}", "0600", "root")
    for app in s.apps:
        for fname, key in app.named_files():
            if key not in LEGACY_APP_FILES:
                raise SystemExit(f"oy-deploy found: {app.name}: no legacy source for {key}")
            plan += copy_value(legacy, n, f"{app.name}/{fname}", legacy_read(legacy, LEGACY_APP_FILES[key]),
                               f"{n.etc}/{app.name}/{fname}", "0640", "yo")
    for name in s.credentials:
        plan += copy_value(legacy, n, name, legacy_read(legacy, LEGACY_CREDENTIALS[name]), f"{n.etc}/{name}", "0600",
                           "root")
    plan += copy_value(legacy, n, ENV_FILE, legacy_env(legacy, whole=not s.apps), f"{n.etc}/{ENV_FILE}", "0600",
                       "root")
    state = f"{n.data}/murmur"
    plan.append(Step("node", "empty data dir", n, f"""if [ -e {q(state)} ]; then
  echo {q('refused: ' + state + ' exists; a first node starts from an empty one')} >&2; exit 1
fi
install -d -m 0750 -o yo -g yo {q(n.data)}
"""))
    return plan


# --- backup: hourly, encrypted to the operator, off the server (OPERATING.md, Backups) -------------------------

# Files of a backup's etc/ that a restored node gets anew instead: written for the new node (hub.toml, murmur.toml)
# or by `backup install` from the config; hub.key (in backups of v0.7.9 and before) no hub reads any more.
RESTORE_SKIP = {"hub.toml", "murmur.toml", "backup.env", "backup.age-recipients", "rclone.conf", "hub.key"}


OFFSITE_CONF = "offsite-rclone-conf"


def backup_script(n: Node) -> Step:
    path = n.bin.rsplit("/", 1)[0] + "/oy-backup"
    return Step("backup", "oy-backup script", n, f"install -D -m 0755 -o root -g root /dev/stdin {q(path)}\n",
                stdin=("file", str(BACKUP_SCRIPT)))


def backup_plan(s: Settings, n: Node) -> list[Step]:
    """oy-backup on a node: age, zstd and rclone, the script, the operator's public key, the remote's settings and
    credentials (over SSH stdin), the service and its timer (enabled). The node's private data never leaves it
    unencrypted; the key to read a backup is never on it."""
    b = s.backup
    if b is None:
        raise SystemExit("oy-deploy backup: no [backup] in the config")
    service, timer = backup_units(n, b)
    tools = "age zstd" + ("" if b.local and not b.offsite else " rclone") + (" python3" if b.offsite else "")
    plan = [
        Step("backup", f"packages: {tools.replace(' ', ', ')}", n,
             "export DEBIAN_FRONTEND=noninteractive\n"
             + " && ".join(f"command -v {t} >/dev/null" for t in tools.split())
             + f" || {{ apt-get -o DPkg::Lock::Timeout=900 update -q; apt-get -o DPkg::Lock::Timeout=900 install -yq {tools}; }}\n"),
        backup_script(n),
        Step("backup", "the operator's public key", n, put(f"{n.etc}/backup.age-recipients", "0644", "root"),
             stdin=("file", str(Path(b.recipients).expanduser()))),
    ]
    if b.offsite:  # the off-site remote's credentials: from the operator's command, over SSH stdin, root only
        plan.append(Step("backup", "the off-site remote's credentials (rclone.conf)", n,
                         put(f"{n.etc}/rclone.conf", "0600", "root"), stdin=("secret", OFFSITE_CONF)))
    elif b.local:  # kept on the node for the pull: no remote, no credentials on the node
        plan.append(Step("backup", "no remote credentials on the node", n, f"rm -f {q(n.etc + '/rclone.conf')}\n"))
    elif b.rclone_conf:
        plan.append(Step("backup", "the remote's credentials (rclone.conf)", n, put(f"{n.etc}/rclone.conf", "0600", "root"),
                         stdin=("file", str(Path(b.rclone_conf).expanduser()))))
    plan += [
        Step("backup", "backup.env", n, put(f"{n.etc}/backup.env", "0600", "root"), stdin=("text", b.env(n))),
        Step("backup", f"{n.service}-backup.service", n, put(f"/etc/systemd/system/{n.service}-backup.service", "0644", "root"),
             stdin=("text", service)),
        Step("backup", f"{n.service}-backup.timer, enabled", n,
             put(f"/etc/systemd/system/{n.service}-backup.timer", "0644", "root")
             + f"\nsystemctl daemon-reload\nsystemctl enable --now {n.service}-backup.timer\n", stdin=("text", timer)),
    ]
    return plan


def backup_now(n: Node) -> list[Step]:
    """One backup now, waited for; prints what it uploaded."""
    return [Step("backup", "a backup now", n,
                 f"systemctl start {n.service}-backup.service\ncat {q(n.data + '/backup/last.json')}\n")]


def backup_list_script(n: Node, out: str) -> str:
    """The node's backups kept for the pull: one line each, `SIZE NAME`, oldest first (nothing when there are none)."""
    return f"find {q(out)} -maxdepth 1 -name 'oy-*.tar.zst.age' -printf '%s %f\\n' 2>/dev/null | sort -k2 || true\n"


def backup_status_script(n: Node) -> str:
    return f"cat {q(n.data + '/backup/last.json')} 2>/dev/null || echo '{{}}'\n"


def number_env(n: Node) -> str:
    """` YO_NODE_NUMBER=N` for a node of a free name (its number, as its hub.toml says), else nothing."""
    return "" if n.number is None or HUB_N.fullmatch(n.id) else f" YO_NODE_NUMBER={int(n.number)}"


def restore_plan(s: Settings, n: Node, backup: Path, snapshot_tar: str, binary: str) -> list[Step]:
    """A NEW first node from a backup (decrypted by the operator: `backup/etc`, `backup/snapshot`): base, its own files
    (a new id, no seeds), the keys and credentials of the backup, then `oy backup export` and `oy migrate` into an empty
    data dir (a new node.key, a new mesh), started. The snapshot never becomes a data dir (Murmur: a restored data dir
    never rejoins as the old node)."""
    plan = base(s, n) + tailscale(s, n) + node_files(s, n, [n], binary)
    etc = backup / "etc"
    if not (etc / "server.cert").is_file() or not (backup / "snapshot" / "app.db").is_file():
        raise SystemExit(f"oy-deploy restore: {backup}: expected etc/ and snapshot/ (a decrypted backup, `backup fetch`)")
    for f in sorted(p for p in etc.rglob("*") if p.is_file()):
        rel = f.relative_to(etc).as_posix()
        if rel in RESTORE_SKIP:
            continue
        # The hub's keys and credentials (LoadCredential) are root's; an app's files (etc/NAME/...) the hub reads.
        mode, group = ("0600", "root") if "/" not in rel else ("0640", "yo")
        plan.append(Step("node", f"from the backup: {rel}", n, put(f"{n.etc}/{rel}", mode, group), stdin=("file", str(f))))
    state, work = f"{n.data}/murmur", f"{n.data}/restore"
    as_yo = f"runuser -u {q(n.run_as)} --" if n.run_as else ""
    plan.append(Step("restore", "empty data dir", n, f"""if [ -e {q(state)} ]; then
  echo {q('refused: ' + state + ' exists; a restore makes a new first node from an empty one')} >&2; exit 1
fi
install -d -m 0750 -o yo -g yo {q(n.data)}
"""))
    plan.append(Step("restore", "upload the snapshot, export, oy migrate (a new node.key, a new mesh)", n, f"""rm -rf {q(work)}
install -d -m 0700 -o yo -g yo {q(work)}
tar -x -C {q(work)}
chown -R yo:yo {q(work)}
{as_yo} {q(n.bin)} backup export {q(work + '/snapshot')} {q(work + '/export')}
{as_yo} env MURMUR_CONFIG={q(n.etc + '/murmur.toml')}{number_env(n)} {q(n.bin)} migrate --from {q(work + '/export/yo-hub.sqlite')}
rm -rf {q(work)}
""", stdin=("file", snapshot_tar)))
    plan += [Step("restore", "start", n, f"systemctl start {n.service}\n"), Step("online", "bring online", n, wait="online")]
    plan += backup_plan(s, n) if s.backup else []
    return plan


# --- apps: their sections and keys on every node, then a reload, one node at a time -----------------------------

STAGED = ".new"


def app_files(n: Node, app: App, staged: str = "") -> list[Step]:
    """An app's key files from the operator's key directory to the node (over SSH stdin, never a command line), each
    beside its place with `staged` appended (`apps_plan`), or in place."""
    out = []
    for name in app.files():
        local = str(Path(app.keys).expanduser() / name)
        target = f"{n.etc}/{app.name}/{name}{staged}"
        out.append(Step("apps", f"{app.name}/{name}", n, put(target), stdin=("file", local)))
    return out


def reload_staged(n: Node, targets: list[str]) -> str:
    """Moves the staged files (`<target>.new`) into place and runs `oy reload`. Refused (a section or key that does
    not check, a change a reload never makes), every target goes back to what it was, so the node's next start (a
    restart, the nightly reboot) reads the configuration it serves, never the refused one; exit 1."""
    files = " ".join(q(t) for t in targets)
    return f"""for f in {files}; do
  [ -e "$f{STAGED}" ] || {{ echo "refused: $f{STAGED} is missing" >&2; exit 1; }}
done
for f in {files}; do
  if [ -e "$f" ]; then mv -f "$f" "$f.prev"; else rm -f "$f.prev"; : > "$f.none"; fi
  mv -f "$f{STAGED}" "$f"
done
if out=$({mesh_cmd(n, "reload")}); then
  for f in {files}; do rm -f "$f.prev" "$f.none"; done
  printf '%s\\n' "$out"
else
  for f in {files}; do
    if [ -e "$f.none" ]; then rm -f "$f" "$f.none"; else mv -f "$f.prev" "$f"; fi
  done
  echo "refused: oy reload on {n.id}; its files are as before" >&2
  exit 1
fi
"""


def apps_plan(s: Settings, n: Node) -> list[Step]:
    """The apps of the config onto one node: their key files and hub.toml with their sections, each staged beside its
    place, then into place and `oy reload` in one step (`reload_staged`: a section that does not check is refused
    there, the old files come back, and the node keeps serving the apps it had). Run node by node: a node that does
    not know an app yet answers its requests "later" meanwhile."""
    plan = [st for app in s.apps for st in app_files(n, app, STAGED)]
    hub = f"{n.etc}/hub.toml"
    plan.append(Step("apps", "hub.toml with the apps", n, put(hub + STAGED), stdin=("text", hub_toml(s, n))))
    targets = [f"{n.etc}/{app.name}/{name}" for app in s.apps for name in app.files()] + [hub]
    plan.append(Step("apps", "reload", n, reload_staged(n, targets), capture=f"digest:{n.id}"))
    plan.append(Step("online", "wait healthy", n, wait="online"))
    return plan


# --- admin: the admin page on a node, one or more environments (services) --------------------------------------
# One admin instance on one server shows every service that has a node there: each service's TOML is an environment
# (its [admin] section: label, bots, ...), the first the page's default. oy-deploy writes the page's configuration
# (ADMIN_CONFIG, in ADMIN_ETC) from them; the admin reads nothing else of a service. No secret leaves the node: each
# hub's admin token is copied on the node from that hub's oy.env into the admin's token file (root only, read by
# systemd).

ADMIN_SRC = source(Path(__file__).resolve().parents[2] / "admin", DATA / "admin")  # installed: the wheel's copy
ADMIN_DIR = "/opt/yo/admin"
# What the node runs (tests, docs and dev tools stay in the repo).
ADMIN_FILES = ("admin.py", "users.py", "envs.py", "incidents.py", "rows.py", "oy_status.py", "dashboard.html", "login.html",
               "app.css", "app.js", "icon.svg")
ADMIN_UNITS = ("yo-admin.service", "yo-admin-users.service", "yo-admin-users.timer", "yo-admin-users.path")
# The admin's own secrets (login, session key, Cloudflare Access): the operator's file, never written here.
ADMIN_SECRETS = "/etc/yo/admin.env"
ADMIN_TOKENS = "admin-tokens.env"  # in the first environment's etc: each hub's admin token, copied on the node
# The page's configuration (no secrets) in a directory of its own the page's user reads: root:yo-admin 0750, the file
# 0640. Not in a service's etc (root-only, its secrets beside it): there the page could not reach it.
ADMIN_ETC = "/etc/oy-admin"
ADMIN_CONFIG = f"{ADMIN_ETC}/admin.toml"
STATUS_DIR = "/run/oy-admin-status"  # one directory per environment below it
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
# [admin] keys passed to the page as they are (envs.py); the rest are oy-deploy's.
ADMIN_PASS = ("label", "formerly", "admin_socket", "bot_apps", "baseline", "services", "release_names")


@dataclass
class Env:
    """One environment of the admin: a service (its settings) and its node on the admin's server."""
    s: Settings
    n: Node

    @property
    def name(self) -> str:
        name = self.s.admin.get("name") or self.s.mesh_name
        if not NAME.match(name or ""):
            raise SystemExit(f"oy-deploy admin: environment name {name!r} must match {NAME.pattern} ([admin] name or mesh_name)")
        return name

    @property
    def token_var(self) -> str:
        return "OY_ADMIN_TOKEN_" + self.name.upper().replace("-", "_")

    @property
    def status_dir(self) -> str:
        return f"{STATUS_DIR}/{self.name}"

    @property
    def stats_port(self) -> int:
        """oy-node-stats' socket on the mesh's network (the figures pulled by one admin node): before every node's
        page read them from the mesh. 0: none (the figures only into the mesh)."""
        return int(self.s.admin.get("node_stats_port") or 0)

    @property
    def node_stats(self) -> bool:
        """oy-node-stats on every member ([admin] node_stats = true, or a node_stats_port)."""
        return bool(self.stats_port or self.s.admin.get("node_stats"))

    @property
    def port(self) -> int:
        """The page's port on each node (127.0.0.1, the tunnel's route to it): [admin] port, default 8081."""
        return int(self.s.admin.get("port") or 8081)

    def members(self) -> list[Node]:
        return [m for m in self.s.nodes if m.mesh and not m.planned and "<" not in m.ssh]


def toml_text(v) -> str:
    """A TOML value (strings, numbers, booleans, lists, inline tables) for the admin's configuration."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(toml_text(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{json.dumps(k)} = {toml_text(x)}" for k, x in v.items()) + " }"
    raise SystemExit(f"oy-deploy admin: {v!r} cannot go into the admin's configuration")


def admin_config(envs: list[Env]) -> str:
    """The page's configuration (ops/admin/admin.example.toml): the server's settings from the first environment's
    [admin], then one [[environment]] per service, its paths from its node on this server."""
    first = envs[0].s.admin
    lines = ["# Written by oy-deploy admin from the services' TOMLs; the first environment is the page's default.",
             f"tunnel_unit = {toml_text(first.get('tunnel_unit', 'cloudflared.service'))}",
             f"reboot_timer = {toml_text(first.get('reboot_timer', ''))}"]
    for e in envs:
        s, n, a = e.s, e.n, e.s.admin
        stats = e.stats_port
        nodes = [{"id": m.id, "zone": m.zone, **({"stats": "local" if m is n else f"{mesh_host(m)}:{stats}"} if stats
                                                  else {"stats": "local"} if m is n and e.node_stats else {})}
                 for m in e.members()]
        # The hub's admin socket (every hub has it; the page's group reaches it once the hub ran with the drop-in of
        # admin_hub_dropin), the token only until then (the page falls back to it while the socket is out of reach).
        env = {"name": e.name, "label": a.get("label", e.name), "node": n.id, "hub_url": f"http://{n.listen}",
               "token_var": e.token_var, "admin_socket": admin_socket(n),
               "data": f"{n.data}/murmur", "env_file": f"{n.etc}/{ENV_FILE}", "unit": f"{n.service}.service",
               "status_dir": e.status_dir, "nodes": nodes,
               **({"node_stats": f"{NODE_STATS_DIR}/{e.name}/node.json"} if e.node_stats else {}),
               # No [backup]: none to check (a dev service); the page says nothing of backups then.
               **({} if s.backup else {"backups": False}),
               **{k: a[k] for k in ADMIN_PASS if k in a and k not in ("label", "services", "release_names")}}
        lines += ["", "[[environment]]", *(f"{k} = {toml_text(v)}" for k, v in env.items())]
        if a.get("services"):
            lines += ["", "[environment.services]", *(f"{k} = {toml_text(v)}" for k, v in a["services"].items())]
        if a.get("release_names"):
            lines += ["", "[environment.release_names]", *(f"{json.dumps(k)} = {toml_text(v)}" for k, v in a["release_names"].items())]
    return "\n".join(lines) + "\n"


def admin_tokens_script(envs: list[Env]) -> str:
    """On the node: each hub's YO_ADMIN_TOKEN (its oy.env), while it still has one, into the admin's token file as
    OY_ADMIN_TOKEN_<NAME>, root 0600 (systemd reads it for the page): the page's way in until it reaches the hub's admin
    socket (issue #20). A hub without the token is reached through the socket alone; the file then holds no line for
    it. The values never leave the node."""
    path = f"{envs[0].n.etc}/{ADMIN_TOKENS}"
    out = ["set -eu", "umask 077", f"t={q(path)}.new", ': > "$t"', "n=0"]
    for e in envs:
        src = f"{e.n.etc}/{ENV_FILE}"
        out.append(f"v=$(sed -n 's/^YO_ADMIN_TOKEN=//p' {q(src)} 2>/dev/null | tail -1 | tr -d '\"')")
        out.append(f'if [ -n "$v" ]; then printf "%s=%s\\n" {e.token_var} "$v" >> "$t"; n=$((n + 1)); fi')
    names = ", ".join(e.name for e in envs)
    out += [f'chmod 0600 "$t"; mv -f "$t" {q(path)}',
            f'echo "admin tokens: $n of {len(envs)} ({names}); the others through their admin socket only"']
    return "\n".join(out) + "\n"


ADMIN_HUB_DROPIN = "admin-socket.conf"


def admin_hub_dropin(service: str, socket: str = "") -> str:
    """On the admin page's node, over the hub unit `service`: the hub in the page's group, which it hands its admin
    socket to (YO_ADMIN_SOCKET_GID: the group's number as the system resolves it here, NSS included), so the page
    reaches the admin routes without a token. Taken in at the hub's next start (`oy-deploy update`); until then the
    running hub's socket (`socket`) is handed to the group here and now, so a node's new page needs no restart of its
    hub. Refused without the group (a unit naming a missing group would not start)."""
    path = f"/etc/systemd/system/{service}.service.d/{ADMIN_HUB_DROPIN}"
    now = (f"if [ -S {q(socket)} ]; then chgrp yo-admin {q(socket)} && chmod 0660 {q(socket)} && "
           f"echo 'admin socket handed to the page now'; fi\n") if socket else ""
    return f"""gid=$(getent group yo-admin | cut -d: -f3)
case "$gid" in ''|*[!0-9]*) echo 'refused: no group yo-admin' >&2; exit 1;; esac
install -d -m 0755 {q(os.path.dirname(path))}
printf '[Service]\\nSupplementaryGroups=yo-admin\\nEnvironment=YO_ADMIN_SOCKET_GID=%s\\n' "$gid" > {q(path)}.new
chmod 0644 {q(path)}.new && mv -f {q(path)}.new {q(path)}
{now}"""


def admin_dropins(envs: list[Env]) -> dict[str, str]:
    """Drop-ins over the admin's units as they are in the repo: both read the configuration; the page the hubs'
    tokens; the collector runs as the first environment's hub user, reading every environment's Murmur files (a -shm
    it may create stays a hub's)."""
    n = envs[0].n
    config = f"[Service]\nEnvironment=ADMIN_CONFIG={ADMIN_CONFIG}\n"
    return {
        # Each environment's read key for its nodes' oy-node-stats, as a credential (the file is root's alone).
        "yo-admin.service": config + f"EnvironmentFile={n.etc}/{ADMIN_TOKENS}\n" + "".join(
            f"LoadCredential={stats_key_secret(e)}:{e.n.etc}/{STATS_KEY}\n"
            f"LoadCredential={stats_key_next_secret(e)}:{e.n.etc}/{STATS_KEY_NEXT}\n" for e in envs if e.stats_port),
        "yo-admin-users.service": config + f"""User={n.run_as or "root"}
AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE
ReadWritePaths={" ".join(f"-{e.n.data}/murmur" for e in envs)}
""",
    }


def admin_status_unit(e: Env) -> str:
    n = e.n
    return f"""[Unit]
Description=Oy's status of {e.name} for the admin page (oy-deploy admin)
After={n.service}.service

[Service]
User={n.run_as or "root"}
ExecStart=/usr/bin/python3 -I {ADMIN_DIR}/oy_status.py {e.status_dir}
Environment=OY_BIN={n.bin} OY_HUB_CONFIG={n.etc}/hub.toml
RuntimeDirectory={e.status_dir.removeprefix('/run/')}
RuntimeDirectoryMode=0755
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
MemoryMax=128M
# Every few seconds while the page is looked at, else every half minute (oy_status.py): a small node's spare time.
Nice=10

[Install]
WantedBy=multi-user.target
"""


# The levels each hub samples every hour into its local stat (db.rs sample_levels): the page's histories (active
# users, builds, the queue, the problems). Counts only. `--levels-from NODE` keeps the node's in the admin's state
# (ops/admin/users.py levels_archive), for an admin that moves to another node.
LEVELS_SQL = ("SELECT metric, key, hour, value FROM stat WHERE metric IN ('active-24h', 'active-48h', 'active-30d', "
              "'queue-envelopes', 'queue-media-bytes', 'open-errors', 'open-crashes', 'attested') OR metric GLOB 'build:*' "
              "OR metric GLOB 'source:*' OR metric GLOB 'phones-24h*' OR metric GLOB 'problem-installs-24h*' "
              "OR metric GLOB 'queue-age-*'")
ADMIN_STATE = "/var/lib/yo-admin"
# On the admin's node: the export (stdin, tab separated) as ADMIN_STATE/levels-ENV.db (argv[1]), replacing the one
# before in one rename.
LEVELS_LOAD = """import os, sqlite3, sys
path = sys.argv[1]
rows = [line.split("\\t") for line in sys.stdin.read().splitlines() if line]
if os.path.exists(path + ".new"):
    os.remove(path + ".new")
db = sqlite3.connect(path + ".new")
db.execute("CREATE TABLE stat (metric TEXT NOT NULL, key TEXT NOT NULL, hour INTEGER NOT NULL, value INTEGER NOT NULL, "
           "PRIMARY KEY (metric, key, hour))")
db.executemany("INSERT INTO stat VALUES (?, ?, ?, ?)", [(m, k, int(h), int(v)) for m, k, h, v in rows])
db.commit()
db.close()
os.chmod(path + ".new", 0o644)
os.replace(path + ".new", path)
hours = sorted({int(r[2]) for r in rows})
print("levels kept:", len(rows), "rows,", len(hours), "hours" + (f", hours {hours[0]}..{hours[-1]}" if hours else ""))
"""


def levels_export(local: str) -> str:
    """Python, on a node: its levels (LEVELS_SQL) from `local` (its local.db, read only), tab separated."""
    return f"""import sqlite3, sys
from urllib.parse import quote
try:
    rows = sqlite3.connect("file:" + quote({local!r}) + "?mode=ro", uri=True, timeout=30).execute({LEVELS_SQL!r}).fetchall()
except sqlite3.OperationalError:  # its hub stopped (no -shm to read it with): the file as it lies
    rows = sqlite3.connect("file:" + quote({local!r}) + "?immutable=1", uri=True).execute({LEVELS_SQL!r}).fetchall()
for row in rows:
    sys.stdout.write("\\t".join(map(str, row)) + "\\n")
"""


def levels_plan(envs: list[Env], source: str) -> list[Step]:
    """Each environment that has node `source`: its levels (local.db's stat, read only) into the admin's
    ADMIN_STATE/levels-ENV.db, replacing the kept ones (a run again takes the newest)."""
    out = []
    for e in envs:
        m = next((m for m in e.s.nodes if m.id == source), None)
        if m is None:
            continue
        path = f"{ADMIN_STATE}/levels-{e.name}.db"
        export = f"python3 -I -c {q(levels_export(f'{m.data}/murmur/local.db'))}\n"
        load = f"install -d -m 0755 {ADMIN_STATE}\npython3 -I -c {q(LEVELS_LOAD)} {q(path)}\n"
        # The export (counts only) kept in memory between the two steps.
        out.append(Step("admin", f"levels of {e.name} from {source}", m, export, capture=f"levels-{e.name}"))
        out.append(Step("admin", f"levels of {e.name} kept", e.n, load, stdin=("value", f"levels-{e.name}")))
    if not out:
        raise SystemExit(f"oy-deploy admin: --levels-from {source}: no environment has that node")
    return out


def stats_key_secret(e: Env) -> str:
    return f"stats-read-{e.name}"


def stats_key_next_secret(e: Env) -> str:
    return f"stats-read-{e.name}-next"


def stats_key_plan(e: Env, members: list[Node], derive: bool) -> list[Step]:
    """oy-node-stats' read key on every member: with `derive` (--stats-key) written from the operator's secret (the
    service seed's, stats_key.py), root 0600, and beside it the second key accepted during a change (STATS_KEY_NEXT,
    empty otherwise: its own file, so a reader of before still finds one key in the first); else only checked there,
    refused without (the file of before made empty where it is missing: the units load it)."""
    out = []
    for m in members:
        path, second = f"{m.etc}/{STATS_KEY}", f"{m.etc}/{STATS_KEY_NEXT}"
        if derive:
            out.append(Step("node stats", f"read key of {e.name}", m, put(path, "0600", "root"),
                            stdin=("secret", stats_key_secret(e))))
            out.append(Step("node stats", f"second read key of {e.name}", m, put(second, "0600", "root"),
                            stdin=("secret", stats_key_next_secret(e))))
        else:
            refused = (f"refused: no {path} (oy-node-stats' read key): run oy-deploy admin with --stats-key once "
                       "(reads the service seed)")
            out.append(Step("node stats", f"read key of {e.name} there", m,
                            f"[ -s {q(path)} ] || {{ echo {q(refused)} >&2; exit 1; }}\n"
                            f"[ -e {q(second)} ] || install -m 0600 -o root -g root /dev/null {q(second)}\n"))
    return out


def admin_plan(envs: list[Env], levels_from: str | None = None, stats_key: bool = False, node_stats: bool = True,
               secrets_from: Node | None = None) -> list[Step]:
    """The admin page on the first environment's node, showing every environment; then (`node_stats`) oy-node-stats
    on every member of each environment that has node stats ([admin] node_stats or node_stats_port), with its read key
    where it has a socket (`stats_key`: written from the service seed, else checked). Needs the operator's
    /etc/yo/admin.env on the node (refused without; `secrets_from`: copied there from that node first). With
    `levels_from`: that node's level history kept for the page first (levels_plan)."""
    first = envs[0]
    stats, keys = [], []
    for e in envs if node_stats else []:
        if e.node_stats:
            members = e.members()
            if e.stats_port:
                keys += stats_key_plan(e, members, stats_key)
            stats += node_stats_plan(e.n, e, members)
            stats += [st for m in members if m is not e.n for st in node_stats_plan(m, e, members)]
    # The keys after the admin's own secrets are found, before the page (its credential) and oy-node-stats start.
    files = admin_files_plan(envs)
    # Its record of incidents (incidents.py) goes into this node's backup: the script that takes it along.
    if first.s.backup:
        files.append(backup_script(first.n))
    secrets = admin_secrets_plan(secrets_from, first.n) if secrets_from is not None else []
    return (levels_plan(envs, levels_from) if levels_from else []) + secrets + files[:1] + keys + files[1:] + stats


def admin_secrets_plan(source: Node, n: Node) -> list[Step]:
    """The operator's /etc/yo/admin.env (login, session key, Cloudflare Access) from `source` onto `n` (root 0600),
    the same on every node: a session signed on one node's page is valid on the next one's. Kept in memory between
    the two steps, never shown; nothing done where it is the same already, or where `source` is `n`."""
    if source.id == n.id:
        return []
    key = f"admin-env-{source.id}"
    return [Step("admin", f"admin secrets read on {source.id}", source,
                 f"[ -s {ADMIN_SECRETS} ] || {{ echo {q('refused: no ' + ADMIN_SECRETS + ' on ' + source.id)} >&2; exit 1; }}\n"
                 f"cat {ADMIN_SECRETS}\n", capture=key),
            Step("admin", f"admin secrets from {source.id}", n, f"""v=$(cat)
[ -n "$v" ] || {{ echo 'refused: empty admin secrets' >&2; exit 1; }}
if [ -f {ADMIN_SECRETS} ] && [ "$(cat {ADMIN_SECRETS})" = "$v" ]; then echo 'admin secrets unchanged'; exit 0; fi
install -d -m 0755 {os.path.dirname(ADMIN_SECRETS)}
printf '%s\\n' "$v" | install -m 0600 -o root -g root /dev/stdin {ADMIN_SECRETS}
echo 'admin secrets written'
""", stdin=("value", key))]


def admin_files_plan(envs: list[Env]) -> list[Step]:
    n = envs[0].n
    names = [e.name for e in envs]
    if len(set(names)) != len(names):
        raise SystemExit(f"oy-deploy admin: two environments named alike: {names}")
    status_units = [f"oy-admin-status-{e.name}.service" for e in envs]
    out = [Step("admin", "admin user, secrets present", n, f"""if [ ! -f {ADMIN_SECRETS} ]; then
  echo {q('refused: ' + ADMIN_SECRETS + ' missing (the admin login, session key and Cloudflare Access)')} >&2; exit 1
fi
getent group yo-admin >/dev/null || groupadd --system yo-admin
id -u yo-admin >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin -g yo-admin yo-admin
# The group the hubs here hand their admin socket to (admin_hub_dropin): the page's user is in it.
id -nG yo-admin | tr ' ' '\\n' | grep -qx yo-admin || usermod -aG yo-admin yo-admin
install -d -m 0750 -o root -g yo-admin {ADMIN_ETC}
# 0751: the status writers (the hubs' users) see whether the page is looked at (its marker `viewed`), nothing else.
if ! grep -qs '^d /run/yo-admin-request 0751 ' /etc/tmpfiles.d/oy-admin.conf \\
    && ! grep -rqs yo-admin-request /usr/lib/tmpfiles.d; then
  printf 'd /run/yo-admin-request 0751 yo-admin yo-admin -\\n' > /etc/tmpfiles.d/oy-admin.conf
  systemd-tmpfiles --create /etc/tmpfiles.d/oy-admin.conf
fi
chmod 0751 /run/yo-admin-request 2>/dev/null || true
rm -rf {ADMIN_DIR}.new
install -d -m 0755 {ADMIN_DIR}.new
""")]
    for f in ADMIN_FILES:
        out.append(Step("admin", f"file {f}", n, f"install -m 0644 /dev/stdin {ADMIN_DIR}.new/{f}\n",
                        stdin=("file", str(ADMIN_SRC / f))))
    for u in ADMIN_UNITS:
        out.append(Step("admin", f"unit {u}", n, put(f"/etc/systemd/system/{u}", "0644", "root"),
                        stdin=("file", str(ADMIN_SRC / "systemd" / u))))
    for u, text in admin_dropins(envs).items():
        out.append(Step("admin", f"drop-in {u}", n, put(f"/etc/systemd/system/{u}.d/oy.conf", "0644", "root"),
                        stdin=("text", text)))
    # Each environment's hub here hands its admin socket to the page's group (at its next start; nothing restarted).
    for e in envs:
        out.append(Step("admin", f"drop-in {e.n.service}.service (admin socket for the page)", n,
                        admin_hub_dropin(e.n.service, admin_socket(e.n))))
    for e, u in zip(envs, status_units):
        out.append(Step("admin", f"unit {u}", n, put(f"/etc/systemd/system/{u}", "0644", "root"),
                        stdin=("text", admin_status_unit(e))))
    out.append(Step("admin", f"{ADMIN_CONFIG}: {', '.join(names)}", n, put(ADMIN_CONFIG, "0640", "yo-admin"),
                    stdin=("text", admin_config(envs))))
    out.append(Step("admin", "the hubs' admin tokens (copied on the node)", n, admin_tokens_script(envs)))
    port = envs[0].port
    out.append(Step("admin", "swap in, start, check", n, f"""rm -rf {ADMIN_DIR}.old
if [ -d {ADMIN_DIR} ]; then mv {ADMIN_DIR} {ADMIN_DIR}.old; fi
mv {ADMIN_DIR}.new {ADMIN_DIR}
# Every node serves its own page now: the port passed on to the page's one node before goes (here the forward, on
# that node the address it exposed for the others), and the page takes it.
for u in oy-forward-{port} oy-expose-{port}; do
  if [ -f /etc/systemd/system/$u.socket ]; then
    systemctl disable -q --now $u.socket $u.service 2>/dev/null || true
    rm -rf /etc/systemd/system/$u.socket /etc/systemd/system/$u.service /etc/systemd/system/$u.socket.d /etc/systemd/system/$u.service.d
    echo "$u removed: this node serves its own page"
  fi
done
# Before environments: one status writer and the page's settings in admin-oy.env (no longer read).
if [ -f /etc/systemd/system/oy-admin-status.service ]; then
  systemctl disable -q --now oy-admin-status.service || true
  rm -f /etc/systemd/system/oy-admin-status.service
fi
rm -f {n.etc}/admin-oy.env
# Before {ADMIN_ETC}: the configuration in the service's etc, which the page's user then needed a way into (an ACL
# by hand). Both go: the page reads nothing there.
rm -f {n.etc}/admin.toml
if command -v setfacl >/dev/null && getfacl -cp {n.etc} 2>/dev/null | grep -q '^user:yo-admin:'; then
  setfacl -x u:yo-admin {n.etc} && echo 'removed the yo-admin ACL on {n.etc}'
fi
if command -v setfacl >/dev/null && getfacl -cp {n.etc} 2>/dev/null | grep -q '^default:user:yo-admin:'; then
  setfacl -d -x u:yo-admin {n.etc}
fi
# Nothing else extended left (only the mask the ACL brought): back to the plain mode, no "+".
if command -v setfacl >/dev/null && getfacl -cp {n.etc} 2>/dev/null | grep -q '^mask::' \
    && ! getfacl -cp {n.etc} 2>/dev/null | grep -Eq '^(default:)?(user|group):[^:]+:'; then
  setfacl -b {n.etc}
fi
# The page's user reads its configuration, and nothing of the service's etc.
runuser -u yo-admin -- python3 -I -c 'import sys, tomllib; tomllib.load(open(sys.argv[1], "rb"))' {ADMIN_CONFIG} || {{
  echo {q("refused: yo-admin cannot read " + ADMIN_CONFIG)} >&2; exit 1; }}
systemctl daemon-reload
systemctl enable -q yo-admin.service yo-admin-users.timer yo-admin-users.path {" ".join(status_units)}
systemctl restart {" ".join(status_units)} yo-admin.service
# Restarted: a timer or path unit that runs takes a changed file of its own only then.
systemctl restart yo-admin-users.timer yo-admin-users.path
systemctl start yo-admin-users.service
for d in {" ".join(e.status_dir for e in envs)}; do
  for i in $(seq 30); do [ -s "$d/status.json" ] && break; sleep 1; done
  [ -s "$d/status.json" ] || {{ journalctl -u "oy-admin-status-${{d##*/}}" -n 20 --no-pager >&2; exit 1; }}
done
systemctl is-active --quiet yo-admin.service || {{ journalctl -u yo-admin -n 20 --no-pager >&2; exit 1; }}
python3 -I - <<'EOF'
import json
f = "/run/yo-admin/users.json"
for line in open("{ADMIN_SECRETS}"):  # the collector's ADMIN_USERS_FILE, the only line used
    if line.startswith("ADMIN_USERS_FILE="):
        f = line.split("=", 1)[1].strip().strip('"')
d = json.load(open(f))
for name in {names!r}[:1]:
    h = d.get(name) or {{}}
    print("users.json", name + ":", "accounts", h.get("total"), "devices", h.get("devices"), "waiting", h.get("messages"),
          "errors", sorted((h.get("errors") or {{}}).keys()) or "none", "| error:", h.get("error"))
for name in {names!r}:
    print("mesh", name + ":", open("{STATUS_DIR}/" + name + "/status.json").read()[:200])
EOF
"""))
    return out


# --- node stats: every node's own numbers for the admin's Mesh card, per environment --------------------------------

NODE_STATS_SRC = ADMIN_SRC / "oy_node_stats.py"
NODE_STATS_BIN = "/opt/yo/node-stats/oy_node_stats.py"
NODE_STATS_ROWS = "/opt/yo/node-stats/rows.py"  # beside it: its figures into the mesh (rows.py)
NODE_STATS_DIR = "/run/oy-node-stats"  # one directory per environment below it
# oy-node-stats' read key (stats_key.py) on every member, root 0600 in the service's etc; systemd hands it to
# oy-node-stats and to the admin page as a credential, so neither the hub nor any other user reads it.
STATS_KEY = "stats-read.key"
# Beside it, during a change of the key ([admin] stats_key_before): the new key, accepted too; empty otherwise.
STATS_KEY_NEXT = "stats-read-next.key"


def mesh_host(n: Node) -> str:
    return n.mesh.rsplit(":", 1)[0]


def node_units(n: Node, ingress_unit: str = "") -> str:
    """The services the admin's Status lists for `n`: its oy, and its tunnel connector on an ingress node."""
    return f"{n.service}.service" + (f" {ingress_unit}.service" if n.ingress and ingress_unit else "")


def probe_url(s: Settings) -> str:
    """The service's public health URL (through Cloudflare): its [ingress] hostname and health path; "" without."""
    return f"https://{s.ingress.hostname}{s.ingress.health_path}" if s.ingress and s.ingress.hostname else ""


def node_stats_unit(n: Node, e: Env, nodes: list[Node]) -> str:
    peers = " ".join(f"{m.id}={m.mesh}" for m in nodes if m.mesh)
    ingress_unit = e.s.ingress.unit if e.s.ingress else ""
    return f"""[Unit]
Description=Oy node stats of {e.name} for the admin's Mesh card: local counts, probes to Cloudflare and the mesh (oy-deploy admin)
After={n.service}.service network-online.target
Wants=network-online.target

[Service]
User={n.run_as or "root"}
# It reads the hub's and the services' runner's journal for outages between its rounds (oy_node_stats.py Events).
SupplementaryGroups=systemd-journal
ExecStart=/usr/bin/python3 -I {NODE_STATS_BIN} {NODE_STATS_DIR}/{e.name}
Environment=OY_BIN={n.bin} OY_HUB_CONFIG={n.etc}/hub.toml OY_DATA={n.data}/murmur
Environment="OY_NODE_PEERS={peers}" "OY_NODE_UNITS={node_units(n, ingress_unit)}" "OY_PROBE_URL={probe_url(e.s)}"
Environment=OY_LIVE_SOCKET={live_socket(n)}
# Its figures into the mesh's synced rows through the hub's admin socket (it runs as the hub's user): every node's page.
Environment=OY_ADMIN_SOCKET={admin_socket(n)}
{f'''LoadCredential=stats-read:{n.etc}/{STATS_KEY}
LoadCredential=stats-read-next:{n.etc}/{STATS_KEY_NEXT}
''' if e.stats_port else ''}RuntimeDirectory=oy-node-stats/{e.name}
RuntimeDirectoryMode=0755
StateDirectory=oy-node-stats/{e.name}
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
# Room for `apt list --upgradable` every half hour (the pending updates' ages; about 80 MB for 2 s).
MemoryMax=160M
CPUQuota=20%
# (Not IOSchedulingClass=idle: with the hub's disk busy the whole of it would wait, its own code's pages too. Its scans of
# stray.db put themselves behind every other read.)
Nice=10

[Install]
WantedBy=multi-user.target
"""


def node_stats_socket(n: Node, e: Env) -> str:
    """GET /node.json, /stray.json and /live on this node's mesh address, for the members' pages only (refused before
    a byte is read; while the pages change over to the mesh's rows, any member's page may still pull), each with the
    read key."""
    allow = " ".join(dict.fromkeys(mesh_host(m) for m in e.members() if m is not n)) or mesh_host(e.n)
    return f"""[Unit]
Description=Oy node stats of {e.name} on {mesh_host(n)}:{e.stats_port} for the members' admin pages (oy-deploy admin)

[Socket]
ListenStream={mesh_host(n)}:{e.stats_port}
FreeBind=yes
IPAddressDeny=any
IPAddressAllow={allow}

[Install]
WantedBy=sockets.target
"""


def node_stats_plan(n: Node, e: Env, nodes: list[Node]) -> list[Step]:
    """oy-node-stats-ENV on `n`: the script, its unit and (not on the admin's own server, which reads the file) the
    socket the admin fetches from. Read only on the hub's data; restarts nothing but itself (and stops the one
    oy-node-stats of before environments, its probe history kept)."""
    unit = f"oy-node-stats-{e.name}"
    # The socket only while the environment still has one (node_stats_port): without, every node's page reads the
    # figures from the mesh, and one left from before goes.
    sock = n is not e.n and bool(e.stats_port)
    out = [Step("node stats", "oy_node_stats.py", n, f"install -D -m 0644 /dev/stdin {NODE_STATS_BIN}\n",
                stdin=("file", str(NODE_STATS_SRC))),
           Step("node stats", "rows.py", n, f"install -D -m 0644 /dev/stdin {NODE_STATS_ROWS}\n",
                stdin=("file", str(ADMIN_SRC / "rows.py"))),
           Step("node stats", f"unit {unit}.service", n, put(f"/etc/systemd/system/{unit}.service", "0644", "root"),
                stdin=("text", node_stats_unit(n, e, nodes)))]
    if sock:
        out.append(Step("node stats", f"socket {mesh_host(n)}:{e.stats_port} for {e.n.id}", n,
                        put(f"/etc/systemd/system/{unit}.socket", "0644", "root"), stdin=("text", node_stats_socket(n, e))))
    allow = "\n".join(f"if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then ufw allow proto tcp "
                      f"from {q(mesh_host(m))} to any port {e.stats_port} >/dev/null; fi"
                      for m in nodes if m is not n and m.mesh)
    out.append(Step("node stats", "start, check", n, f"""if [ -f /etc/systemd/system/oy-node-stats.service ]; then
  systemctl disable -q --now oy-node-stats.service oy-node-stats.socket 2>/dev/null || true
  rm -f /etc/systemd/system/oy-node-stats.service /etc/systemd/system/oy-node-stats.socket
  if [ -f /var/lib/oy-node-stats/probes.json ] && [ ! -e /var/lib/oy-node-stats/{e.name}/probes.json ]; then
    install -d -o {n.run_as or "root"} /var/lib/oy-node-stats/{e.name}
    mv /var/lib/oy-node-stats/probes.json /var/lib/oy-node-stats/{e.name}/probes.json
  fi
fi
{"" if sock else f'''if [ -f /etc/systemd/system/{unit}.socket ]; then
  systemctl disable -q --now {unit}.socket 2>/dev/null || true
  rm -f /etc/systemd/system/{unit}.socket
  echo '{unit}.socket removed: the figures go into the mesh'
fi'''}
systemctl daemon-reload
{f"systemctl enable -q {unit}.socket" if sock else "true"}
{allow if sock else ""}
systemctl stop {unit}.service {f"{unit}.socket" if sock else ""}
{f"systemctl start {unit}.socket" if sock else ""}
systemctl enable -q --now {unit}.service
for i in $(seq 40); do [ -s {NODE_STATS_DIR}/{e.name}/node.json ] && break; sleep 1; done
[ -s {NODE_STATS_DIR}/{e.name}/node.json ] || {{ journalctl -u {unit} -n 20 --no-pager >&2; exit 1; }}
head -c 300 {NODE_STATS_DIR}/{e.name}/node.json; echo
"""))
    return out


# --- update: one node at a time ----------------------------------------------------------------------------------

REMOVED_ONLY = json_field(
    '"yes" if (s.get("upgrade") or {}).get("blockers") and all(__import__("re").match(r"node \\d+ was removed ", b) '
    'for b in s["upgrade"]["blockers"]) else "no"')


def upgrade_check(n: Node, removed_stopped: bool = False) -> Step:
    """Refuses (exit 1, the plan stops) unless the hub says the mesh is safe to update now (Murmur's upgrade blockers:
    a retired member, a recent removal or join, ...; "cannot tell" when the leader does not answer).
    `removed_stopped`: the operator knows every member removed within Murmur's 23 hours is stopped after its handover
    (Murmur's own rule: an update is safe when the blockers name only such nodes): passes when every blocker is such a
    removal, and names them; any other blocker still refuses."""
    check = f"""s=$({mesh_cmd(n, "status", "--json")}) || {{ echo "refused: no status from {n.id}" >&2; exit 1; }}
if [ "$(printf '%s' "$s" | {SAFE})" != true ] && {'true' if removed_stopped else 'false'} \\
    && [ "$(printf '%s' "$s" | {REMOVED_ONLY})" = yes ]; then
  echo "safe but for removed members, stopped after their handover (--removed-stopped):"
  printf '%s' "$s" | {BLOCKERS} | sed 's/^/  /'
elif [ "$(printf '%s' "$s" | {SAFE})" != true ]; then
  echo "refused: not safe to update now:" >&2
  printf '%s' "$s" | {BLOCKERS} | sed 's/^/  /' >&2
  exit 1
fi
"""
    return Step("update", "safe to update (upgrade blockers)", n, check)


def handoff(n: Node) -> Step:
    """Before a restart: the hub, if it leads, hands leadership to another voter (`oy leader-handoff`; the hub does it
    on SIGTERM too), so that the mesh writes on without an election. A hub of before has no such command: then the
    mesh elects, as it did."""
    return Step("update", "hand leadership over (if it leads)", n,
                f'{mesh_cmd(n, "leader-handoff")} || echo "no handoff (an oy of before): the mesh elects"\n')


BOOT_ID = "cat /proc/sys/kernel/random/boot_id\n"


def reboot_needed(n: Node) -> Step:
    """Whether the node asks for a reboot (an update's marker), and its boot id (a reboot is done when it changed)."""
    return Step("reboot", "reboot required?", n,
                f"[ -e /var/run/reboot-required ] && echo yes || echo no\n{BOOT_ID}", capture=f"reboot-{n.id}")


def reboot_plan(n: Node, out: list[Step] = ()) -> list[Step]:
    """One node's reboot, as a restart in `update`: refused unless the mesh is safe to update now; leadership handed
    over if it leads (and with `out` its connector out of rotation first); the reboot 2 s after the step returns (its
    SSH session ends cleanly)."""
    return [
        upgrade_check(n),
        *out,
        handoff(n),
        Step("reboot", "reboot", n,
             "systemd-run --on-active=2 --timer-property=AccuracySec=100ms systemctl reboot\necho rebooting\n"),
    ]


def grant_apply_plan(s: Settings, n: Node, text: str, removed_stopped: bool = False,
                     around: tuple[list[Step], list[Step]] = ([], [])) -> list[Step]:
    """The node's own operator authorization (a grant signed for its key, name and role, `oy grant`), applied on the
    node itself (`oy grant --apply`): Murmur keeps it and shows it in its certificate from the next start, so the
    members that check it ([murmur] verify) find it. Then a restart, as `murmur` does one: refused unless the mesh is
    safe to update now."""
    return [
        upgrade_check(n, removed_stopped),
        Step("grant", f"{n.id}'s own authorization, applied on {n.id}", n, f"{mesh_cmd(n, 'grant', '--apply', '-')}\n",
             stdin=("text", text.strip() + "\n")),
        *around[0],
        handoff(n),
        Step("update", "restart", n, f"systemctl restart {n.service}\n"),
        Step("online", "wait healthy", n, wait="online"),
        Step("sync", "catch up", n, wait="sync"),
        *around[1],
    ]


def murmur_plan(s: Settings, n: Node, removed_stopped: bool = False,
                around: tuple[list[Step], list[Step]] = ([], [])) -> list[Step]:
    """One node's murmur.toml written again as this config renders it (Oy's tables under the operator's [murmur]: a
    changed redundancy or parity), then a restart, as `update` does one: refused unless the mesh is safe to update now,
    and unless the node's oy reads this murmur.toml (one that names its Murmur wire version, which reads `[tables]
    default`). Shows what changes; the one before stays beside it (murmur.toml.prev) for a rollback by hand. Murmur
    reads parity at start; the mesh's rows reach a raised parity at each node's next full sweep (OPERATING.md)."""
    path, prev = n.etc + "/murmur.toml", n.etc + "/murmur.toml.prev"
    reads = (f'{q(n.bin)} --version | grep -q " wire [0-9]" || {{ echo "refused: {n.id} runs an oy older than this '
             f'murmur.toml (no Murmur wire version in oy --version): oy-deploy update {n.id} first" >&2; exit 1; }}\n')
    write = (f"cat > {q(path + '.new')}\n"
             f"diff -u {q(path)} {q(path + '.new')} && {{ rm -f {q(path + '.new')}; echo 'unchanged'; exit 0; }} || true\n"
             f"cp -a {q(path)} {q(prev)}\n"
             f"{put(path, group=n.run_as or 'yo')} < {q(path + '.new')}\nrm -f {q(path + '.new')}\n")
    return [
        upgrade_check(n, removed_stopped),
        Step("murmur", "an oy that reads this murmur.toml", n, reads),
        Step("murmur", "murmur.toml (the one before kept as .prev)", n, write,
             stdin=("text", murmur_toml(s, n, s.nodes))),
        *around[0],
        handoff(n),
        Step("update", "restart", n, f"systemctl restart {n.service}\n"),
        Step("online", "wait healthy", n, wait="online"),
        Step("sync", "catch up", n, wait="sync"),
        *around[1],
    ]


SAME_WIRE = "the same Murmur wire version (else every node stops at once)"
# The Murmur of every Oy release from before `oy --version` named the wire version, by the wire it speaks: release-6
# to release-8 (release-5's, 58fccc4, spoke the one before and is not here: refused).
WIRE_OF = {"d023696257a4c22d1681a18a69872919080ff4fb": "2", "de294fec626c1ac8cad29e7ac1212a48afe4f1d0": "2"}


def same_wire(cur: str, new: str) -> str:
    """Refuses `new` unless it speaks the Murmur wire version `cur` does (`oy --version`: "... murmur REV wire N"; an
    older binary's by its Murmur revision, WIRE_OF), or has the same Murmur. Refused when it cannot tell."""
    known = "".join(f'    {rev}) echo {wire} ;;\n' for rev, wire in WIRE_OF.items())
    return f"""rev() {{ sed -n 's/.* murmur \\([0-9a-f]*\\).*/\\1/p'; }}
wire() {{ v=$(sed -n 's/.* wire \\([0-9][0-9]*\\)$/\\1/p' <<<"$1"); [ -n "$v" ] && {{ echo "$v"; return; }}
  case "$(rev <<<"$1")" in
{known}  esac; }}
old=$({cur} --version); now=$({new} --version)
[ "$(rev <<<"$old")" = "$(rev <<<"$now")" ] && exit 0
ow=$(wire "$old"); nw=$(wire "$now")
if [ -n "$ow" ] && [ "$ow" = "$nw" ]; then echo "Murmur $(rev <<<"$old") -> $(rev <<<"$now"), wire $nw both: node by node"; exit 0; fi
rm -f {new}
echo "refused: Murmur $(rev <<<"$old") (wire ${{ow:-unknown}}) -> $(rev <<<"$now") (wire ${{nw:-unknown}}): update every node at once (OPERATING.md)" >&2
exit 1
"""


GROUP_BACK = "no waiting group message a release before would not hand out"
# As oy group-send-back says it (server/src/lib.rs KEPT_STAYS).
KEPT_STAYS = ("they stay in the hubs' tables and come once every hub has this release again and the app reads them; until then "
              "remove no hub and restore no backup under the older release, and stay there no longer than envelopes are kept")


def running(n: Node) -> str:
    """Shell: `exe`, the program of the node's oy as it runs, which an update that stopped before the restart left with another
    one at its path; "" where none runs, "?" where it cannot be read."""
    return f"""pid=$(systemctl show -p MainPID --value {n.service}.service 2>/dev/null) || pid=""
case "$pid" in ""|0|*[!0-9]*) exe="" ;; *) exe="/proc/$pid/exe"; [ -r "$exe" ] || exe="?" ;; esac
"""


def group_back(n: Node, new: str) -> str:
    """Refuses `new` (quoted) where it does not know the table `group_message` (a release before Oy 0.10) and the running
    one does, while rows of it wait at any node or may still come: a node of before hands out none of them. `oy
    group-send-back` makes them ordinary envelopes. Refused when a node does not say how many it has. Those it keeps, for
    an app that cannot read them, do not hold it up: how many lie at each node is said, and what becomes of them.
    Where no oy runs, the table in the data dir tells: nobody says then whether rows wait, so it has to run first."""
    stray = " ".join(q(f"{n.data}/murmur/stray.db{end}") for end in ("", "-wal"))
    word = json_field('"" if "group_send" not in s else "still taken" if s["group_send"]["on"] or s["group_send"].get("configured") else ", ".join('
                      '"%s %s" % (k, "does not say" if v is None else v) for k, v in s["group_send"]["rows"].items() if v != 0)')
    kept = json_field('", ".join("%s %s" % kv for kv in s.get("group_send", {}).get("kept", {}).items())')
    return f"""if grep -aqF group_message {new}; then exit 0; fi
{running(n)}w=""
case "$exe" in
  "") grep -aqsF group_message {stray} || exit 0; w="its hub does not run: start the oy that was there first" ;;
  "?") w="the program that runs cannot be read" ;;
  *) grep -aqF group_message "$exe" || exit 0 ;;
esac
if [ -z "$w" ]; then
  s=$({mesh_cmd(n, "status", "--json")}) || s=""
  w=$(printf '%s' "$s" | {word}) || w="no status"
fi
if [ -z "$w" ]; then
  k=$(printf '%s' "$s" | {kept})
  [ -z "$k" ] || echo "group messages kept for an app that cannot read them, by node: $k:" {q(KEPT_STAYS)}
  exit 0
fi
rm -f {new}
echo "refused: {n.id} would go back to an oy that hands out no waiting group message ($w): run oy group-send-back there first (OPERATING.md)" >&2
exit 1
"""


YO_BACK = "no envelope where the new oy would not look"


def yo_back(n: Node, new: str) -> str:
    """Refuses `new` (quoted) where the hub keeps envelopes in a file `new` does not read, or will from its next start
    (`oy yo-store`): no oy before 0.10.0 reads any, 0.10.0 and 0.10.1 read yo.db, and those after them append.db. So on the
    way back and on the way from those two alike. The hub would not start on that data dir, and the advice of an oy of before is to
    delete it.
    What counts is the oy that runs, not the file at its path: an update that stopped before the restart left another one
    there. Refused when it does not say. Where none runs, the mark in the data dir names the file: there from before the
    first envelope lies in it until after the last has left. Only an oy that reads the file has them in its archives."""
    word = json_field('"" if (s.get("yo_store") or {"off": True})["off"] else s["yo_store"]["says"]')
    mark = q(f"{n.data}/murmur/restored-from-backup")
    return f"""reads() {{ if grep -aqF append.db "$1"; then echo append.db; elif grep -aqF yo-store "$1"; then echo yo.db; fi; }}
to=$(reads {new})
{running(n)}if [ "$exe" = "?" ]; then
  has="the file of the oy that runs"; w="its program cannot be read"
elif [ -n "$exe" ]; then
  has=$(reads "$exe")
  if [ -z "$has" ] || [ "$has" = "$to" ]; then exit 0; fi
  w=$({mesh_cmd(n, "status", "--json")} | {word}) || w="no status"
else
  [ -e {mark} ] || exit 0
  has=$(reads {mark})
  if [ -z "$has" ] || [ "$has" = "$to" ]; then exit 0; fi
  w="its hub does not run: start the oy that reads it first"
fi
[ -z "$w" ] && exit 0
rm -f {new}
echo "refused: {n.id} would go to an oy that does not read $has ($w): run oy yo-store off there and wait until oy yo-store says off; never delete its data dir for that, nor take a backup with the other oy meanwhile (OPERATING.md)" >&2
exit 1
"""


FROM_092 = "an oy of 0.9 or later (from 0.8, every node to 0.9.2 first)"
# Tables only the binaries that have them name: from 0.9.0 on, and after 0.9.2.
KNOWS_REMOVED, AFTER_092 = b"account_device_removed", b"account_retired_key"


def is_after_092(binary: str) -> bool:
    """Whether this oy (a file here) is of a release after 0.9.2."""
    path = Path(binary)
    return path.is_file() and AFTER_092 in path.read_bytes()


def from_092(m: Node) -> Step:
    """Refuses while the node `m` runs an oy of before 0.9: it notes no time when a device is removed, and tells none to
    who asks, so beside it what a device sent just before it was removed is lost to who reads it after."""
    return Step("update", FROM_092, m, f"""grep -aq {KNOWS_REMOVED.decode()} {q(m.bin)} && exit 0
echo "refused: {m.id} runs an oy of before 0.9: update every node to 0.9.2 first, then to this one (OPERATING.md)" >&2
exit 1
""")


CONFIG_CHECK = "the new binary reads this node's configuration (else nothing is swapped or restarted)"


def config_check(n: Node, new: str) -> str:
    """The new binary reads the node's configuration as its start will (`oy check-config`, Oy 0.6.13 on), before it is
    swapped in, as the unit would start it (nodeconf.py check: only oy-deploy's own unit, exactly, its environment
    files read by systemd; any other unit, or one that does not read, refused, to be checked by hand). Refused, the new
    binary removed and nothing restarted, when it would not start (8 Dec: service keys under [killswitch] looped a
    node's restarts 72 times). A binary before 0.6.13 has no check-config: said, and the update goes on as before."""
    run = nodeconf(n, f"check {new} {q(n.service)} {q(exec_start(n))}")
    return f"if ! {run}then\n  rm -f {new}\n  exit 1\nfi\n"


def leader_way(n: Node) -> Step:
    """Whether the leader answers this node on the connection its writes go by. `serving` and `lag` do not tell: they go
    by what the leader sends here (23 Dec: nrt was healthy by both, while its `oy reload` got no answer). Asked three
    times: an election may be under way. An oy of before
    says it only by its upgrade check, which asks the leader too ("cannot tell")."""
    unsaid = 'any(b.startswith("cannot tell") for b in s.get("upgrade", {}).get("blockers") or [])'
    word = json_field(f'("no answer" if {unsaid} else "an oy of before does not say") if "leader_answers_ms" not in s '
                      'else "no answer" if s["leader_answers_ms"] is None else "%s ms" % s["leader_answers_ms"]')
    return Step("check", "the leader answers this node", n, f"""for i in 1 2 3; do
  r=$({mesh_cmd(n, "status", "--json")} | {word}) || r="no status"
  case "$r" in "no answer"|"no status"|"") sleep 3 ;; *) echo "$r"; exit 0 ;; esac
done
echo "{n.id}: ${{r:-no status}}: nothing it writes reaches the leader; restart its hub before the next node" >&2
exit 1
""")


def update_plan(n: Node, binary: str, sha256: str, alone: bool, removed_stopped: bool = False,
                around: tuple[list[Step], list[Step]] = ([], []), services: bool = False,
                mesh: list[Node] = []) -> list[Step]:
    """One node's update in place: no `oy leave` (final in Murmur 0.2: a node that left never comes back), only a
    restart, which the mesh rides out as any restart. Refused unless the hub says the mesh is safe to update now; the
    upload's SHA-256 checked on the node; in a mesh of more nodes (`alone` false) a binary of another Murmur wire
    version refused, since nodes of two wire versions refuse each other: that update stops every node at once
    (OPERATING.md). Another Murmur of the same wire version runs beside the old one, node by node. There, one of after
    0.9.2 is refused while any node runs one of before 0.9 (`from_092`). The binary before
    stays beside it (`.prev`) for a rollback by hand, also when the update runs again. Before the swap the new binary
    reads the node's configuration (`config_check`): one it would not start with refuses the update. With `services` ([services] in the config) the
    runner's unit is written anew by the new binary right before the restart: the hub starts no service beside a unit
    it would not write itself (10 Dec: 0.7.0's differed, every service of an updated node stayed down). At the end every
    node of `mesh` is asked whether the leader, another one after this restart perhaps, answers it (`leader_way`)."""
    new, cur, prev = q(n.bin + ".new"), q(n.bin), q(n.bin + ".prev")
    steps = [upgrade_check(n, removed_stopped)]
    if not alone and is_after_092(binary):
        steps += [from_092(m) for m in [n, *(m for m in mesh if m.id != n.id)]]
    steps.append(Step("update", "upload binary (checksum checked on the node)", n,
                      f"cat > {new}\nchmod 0755 {new}\n"
                      f'echo "{sha256}  {n.bin}.new" | sha256sum -c --quiet - || '
                      f'{{ rm -f {new}; echo "refused: checksum" >&2; exit 1; }}\n',
                      stdin=("file", binary)))
    if not alone:
        steps.append(Step("update", SAME_WIRE, n, same_wire(cur, new)))
    steps.append(Step("update", GROUP_BACK, n, group_back(n, new)))
    steps.append(Step("update", YO_BACK, n, yo_back(n, new)))
    steps.append(Step("update", CONFIG_CHECK, n, config_check(n, new)))
    steps.append(service_units_check(n, new) if services else no_services_check(n, new))
    steps += [
        unit_settings(n, new),  # before the swap: refused, nothing on the node changed
        *around[0],
        handoff(n),
        # The binary and its runner unit together, last before the restart: a hub that restarts by itself meanwhile, or
        # a run that stops before here, is still the one before with its own unit.
        Step("update", "swap binary (the one before kept as .prev)", n,
             f"cmp -s {new} {cur} || cp -a {cur} {prev}\nmv -f {new} {cur}\n"),
        *([service_units(n)] if services else []),
        # A hub the start limit stopped (unit: StartLimitBurst) starts again only once its failure is cleared.
        Step("update", "restart", n, f"systemctl reset-failed {n.service} 2>/dev/null || true\n"
                                     f"systemctl restart {n.service}\n"),
        Step("online", "wait healthy", n, wait="online"),
        Step("sync", "catch up", n, wait="sync"),
        *around[1],
        *(leader_way(m) for m in mesh),
    ]
    return steps


# --- add NAME: the whole node from the network config, in two stages ----------------------------------------------
#
# Stage 1 (the server itself): base, the OS fully upgraded (a reboot if it asks for one), Tailscale. Its mesh address
# is known after it (the tailnet address, or the provider's), so stage 2 is planned then: the hub's files from the
# source node, the join as voter or learner, sync, media, backups, ingress, the final check.

def os_upgrade(n: Node) -> list[Step]:
    """Everything upgraded (not only security updates); a reboot if the system asks for one, waited for."""
    upgrade = """export DEBIAN_FRONTEND=noninteractive
apt-get -o DPkg::Lock::Timeout=900 update -q
apt-get -o DPkg::Lock::Timeout=900 -yq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade
apt-get -o DPkg::Lock::Timeout=900 -yq autoremove
if [ -e /var/run/reboot-required ]; then
  echo "reboot required: rebooting"
  systemd-run --on-active=2 --timer-property=AccuracySec=100ms systemctl reboot
else
  echo "no reboot required"
fi
"""
    return [Step("base", "full upgrade (reboot if required)", n, upgrade, capture="upgrade"),
            Step("base", "back after a reboot", n, wait="ssh")]


def tailscale_ip(s: Settings, n: Node) -> list[Step]:
    if not s.tailscale:
        return []
    return [Step("tailscale", "its tailnet address", n, "tailscale ip -4 | head -1\n", capture="tailscale-ip")]


def binary_checked(n: Node, binary: str, sha256: str) -> Step:
    """The pinned oy: uploaded beside the old one, its SHA-256 checked on the node, then swapped in."""
    new = q(n.bin + ".new")
    check = f'echo "{sha256}  {n.bin}.new" | sha256sum -c --quiet - || {{ rm -f {new}; echo "refused: checksum" >&2; exit 1; }}\n' \
        if sha256 else ""
    return Step("node", "hub binary (checksum checked on the node)", n,
                f"install -d -m 0755 {q(n.bin.rsplit('/', 1)[0])}\ncat > {new}\nchmod 0755 {new}\n{check}"
                f"mv -f {new} {q(n.bin)}\n{q(n.bin)} --version\n", stdin=("file", binary))


def tables_of(src: Node) -> Step:
    """The source node's [tables] (what the mesh runs: a new node's must be the same), as a node of before writes them
    ([tables.*]) too."""
    return Step("node", f"the mesh's tables (from {src.id})", src,
                f"sed -n '/^\\[tables[].]/,$p' {q(src.etc + '/murmur.toml')}\n", capture="tables")


def murmur_header(s: Settings, n: Node, peers: list[Node]) -> str:
    """murmur.toml without its tables ([node], [cluster]), as `murmur_toml` writes it."""
    text = murmur_toml(s, n, peers)
    found = TABLES_START.search(text)
    return text[:found.start() if found else len(text)].rstrip("\n") + "\n"


def own_number(n: Node) -> str:
    """The sed expression that gives a hub.toml copied from another node this node's `node_number` (first line: a
    top-level key before any table), or nothing for a hub-N node."""
    return "" if n.number is None or HUB_N.fullmatch(n.id) else f" -e '1i node_number = {int(n.number)}'"


def node_files_from(s: Settings, src: Node, n: Node, peers: list[Node], binary: str) -> list[Step]:
    """The hub's files: the pinned binary; hub.toml as the source node has it (every node serves the same); murmur.toml
    ([node] its own, [cluster] the mesh's, the source's tables); the systemd unit."""
    return [
        binary_checked(n, binary, s.binary_sha256),
        Step("node", f"read hub.toml ({src.id})", src, read_file(f"{src.etc}/hub.toml"), capture="hub.toml"),
        # The source's, but the number this node's own (node_number: none for hub-N, the config's for another name).
        Step("node", "hub.toml", n, f"base64 -d | sed -e '/^node_number[[:space:]]*=/d'{own_number(n)} | "
             f"{put(n.etc + '/hub.toml')}", stdin=("value", "hub.toml")),
        tables_of(src),
        Step("node", "murmur.toml", n, put(f"{n.etc}/murmur.toml"),
             stdin=("lines", [("text", murmur_header(s, n, peers)), ("value", "tables")])),
        Step("node", "systemd socket (connections wait through a restart)", n,
             put(f"/etc/systemd/system/{n.service}.socket", "0644", "root") + "\n", stdin=("text", socket_unit(n))),
        Step("node", "systemd unit", n, put(f"/etc/systemd/system/{n.service}.service", "0644", "root") + f"""
systemctl daemon-reload
# a node from before the socket: its hub holds the port itself; stopped for the switch (the join step starts it)
if systemctl is-active --quiet {n.service}.service && ! systemctl is-active --quiet {n.service}.socket; then
  systemctl stop {n.service}.service
fi
systemctl enable -q --now {n.service}.socket
systemctl enable -q {n.service}.service
""", stdin=("text", socketed(unit(n, s), n))),
        unit_settings(n),
    ] + service_files(s, n)


def socket_unit(n: Node) -> str:
    """The hub's HTTP port held by systemd (the hub takes it as LISTEN_FDS): through a restart or a crash, requests
    (the tunnel's included) wait in the queue for the few seconds the hub needs, instead of being refused."""
    return f"""[Unit]
Description=Oy's HTTP socket (oy-deploy): held through restarts

[Socket]
ListenStream={n.listen}
NoDelay=yes
Backlog=4096

[Install]
WantedBy=sockets.target
"""


def socketed(text: str, n: Node) -> str:
    return text.replace("After=network-online.target tailscaled.service\n",
                        f"After=network-online.target tailscaled.service {n.service}.socket\nRequires={n.service}.socket\n", 1)


VOTERS = json_field('len(s.get("members") or [])')


ROLE = json_field('s.get("role")')
SUMMARY = json_field('"member %s, role %s, lag %s, sync %s, media %s, members %d" % (s.get("id"), s.get("role"), '
                     's.get("lag"), s.get("sync"), s.get("media"), len(s.get("members") or []))')


def role_check(n: Node) -> Step:
    want = "learner" if n.role == "learner" else "leader|follower"
    return Step("online", f"{n.id} is a {n.role}", n, f"""r=$({mesh_cmd(n, "status", "--json")} | {ROLE})
echo "role: $r"
case "$r" in {want}) ;; *) echo "refused: {n.id} is $r, not a {n.role}" >&2; exit 1 ;; esac
""")


# --- ingress: a Cloudflare Tunnel connector on the node, in rotation only while the node is healthy ----------------

PROXYD = "/usr/lib/systemd/systemd-socket-proxyd"
WATCH = "oy-ingress-watch"
CHECK = "/usr/local/sbin/oy-ingress-check"
# The operator's "out of rotation" (oy-deploy rotate NAME off, add --no-rotation): it wins over health, survives
# reboots, and only `rotate NAME on` takes it away.
ROTATION_OFF = "/etc/oy-deploy/rotation-off"


def ingress_check_script(s: Settings, n: Node) -> str:
    """Exit 0 while this node may take tunnel traffic: its hub answers and is a member no further behind than
    max_lag. The connector's ExecStartPre and the watch timer run it."""
    ig = s.ingress
    # A member cut off from its leader still says lag 0 (it does not know what it misses) while its writes and synced
    # reads fail: it is out until it hears the leader again. A hub on Murmur 0.3 says so itself (`serving`, false with
    # a `stale_reason`: the leader not heard, or as the leader no majority, within Murmur's bound, or behind); a hub
    # of before is judged by leader_heard_ms (a heartbeat comes every second or less). max_lag holds for both.
    health = json_field('("ok" if s["serving"] else "not serving: %s" % s.get("stale_reason")) if s.get("serving") is '
                        + 'not None and int(s.get("lag") or 0) <= ' + str(int(ig.max_lag)) + ' else '
                        + '"ok" if s.get("role") in ("leader", "follower", "learner") and int(s.get("lag") or 0) <= '
                        + str(int(ig.max_lag)) + ' and (s.get("role") == "leader" or int(s.get("leader_heard_ms") '
                        + 'if s.get("leader_heard_ms") is not None else 10**9) <= ' + str(int(ig.max_leader_silence_ms))
                        + ') else "role %s lag %s leader heard %s ms ago" % (s.get("role"), s.get("lag"), '
                        + 's.get("leader_heard_ms"))')
    return f"""#!/bin/bash
# Written by oy-deploy: may this node take traffic from the tunnel? (exit 0: yes)
if [ -e {ROTATION_OFF} ]; then echo "out of rotation by the operator (oy-deploy rotate {n.id} on)"; exit 1; fi
curl --noproxy '*' -fsS -o /dev/null --max-time 3 http://{n.listen}{ig.health_path} || {{ echo "hub does not answer"; exit 1; }}
s=$(timeout 10 {mesh_cmd(n, "status", "--json")} 2>/dev/null) || {{ echo "no status"; exit 1; }}
r=$(printf '%s' "$s" | {health}) || exit 1
[ "$r" = ok ] || {{ echo "$r"; exit 1; }}
"""


def watch_script(s: Settings) -> str:
    """Every 15 s: healthy -> the connector runs; three failed checks in a row -> it stops (out of rotation)."""
    unit_ = s.ingress.unit
    return f"""#!/bin/bash
f=/run/{WATCH}.fails
if [ -e {ROTATION_OFF} ]; then
  systemctl is-active --quiet {unit_} && {{ echo "out of rotation by the operator: stopping {unit_}"; systemctl stop {unit_}; }}
  exit 0
fi
if why=$({CHECK}); then
  rm -f "$f"
  systemctl is-active --quiet {unit_} || {{ echo "healthy: starting {unit_}"; systemctl start --no-block {unit_}; }}
else
  n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$f"
  if [ "$n" -ge 3 ] && systemctl is-active --quiet {unit_}; then echo "unhealthy ($why): stopping {unit_}"; systemctl stop {unit_}; fi
fi
"""


def cloudflared_unit(s: Settings, n: Node) -> str:
    ig = s.ingress
    if ig.mode == "quick":
        run_ = f"--url http://{n.listen}"
        cred = ""
    else:
        run_ = "run --token-file %d/token"
        cred = f"LoadCredential=token:/etc/cloudflared/{ig.unit}.token\n"
    return f"""[Unit]
Description=Cloudflare Tunnel connector of Oy node {n.id} (oy-deploy): in rotation only while the node is healthy
After=network-online.target {n.service}.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStartPre=+{CHECK}
ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel --metrics 127.0.0.1:20241 --grace-period 30s {run_}
{cred}Restart=on-failure
RestartSec=10
TimeoutStopSec=40
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=128M
"""


def forward_units(port: int, target: str) -> tuple[str, str]:
    """127.0.0.1:PORT on this node, passed to TARGET (HOST:PORT on the node that serves it)."""
    sock = f"""[Unit]
Description=Oy ingress: 127.0.0.1:{port} served by {target} (oy-deploy)

[Socket]
ListenStream=127.0.0.1:{port}

[Install]
WantedBy=sockets.target
"""
    svc = f"""[Unit]
Description=Oy ingress: 127.0.0.1:{port} to {target} (oy-deploy)
Requires=oy-forward-{port}.socket
After=oy-forward-{port}.socket

[Service]
ExecStart={PROXYD} --connections-max=512 {target}
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
"""
    return sock, svc


def expose_units(port: int, host: str) -> tuple[str, str]:
    """HOST:PORT on the serving node (its mesh address) to its own 127.0.0.1:PORT, for the ingress nodes only (each
    one's address a drop-in: IPAddressAllow; everything else refused before a byte is read)."""
    sock = f"""[Unit]
Description=Oy ingress: {host}:{port} to 127.0.0.1:{port} for the ingress nodes (oy-deploy)

[Socket]
ListenStream={host}:{port}
FreeBind=yes
IPAddressDeny=any

[Install]
WantedBy=sockets.target
"""
    svc = f"""[Unit]
Description=Oy ingress: {host}:{port} to 127.0.0.1:{port} (oy-deploy)
Requires=oy-expose-{port}.socket
After=oy-expose-{port}.socket

[Service]
ExecStart={PROXYD} --connections-max=512 127.0.0.1:{port}
IPAddressDeny=any
IPAddressAllow=localhost
DynamicUser=yes
NoNewPrivileges=yes
PrivateTmp=yes
"""
    return sock, svc


def ingress_plan(s: Settings, n: Node, to: Node | None, rotate: bool = True) -> list[Step]:
    """The connector and what it needs: the ports this node does not serve itself passed to `to` (which admits this
    node's mesh address for them), cloudflared, its token (quick mode: none), the health check, the connector unit and
    the watch timer that starts it once the node is healthy (and stops it when it is not)."""
    ig = s.ingress
    out: list[Step] = []
    host = n.mesh.rsplit(":", 1)[0]
    if ig.forward and to is not None and to.id == n.id:
        # The node that serves those ports itself: nothing to pass on (a forward there would take its own ports).
        pass
    elif ig.forward:
        if to is None:
            raise SystemExit("oy-deploy: [ingress] forward needs forward_to (the node that serves those ports)")
        to_host = to.mesh.rsplit(":", 1)[0]
        for port in ig.forward:
            sock, svc = expose_units(int(port), to_host)
            name = f"oy-expose-{int(port)}"
            allow = f"[Socket]\nIPAddressAllow={host}\n"
            allow_svc = f"[Service]\nIPAddressAllow={host}\n"
            out.append(Step("ingress", f"{to.id}: {to_host}:{port} for {n.id}", to, f"""set -o pipefail
d=/etc/systemd/system
new=0
printf '%s' {q(sock)} > $d/{name}.socket.new; printf '%s' {q(svc)} > $d/{name}.service.new
install -d $d/{name}.socket.d $d/{name}.service.d
printf '%s' {q(allow)} > $d/{name}.socket.d/{n.id}.conf.new; printf '%s' {q(allow_svc)} > $d/{name}.service.d/{n.id}.conf.new
for f in $d/{name}.socket $d/{name}.service $d/{name}.socket.d/{n.id}.conf $d/{name}.service.d/{n.id}.conf; do
  if cmp -s "$f.new" "$f"; then rm -f "$f.new"; else mv -f "$f.new" "$f"; new=1; fi
done
systemctl daemon-reload
if [ $new = 1 ]; then systemctl stop {name}.service {name}.socket 2>/dev/null || true; fi
systemctl enable -q --now {name}.socket
if command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; then ufw allow proto tcp from {q(host)} to any port {int(port)} >/dev/null; fi
systemctl is-active {name}.socket
"""))
        for port in ig.forward:
            sock, svc = forward_units(int(port), f"{to_host}:{int(port)}")
            name = f"oy-forward-{int(port)}"
            out.append(Step("ingress", f"127.0.0.1:{port} -> {to.id}", n,
                            put(f"/etc/systemd/system/{name}.socket", "0644", "root") + "\n",
                            stdin=("text", sock)))
            out.append(Step("ingress", f"127.0.0.1:{port} -> {to.id} (proxy)", n,
                            put(f"/etc/systemd/system/{name}.service", "0644", "root")
                            + f"\nsystemctl daemon-reload\nsystemctl enable -q --now {name}.socket\n"
                            f"code=$(curl --noproxy '*' -s -o /dev/null -w '%{{http_code}}' --max-time 10 http://127.0.0.1:{port}/ || true)\n"
                            f"echo \"127.0.0.1:{port} -> {to.id}: HTTP $code\"\n"
                            f"[ \"$code\" != 000 ] || {{ echo 'refused: {to.id} does not answer on {port} for {n.id}' >&2; exit 1; }}\n",
                            stdin=("text", svc)))
    if not rotate:  # the marker before the watch exists: it never starts the connector meanwhile
        out.append(rotation(s, n, False))
    out.append(Step("ingress", "cloudflared", n, """if ! command -v cloudflared >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  install -d -m 0755 /usr/share/keyrings
  curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o /usr/share/keyrings/cloudflare-main.gpg
  echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' \\
    > /etc/apt/sources.list.d/cloudflared.list
  apt-get -o DPkg::Lock::Timeout=900 update -q && apt-get -o DPkg::Lock::Timeout=900 install -yq cloudflared
fi
cloudflared --version
"""))
    if ig.mode == "token":
        out.append(Step("ingress", "the tunnel's token (root only)", n,
                        f"v=$(cat)\n[ -n \"$v\" ] || {{ echo 'refused: no tunnel token' >&2; exit 1; }}\n"
                        f"f=/etc/cloudflared/{ig.unit}.token\n"
                        f"if [ -f \"$f\" ] && [ \"$(cat \"$f\")\" = \"$v\" ]; then echo 'token unchanged'; exit 0; fi\n"
                        f"printf '%s' \"$v\" | install -D -m 0600 -o root -g root /dev/stdin \"$f\"\n"
                        f"echo 'token written'\n"
                        f"if systemctl is-active --quiet {ig.unit}; then systemctl restart {ig.unit}; echo '{ig.unit} restarted with the new token'; fi\n",
                        stdin=("secret", "tunnel-token")))
    out += [
        Step("ingress", "health check", n, put(CHECK, "0755", "root"), stdin=("text", ingress_check_script(s, n))),
        Step("ingress", f"{ig.unit}.service", n, put(f"/etc/systemd/system/{ig.unit}.service", "0644", "root")
             + "\nsystemctl daemon-reload\n", stdin=("text", cloudflared_unit(s, n))),
        Step("ingress", "watch (starts the connector once healthy)", n,
             put(f"/usr/local/sbin/{WATCH}", "0755", "root") + f"""
cat > /etc/systemd/system/{WATCH}.service <<'EOF'
[Unit]
Description=Oy ingress: the connector runs while this node is healthy (oy-deploy)
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/{WATCH}
EOF
cat > /etc/systemd/system/{WATCH}.timer <<'EOF'
[Unit]
Description=Oy ingress watch, every 15 s (oy-deploy)
[Timer]
OnBootSec=30
OnUnitActiveSec=15
AccuracySec=1
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable -q --now {WATCH}.timer
""", stdin=("text", watch_script(s))),
    ]
    if rotate:
        out.append(rotation(s, n, True))
    return out


def relay_unit(s: Settings, n: Node) -> str:
    """The relay's connector (Oy spec 4.1 Relay): the node's own tunnel, light, and bound to the main connector:
    started with it (enabled into its wants), stopped with it however that stops, failed included (BindsTo), restarted
    with it (PartOf). So rotation, a restart's way out and back, the watch and remove move both, and nothing of the
    relay runs while the node is out."""
    r, ig = s.relay, s.ingress
    return f"""[Unit]
Description=Cloudflare Tunnel connector of Oy node {n.id}'s own host {r.host(n)} (oy-deploy): with {ig.unit}
After=network-online.target {ig.unit}.service
Wants=network-online.target
BindsTo={ig.unit}.service
PartOf={ig.unit}.service
StartLimitIntervalSec=0

[Service]
ExecStartPre=+{CHECK}
ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel --metrics 127.0.0.1:{int(r.metrics)} --grace-period 30s run --token-file %d/token
LoadCredential=token:/etc/cloudflared/{r.unit}.token
Restart=on-failure
RestartSec=10
TimeoutStopSec=40
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax={r.memory_max}

[Install]
WantedBy={ig.unit}.service
"""


def relay_plan(s: Settings, n: Node) -> list[Step]:
    """The node's relay (its tunnel and host name made at Cloudflare first, addnode.relay): the connector's token
    (root only, stdin secret "relay-token"), its unit, enabled with the main connector and started if that runs; and
    `YO_RELAY_DOMAIN` in oy.env, which the hub reads at its next start (oy-deploy update): from then on it names the
    nearest node's host once its own answers as it. Safe to repeat."""
    r, ig = s.relay, s.ingress
    env = f"{n.etc}/{ENV_FILE}"
    line = f"YO_RELAY_DOMAIN={r.domain}"
    return [
        Step("relay", "the relay tunnel's token (root only)", n,
             f"v=$(cat)\n[ -n \"$v\" ] || {{ echo 'refused: no relay tunnel token' >&2; exit 1; }}\n"
             f"f=/etc/cloudflared/{r.unit}.token\n"
             f"if [ -f \"$f\" ] && [ \"$(cat \"$f\")\" = \"$v\" ]; then echo 'token unchanged'; exit 0; fi\n"
             f"printf '%s' \"$v\" | install -D -m 0600 -o root -g root /dev/stdin \"$f\"\n"
             f"echo 'token written'\n"
             f"if systemctl is-active --quiet {r.unit}; then systemctl restart {r.unit}; echo '{r.unit} restarted with the new token'; fi\n",
             stdin=("secret", "relay-token")),
        Step("relay", f"{r.unit}.service (with {ig.unit})", n,
             f"u=/etc/systemd/system/{r.unit}.service\nwas=$(sha256sum \"$u\" 2>/dev/null || true)\n"
             + put(f"/etc/systemd/system/{r.unit}.service", "0644", "root") + f"""
systemctl daemon-reload
systemctl enable -q {r.unit}
if systemctl is-active --quiet {ig.unit}; then
  # A changed unit (its memory, its metrics port) takes effect: restarted; else started if it is not running.
  if [ "$was" != "$(sha256sum "$u")" ]; then systemctl restart {r.unit}; else systemctl start {r.unit}; fi
  for i in $(seq 60); do
    x=$(curl -fsS --max-time 2 http://127.0.0.1:{int(r.metrics)}/ready 2>/dev/null || true)
    case "$x" in *'"readyConnections":'[1-9]*) echo "{r.unit} ready: $x"; exit 0 ;; esac
    sleep 1
  done
  journalctl -u {r.unit} -n 20 --no-pager >&2
  echo "refused: {r.unit} has no connection to Cloudflare after 60 s" >&2; exit 1
fi
echo "{ig.unit} not running: {r.unit} starts with it"
""", stdin=("text", relay_unit(s, n))),
        Step("relay", f"{line} in oy.env (the hub's next start)", n, f"""umask 077  # its copy holds the node's secrets
f={q(env)}
[ -f "$f" ] || install -m 0600 -o root -g root /dev/null "$f"
if grep -qx {q(line)} "$f"; then echo "oy.env: {line} already"; exit 0; fi
grep -v '^YO_RELAY_DOMAIN=' "$f" > "$f.new" || true
printf '%s\\n' {q(line)} >> "$f.new"
chmod --reference="$f" "$f.new"; chown --reference="$f" "$f.new"; mv -f "$f.new" "$f"
echo "oy.env: {line} (taken at the hub's next start: oy-deploy update)"
"""),
    ]


def relay_off(s: Settings, n: Node) -> Step:
    """The node's relay off on the node (before its tunnel goes at Cloudflare): the connector stopped and gone, its
    token, `YO_RELAY_DOMAIN` out of oy.env (the hub's next start names none). Safe to repeat."""
    r = s.relay
    return Step("relay", f"{n.id}'s relay connector off", n, f"""umask 077  # oy.env's copy holds the node's secrets
systemctl disable --now {r.unit} 2>/dev/null || true
rm -f /etc/systemd/system/{r.unit}.service /etc/cloudflared/{r.unit}.token
systemctl daemon-reload
f={q(n.etc + '/' + ENV_FILE)}
if [ -f "$f" ] && grep -q '^YO_RELAY_DOMAIN=' "$f"; then
  grep -v '^YO_RELAY_DOMAIN=' "$f" > "$f.new" || true
  chmod --reference="$f" "$f.new"; chown --reference="$f" "$f.new"; mv -f "$f.new" "$f"
fi
echo "{r.unit}: $(systemctl is-active {r.unit} 2>/dev/null || true)"
""")


def rotation(s: Settings, n: Node, on: bool) -> Step:
    """Into the tunnel's rotation (the marker gone, the health check passed, the connector up with a connection to
    Cloudflare), or out of it (the marker set, the connector stopped: cloudflared's grace period lets requests under
    way finish)."""
    unit_ = s.ingress.unit
    if not on:
        return Step("ingress", "out of rotation (rotate on later)", n, f"""install -d -m 0755 {q(ROTATION_OFF.rsplit('/', 1)[0])}
date -u +%FT%TZ > {ROTATION_OFF}
rm -f {RESTART_OFF}
systemctl stop {unit_} 2>/dev/null || true
echo "{unit_}: $(systemctl is-active {unit_}); out of rotation since $(cat {ROTATION_OFF})"
""")
    return Step("ingress", "into rotation: health check, then the connector", n, f"""rm -f {ROTATION_OFF} {RESTART_OFF}
{CHECK}
systemctl start {unit_}
for i in $(seq 60); do
  r=$(curl -fsS --max-time 2 http://127.0.0.1:20241/ready 2>/dev/null || true)
  case "$r" in *'"readyConnections":'[1-9]*) echo "connector ready: $r"; exit 0 ;; esac
  sleep 1
done
journalctl -u {unit_} -n 20 --no-pager >&2
echo "refused: the connector has no connection to Cloudflare after 60 s" >&2
exit 1
""")


# oy-deploy's own "out of rotation" around a restart (update, murmur, reboot) beside the operator's marker: only what
# oy-deploy took out it puts back; a node the operator took out stays out. In /etc: a reboot keeps it.
RESTART_OFF = "/etc/oy-deploy/rotation-off-for-restart"


def connector(s: Settings, n: Node) -> bool:
    """The node runs a connector of the tunnel's shared rotation (a quick tunnel is the node's own)."""
    return bool(n.ingress and s.ingress and s.ingress.mode == "token")


def out_for_restart(s: Settings, n: Node) -> Step:
    """Before a restart of the hub or the OS: the node's connector out of rotation (cloudflared's grace period lets
    requests under way finish), so that Cloudflare sends nothing to a hub that restarts; then the tunnel's hostname must
    still answer through Cloudflare (the other connectors). If it does not, the connector goes back in and the plan
    stops before anything restarts. A node the operator took out (rotate NAME off) stays as it is."""
    ig, unit_ = s.ingress, s.ingress.unit
    if not ig.hostname:  # run.connector_stays refuses this first; never a restart unchecked
        return Step("ingress", "out of rotation for the restart: refused", n,
                    'echo "refused: no [ingress] hostname to check the edge with: --force restarts in rotation" >&2\nexit 1\n')
    url = f"https://{ig.hostname}{ig.health_path}"
    back = f"rm -f {RESTART_OFF} {ROTATION_OFF}\nsystemctl start {unit_} || true\n"
    return Step("ingress", "out of rotation for the restart, the edge serving without it", n,
                f"""if [ -e {ROTATION_OFF} ] && [ ! -e {RESTART_OFF} ]; then
  echo "out of rotation by the operator (rotate {n.id} on): stays out"; exit 0
fi
install -d -m 0755 {q(ROTATION_OFF.rsplit('/', 1)[0])}
date -u +%FT%TZ > {RESTART_OFF}
cp {RESTART_OFF} {ROTATION_OFF}
systemctl stop {unit_} || true
if systemctl is-active --quiet {unit_}; then
  rm -f {RESTART_OFF} {ROTATION_OFF}
  echo "refused: {unit_} did not stop: back in rotation, nothing restarted" >&2; exit 1
fi
echo "{unit_} stopped: out of rotation for the restart"
for i in $(seq 15); do
  code=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 5 {q(url)} || true)
  [ "$code" = 200 ] && {{ echo "{url} answers without {n.id} (HTTP 200)"; exit 0; }}
  sleep 2
done
{back}echo "refused: {url} does not answer without {n.id} (HTTP $code): back in rotation, nothing restarted" >&2
exit 1
""")


def back_after_restart(s: Settings, n: Node) -> Step:
    """After the restart, once the hub is healthy and caught up: back into rotation as `rotate NAME on` does (the
    health check, the connector up with a connection to Cloudflare), only if oy-deploy took it out. Its mark stays
    until the connector is ready: a failure leaves the node out of rotation (the watch does not start it), named."""
    unit_ = s.ingress.unit
    out = (f"date -u +%FT%TZ > {ROTATION_OFF}\nsystemctl stop {unit_} || true\n")
    return Step("ingress", "back into rotation after the restart", n, f"""if [ ! -e {RESTART_OFF} ]; then
  echo "rotation as the operator set it: not changed"; exit 0
fi
rm -f {ROTATION_OFF}
if ! why=$({CHECK}); then
  date -u +%FT%TZ > {ROTATION_OFF}
  systemctl stop {unit_} || true
  echo "refused: health check: $why: {n.id} stays out of rotation (rotate {n.id} on)" >&2; exit 1
fi
systemctl start {unit_} || true
for i in $(seq 60); do
  r=$(curl -fsS --max-time 2 http://127.0.0.1:20241/ready 2>/dev/null || true)
  case "$r" in *'"readyConnections":'[1-9]*) rm -f {RESTART_OFF}; echo "connector ready: $r"; exit 0 ;; esac
  sleep 1
done
{out}journalctl -u {unit_} -n 20 --no-pager >&2 || true
echo "refused: the connector has no connection to Cloudflare after 60 s: {n.id} stays out of rotation (rotate {n.id} on)" >&2
exit 1
""")


def around_restart(s: Settings, n: Node, keep: bool = False) -> tuple[list[Step], list[Step]]:
    """The steps before and after a restart of `n`: none without a connector, or when it stays in (`keep`: the only
    connector in rotation, --force)."""
    if keep or not connector(s, n):
        return [], []
    return [out_for_restart(s, n)], [back_after_restart(s, n)]


def final_check(s: Settings, n: Node) -> Step:
    """What the node is now, in a few lines: member, role, lag, the hub on its hostname, the forwarded ports, the
    connector, the backup timer."""
    ig = s.ingress
    lines = [f"""s=$({mesh_cmd(n, "status", "--json")})
printf '%s' "$s" | {SUMMARY}
"""]
    if n.ingress and ig:
        host = f"-H {q('Host: ' + ig.hostname)} " if ig.hostname else ""
        lines.append(f"echo \"hub{' as ' + ig.hostname if ig.hostname else ''}: HTTP $(curl --noproxy '*' -s -o /dev/null -w '%{{http_code}}' "
                     f"{host}http://{n.listen}{ig.health_path})\"\n")
        for port in ig.forward:
            lines.append(f"echo \"127.0.0.1:{port} (forwarded): HTTP $(curl --noproxy '*' -s -o /dev/null -w '%{{http_code}}' --max-time 5 http://127.0.0.1:{port}/ || true)\"\n")
        lines.append(f"if [ -e {ROTATION_OFF} ]; then echo \"rotation: OFF since $(cat {ROTATION_OFF}) (oy-deploy rotate {n.id} on)\"; "
                     f"else echo \"rotation: on\"; fi\n")
        lines.append(f"echo \"{ig.unit}: $(systemctl is-active {ig.unit}), $(curl -fsS --max-time 2 http://127.0.0.1:20241/ready || echo not ready)\"\n")
        if ig.mode == "quick":
            lines.append(f"journalctl -u {ig.unit} --no-pager | grep -o 'https://[a-z0-9-]*\\.trycloudflare\\.com' | tail -1\n")
    if s.backup:
        lines.append(f"echo \"backup timer: $(systemctl is-active {n.service}-backup.timer)\"\n")
    return Step("check", "final check", n, "".join(lines))


# `oy status --json` on stdin, a name as argv[1]: "gone" (no member by that name, not a voter), "retired-voter" (retired
# or still in seats.voters while still holding a vote), or
# "ID GENERATION" of the live member to remove (a live one first: a name re-added after a removal), and "away" after
# them when it does not answer.
MEMBER = """import json, sys
s = json.load(sys.stdin)
if "members" not in s and "seats" not in s:
    sys.exit(1)
name = sys.argv[1]
ms = [m for m in s.get("members") or [] if m.get("id") == name]
voter = any(m.get("voter") for m in ms) or any(v.get("id") == name for v in (s.get("seats") or {}).get("voters") or [])
# One retired and still listed has not handed over what it holds (a remove that broke off): it goes on.
live = [m for m in ms if not m.get("retired")] or ([] if voter else ms)
if live:
    print("%s %s%s" % (live[0]["member_id"], live[0]["generation"], " away" if live[0].get("reachable") is False else ""))
elif voter:
    print("retired-voter")
else:
    print("gone")
"""

# `oy status --json` on stdin, a name as argv[1]: "no" when the node is not a voter (neither in `members` with
# voter=true nor in `seats.voters`), else "yes" (with member id and generation when listed in `members`).
VOTER = """import json, sys
s = json.load(sys.stdin)
if "members" not in s and "seats" not in s:
    sys.exit(1)
name = sys.argv[1]
ms = [m for m in s.get("members") or [] if m.get("id") == name]
voters = [m for m in ms if m.get("voter")]
in_seats = any(v.get("id") == name for v in (s.get("seats") or {}).get("voters") or [])
if voters:
    print("yes %s %s" % (voters[0].get("member_id", ""), voters[0].get("generation", "")))
elif in_seats:
    print("yes")
else:
    print("no")
"""

VOTER_WAIT_POLL = 5
VOTER_WAIT_POLLS = 36  # 180 s: bounded wait for a removed voter's handover and voter change to land
VOTER_STATUS_S = 15  # each status call at most this: a hung one never stretches the wait (a deadline, not a count)


def away_sentence(n: Node) -> str:
    return (f"{n.id} does not answer. Removed so, whatever only it holds is lost for good: Yos (ordinary ones too), photos "
            "and files no other hub has a copy of yet. Start its hub and repeat: it then hands them over first")


def leads(p: Node) -> Step:
    """`p`'s role in the mesh, under that name."""
    return Step("remove", f"does {p.id} lead", p, mesh_cmd(p, "status", "--json") + " | " + json_field('s.get("role")') + "\n",
                capture="leads")


def hands_over_the_lead(n: Node) -> Step:
    return Step("remove", f"{n.id} leads no more", n, f"{mesh_cmd(n, 'leader-handoff')} 2>&1 || true\n")


def member_away(src: Node, n: Node) -> Step:
    """What `src`'s hub says of `n`, under "away": "away", a member that does not answer; "gone", no member; else nothing."""
    return Step("remove", f"does {n.id} answer (on {src.id})", src, f"""s=$({mesh_cmd(src, "status", "--json")}) || {{
  echo "refused: no status from {src.id}'s hub" >&2; exit 1; }}
m=$(printf '%s' "$s" | python3 -I -c {q(MEMBER)} {q(n.id)})
case "$m" in *" away") echo away ;; gone) echo gone ;; esac
""", capture="away")


def member_out(src: Node, n: Node, accept_loss: bool = False) -> Step:
    """`oy remove` of `n` on `src`, safe to repeat: done when `n` is no member, or retired and a voter; otherwise by id and
    generation (never another node that took the name), tried 3 times, each unknown outcome re-checked in the status
    (`peer did not reply` while the removal did commit). A retired node that still votes is not stopped until
    `voter_gone` sees the voter change land. One that does not answer goes only with `accept_loss`, the operator's
    word: asked here too, for a hub of a release before does not ask. One that answers by then goes the ordinary way."""
    oy_remove = mesh_cmd(src, "remove", "--id") + ' "$1" --generation "$2"'
    away = "" if accept_loss else f"""  if [ "${{3:-}}" = away ]; then
    echo {q("refused: " + away_sentence(n) + f"; if it never comes back, oy-deploy remove {n.id} at a terminal asks for your word")} >&2
    exit 1
  fi
"""
    plain = f"{oy_remove} 2>&1"
    # An `oy` of a release before knows no such word (its usage), and asks for none.
    word = (f"{oy_remove} --accept-loss 2>&1 || {{ [ $? = 2 ] && ! {{ {mesh_cmd(src, 'remove')} 2>&1 || true; }} "
            f"| grep -q accept-loss && {oy_remove} 2>&1; }}")
    out = f"$({plain})" if not accept_loss else f'$(if [ "${{3:-}}" = away ]; then {word}; else {plain}; fi)'
    return Step("remove", f"oy remove {n.id} (on {src.id})", src, f"""look() {{
  s=$({mesh_cmd(src, "status", "--json")}) || return 1
  printf '%s' "$s" | python3 -I -c {q(MEMBER)} {q(n.id)}
}}
for try in 1 2 3 4; do
  m=$(look) || {{ echo "refused: no status from {src.id}'s hub" >&2; exit 1; }}
  case "$m" in
    gone) echo "{n.id}: no member (removed already)"; exit 0 ;;
    retired-voter) echo "{n.id}: retired, still a voter (waiting for the voter change to land)"; exit 0 ;;
  esac
  [ "$try" = 4 ] && break
  set -- $m
{away}  if out={out}; then echo "$out"; exit 0; fi
  case "$out" in *"leads the mesh"*) echo "refused: $out" >&2; exit 1 ;; esac
  echo "try $try: $out" >&2
  sleep 5
done
echo "refused: {n.id} is still a member (id/generation $m); repeat oy-deploy remove {n.id}, it continues from here" >&2
exit 1
""")


def voter_gone(src: Node, n: Node) -> Step:
    """Poll `src`'s status with a bounded wait until `n` is no voter any more (neither `voter: true` in `members` nor
    in `seats.voters`). On timeout the hub is not stopped: stopping a hub that still holds a vote can cost the mesh
    its majority."""
    wait_s = VOTER_WAIT_POLL * VOTER_WAIT_POLLS
    return Step("remove", f"{n.id} no longer a voter (on {src.id})", src, f"""check_voter() {{
  s=$(timeout {VOTER_STATUS_S} {mesh_cmd(src, "status", "--json")}) || return 1
  printf '%s' "$s" | python3 -I -c {q(VOTER)} {q(n.id)}
}}
last=""
end=$(( $(date +%s) + {wait_s} ))
while :; do
  if v=$(check_voter); then
    last=$v
    if [ "$v" = no ]; then
      echo "{n.id}: no voter any more"
      exit 0
    fi
  else
    last="status-error"
  fi
  [ "$(date +%s)" -ge "$end" ] && break
  sleep {VOTER_WAIT_POLL}
done
if [ "$last" = "status-error" ]; then
  echo "refused: no status from {src.id}'s hub after {wait_s} s to confirm {n.id} is no voter any more ({n.id}'s hub was not stopped); check oy status --json on {src.id} (seats.voters, members) and on {n.id} (handover_pending), then repeat oy-deploy remove {n.id}" >&2
else
  set -- $last
  hint=""
  if [ -n "${{2:-}}" ] && [ -n "${{3:-}}" ]; then
    hint=" (or run oy remove --id $2 --generation $3 on the node that leads if the removal stopped)"
  fi
  echo "refused: {n.id} is still a voter after {wait_s} s ({n.id}'s hub was not stopped); check oy status --json on {src.id} (seats.voters, members) and on {n.id} (handover_pending), then repeat oy-deploy remove {n.id}$hint" >&2
fi
exit 1
""")


# What a hub says last when the mesh removed it and it has handed over every row (Murmur's words, the same in every release
# since v0.8.0; with rows left it goes on with "; N rows in this data dir were not handed over").
REMOVED_SAID = ("removed from the mesh; a removed key never joins again: join with an empty data dir, a new node key and a new "
                "authorization")


def _through(n: Node) -> str:
    """Shell: `through` is true only by a sure sign that `n`'s hub handed over all it held: its own last word before it
    ended, with no start that came to serve after it (a start that is refused says other things), or the marker a completed
    `oy leave` left (it completes only once others keep every row). A hub that crashed, is starting, or whose socket or
    journal cannot be read gives none, nor one that ended with rows left: `why` says so, and how many."""
    return f"""through() {{
  [ -e {q(n.data + '/murmur/left')} ] && return 0
  said=$(journalctl {q('_SYSTEMD_UNIT=' + n.service + '.service')} -o cat --no-pager -n 20000 2>/dev/null \
| grep -E '^oy: (listening on |Murmur node stopped: |removed from the mesh, handing over)' | tail -1) || true
  why="its hub does not answer"
  case "$said" in "oy: removed from the mesh, handing over"*)
    systemctl is-active --quiet {q(n.service + '.service')} && why="its hub hands over" ;; esac
  case "$said" in {q("oy: Murmur node stopped: " + REMOVED_SAID + "; ")}*) why="its hub ended, and says: ${{said##*authorization; }}" ;; esac
  [ "$said" = {q("oy: Murmur node stopped: " + REMOVED_SAID)} ]
}}
"""


def is_through(n: Node) -> Step:
    """Under "through": why not, where removed `n` does not answer and nothing says that it handed over."""
    return Step("remove", f"has {n.id} handed over", n, _through(n) + f"""through && exit 0
[ "$why" = "its hub hands over" ] && exit 0
timeout {VOTER_STATUS_S} {mesh_cmd(n, "status", "--json")} >/dev/null 2>&1 || echo "$why"
""", capture="through")


def not_through_sentence(n: Node, why: str) -> str:
    return (f"{n.id} is out of the mesh, and nothing says that it handed over what only it holds ({why}). "
            f"Stopped or deleted now, that is lost for good. See systemctl status {n.service} and journalctl -u {n.service} there; "
            f"started again (systemctl start {n.service}) it hands over by itself, for up to 23 h after its removal; one on a "
            "release before 0.10 surely only with this release on it")


def handed_over(n: Node, accept_loss: bool = False) -> Step:
    """Waits until removed `n` holds nothing more to hand over (`_through`). One the leader did not reach at the removal is
    out all the same and hands over by itself, for up to 23 h: its hub is not stopped, nor its server deleted, meanwhile.
    With `accept_loss`, the operator's word for a hub that never comes back, one that does not answer is not waited for;
    one that does is, also if it then falls silent."""
    wait_s = VOTER_WAIT_POLL * VOTER_WAIT_POLLS
    left = json_field('("%s rows left" % s["handover_pending"]) if s.get("handover_pending") is not None else '
                      '"it answers, and does not say that it is through"')
    # Started again it does not answer while it hands over (it says so in its journal).
    word = f'w=$why; [ "$w" = "its hub hands over" ] || [ -n "$answered" ] || {{ echo "{n.id}: does not answer, stopped at the operator\'s word"; exit 0; }}' if accept_loss else 'w=$why'
    return Step("remove", f"{n.id} has handed over", n, _through(n) + f"""answered=""; end=$(( $(date +%s) + {wait_s} ))
while :; do
  through && {{ echo "{n.id}: nothing left to hand over"; exit 0; }}
  if s=$(timeout {VOTER_STATUS_S} {mesh_cmd(n, "status", "--json")} 2>/dev/null); then
    answered=1; w=$(printf '%s' "$s" | {left}) || w="no status"
  else {word}; fi
  [ "$(date +%s)" -ge "$end" ] && break
  sleep {VOTER_WAIT_POLL}
done
echo "refused: {n.id} is removed, and nothing says that it handed over what only it holds ($w): its hub was not stopped. It does so by itself while it runs, for up to 23 h. Look there at oy status --json (handover_pending), systemctl status {n.service} and journalctl -u {n.service}; one that does not run: start it, with this release on it. Then repeat oy-deploy remove {n.id}: while its hub does not answer, that asks at a terminal for your word to give up what is left" >&2
exit 1
""")


def remove_plan(s: Settings, src: Node, n: Node, reachable: bool = True, accept_loss: bool = False) -> list[Step]:
    """A node out, every step safe to repeat (a re-run finishes what a failed one left): its connector off first (out
    of rotation), `oy remove` on a member (`member_out`), wait until the voter change has landed (`voter_gone`), its
    hub's socket and service units stopped and disabled, the others' exposure and firewall rules for it gone.
    `reachable` False: its server is gone, nothing runs on it. `accept_loss`: `member_out`. The server itself is deleted by the caller (provider
    API) only once it is no member and no voter."""
    out = []
    if reachable and n.ingress and s.ingress:
        out.append(Step("remove", "out of rotation", n,
                        f"systemctl disable --now {WATCH}.timer 2>/dev/null || true\nsystemctl stop {s.ingress.unit} 2>/dev/null || true\n"))
        if s.relay:  # its own tunnel's connector too (its tunnel and host name go at Cloudflare: addnode.removal)
            out.append(relay_off(s, n))
    out.append(member_out(src, n, accept_loss))
    out.append(voter_gone(src, n))
    if reachable:
        out.append(handed_over(n, accept_loss))
        # Stop and disable the socket unit first so nothing connecting to the port starts the hub again.
        out.append(Step("remove", f"{n.id}'s hub off", n,
                        f"systemctl disable --now {q(n.service + '.socket')} 2>/dev/null || true\n"
                        f"systemctl disable --now {q(n.service + '.service')} 2>/dev/null || true\n"))
    to = s.node(s.ingress.forward_to) if s.ingress and s.ingress.forward and s.ingress.forward_to else None
    if to is not None and to.id != n.id:
        out.append(Step("remove", f"{to.id}: no more forwarding for {n.id}", to, "".join(
            f"rm -f /etc/systemd/system/oy-expose-{int(p)}.socket.d/{n.id}.conf /etc/systemd/system/oy-expose-{int(p)}.service.d/{n.id}.conf\n"
            for p in s.ingress.forward) + "systemctl daemon-reload\n" + "".join(
            f"systemctl try-restart oy-expose-{int(p)}.socket\n" for p in s.ingress.forward)))
    if n.mesh:  # what `add` admitted from its address: the mesh port on every member, the forwarded ports on `to`
        host = q(mesh_host(n))
        for p in s.nodes:
            if p.id == n.id or p.planned:
                continue
            ports = ([] if s.tailscale else [s.mesh_port]) + ([int(x) for x in s.ingress.forward] if p is to else [])
            if ports:
                out.append(Step("remove", f"firewall on {p.id}: no more rules for {n.id}", p, "".join(
                    f"if command -v ufw >/dev/null; then ufw delete allow proto tcp from {host} to any port {port} >/dev/null 2>&1 || true; fi\n"
                    for port in ports)))
    return out
