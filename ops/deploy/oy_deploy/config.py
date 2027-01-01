"""The operator's local config (never in the repo) and the two files each server gets.

Lookup: --config, $OY_DEPLOY_CONFIG, ./oy-deploy.toml, ~/.config/oy-deploy/config.toml.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import os
import re
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The table list (the repo's murmur.toml); its [tables] and [cluster] redundancy are used (Oy's defaults, under the
# operator's [murmur]). In the repository the file itself;
# installed, the copy packaged beside this module (oy_deploy/murmur.toml, kept equal to it by tests/test_local.py).
PACKAGED_TABLES = HERE / "murmur.toml"
TABLES = HERE.parents[2] / "murmur.toml"
if not TABLES.is_file():
    TABLES = PACKAGED_TABLES

# oy.example.toml's defaults; the local config overrides any of them.
LIMITS = {"accounts_per_ip_per_day": 10, "new_contacts_per_day": 20, "storage_per_user": 1 << 30}
MODULES = {"mail": True, "push": False, "attestation": False, "support": False, "diag": False, "killswitch": False}
# The hub's key files: copied from an existing node, passed to the hub as systemd credentials.
KEYS = {"server.cert": "YO_SERVER_CERT_FILE", "zk.params": "YO_ZK_PARAMS_FILE", "ohttp.key": "YO_OHTTP_KEY_FILE"}
# The server's YO_* settings (the legacy configuration: push and attestation ids, YO_MIN_APP, YO_ADMIN_TOKEN,
# YO_BOT_ACCOUNTS, YO_TRUST_CLOUDFLARE, name rules ...): an environment file beside hub.toml, read by systemd (root,
# 0600), copied node to node as the keys are. Optional: a server without it runs on the defaults.
ENV_FILE = "oy.env"
# Further credentials, as the live hub loads them (LoadCredential, root 0600, copied node to node like the keys):
# the file name in /etc/yo and the variable that names its path (%d/NAME). `credentials = [...]` in the config.
# ohttp-pq.key: the ML-KEM-1024 OHTTP key (`oy service-keys hub`, issue #20), beside ohttp.key until the cutoff;
# opt-in until every node has it (a credential systemd cannot find stops the unit).
CREDENTIALS = {"apns.p8": "YO_APNS_KEY_FILE", "fcm.json": "YO_FCM_SERVICE_ACCOUNT_FILE",
               "assetlinks.json": "YO_ASSET_LINKS_FILE", "ohttp-pq.key": "YO_OHTTP_PQ_KEY_FILE"}

# A server from before Oy (Yo's single hub, /etc/yo): where each of Oy's files comes from there. ("file", NAME) is
# a file in the legacy /etc/yo, ("env", VAR) a value of its hub.env. `oy-deploy found` reads them over SSH into
# memory and writes them on the new first node; nothing is printed or written on the operator's disk.
LEGACY_KEYS = {"server.cert": ("file", "server-cert"), "zk.params": ("file", "zk-params"),
               "ohttp.key": ("file", "ohttp-key")}
LEGACY_CREDENTIALS = {"apns.p8": ("file", "apns.p8"), "fcm.json": ("file", "fcm-service-account.json"),
                      "assetlinks.json": ("file", "assetlinks.json"), "ohttp-pq.key": ("file", "ohttp-pq-key")}
LEGACY_APP_FILES = {"server.cert": ("file", "server-cert"), "zk.params": ("file", "zk-params"),
                    "apns_key_file": ("file", "apns.p8"),
                    "fcm_service_account_file": ("file", "fcm-service-account.json"),
                    "play_decrypt_key_file": ("env", "YO_PLAY_INTEGRITY_DECRYPT_KEY"),
                    "play_verify_key_file": ("env", "YO_PLAY_INTEGRITY_VERIFY_KEY")}
# With [[app]]: only these hub.env lines become oy.env (the rest are the app's section). Without (the legacy
# configuration, the 5 Dec path): the whole hub.env, its credential paths turned to this unit's (LEGACY_UNIT -> oy).
LEGACY_ENV = ("YO_ADMIN_TOKEN", "YO_BOT_ACCOUNTS", "YO_TRUST_CLOUDFLARE")
LEGACY_UNIT = "yo-hub.service"
SERVICE_UNIT = "oy.service"


# The files of an app every node has, beside hub.toml in a directory of the app's name (`[apps.NAME]` names them so
# by default): its server certificate (key id of its own under the network's trust root) and its zkgroup params.
APP_KEYS = ("server.cert", "zk.params")
# Keys of an app's section that name further files (push and attestation credentials), relative to /etc/yo.
APP_FILE_KEYS = {"push": ("apns_key_file", "fcm_service_account_file"),
                 "attestation": ("play_decrypt_key_file", "play_verify_key_file")}
APP_NAME = re.compile(r"^[a-z][a-z0-9-]{1,15}$")

# Services on the mesh (protocol/SPEC.md §4.5): the checkout path on every node, and the pins directory with the one
# file Oy and the runner read, root's (spec 4.5).
SERVICE_CHECKOUT = "/opt/oy-services"
SERVICE_PINS = "/etc/oy-services"
SERVICES_FILE = "services.toml"
SERVICE_NAME = re.compile(r"^[a-z][a-z0-9-]{1,15}\Z")
SERVICE_COMMIT = re.compile(r"^[0-9a-fA-F]{7,}\Z")
SERVICE_DIR = re.compile(r"^[a-z0-9_-]+(/[a-z0-9_-]+)*\Z")
PROCESS_NAME = re.compile(r"^[a-z0-9-]{1,16}\Z")
PROCESS_KEYS = frozenset({"program", "argv", "env", "listen"})
EXECUTOR_KEYS = frozenset({"url", "version", "sha256", "path"})
EXECUTOR_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
SHA256 = re.compile(r"^[0-9a-f]{64}\Z")


@dataclass
class Executor:
    """[services.executor]: a program the services start, from a release, pinned by version and SHA-256. oy-deploy
    downloads it from `url` (`{version}` put in), checks it here and again on the node, and installs it at
    `path.d/VERSION-SHA` with `path` a link to it; the pins name that file, so a new release restarts the services
    (Oy restarts a service whose start changed)."""
    url: str
    version: str
    sha256: str
    path: str

    @property
    def source(self) -> str:
        return self.url.replace("{version}", self.version)

    @property
    def installed(self) -> str:
        return f"{self.path}.d/{self.version}-{self.sha256[:12]}"


def parse_executor(raw: object) -> Executor:
    where = "oy-deploy: [services.executor]"
    if not isinstance(raw, dict):
        raise SystemExit(f"{where} must be a table")
    extra = set(raw) - EXECUTOR_KEYS
    if extra:
        raise SystemExit(f"{where}: unknown keys {', '.join(sorted(extra))}")
    url, version, sha256, path = (raw.get(k) for k in ("url", "version", "sha256", "path"))
    if not isinstance(version, str) or not EXECUTOR_VERSION.match(version):
        raise SystemExit(f"{where} version: the release's tag (letters, digits, . _ + -)")
    if not isinstance(url, str) or not url.startswith("https://") or any(c in url for c in " \t\r\n\"'\\"):
        raise SystemExit(f"{where} url: https://…, {{version}} put in")
    if not isinstance(sha256, str) or not SHA256.match(sha256):
        raise SystemExit(f"{where} sha256: 64 hex digits (lower case)")
    if (not isinstance(path, str) or not path.startswith("/") or path.endswith("/") or "//" in path
            or any(part in (".", "..") for part in path.split("/")) or not re.match(r"^[A-Za-z0-9/._-]+\Z", path)):
        raise SystemExit(f"{where} path: an absolute path, where it is installed (a link)")
    if path.startswith(SERVICE_CHECKOUT + "/") or path == SERVICE_CHECKOUT:
        raise SystemExit(f"{where} path: outside the checkout")
    return Executor(url=url, version=version, sha256=sha256, path=path)


def git_commit(checkout: str | Path, commit: str, folders: list[str]) -> str:
    """A pinned commit of the checkout (full hex): it must be there, and each service's folder a directory in it (read
    from the commit, not the working tree, which may be at another one)."""
    def git(*args: str) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SystemExit(f"oy-deploy: [services] checkout {checkout}: git {args[0]}: {e}") from None
    if git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        raise SystemExit(f"oy-deploy: [services] commit {commit}: not in the checkout {checkout} (git fetch first)")
    for folder in folders:
        if git("cat-file", "-t", f"{commit}:{folder}").stdout.strip() != "tree":
            raise SystemExit(f"oy-deploy: [services] {folder}: no folder at commit {commit[:12]}")
    return commit


def git_head(checkout: str | Path) -> str:
    """The checkout's HEAD commit (full hex), read with `git -C CHECKOUT rev-parse HEAD`."""
    try:
        r = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise SystemExit(f"oy-deploy: [services] checkout {checkout}: git rev-parse HEAD: {e}") from None
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip()
        raise SystemExit(f"oy-deploy: [services] checkout {checkout}: git rev-parse HEAD: {err}")
    head = r.stdout.strip()
    if not SERVICE_COMMIT.match(head):
        raise SystemExit(f"oy-deploy: [services] checkout {checkout}: unexpected HEAD commit {head!r}")
    return head


def program_ok(program: object) -> bool:
    """A service's program: a relative path inside the checkout, without '..' or absolute parts."""
    if not isinstance(program, str) or not program or program.startswith("/") or "\\" in program:
        return False
    parts = program.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    return not Path(program).is_absolute()


@dataclass
class Services:
    """[services] (spec 4.5): a local checkout of the services repository, the services in it (each its folder), and
    how every one of them starts, the same for all (`[services.process.PROC]`, `{dir}` and `{name}` put in). Each
    node gets the checkout at its HEAD and one pins file, `services.toml`."""
    checkout: str
    app: str
    services: dict[str, str]
    processes: dict[str, dict]
    head: str = ""
    executor: Executor | None = None
    # The commit the nodes get (full hex); without it the checkout's HEAD.
    commit: str = ""
    # The services' API host (hub.toml's service_api_host, Oy spec 4.5): /NAME/… there is service NAME's web call.
    api_host: str = ""
    # Where / on the API host leads (hub.toml's service_api_home): an https:// address, e.g. the services' page.
    api_home: str = ""
    # The node's shared processes (`[services.shared.PROC]`, Oy spec 4.5): one each for all services, e.g. `yo serve`.
    shared: dict[str, dict] = field(default_factory=dict)

    def check(self) -> None:
        checkout = Path(self.checkout).expanduser()
        if not checkout.is_dir():
            raise SystemExit(f"oy-deploy: [services] checkout {self.checkout}: not a directory")
        if self.commit:
            folders = [f for f in self.services.values() if isinstance(f, str) and SERVICE_DIR.match(f)]
            self.head = git_commit(checkout, self.commit, folders)
        else:
            self.head = git_head(checkout)
        for name, folder in self.services.items():
            if not SERVICE_NAME.match(name) or name == "runner":
                raise SystemExit(f"oy-deploy: [services] service {name!r}: 2 to 16 of a-z, 0-9 and -, a letter "
                                 "first, not runner")
            if not isinstance(folder, str) or not SERVICE_DIR.match(folder) or ".." in folder.split("/"):
                raise SystemExit(f"oy-deploy: [services] {name} = {folder!r}: a folder inside the checkout")
            # A folder (or a folder above it) named _… is no service (the services repository's _template): never pinned.
            if any(part.startswith("_") for part in folder.split("/")):
                raise SystemExit(f"oy-deploy: [services] {name} = {folder!r}: a folder named _… is no service")
            if self.commit:
                continue  # its folder was checked in the commit
            path = (checkout / folder).resolve()
            if path.is_relative_to(checkout.resolve()) and any(
                    p.startswith("_") for p in path.relative_to(checkout.resolve()).parts):
                raise SystemExit(f"oy-deploy: [services] {name} = {folder!r}: a folder named _… is no service (links resolved)")
            if not path.is_dir() or not path.is_relative_to(checkout.resolve()):
                raise SystemExit(f"oy-deploy: [services] {name}: no folder {folder} in the checkout (links resolved)")
        if self.api_host and not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", self.api_host):
            raise SystemExit(f"oy-deploy: [services] api_host {self.api_host!r}: a host name, lower case")
        if self.api_home and not re.fullmatch(r"https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/-]*)?", self.api_home):
            raise SystemExit(f"oy-deploy: [services] api_home {self.api_home!r}: an https:// address")
        if "main" not in self.processes:
            raise SystemExit("oy-deploy: [services.process.*]: one of them main")
        for table, proc, body in [*(("process", p, b) for p, b in self.processes.items()),
                                  *(("shared", p, b) for p, b in self.shared.items())]:
            where = f"oy-deploy: [services.{table}.{proc}]"
            if not PROCESS_NAME.match(proc) or proc == "oy" or not isinstance(body, dict):
                raise SystemExit(f"{where}: a name of a-z, 0-9 and -, not oy")
            extra = set(body) - PROCESS_KEYS
            if extra:
                raise SystemExit(f"{where}: unknown keys {', '.join(sorted(extra))} (every service has the same "
                                 "sandbox and limits)")
            program = body.get("program")
            # `{oy}`: Oy itself (`oy service-host`, `oy service-script`), whatever path the node has it at.
            if not isinstance(program, str) or not (program == "{oy}" or program.startswith("/") or program_ok(program)):
                raise SystemExit(f"{where} program: {{oy}}, absolute, or a relative path inside the checkout")
            argv, env = body.get("argv", []), body.get("env", {})
            if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                raise SystemExit(f"{where} argv: a list of strings")
            if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
                raise SystemExit(f"{where} env: a table of strings")
            if not isinstance(body.get("listen", False), bool) or (proc == "main" and body.get("listen")):
                raise SystemExit(f"{where} listen: true or false, never main")
            if table == "shared" and "listen" in body:
                raise SystemExit(f"{where} listen: a shared process makes its own socket")
        if self.executor and not any(p.get("program") == self.executor.path for p in self.processes.values()):
            raise SystemExit(f"oy-deploy: [services.executor] path {self.executor.path}: no [services.process.*] "
                             "program names it")

    def text(self) -> str:
        """The pins file every node gets: what Oy and the runner read."""
        lines = ["# Written by oy-deploy from its [services] (Oy spec 4.5): every service of the checkout, started the",
                 "# same way; written again with it, not edited.",
                 f"app = {toml_value(self.app)}",
                 f"commit = {toml_value(self.head)}",
                 f"services = {toml_value(self.services)}"]
        for proc, body in self.processes.items():
            if self.executor and body.get("program") == self.executor.path:
                # The release's own file: another release is another start, and Oy restarts the service.
                body = {**body, "program": self.executor.installed}
            lines += ["", f"[process.{proc}]"] + [f"{k} = {toml_value(v)}" for k, v in body.items()]
        for proc, body in self.shared.items():
            lines += ["", f"[shared.{proc}]"] + [f"{k} = {toml_value(v)}" for k, v in body.items()]
        return "\n".join(lines) + "\n"


def service_pins(source: object, digest: object) -> dict[str, str]:
    where = "oy-deploy: [services] pins_from"
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise SystemExit(f"{where}: pins_sha256 must be 64 hex digits")
    try:
        if not isinstance(source, str) or not source.strip() or not Path(source).is_file():
            raise SystemExit(f"{where}: expected a local TOML file")
        content = Path(source).read_bytes()
        if hashlib.sha256(content).hexdigest() != digest.lower():
            raise SystemExit(f"{where}: pins_sha256 mismatch")
        pins = tomllib.loads(content.decode("utf-8"))
    except (OSError, ValueError):
        raise SystemExit(f"{where}: cannot read valid TOML") from None
    names = ("YO_TRUST_ROOTS", "YO_ZK_PARAMS", "YO_OHTTP_KEYS")
    if set(pins) != set(names):
        raise SystemExit(f"{where}: expected exactly {', '.join(names)}")
    for name in names:
        value = pins[name]
        parts = value.split(",") if isinstance(value, str) else []
        if not parts or len(set(parts)) != len(parts) or (name == "YO_ZK_PARAMS" and len(parts) != 1):
            raise SystemExit(f"{where}: invalid or duplicate {name}")
        for part in parts:
            if not re.fullmatch(r"[A-Za-z0-9_-]+", part) or len(part) % 4 == 1:
                raise SystemExit(f"{where}: invalid {name}")
            data = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
            if (base64.urlsafe_b64encode(data).rstrip(b"=").decode() != part
                    or (name == "YO_TRUST_ROOTS" and len(data) != 32)):
                raise SystemExit(f"{where}: invalid {name}")
    return {name: pins[name] for name in names}


def parse_services(raw: object) -> Services:
    if not isinstance(raw, dict):
        raise SystemExit("oy-deploy: [services] must be a table")
    extra = set(raw) - {"checkout", "app", "services", "process", "executor", "api_host", "api_home", "commit",
                        "shared", "runtime", "pins_from", "pins_sha256"}
    if extra:
        raise SystemExit(f"oy-deploy: [services]: unknown keys {', '.join(sorted(extra))}")
    checkout = raw.get("checkout")
    if not isinstance(checkout, str) or not checkout:
        raise SystemExit("oy-deploy: [services] checkout: path to the services repository checkout")
    app = raw.get("app")
    if not isinstance(app, str) or not APP_NAME.match(app):
        raise SystemExit("oy-deploy: [services] app: the services' app (an app's name)")
    services = raw.get("services", {})
    if not isinstance(services, dict):
        raise SystemExit("oy-deploy: [services] services: a table, each service's name = its folder in the checkout")
    if "runtime" in raw:
        if raw["runtime"] != "yo-shared" or "process" in raw or "shared" in raw:
            raise SystemExit("oy-deploy: [services] runtime: expected yo-shared without process or shared tables")
        raw = dict(raw)
        raw["process"] = {
            "script": {"program": "{oy}", "argv": ["service-script", "{checkout}/{dir}/{name}.py"], "listen": True},
            "main": {"program": "{oy}", "argv": ["service-host", "{checkout}/{dir}"], "env": {
                "YO_BIN": "/opt/yo/yo-svc", "YO_SERVE": "{state}/../_shared/yo.sock",
                "SCRIPT_SOCKET": "{runtime}/script.sock", "YO_STATE": "{state}/account",
                "SERVICES_DB": "{state}/book.sqlite",
            }},
        }
        raw["shared"] = {"yo": {"program": "/opt/yo/yo-svc", "argv": ["serve", "{state}/yo.sock", "--root", "{state}/.."]}}
    processes = raw.get("process")
    if not isinstance(processes, dict):
        raise SystemExit("oy-deploy: [services.process.*]: how every service starts, one of them main")
    executor = parse_executor(raw["executor"]) if "executor" in raw else None
    api_host = raw.get("api_host", "")
    if not isinstance(api_host, str):
        raise SystemExit("oy-deploy: [services] api_host: a host name")
    api_home = raw.get("api_home", "")
    if not isinstance(api_home, str):
        raise SystemExit("oy-deploy: [services] api_home: an https:// address")
    commit = raw.get("commit", "")
    if commit != "" and not (isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit)):
        raise SystemExit("oy-deploy: [services] commit: the commit the nodes get, 40 hex digits (lower case)")
    shared = raw.get("shared", {})
    if not isinstance(shared, dict):
        raise SystemExit("oy-deploy: [services.shared.*]: the node's shared processes, each a table")
    svc = Services(checkout=checkout, app=app, services=dict(services), processes=dict(processes), executor=executor,
                   api_host=api_host, api_home=api_home, commit=commit, shared=dict(shared))
    if "pins_from" in raw or "pins_sha256" in raw:
        pins = service_pins(raw.get("pins_from"), raw.get("pins_sha256"))
        main = processes.get("main")
        if not isinstance(main, dict) or not isinstance(env := main.get("env", {}), dict) or pins.keys() & env.keys():
            raise SystemExit("oy-deploy: [services] pins_from requires a main process without inline pins")
        svc.processes["main"] = {**main, "env": {**env, **pins}}
    svc.check()
    return svc


@dataclass
class App:
    """An app the network serves: its section (the body of `[apps.NAME]`, from the app's repo: no secrets) and the
    local directory with its key files (never in a repo; sent to the nodes over SSH stdin)."""
    name: str
    # The app's section file (the app repo's defaults), e.g. ../yo/yo.oy-app.toml; or a list of them, merged in
    # order (a later file's values win, sub-tables key by key).
    section: str | list
    keys: str  # local directory: server.cert, zk.params and the files the section names
    # This network's values for the app: the config's own [apps.NAME], merged over the section files last.
    values: dict = field(default_factory=dict)

    def sections(self) -> list[str]:
        return [self.section] if isinstance(self.section, str) else list(self.section)

    def table(self) -> dict:
        """The section: each file the body of `[apps.NAME]`, or the table itself (`[apps.NAME]`, as an app repo keeps
        it to append to an oy.toml), merged in order; then the config's [apps.NAME]."""
        merged: dict = {}
        for path in self.sections():
            table = tomllib.loads(Path(path).expanduser().read_text())
            if list(table) == ["apps"]:
                if list(table["apps"]) != [self.name]:
                    raise SystemExit(f"oy-deploy: app {self.name}: {path} holds {', '.join(table['apps'])}, "
                                     f"not [apps.{self.name}] alone")
                table = table["apps"][self.name]
            merge(merged, table)
        return merge(merged, copy.deepcopy(self.values))

    def files(self) -> list[str]:
        """The key files this app's nodes need, relative to its key directory."""
        return [name for name, _ in self.named_files()]

    def named_files(self) -> list[tuple[str, str]]:
        """(file relative to the key directory, the section's key naming it: server.cert, zk.params, apns_key_file…)."""
        table = self.table()
        names = [(k, k) for k in APP_KEYS]
        for sub, keys in APP_FILE_KEYS.items():
            for key in keys:
                value = table.get(sub, {}).get(key)
                if value:
                    names.append((str(Path(value).relative_to(self.name)) if value.startswith(self.name + "/")
                                   else value, key))
        return names


def merge(into: dict, table: dict) -> dict:
    """`table` over `into`: values replace, sub-tables merge key by key."""
    for k, v in table.items():
        if isinstance(v, dict) and isinstance(into.get(k), dict):
            merge(into[k], v)
        else:
            into[k] = v
    return into


@dataclass
class Node:
    id: str
    zone: str
    ssh: str = "auto"  # user@host, "local" for the dev cluster on this machine, "auto" for a provider's server
    mesh: str = ""  # host:port the other nodes dial; default "<id>:<mesh_port>" (MagicDNS)
    listen: str = "127.0.0.1:8080"
    mesh_listen: str = ""  # default 0.0.0.0:<mesh_port>; the firewall keeps it to the tailnet
    etc: str = "/etc/yo"
    data: str = "/var/lib/yo"
    bin: str = "/opt/yo/oy"
    run_as: str = "yo"  # "" runs mesh commands as the SSH user (dev cluster)
    # Its systemd unit (NAME.service; the backup NAME-backup): "oy-dev" for the dev hub Oy took over in place.
    service: str = "oy"
    # "voter" or "learner": what the node is to be in the mesh. A learner joins only when the mesh's voters are all
    # there (Murmur makes the first `voters` live members voters) and fails its add if it comes up as a voter.
    role: str = "voter"
    # Where it runs: a provider's server oy-deploy creates (`provider`, `region`, `plan`), or "" for a server reached
    # by `ssh` (adopted as it is). `ssh = "auto"`: root at the address the provider gives it.
    provider: str = ""
    region: str = ""
    plan: str = ""
    # A Cloudflare Tunnel connector on this node ([ingress]), started only once the node is healthy.
    ingress: bool = False
    # Not there yet (a node planned in the config): not a seed, not probed.
    planned: bool = False
    # Its number in the mesh, 0 through 1023 (hub.toml's node_number: the lowest ten bits of its inbox ids). A node
    # named hub-N has N (leave it out); a node of another name (hub-fra) needs one no node of the mesh had before:
    # the config check names the next free one. Kept for good: never changed, never given to another node.
    number: int | None = None

    @property
    def tag(self) -> int | None:
        """Its number: `number`, or N of a name hub-N."""
        if self.number is not None:
            return self.number
        m = HUB_N.fullmatch(self.id)
        return int(m.group(1)) if m else None

    @property
    def sudo(self) -> bool:
        """Remote steps need root: sudo unless the login is root (or the local dev cluster)."""
        return self.ssh != "local" and "@" in self.ssh and not self.ssh.startswith("root@")


@dataclass
class Backup:
    """[backup]: where each node's hourly backup goes (OPERATING.md, Backups). Nothing secret in here: the remote's
    credentials are in `rclone_conf` (a local file, sent over SSH stdin), the private age key never leaves the operator.

    remote = "local": each node keeps its newest `keep_server` backups in <data>/backup/out, and `oy-deploy backup pull`
    (hourly, a systemd --user timer here) copies them to `local_dir`/<node id>/, checks that each decrypts, and keeps
    `keep_hours` hourly then `keep_days` daily there. No credentials on the nodes.

    remote = "none": no full archive at all, off site only (needs `offsite`): the node that leads copies app.db and
    uploads the off-site copy below, the others skip. No photos, no envelopes in any backup: a restore is a new mesh
    with every account (OPERATING.md, Backups).

    offsite: a second copy off site (an rclone remote path, e.g. "r2:yo-backups/oy"), beside `remote`: the mesh's synced
    state only (app.db and etc; no photos, no envelopes), from the node that leads the mesh at the time, under synced/
    (retention `keep_hours`/`keep_days`, or none with `offsite_delete = false`). Its rclone.conf comes from
    `offsite_conf_command` (e.g. ["op", "read", "op://Vault/Item/rclone.conf"]): over SSH stdin to the node (root 0600),
    never on this disk."""
    remote: str  # "local", "none" (off site only), or an rclone remote path (each node writes REMOTE/<node id>/)
    recipients: str  # local file: the age public key(s) the backups are encrypted to
    identity: str = ""  # local file: the operator's age private key (fetch, pull: never sent anywhere)
    rclone_conf: str = ""  # local file: rclone's config with the remote's credentials (/etc/yo/rclone.conf, 0600)
    keep_hours: int = 24
    keep_days: int = 14
    calendar: str = "hourly"  # the nodes' timer's OnCalendar
    local_dir: str = "~/oy-backups"  # remote = "local": the pulled copies, one directory per node id
    keep_server: int = 2  # remote = "local": backups each node keeps for the pull
    min_free_gb: int = 20  # remote = "local": a pull stops before the local disk has less free than this
    offsite: str = ""  # an rclone remote path for the copy off site; "" for none
    offsite_conf_command: list = field(default_factory=list)  # prints the offsite's rclone.conf (a secret)
    blob_gone_days: int = 7  # no longer used (the off-site copy holds no photos): accepted, so older configs load
    offsite_delete: bool = True  # false under an object lock: never delete off site; the bucket's lifecycle rule expires

    def __post_init__(self):
        if self.remote == "none" and not re.fullmatch(r"[^/][^/]*:.*", self.offsite):
            raise SystemExit('oy-deploy: [backup] remote = "none" (off site only) needs offsite, an rclone remote path '
                             '(remote:path)')

    @property
    def local(self) -> bool:
        return self.remote == "local"

    @property
    def none(self) -> bool:
        """remote = "none": off site only, from the node that leads; no archive on or from the nodes."""
        return self.remote == "none"

    def out(self, n: Node) -> str:
        """remote = "local": where the node keeps its backups for the pull."""
        return f"{n.data}/backup/out"

    def pulled(self, n: Node) -> Path:
        return Path(self.local_dir).expanduser() / n.id

    def env(self, n: Node) -> str:
        remote = f"local:{self.out(n)}" if self.local else self.remote
        extra = f"OY_BACKUP_KEEP_LOCAL={int(self.keep_server)}\n" if self.local else ""
        if self.offsite:
            extra += (f"OY_BACKUP_OFFSITE={shell_value(self.offsite)}\n"
                      f"OY_BACKUP_OFFSITE_DELETE={1 if self.offsite_delete else 0}\n")
        return (f"# Written by oy-deploy ([backup]).\nOY_BACKUP_REMOTE={shell_value(remote)}\n"
                f"OY_BACKUP_KEEP_HOURS={int(self.keep_hours)}\nOY_BACKUP_KEEP_DAYS={int(self.keep_days)}\n{extra}")


@dataclass
class Ingress:
    """[ingress]: the Cloudflare Tunnel whose connector runs on every node with `ingress = true`. The tunnel's routes
    live at Cloudflare (a remotely managed tunnel): any connector gets any of its hostnames. A route to a local port the
    node does not serve itself (`forward`) is passed over the mesh's network to the same port on `forward_to`, which
    admits exactly the ingress nodes there. The token comes from `token_command` at run time (a password manager),
    goes to the node over SSH stdin and is kept there root-only, as cloudflared needs it at every start."""
    token_command: list = field(default_factory=list)
    token_var: str = ""  # token_command prints NAME=VALUE lines: this one's value
    token_base64: bool = False  # the value is the token base64-encoded once more
    unit: str = "cloudflared-oy"
    forward: list = field(default_factory=list)  # e.g. [8081, 8090, 8095]
    forward_to: str = ""  # the node that serves them (hub-1)
    hostname: str = ""  # a hostname of the tunnel the node serves itself, for the final check (Host header)
    health_path: str = "/.well-known/yo-hub"
    max_lag: int = 100  # a node further behind than this is taken out of the tunnel until it caught up
    max_leader_silence_ms: int = 15000  # a non-leader that has not heard its leader for this long is out too
    # "token" (the tunnel's connector) or "quick" (a throwaway trycloudflare.com tunnel per node: rehearsals only)
    mode: str = "token"


@dataclass
class Relay:
    """[relay] (Oy spec 4.1 Relay): each ingress node's own host name `<node id>.<domain>` (hub-2.example.org) on a
    tunnel of its own (`<tunnel><node id>`, default `<[cloudflare] tunnel>-`), beside the shared one. Its connector is a
    second, light cloudflared unit that follows the node's main connector (started and stopped with it: rotation,
    restarts, the watch). The hub names the nearest live node's host on its answers once that host answers as it;
    `YO_RELAY_DOMAIN` in oy.env tells it its own. Needs [cloudflare] (the tunnels, DNS and a cache rule through its
    API) and [ingress] with a token."""
    domain: str = ""
    tunnel: str = ""  # the tunnels' name prefix; "" -> "<[cloudflare] tunnel>-"
    unit: str = "cloudflared-oy-relay"
    metrics: int = 20242  # the relay connector's metrics port (the main one has 20241)
    memory_max: str = "64M"

    def host(self, n: "Node") -> str:
        return f"{n.id}.{self.domain}"

    def tunnel_name(self, s: "Settings", n: "Node") -> str:
        return f"{self.tunnel or (s.cloudflare.tunnel + '-')}{n.id}"


def shell_value(v: str) -> str:
    """A value for a file that bash sources: single-quoted."""
    return "'" + v.replace("'", "'\\''") + "'"


@dataclass
class Settings:
    nodes: list[Node] = field(default_factory=list)
    node_defaults: dict = field(default_factory=dict, compare=False)  # for printing reusable node entries
    mesh_port: int = 7400
    # The mesh's voters: [murmur] redundancy as it resolves (set by `parse`, not in the config).
    voters: int = 3
    # [murmur]: the operator's `redundancy` (voters, and the copies of the stray tables without parity) and
    # `parity.TABLE = { nodes, zones, share }` over Oy's (murmur.toml). Never a table's type: that is Oy's.
    murmur: dict = field(default_factory=dict)
    binary: str = "target/release/oy"
    tables: str = str(TABLES)
    timezone: str = "UTC"
    tailscale_tags: str = ""  # e.g. "tag:oy-deploy"
    public_ssh: bool = True  # False: SSH only over the tailnet once it is up
    # False: no tailnet; the nodes dial each other's `mesh` addresses (public or a provider's private network) and
    # the firewall admits the mesh port from those hosts only. Murmur's link is mutual TLS by node key either way.
    tailscale: bool = True
    # Behind Cloudflare (cloudflared on each node to 127.0.0.1): the client's address from CF-Connecting-IP. On by
    # default, as production runs: without it every client is 127.0.0.1 and shares one address's limits (10 new
    # accounts a day per node). The hub listens on 127.0.0.1, so only the node's own processes set that header. Off
    # only for a network whose clients reach the hub directly.
    trust_cloudflare: bool = True
    credentials: list = field(default_factory=list)  # of CREDENTIALS: e.g. ["apns.p8", "fcm.json", "assetlinks.json"]
    # The mesh's name ([cluster] mesh): every join authorization names it, and is valid for it only.
    mesh_name: str = ""
    # SHA-256 pins of the operator keys whose join authorizations the nodes take (`oy operator-key public`), hex.
    operator_keys: list = field(default_factory=list)
    # How to get the operator key (its seed, hex) on this machine: a command that prints it, e.g.
    # ["op", "read", "op://Private/oy-operator-key/password"]; else $OY_DEPLOY_OPERATOR_KEY, else a prompt. Held in
    # memory to sign one join authorization here; never written to disk, never sent to a server.
    operator_key_command: list = field(default_factory=list)
    # How to get the service seed (its 32 bytes, or hex) on this machine, e.g. ["op", "document", "get", "..."]: read
    # only by `oy-deploy admin --stats-key`, to derive oy-node-stats' read key (stats_key.py). Held in memory, never
    # written, never sent; live and dev have their own seed.
    service_seed_command: list = field(default_factory=list)
    # An oy binary that runs on this machine, to sign (`oy authorize`); default: `binary`.
    local_binary: str = ""
    # How long a join authorization admits its node (oy authorize --valid).
    authorization_valid: str = "1h"
    limits: dict = field(default_factory=lambda: dict(LIMITS))
    modules: dict = field(default_factory=lambda: dict(MODULES))
    apps: list[App] = field(default_factory=list)
    services: Services | None = None
    backup: Backup | None = None
    # The binary's SHA-256 (hex): checked here before it is sent and on the node after; a pinned release.
    binary_sha256: str = ""
    # A command that prints a Tailscale auth key (pre-approved, tagged); else $OY_DEPLOY_TS_AUTHKEY, else a prompt.
    tailscale_auth_key_command: list = field(default_factory=list)
    # The node's tailnet name is this prefix + its id (a rehearsal's throwaway servers never take a production name).
    tailscale_hostname_prefix: str = ""
    # A command that prints a Tailscale OAuth client's id and secret (devices:core; else $OY_DEPLOY_TS_OAUTH_CLIENT_ID
    # and $OY_DEPLOY_TS_OAUTH_CLIENT_SECRET): `remove` deletes the node's device from the tailnet with it, once its
    # server is deleted (tailnet.py). None: the device is left, with a note.
    tailscale_oauth_command: list = field(default_factory=list)
    tailnet: str = "-"  # the tailnet's name for the API ("-": the token's own)
    # The operator's SSH public keys for a new server (cloud-init): this command's lines (default `ssh-add -L`).
    ssh_keys_command: list = field(default_factory=lambda: ["ssh-add", "-L"])
    swap_mb: int = 1024
    providers: dict = field(default_factory=dict)  # name -> provider.Provider
    ingress: Ingress | None = None
    # [cloudflare]: the tunnel's routes, DNS and Access through Cloudflare's API (cloudflare.py); None: by hand.
    cloudflare: object = None
    # [relay]: each ingress node's own tunnel and host name (Oy spec 4.1 Relay); None: the shared host alone.
    relay: Relay | None = None
    # [admin]: how the admin page shows this service (oy-deploy admin; ops/admin/admin.example.toml): name, label,
    # node_stats_port, bot_apps, baseline, formerly, services, release_names; tunnel_unit and reboot_timer of the
    # admin's server when this is the first (default) environment.
    admin: dict = field(default_factory=dict)

    def node(self, ident: str) -> Node:
        for n in self.nodes:
            if ident in (n.id, n.ssh):
                return n
        raise SystemExit(f"oy-deploy: no node {ident!r} in the config")


# A node's name: lowercase letters, digits and -, a letter first, at most 32 (a host name's label: its relay host is
# <id>.<domain>). hub-N has its number N; any other name carries its number (Node.number).
ID = re.compile(r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?")
HUB_N = re.compile(r"hub-(0|[1-9][0-9]*)")
PIN = re.compile(r"^[0-9a-f]{64}$")
MESH = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
VALID = re.compile(r"^[1-9][0-9]*[smhd]$")


def config_path(arg: str | None) -> Path | None:
    if arg:
        return Path(arg).expanduser() if Path(arg).expanduser().is_file() else None
    for p in (os.environ.get("OY_DEPLOY_CONFIG"), "oy-deploy.toml", "~/.config/oy-deploy/config.toml"):
        if p and Path(p).expanduser().is_file():
            return Path(p).expanduser()
    return None


def relative(raw: dict, base: Path) -> dict:
    """Local paths in the config that are relative (after ~) are relative to the config file's directory, wherever
    oy-deploy runs: `tables`, each [[app]]'s `section` (one or a list) and `keys`, and `[services]`'s `checkout` and
    `pins_from`."""
    def at(p: str) -> str:
        path = Path(p).expanduser()
        return str(path if path.is_absolute() else base / path)
    raw = dict(raw)
    if "tables" in raw:
        raw["tables"] = at(raw["tables"])
    apps = []
    for a in raw.get("app", []):
        a = dict(a)
        if "section" in a:
            a["section"] = at(a["section"]) if isinstance(a["section"], str) else [at(p) for p in a["section"]]
        if "keys" in a:
            a["keys"] = at(a["keys"])
        apps.append(a)
    if apps:
        raw["app"] = apps
    if isinstance(raw.get("services"), dict):
        svc = dict(raw["services"])
        if isinstance(svc.get("checkout"), str) and svc["checkout"]:
            svc["checkout"] = at(svc["checkout"])
        if isinstance(svc.get("pins_from"), str) and svc["pins_from"].strip():
            try:
                svc["pins_from"] = at(svc["pins_from"])
            except RuntimeError:
                raise SystemExit("oy-deploy: [services] pins_from: cannot expand path") from None
        raw["services"] = svc
    return raw


def load(arg: str | None = None) -> Settings:
    path = config_path(arg)
    if arg and not path:
        raise SystemExit(f"oy-deploy: {arg}: not found")
    return parse(relative(tomllib.loads(path.read_text()), path.resolve().parent) if path else {})


def configured_nodes(defaults: dict, entries: list, port: int, tailscale: bool) -> list[Node]:
    """Only share deployment settings. Node identity, membership and mesh bindings stay explicit."""
    shared = {"provider", "plan", "ingress", "listen", "etc", "data", "bin", "run_as", "service"}
    if not isinstance(defaults, dict):
        raise SystemExit("oy-deploy: [node_defaults] must be a table")
    for key, value in defaults.items():
        if key not in shared:
            raise SystemExit(f"oy-deploy: [node_defaults]: unsupported field {key!r}")
        expected = bool if key == "ingress" else str
        if not isinstance(value, expected):
            raise SystemExit(f"oy-deploy: [node_defaults] {key}: expected {expected.__name__}")
    nodes = []
    for n in entries:
        if "tailscale_ip" in n:
            n = dict(n)
            ip = n.pop("tailscale_ip")
            if not tailscale or {"ssh", "mesh", "mesh_listen"} & n.keys():
                raise SystemExit("oy-deploy: tailscale_ip requires Tailscale and replaces ssh, mesh and mesh_listen")
            try:
                if not isinstance(ip, str) or ipaddress.IPv4Address(ip) not in ipaddress.ip_network("100.64.0.0/10"):
                    raise ValueError
            except ValueError:
                raise SystemExit("oy-deploy: tailscale_ip: expected a Tailscale IPv4 address") from None
            n.update(ssh=f"root@{ip}", mesh=f"{ip}:{port}", mesh_listen=f"{ip}:{port}")
        if "reboot" in n:
            raise SystemExit(f"oy-deploy: {n.get('id')}: reboot = {n['reboot']!r}: no fixed reboot times any more; "
                             "`oy-deploy reboot` reboots the nodes one at a time, the leader last (take the line out)")
        nodes.append(Node(**{**defaults, **n}))
    return nodes


def secret_refs(table: dict, *keys: str) -> dict:
    """Translate 1Password references without reading secrets during config loading."""
    out = dict(table)
    for key in keys:
        if key not in out:
            continue
        ref = out.pop(key)
        if not isinstance(ref, str) or not re.fullmatch(r"op://[^/\r\n]+/[^/\r\n]+/[^/\r\n]+(?:/[^/\r\n]+)?", ref):
            raise SystemExit(f"oy-deploy: {key}: expected op://vault/item/field")
        if key + "_command" in out or key + "_file" in out:
            raise SystemExit(f"oy-deploy: {key}: choose one credential source")
        out[key + "_command"] = ["op", "read", ref]
    return out


def parse_ingress(table: dict, nodes: list[Node]) -> Ingress:
    values = secret_refs(table, "token")
    if "token_from" in values:
        source = values.pop("token_from")
        node = next((n for n in nodes if n.id == source and n.ingress and not n.planned), None)
        unit = values.get("unit", Ingress.unit)
        if (not node or not node.ssh.startswith("root@") or "token_command" in values
                or values.get("mode", "token") != "token" or not re.fullmatch(r"[a-z0-9-]+", unit)):
            raise SystemExit("oy-deploy: [ingress] token_from needs one active ingress node with root SSH")
        values["token_command"] = ["ssh", node.ssh, f"cat /etc/cloudflared/{unit}.token"]
    return Ingress(**values)


def parse(raw: dict) -> Settings:
    from .cloudflare import parse_cloudflare
    from .provider import Provider
    raw = secret_refs(raw, "operator_key", "service_seed", "tailscale_auth_key")
    # [secrets.*]: where each secret lives (references for the operator, never values); oy-deploy reads none of it.
    raw.pop("secrets", None)
    # [apps.NAME]: this network's values for an app, over its [[app]] section; only with an [[app]] of that name.
    values = raw.pop("apps", {})
    nodes = configured_nodes(raw.get("node_defaults", {}), raw.pop("node", []),
                             raw.get("mesh_port", Settings.mesh_port), raw.get("tailscale", Settings.tailscale))
    apps = [App(**{"section": [], **a}, values=values.get(a.get("name"), {})) for a in raw.pop("app", [])]
    backup = Backup(**secret_refs(raw.pop("backup"), "offsite_conf")) if "backup" in raw else None
    services = parse_services(raw.pop("services")) if "services" in raw else None
    providers = {name: Provider(name=name, **secret_refs(p, "token")) for name, p in raw.pop("provider", {}).items()}
    ingress = parse_ingress(raw.pop("ingress"), nodes) if "ingress" in raw else None
    cloudflare = parse_cloudflare(secret_refs(raw.pop("cloudflare"), "token")) if "cloudflare" in raw else None
    try:
        relay = Relay(**raw.pop("relay")) if "relay" in raw else None
    except TypeError as e:
        raise SystemExit(f"oy-deploy: [relay]: {e}") from None
    if relay:
        if not (cloudflare and ingress and ingress.mode == "token"):
            raise SystemExit("oy-deploy: [relay] needs [cloudflare] and [ingress] with a token (mode = \"token\")")
        if relay.domain != cloudflare.zone and not relay.domain.endswith("." + cloudflare.zone):
            raise SystemExit(f"oy-deploy: [relay] domain {relay.domain!r}: in the zone {cloudflare.zone}")
        # The apps take a relay one label under the shared host's parent only (hub.example.org: *.example.org).
        parent = ingress.hostname.split(".", 1)[1] if "." in ingress.hostname else ""
        if ingress.hostname and relay.domain != parent:
            raise SystemExit(f"oy-deploy: [relay] domain {relay.domain!r}: the shared host's ({ingress.hostname}) "
                             f"parent, {parent!r}: the apps take a relay only beside it")
        if not MESH.match(relay.domain) or not re.match(r"^[a-z0-9-]*$", relay.tunnel or "x"):
            raise SystemExit("oy-deploy: [relay] domain, tunnel: lowercase letters, digits, dots and dashes")
        if relay.unit == ingress.unit or not re.match(r"^[a-z0-9-]+$", relay.unit) or not 1024 < relay.metrics < 65536:
            raise SystemExit("oy-deploy: [relay] unit: another unit than [ingress]'s; metrics: a port")
        if not re.match(r"^[1-9][0-9]*[KMG]$", relay.memory_max):
            raise SystemExit(f"oy-deploy: [relay] memory_max {relay.memory_max!r}: e.g. 64M")
    if "voters" in raw:
        raise SystemExit("oy-deploy: voters = N is now [murmur] redundancy = N: the voters, and the copies of the stray "
                         "tables (Murmur's redundancy)")
    s = Settings(**{k: v for k, v in raw.items() if k not in ("limits", "modules")}, backup=backup,
                 services=services, providers=providers, ingress=ingress, cloudflare=cloudflare, relay=relay)
    # Checked here where Oy's table list is at hand already, and again for every murmur.toml written.
    s.voters = murmur_tables(s)[0] if Path(s.tables).is_file() else s.murmur.get("redundancy", 3)
    for p in providers.values():
        p.check()
    if s.binary_sha256 and not re.match(r"^[0-9a-f]{64}$", s.binary_sha256):
        raise SystemExit("oy-deploy: binary_sha256: 64 hex digits")
    if ingress and ingress.mode not in ("token", "quick"):
        raise SystemExit(f"oy-deploy: [ingress] mode {ingress.mode!r}: token or quick")
    if s.mesh_name and not MESH.match(s.mesh_name):
        raise SystemExit(f"oy-deploy: mesh_name {s.mesh_name!r}: lowercase letters, digits, dots and dashes")
    for pin in s.operator_keys:
        if not isinstance(pin, str) or not PIN.match(pin):
            raise SystemExit(f"oy-deploy: operator_keys: {pin!r}: 64 hex digits (oy operator-key public)")
    if isinstance(s.service_seed_command, str):
        raise SystemExit("oy-deploy: service_seed_command: a list, e.g. [\"op\", \"document\", \"get\", \"...\"]")
    if isinstance(s.operator_key_command, str):
        raise SystemExit("oy-deploy: operator_key_command: a list, e.g. [\"op\", \"read\", \"op://...\"]")
    if not VALID.match(s.authorization_valid):
        raise SystemExit(f"oy-deploy: authorization_valid {s.authorization_valid!r}: e.g. 30m, 1h, 2d")
    for c in s.credentials:
        if c not in CREDENTIALS:
            raise SystemExit(f"oy-deploy: credentials: {c!r}: one of {', '.join(CREDENTIALS)}")
    s.limits.update(raw.get("limits", {}))
    s.modules.update(raw.get("modules", {}))
    for a in apps:
        if not APP_NAME.match(a.name):
            raise SystemExit(f"oy-deploy: app {a.name!r}: 2 to 16 of a-z, 0-9 and -, a letter first")
        if any(b.name == a.name for b in s.apps):
            raise SystemExit(f"oy-deploy: app {a.name}: named twice")
        s.apps.append(a)
    if s.apps:
        # Push and attestation are each app's then ([apps.NAME.push], [apps.NAME.attestation]): the server refuses
        # them outside.
        s.modules["push"] = False
        s.modules["attestation"] = False
    check_numbers(nodes)
    for n in nodes:
        fill(s, n, len(s.nodes))
        s.nodes.append(n)
    return s


def fill(s: Settings, n: Node, index: int) -> Node:
    """Check a node and set its derived defaults; `index` is its place in the mesh."""
    if not ID.fullmatch(n.id):
        raise SystemExit(f"oy-deploy: node id {n.id!r}: lowercase letters, digits and -, a letter first, at most 32")
    if n.tag is None or n.tag >= 1024:
        raise SystemExit(f"oy-deploy: node {n.id}: hub-0 to hub-1023, or another name with its number in the config")
    if not re.match(r"^[a-z0-9-]+$", n.zone):
        raise SystemExit(f"oy-deploy: {n.id}: zone {n.zone!r}: lowercase letters, digits, dashes")
    n.mesh = n.mesh or f"{n.id}:{s.mesh_port}"
    # 0.0.0.0: Murmur advertises the node by resolving its id (MagicDNS on the tailnet); without a tailnet it
    # listens on its mesh address itself (an IP:port: Murmur's listen is a socket address).
    n.mesh_listen = n.mesh_listen or (f"0.0.0.0:{s.mesh_port}" if s.tailscale else n.mesh)
    if n.role not in ("voter", "learner"):
        raise SystemExit(f"oy-deploy: {n.id}: role {n.role!r}: voter or learner")
    if n.provider and n.provider not in s.providers:
        raise SystemExit(f"oy-deploy: {n.id}: provider {n.provider!r}: no [provider.{n.provider}] in the config")
    if n.provider and not (n.region and n.plan):
        raise SystemExit(f"oy-deploy: {n.id}: a provider's server needs region and plan")
    if n.ingress and not s.ingress:
        raise SystemExit(f"oy-deploy: {n.id}: ingress = true needs an [ingress] section")
    return n


def toml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        # Every control character escaped (TOML allows none raw in a basic string).
        return '"' + "".join(c if c not in '"\\' and (" " <= c != "\x7f") else
                             {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\t": "\\t", "\r": "\\r"}.get(c, f"\\u{ord(c):04x}")
                             for c in v) + '"'
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{toml_key(k)} = {toml_value(x)}" for k, x in v.items()) + " }"
    raise TypeError(f"no TOML for {v!r}")


def toml_key(k: str) -> str:
    return k if re.match(r"^[A-Za-z0-9_-]+$", k) else toml_value(k)


PARITY_KEYS = ("nodes", "zones", "share")


def copies(redundancy: int) -> int:
    """The copies (and zones) of a stray row that `redundancy` derives (Murmur's Config::copies)."""
    return (redundancy - 1) // 2 + 1


def murmur_tables(s: Settings) -> tuple[int, str | None, dict]:
    """Oy's tables (`s.tables`, the repo's murmur.toml) under the operator's [murmur]: the redundancy, the default
    kind, and each listed table with its parity. The operator sets redundancy and the parity of Oy's stray tables;
    refused: a table Oy does not list, parity for one that is not stray (its type is Oy's), any other key, and parity
    that keeps fewer copies or zones than the redundancy needs (which Murmur would refuse at start)."""
    oy = tomllib.loads(Path(s.tables).read_text())
    tables = {k: dict(v) for k, v in oy.get("tables", {}).items() if isinstance(v, dict)}
    default = oy.get("tables", {}).get("default")
    default = default if isinstance(default, str) else None
    extra = set(s.murmur) - {"redundancy", "parity", "verify"}
    if s.murmur.get("verify", "warn") not in ("warn", "enforce"):
        raise SystemExit(f"oy-deploy: [murmur] verify {s.murmur['verify']!r}: \"warn\" or \"enforce\"")
    if extra:
        raise SystemExit(f"oy-deploy: [murmur] {', '.join(sorted(extra))}: [murmur] sets redundancy, parity and verify "
                         "only; "
                         "which tables are stray or local is Oy's (its murmur.toml)")
    redundancy = s.murmur.get("redundancy", oy.get("redundancy", 3))
    if not isinstance(redundancy, int) or isinstance(redundancy, bool) or redundancy < 1:
        raise SystemExit(f"oy-deploy: [murmur] redundancy {redundancy!r}: a whole number, at least 1")
    parity = s.murmur.get("parity", {})
    if not isinstance(parity, dict):
        raise SystemExit("oy-deploy: [murmur] parity: one entry per table, e.g. message_blob = { nodes = 3, zones = 3 }")
    for name, p in parity.items():
        if name not in tables:
            raise SystemExit(f"oy-deploy: [murmur.parity] {name}: no such table in Oy's murmur.toml")
        kind = tables[name].get("type")
        if kind != "stray":
            raise SystemExit(f"oy-deploy: [murmur.parity] {name}: a {kind} table in Oy's murmur.toml; parity is for "
                             "stray tables, and a table's type is Oy's, never the operator's")
        if not isinstance(p, dict) or not p or set(p) - set(PARITY_KEYS):
            raise SystemExit(f"oy-deploy: [murmur.parity] {name}: {{ nodes = N, zones = N, share = 0.3 }} (any of them)")
        tables[name]["parity"] = {**tables[name].get("parity", {}), **p}
    need = copies(redundancy)
    for name, t in tables.items():
        p = t.get("parity", {})
        if t.get("type") == "stray" and any(p.get(k, need) < need for k in ("nodes", "zones")):
            raise SystemExit(f"oy-deploy: {name}: parity {p} keeps fewer copies or zones than redundancy = "
                             f"{redundancy} needs (at least {need} of each)")
    return redundancy, default, tables


def tables_text(s: Settings) -> str:
    """The [tables] of a node's murmur.toml: only the operator's parity of Oy's stray tables ([murmur.parity]), checked
    against Oy's tables (built into oy); none, nothing. Which tables are stray or local is Oy's."""
    murmur_tables(s)
    parity = s.murmur.get("parity", {})
    if not parity:
        return ""
    out = ["# The operator's parity of Oy's stray tables (the tables themselves are Oy's, built into oy).", "[tables]"]
    out += [f"{toml_key(name)} = {toml_value({'parity': p})}" for name, p in parity.items()]
    return "\n".join(out) + "\n"


def service_keys(n: Node, svc: "Services | None" = None) -> dict[str, str]:
    """hub.toml's top-level keys for [services]: written with a new node's hub.toml, and into an existing one by
    `services push` (steps.service_keys, TOML-aware: never by hand)."""
    return {"service_checkout": SERVICE_CHECKOUT,
            "service_state": f"{n.data}/services",
            # Each process a transient unit of the system manager, with the full sandbox (Oy spec 4.5).
            "service_sandbox": "system",
            "service_runtime": f"/run/{n.service}/services",
            "service_pins": SERVICE_PINS,
            **({"service_api_host": svc.api_host} if svc and svc.api_host else {}),
            **({"service_api_home": svc.api_home} if svc and svc.api_home else {})}


def next_number(taken: list) -> int:
    """A number for a new node: above every one known (none given again), else the lowest one free."""
    top = max(taken, default=0) + 1
    if top < 1024:
        return top
    free = sorted(set(range(1024)) - set(taken))
    if not free:
        raise SystemExit("oy-deploy: every node number 0 to 1023 is taken")
    return free[0]


def check_numbers(nodes: list) -> None:
    """Each node's number (`Node.number`): 0 through 1023, N for a node named hub-N, one for every other name, and no
    two nodes with the same."""
    seen: dict[int, str] = {}
    ids = [n.id for n in nodes]
    twice = sorted({i for i in ids if ids.count(i) > 1})
    if twice:
        raise SystemExit(f"oy-deploy: node {twice[0]}: in the config twice")
    for n in nodes:
        named = HUB_N.fullmatch(n.id)
        if n.number is not None and (not isinstance(n.number, int) or isinstance(n.number, bool)
                                     or not 0 <= n.number < 1024):
            raise SystemExit(f"oy-deploy: node {n.id}: number {n.number!r}: 0 through 1023")
        if named and n.number is not None and n.number != int(named.group(1)):
            raise SystemExit(f"oy-deploy: node {n.id}: number {n.number}, but its name says {named.group(1)}")
        if n.tag is None:
            taken = [m.tag for m in nodes if m.tag is not None]
            raise SystemExit(f"oy-deploy: node {n.id}: a name other than hub-N needs its number (0 through 1023, never "
                             f"one a node of the mesh had): e.g. number = {next_number(taken)}")
        if n.tag in seen:
            raise SystemExit(f"oy-deploy: nodes {seen[n.tag]} and {n.id}: both number {n.tag}")
        seen[n.tag] = n.id


def hub_toml(s: Settings, n: Node) -> str:
    """hub.toml: Oy only (listen, limits, modules), each app's [apps.NAME] as its section says, and the services
    paths when [services] is set."""
    out = ["# Written by oy-deploy; beside murmur.toml.", f"listen = {toml_value(n.listen)}"]
    if n.number is not None and not HUB_N.fullmatch(n.id):
        out.append(f"node_number = {int(n.number)}")  # its inbox ids' number (a hub-N node has N from its name)
    if s.services:
        out += [f"{k} = {toml_value(v)}" for k, v in service_keys(n, s.services).items()]
    out += ["", "[limits]"]
    out += [f"{k} = {toml_value(v)}" for k, v in s.limits.items()]
    for module, on in s.modules.items():
        out += ["", f"[{module}]", f"enabled = {toml_value(bool(on))}"]
    for app in s.apps:
        out += app_toml(app.name, app.table())
    return "\n".join(out) + "\n"


def app_toml(name: str, table: dict) -> list[str]:
    """An app's section as `[apps.NAME]` lines: its values, then each sub-table (`[apps.NAME.push]`, ...)."""
    out = ["", f"[apps.{name}]"]
    out += [f"{k} = {toml_value(v)}" for k, v in table.items() if not isinstance(v, dict)]
    for sub, values in table.items():
        if isinstance(values, dict):
            out += ["", f"[apps.{name}.{sub}]"]
            out += [f"{k} = {toml_value(v)}" for k, v in values.items()]
    return out


TABLES_START = re.compile(r"^\[tables[\].]", re.M)


def tables(path: str) -> str:
    """The tables part of a murmur.toml as it is written: from its first [tables] or [tables.*] on."""
    text = Path(path).read_text()
    found = TABLES_START.search(text)
    start = found.start() if found else -1
    if start < 0:
        raise SystemExit(f"oy-deploy: {path}: no [tables]")
    # Keep a comment line directly above the first table.
    head = text[:start].rstrip("\n").rsplit("\n", 1)
    if len(head) == 2 and head[1].startswith("#"):
        start -= len(head[1]) + 1
    return text[start:].strip("\n") + "\n"


def trust(s: Settings, joins: bool = True) -> None:
    """The mesh's name, and the operator keys a join needs: refused without (Murmur would refuse every join)."""
    if not s.mesh_name:
        raise SystemExit('oy-deploy: set mesh_name = "NAME" in the config (the mesh\'s name; join authorizations name it)')
    if joins and not s.operator_keys:
        raise SystemExit("oy-deploy: set operator_keys = [\"PIN\"] in the config (oy operator-key public): without a "
                         "pinned operator key no node can join")


def murmur_toml(s: Settings, n: Node, peers: list[Node]) -> str:
    """murmur.toml: [node] for this server, [cluster] with the mesh's name, the operator keys it trusts for joins, the
    others as seeds and the redundancy, then the operator's parity of Oy's stray tables, if any (the tables are Oy's,
    built into oy)."""
    trust(s, joins=False)
    node = {
        "id": n.id,
        "zone": n.zone,
        "listen": n.mesh_listen,
        "data_dir": f"{n.data}/murmur",
        "key": "node.key",  # made on this server (oy node-key new), never copied
    }
    seeds = [p.mesh for p in peers if p.id != n.id]
    out = ["# Written by oy-deploy; only [node] differs between servers. Oy's tables are built into oy.", "[node]"]
    out += [f"{k} = {toml_value(v)}" for k, v in node.items()]
    out += ["", "[cluster]", f"mesh = {toml_value(s.mesh_name)}", f"operator_keys = {toml_value(list(s.operator_keys))}",
            f"seeds = {toml_value(seeds)}", f"redundancy = {murmur_tables(s)[0]}"]
    # Murmur's check of what members say ([cluster] verify; its default "warn"): written only when the operator sets
    # it, so that a node of an oy before it (which knows no such key) still reads the file.
    if "verify" in s.murmur:
        out.append(f"verify = {toml_value(s.murmur['verify'])}")
    tables = tables_text(s)
    return "\n".join(out) + "\n" + ("\n" + tables if tables else "")


# Files oy-deploy sends to nodes that live beside the package in the repository (ops/deploy/backup, ops/admin): in a
# checkout the repository's own, installed from the wheel the copies packaged into oy_deploy/data (pyproject.toml,
# force-include; tests/test_wheel.py installs the wheel and checks each is there).
DATA = HERE / "data"


def source(repo: Path, packaged: Path) -> Path:
    return repo if repo.exists() else packaged


BACKUP_SCRIPT = source(HERE.parent / "backup" / "oy-backup", DATA / "backup" / "oy-backup")
BACKUP_UNIT = "oy-backup"


def backup_units(n: Node, b: Backup) -> tuple[str, str]:
    """NAME-backup.service (one backup, as root: the snapshot itself runs as the hub's user) and its timer."""
    service = f"""[Unit]
Description=Oy backup: snapshot, encrypt, keep or upload (oy-deploy)
After=network-online.target {n.service}.service
Wants=network-online.target
ConditionPathExists={n.etc}/backup.env

[Service]
Type=oneshot
Environment=OY_BIN={n.bin} OY_ETC={n.etc} OY_USER={n.run_as} OY_BACKUP_SPOOL={n.data}/backup
ExecStart={n.bin.rsplit('/', 1)[0]}/oy-backup
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=3h
"""
    timer = f"""[Unit]
Description=Oy backup, {b.calendar} (oy-deploy)

[Timer]
OnCalendar={b.calendar}
RandomizedDelaySec=300
Persistent=true

[Install]
WantedBy=timers.target
"""
    return service, timer


def live_socket(n: Node) -> str:
    """The hub's live socket (YO_LIVE_SOCKET), which oy-node-stats relays at /live."""
    return f"/run/{n.service}/live.sock"


def admin_socket(n: Node) -> str:
    """The hub's admin socket (YO_ADMIN_SOCKET): the admin routes without a token, for whoever controls the node (its
    user, root: `oy admin`) and the admin page's group on the page's node (YoAgain/yo#20)."""
    return f"/run/{n.service}/admin.sock"


def exec_start(n: Node) -> str:
    """The hub unit's one ExecStart line; the pre-update check (nodeconf.py) accepts a unit only with exactly this."""
    return f"ExecStart={n.bin} --config {n.etc}/hub.toml"


RESTART_DROPIN = "oy-deploy-restart.conf"


def restart_dropin(n: Node) -> str:
    """The unit settings oy-deploy owns over any hub unit, its own or a hand-written one: one drop-in
    (/etc/systemd/system/SERVICE.service.d/RESTART_DROPIN), written by add and by every update, never the base unit.
    8 Dec: a hub that never came up (a hub.toml it refused) restarted 72 times in an hour, and an update that only
    swaps the binary never brought the unit's new limits to the nodes."""
    return f"""# Written by oy-deploy (add, update): its unit settings over this hub unit. Changed by oy-deploy only.
[Unit]
# A hub that never comes up stops, failed, after 10 starts in 15 minutes instead of looping: with the growing delay
# below that is ~6 min of a real fault; a passing one (the mesh or the network not there yet) is ridden out. The
# admin's Problems show it; then `journalctl -u {n.service}`, fix, `systemctl reset-failed {n.service}`, start.
StartLimitIntervalSec=900
StartLimitBurst=10
{TAILNET_UNIT if on_tailnet(n) else ""}
[Service]
# Each restart in a row waits longer, up to a minute (systemd 254 on).
RestartSteps=5
RestartMaxDelaySec=60
{TAILNET_SERVICE if on_tailnet(n) else ""}"""


# A node whose mesh address is on the tailnet waits for it at boot: tailscaled reports itself started (Type=notify)
# seconds before its address is assigned, and a hub started then could not bind its mesh listen address (9 Dec, every
# reboot: "database: Address not available (os error 99)", an automatic restart 2 s later). `tailscale wait` blocks
# until the interface has its address; at most 60 s, and a failure (no tailscale) never keeps the hub from starting.
TAILNET_WAIT = "ExecStartPre=-+/usr/bin/timeout 60 /usr/bin/tailscale wait"
TAILNET_UNIT = "After=tailscaled.service\nWants=tailscaled.service\n"
TAILNET_SERVICE = "# The mesh address is the tailnet's: wait for it at boot (tailscaled is up before its address).\n" \
    + TAILNET_WAIT + "\n"
TAILNETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))


def on_tailnet(n: Node) -> bool:
    """Whether the node's mesh listens on a Tailscale address (CGNAT 100.64/10 or Tailscale's IPv6 ULA)."""
    for addr in (n.mesh_listen, n.mesh):
        host = (addr or "").rsplit(":", 1)[0].strip("[]")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        return any(ip in net for net in TAILNETS)
    return False


def unit(n: Node, s: Settings | None = None) -> str:
    """The systemd unit: the hub as user yo, keys as credentials, state in StateDirectory."""
    files = {**KEYS, **{c: CREDENTIALS[c] for c in (s.credentials if s else [])}}
    creds = "\n".join(f"LoadCredential={k}:{n.etc}/{k}" for k in files)
    env = " ".join(f"{var}=%d/{k}" for k, var in files.items())
    cloudflare = "\nEnvironment=YO_TRUST_CLOUDFLARE=1" if s and s.trust_cloudflare else ""
    return f"""[Unit]
Description=Oy, a Murmur node (oy-deploy)
After=network-online.target tailscaled.service
Wants=network-online.target
# The restart limits are oy-deploy's drop-in (restart_dropin, RESTART_DROPIN), written by add and by every update.

[Service]
User={n.run_as or "root"}{chr(10) + "SupplementaryGroups=oy-svc" if s and s.services else ""}
{exec_start(n)}
# The server's secrets and operator settings (YO_BOT_ACCOUNTS, ...; YO_ADMIN_TOKEN until the admin socket replaced
# it), root-only, optional.
EnvironmentFile=-{n.etc}/{ENV_FILE}
EnvironmentFile=-/run/oy-deploy/join.env
Environment=YO_DB={n.data}/yo-hub.sqlite YO_BLOB_DIR={n.data}/blobs
Environment={env}{cloudflare}
{creds}
StateDirectory=yo
# The live stream alone (each Yo's kind and this node's name) for oy-node-stats, which runs as this user; the admin
# routes for the node itself (`oy admin`) and, on the admin page's node, its group (a drop-in of `oy-deploy admin`).
# Others may pass the directory, never list it; each socket is 0660.
RuntimeDirectory={n.service}
RuntimeDirectoryMode=0711
Environment=YO_LIVE_SOCKET={live_socket(n)}
Environment=YO_ADMIN_SOCKET={admin_socket(n)}
UMask=0077
Restart=always
RestartSec=2
# 78: Murmur refused this node for good (an older copy of its data dir, removed, a key whose disk is gone). Starting
# again asks the mesh the same every two seconds; the operator has to act (journalctl says what).
RestartPreventExitStatus=78
TimeoutStopSec=60
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
"""
