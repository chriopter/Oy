"""The environments the admin page shows (Oy services, each its own mesh), from its configuration: ADMIN_CONFIG
(oy-deploy admin writes /etc/oy-admin/admin.toml from the services' TOMLs). Without ADMIN_CONFIG (a checkout: the tests and
the demo) it reads admin.example.toml beside this file. The first environment is the page's default. Python's standard
library only; nothing of any one app here: an app's extras (its bots, its release names) come with its environment.

Each [[environment]] (see admin.example.toml for every key):
  name         the service's name ([a-z0-9-], the switcher's key; a hub's requests and snapshots go by it)
  label        what the switcher shows (default: the name)
  hub_url      the hub's HTTP address on this server, for its /v1/admin/* routes
  token_var    the admin's environment variable holding this hub's admin token (YO_ADMIN_TOKEN of its oy.env)
  admin_socket the hub's local admin socket (its YO_ADMIN_SOCKET): its admin routes through it, no token needed
  data         the hub's data: an Oy node's Murmur data dir
  env_file     the hub's environment file (the hub's own settings the page shows: YO_MIN_APP, ...)
  unit         the hub's systemd unit on this server
  status_dir   oy_status.py's files for it (status.json, version)
  nodes        its members as of the installation (members() asks the mesh): id, zone, stats ("local": this server's oy-node-stats file; "HOST:PORT": a node's socket)
  node_stats   this server's oy-node-stats file for it
  bot_apps     app platforms that are bots ({platform = label}): counted apart, never "users"
  baseline     platforms whose store builds set the current build (default: all)
  backups      false: it has none (oy-deploy: no [backup]), so none to fail, go stale or be missing (default: true)
  services     optional: the app's bot services (db, units, version_file, version_app)
  release_names  optional: {"platform/build" = "version"} for builds from before the apps named their version
"""

import json
import os
import re
import time
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_cache = {}


def path() -> str:
    return os.environ.get("ADMIN_CONFIG") or os.path.join(HERE, "admin.example.toml")


def config() -> dict:
    """The whole configuration, read again when the file changes."""
    p = path()
    st = os.stat(p)
    key = (p, st.st_ino, st.st_mtime_ns)
    if _cache.get("key") != key:
        with open(p, "rb") as f:
            raw = tomllib.load(f)
        _cache.update(key=key, value=parse(raw))
    return _cache["value"]


def parse(raw: dict) -> dict:
    envs = []
    for e in raw.get("environment", []):
        if not NAME.match(str(e.get("name", ""))):
            raise ValueError(f"admin config: environment name {e.get('name')!r} must match {NAME.pattern}")
        if any(x["name"] == e["name"] for x in envs):
            raise ValueError(f"admin config: environment {e['name']!r} twice")
        envs.append({"label": e["name"], "token_var": "", "admin_socket": "", "env_file": "", "unit": "", "status_dir": "", "nodes": [],
                     "node_stats": "", "bot_apps": {}, "baseline": [], "services": {}, "release_names": {}, **e})
    if not envs:
        raise ValueError("admin config: no [[environment]]")
    return {**raw, "environment": envs}


def all() -> list[dict]:  # noqa: A001 -- envs.all(): every environment, the default first
    return config()["environment"]


def names() -> list[str]:
    return [e["name"] for e in all()]


def default() -> str:
    return all()[0]["name"]


def get(name: str) -> dict:
    """An environment by name; {} for a name the configuration does not have (a caller's own snapshot name)."""
    return next((e for e in all() if e["name"] == name), {})


def backups(name: str) -> bool:
    """Whether the environment has backups to check; only a plain `backups = false` says no."""
    return get(name).get("backups") is not False


STATUS_MEMBERS_MS = 3_600_000  # the mesh's list of members older than this decides nothing (its writer stopped)


def members(name: str, now_ms: int | None = None) -> list[dict]:
    """The environment's members now, as its configuration's `nodes`: by the mesh's own list (this node's `oy status`,
    in status_dir's status.json), so a node removed is gone and an added one there without the page installed again. One
    that is down is a member all the same; one that is leaving (retired) no more. Without that list, as configured."""
    env = get(name)
    configured = {n["id"]: n for n in env.get("nodes", []) if n.get("id")}
    try:
        with open(os.path.join(env.get("status_dir") or "", "status.json")) as f:
            s = json.load(f)
        now_ms = int(time.time() * 1000) if now_ms is None else now_ms
        if now_ms - s["at_ms"] > STATUS_MEMBERS_MS:
            raise ValueError("old")
        there = {p["id"]: p.get("zone") for p in s["peers"].values() if p.get("error") != "retired"}
        there.setdefault(s["id"], None)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return list(configured.values())
    order = [i for i in configured if i in there] + sorted(i for i in there if i not in configured)
    return [configured.get(i) or {"id": i, **({"zone": there[i]} if there[i] else {})} for i in order]


def setting(key: str, default=""):
    """A setting of the server the admin runs on (top level of the configuration)."""
    return config().get(key, default)


def token(name: str) -> str:
    var = get(name).get("token_var")
    return os.environ.get(var, "") if var else ""


def public() -> list[dict]:
    """What the page needs of each environment: name, label, bot apps (no paths, no token names)."""
    return [{"name": e["name"], "label": e["label"], "bots": e["bot_apps"], "backups": backups(e["name"]),
             "services": [u.get("label") or u.get("unit") for u in e["services"].get("units", [])]} for e in all()]
