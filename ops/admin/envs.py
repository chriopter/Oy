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
  nodes        its members: id, zone, stats ("local": this server's oy-node-stats file; "HOST:PORT": a node's socket)
  node_stats   this server's oy-node-stats file for it
  bot_apps     app platforms that are bots ({platform = label}): counted apart, never "users"
  baseline     platforms whose store builds set the current build (default: all)
  services     optional: the app's bot services (db, units, version_file, version_app)
  release_names  optional: {"platform/build" = "version"} for builds from before the apps named their version
"""

import os
import re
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


def setting(key: str, default=""):
    """A setting of the server the admin runs on (top level of the configuration)."""
    return config().get(key, default)


def token(name: str) -> str:
    var = get(name).get("token_var")
    return os.environ.get(var, "") if var else ""


def public() -> list[dict]:
    """What the page needs of each environment: name, label, bot apps (no paths, no token names)."""
    return [{"name": e["name"], "label": e["label"], "bots": e["bot_apps"],
             "services": [u.get("label") or u.get("unit") for u in e["services"].get("units", [])]} for e in all()]
