"""A removed node's device out of the tailnet, through Tailscale's API (once its server is deleted).

An OAuth client (scopes devices:core, read and write) from $OY_DEPLOY_TS_OAUTH_CLIENT_ID and
$OY_DEPLOY_TS_OAUTH_CLIENT_SECRET, or `tailscale_oauth_command` (prints the client id and its secret, separated by a
comma, a space or a line), is exchanged for a bearer token of an hour: nothing that expires is kept. Both are held in
memory and sent to Tailscale only. Idempotent: a device that is gone already is done; `--dry-run` reads the devices
and prints the delete.
"""

from __future__ import annotations

import os
import re
from urllib.parse import quote

from . import api
from .config import Node, Settings

API = "https://api.tailscale.com/api/v2"
CLIENT_ENV = ("OY_DEPLOY_TS_OAUTH_CLIENT_ID", "OY_DEPLOY_TS_OAUTH_CLIENT_SECRET")


def oauth_client(s: Settings) -> tuple[str, str] | None:
    """The OAuth client's id and secret; None without either source."""
    if all(os.environ.get(k) for k in CLIENT_ENV):
        return os.environ[CLIENT_ENV[0]].strip(), os.environ[CLIENT_ENV[1]].strip()
    if not s.tailscale_oauth_command:
        return None
    parts = re.split(r"[\s,]+", api.output(s.tailscale_oauth_command, "tailscale_oauth_command").strip())
    if len(parts) != 2 or not all(parts):
        raise api.Failed("tailscale_oauth_command: prints the client id and its secret (two values)")
    return parts[0], parts[1]


def bearer(s: Settings) -> str | None:
    """A short-lived API token from the OAuth client (client credentials); None without a client."""
    client = oauth_client(s)
    if client is None:
        return None
    r = api.call("POST", f"{API}/oauth/token", form={"client_id": client[0], "client_secret": client[1],
                                                     "grant_type": "client_credentials"})
    if not r.get("access_token"):
        raise api.Failed("Tailscale gave no access token for the OAuth client")
    return r["access_token"]


def device_of(devices: list[dict], name: str, address: str) -> dict | None:
    """The node's device: the one with its tailnet address if that is known, else the one of its name (a second
    device of the same name, e.g. `NAME-1`, is never taken). Refused when two match."""
    if address:
        found = [d for d in devices if address in (d.get("addresses") or [])]
    else:
        found = [d for d in devices if d.get("hostname") == name or (d.get("name") or "").split(".")[0] == name]
    if len(found) > 1:
        raise api.Failed(f"{len(found)} devices of {name} in the tailnet: delete the right one by hand")
    return found[0] if found else None


def tailnet_address(n: Node) -> str:
    host = n.mesh.rsplit(":", 1)[0]
    return host if host.startswith(("100.", "fd7a:115c:a1e0:")) else ""


def remove_device(s: Settings, n: Node, log=print, dry_run: bool = False) -> bool:
    """True when the node's device is gone (deleted now or before); False without a token (a note, nothing done)."""
    token = bearer(s)
    name = s.tailscale_hostname_prefix + n.id
    if not token:
        log(f"{name}: no Tailscale OAuth client (${CLIENT_ENV[0]} and ${CLIENT_ENV[1]}, or tailscale_oauth_command): "
            "its device stays in the tailnet; delete it in the admin console")
        return False
    devices = api.call("GET", f"{API}/tailnet/{quote(s.tailnet)}/devices", token).get("devices") or []
    d = device_of(devices, name, tailnet_address(n))
    if d is None:
        log(f"{name}: no device in the tailnet (deleted already)")
        return True
    if dry_run:
        log(f"DELETE {API}/device/{d['id']}  # {name}: device out of the tailnet")
        return True
    api.call("DELETE", f"{API}/device/{quote(str(d['id']))}", token)
    log(f"{name}: device {d['id']} deleted from the tailnet")
    return True
