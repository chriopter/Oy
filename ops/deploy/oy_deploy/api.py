"""JSON over HTTPS for the services' APIs (Cloudflare, Tailscale, the provider's price list), and their tokens.

One function makes every request, so a test replaces it with recorded answers: no test ever calls an API.
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request


class Failed(Exception):
    pass


def call(method: str, url: str, token: str = "", body: dict | None = None, form: dict | None = None) -> dict:
    """`body` goes as JSON, `form` as a form (an OAuth token request)."""
    headers = {"User-Agent": "oy-deploy"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urllib.parse.urlencode(form).encode()
    elif body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            text = r.read()
    except urllib.error.HTTPError as e:
        raise Failed(f"{method} {url}: {e.code} {e.read().decode(errors='replace')[:300]}") from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise Failed(f"{method} {url}: {e}") from None
    return json.loads(text) if text.strip() else {}


def output(command: list, what: str) -> str:
    """What `command` prints (a password manager's CLI): held in memory only."""
    try:
        r = subprocess.run(command, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Failed(f"{what}: {e}") from None
    if r.returncode != 0:
        raise Failed(f"{what}: {command[0]} exit {r.returncode}")
    return r.stdout


def token(env: str, command: list, what: str) -> str | None:
    """A token from $ENV, else the first line `command` prints; None without either. Sent to its API only."""
    if os.environ.get(env):
        return os.environ[env].strip()
    if not command:
        return None
    return (output(command, what).strip().splitlines() or [""])[0].strip() or None
