"""oy-node-stats' read key (OPERATING.md, the service seed): the bearer token every oy-node-stats endpoint asks, derived
here from the service seed as `oy service-keys stats-read` does, HKDF-SHA256(seed, salt "oy service seed v1", info
"oy/stats-read/vN"), 64 hex digits (YoAgain/yo#20). The seed comes from `service_seed_command` (the password
manager), is held in memory only, never written and never sent; only the key goes to the nodes. A new version
([admin] stats_key_version) rotates it.

The change from the key of before (Oy v0.6.0 to v0.6.2: info "oy service key stats read vN") goes in two steps. With
`[admin] stats_key_before` on, the key file keeps the key of before and the new one goes into a second file
(stats-read-next.key): every reader of this release accepts both, a reader of before still finds the key it knows,
so the programs are updated in any order. Then off (or removed): the new key in the key file, the second one empty.
"""

import hashlib
import hmac
import re
import subprocess

SALT = b"oy service seed v1"


class Failed(Exception):
    pass


def _expand(seed: bytes, info: str) -> str:
    if len(seed) != 32:
        raise Failed("a service seed is 32 bytes")
    prk = hmac.new(SALT, seed, hashlib.sha256).digest()
    return hmac.new(prk, info.encode() + b"\x01", hashlib.sha256).hexdigest()


def _checked(version: int) -> int:
    if version < 1:
        raise Failed("stats_key_version: 1 or more")
    return version


def derive(seed: bytes, version: int) -> str:
    return _expand(seed, f"oy/stats-read/v{_checked(version)}")


def derive_before(seed: bytes, version: int) -> str:
    """The key of before (Oy v0.6.0 to v0.6.2), accepted beside the new one during the change."""
    return _expand(seed, f"oy service key stats read v{_checked(version)}")


def keys(seed: bytes, admin: dict) -> tuple[str, str]:
    """The two files' texts: the key in use and the second one accepted beside it. With [admin] stats_key_before (the
    first step of the change) the key of before stays in use and the new one is the second; else the new one alone."""
    v = version(admin)
    if before(admin):
        return derive_before(seed, v) + "\n", derive(seed, v) + "\n"
    return derive(seed, v) + "\n", "\n"


def seed(command: list) -> bytes:
    """The service seed as `command` prints it: its 32 bytes (`op document get` of the seed file), or 64 hex digits."""
    if not command:
        raise Failed("service_seed_command: the command that prints the service seed is not set")
    r = subprocess.run(command, capture_output=True, check=False)
    if r.returncode != 0:
        raise Failed(f"service_seed_command failed (exit {r.returncode}): {r.stderr.decode(errors='replace').strip()[-200:]}")
    if len(r.stdout) == 32:
        return r.stdout
    text = r.stdout.strip()
    if re.fullmatch(rb"[0-9a-fA-F]{64}", text):
        return bytes.fromhex(text.decode())
    raise Failed("service_seed_command: not a service seed (32 bytes or 64 hex digits)")


def version(admin: dict) -> int:
    try:
        v = int(admin.get("stats_key_version", 1))
    except (TypeError, ValueError):
        raise Failed("[admin] stats_key_version: a number") from None
    if v < 1:
        raise Failed("[admin] stats_key_version: 1 or more")
    return v


def before(admin: dict) -> bool:
    v = admin.get("stats_key_before", False)
    if not isinstance(v, bool):
        raise Failed("[admin] stats_key_before: true or false")
    return v
