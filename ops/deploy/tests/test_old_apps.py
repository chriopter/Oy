"""Release gate: old apps unaffected by the hub under test.

OY_OLD_YO_BINS is a comma-separated list of older Yo CLI binaries (the apps' shared core at pinned, older Oy
versions); OY_TEST_YO_BIN is the current CLI. Against a three-node mesh of the hub under test (OY_BIN, OY_CLIENT_BIN),
each old binary is checked for:
- registering two accounts beside one registered with the current CLI;
- sending Yos old->old, old->new and new->old through different nodes and fetching them through different nodes, each
  arriving once with none lost and no duplicate;
- linking a second device to an old account through the old CLI's own link/signin flow, and getting the friends stored
  before linking from the storage record;
- a group with old and new members where a message reaches every other member once.

Skipped unless OY_OLD_YO_BINS is set. Run with:
    uv run --project ops/deploy --frozen --with pytest python -m pytest -q -s ops/deploy/tests/test_old_apps.py
"""

import json
import os
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from pathlib import Path

import pytest

from test_services_local import APP_CLI, OY, AppMesh

OLD_BINS = [p.strip() for p in os.environ.get("OY_OLD_YO_BINS", "").split(",") if p.strip()]
CURRENT = APP_CLI


def bin_label(path: str) -> str:
    """Short label for a binary path (parent directory when the filename is generic, e.g. yo-linux-x86_64)."""
    if not path:
        return "none"
    p = Path(path)
    if p.name in ("yo", "yo-linux-x86_64") and p.parent.name:
        return p.parent.name
    return p.name


def runnable(path: str, scratch: Path) -> str:
    """An executable path for `path`; a release binary without +x is copied into `scratch`."""
    src = Path(path)
    assert src.is_file(), f"old binary not found: {src}"
    if os.access(src, os.X_OK):
        return str(src)
    dst = scratch / f"{src.parent.name}-{src.name}"
    shutil.copy2(src, dst)
    dst.chmod(0o755)
    return str(dst)


def letter_tag(index: int) -> str:
    """Two lowercase letters per index (avoids digits that skeleton-normalize to letters in usernames)."""
    return chr(ord("a") + (index // 26) % 26) + chr(ord("a") + index % 26)


class OldAppsMesh(AppMesh):
    """Three nodes with `[apps.yo]` and both classic (X25519) and post-quantum (ML-KEM-1024) OHTTP keys."""

    def __init__(self, tmp: Path):
        super().__init__(tmp)
        self._saved_env: dict[str, str | None] = {}

    def start_mesh(self) -> None:
        self.local.up()
        self.local.add()
        self.local.add()
        d1 = self.local.dir(self.node(1))
        (d1 / "yo").mkdir()
        self.local.run(["trust-root", "server", "../root.key", "2", "yo/server.cert"], d1)
        zk = self.local.run(["zk", "new", "yo/zk.params"], d1).strip()
        # Both OHTTP key types: older cores speak X25519 (id 1), newer ones speak ML-KEM-1024 (id 3).
        ohttp_classic = self.local.run(["ohttp", "new", "ohttp.key", "1"], d1).strip()
        self.local.run(["ohttp", "new", "ohttp-pq.key", "3"], d1)
        ohttp_pq = self.local.run(["ohttp", "public", "ohttp-pq.key", "3", "--mlkem1024"], d1).strip()
        for i in (1, 2, 3):
            d = self.local.dir(self.node(i))
            if i > 1:
                shutil.copytree(d1 / "yo", d / "yo")
                shutil.copy2(d1 / "ohttp.key", d / "ohttp.key")
                shutil.copy2(d1 / "ohttp-pq.key", d / "ohttp-pq.key")
            with open(d / "oy.toml", "a") as f:
                f.write('\n[apps.yo]\nserver_certificate = "yo/server.cert"\nzk_params = "yo/zk.params"\nlink = true\n')
                f.write("[apps.yo.limits]\n" + "".join(f"{k} = 1000000\n" for k in (
                    "accounts_per_ip_per_day", "expensive_per_ip_hour", "anonymous_per_ip_minute",
                    "signed_per_device_minute", "lookup_per_device_day", "requests_per_recipient",
                    "request_recipients_per_sender")))
        self.keys = {
            "YO_HUB_KEYS": self.local.run(["hub-key", "public", "hub.key"], d1).strip(),
            "YO_TRUST_ROOTS": (self.root / "root.pub").read_text().strip(),
            "YO_ZK_PARAMS": zk,
            "YO_OHTTP_KEYS": f"{ohttp_pq},{ohttp_classic}",
        }
        self.local.down(purge=False)
        for var, val in (("YO_OHTTP_KEY_FILE", "ohttp.key"), ("YO_OHTTP_PQ_KEY_FILE", "ohttp-pq.key")):
            self._saved_env[var] = os.environ.get(var)
            os.environ[var] = val
        self.local.up()

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            for var, prev in self._saved_env.items():
                if prev is None:
                    os.environ.pop(var, None)
                else:
                    os.environ[var] = prev
            self._saved_env.clear()

    def yo_env(self, state: Path, node: int) -> dict[str, str]:
        return {**os.environ, **self.keys, "YO_STATE": str(state), "YO_HUB": self.local.url(self.node(node)),
                "YO_JSON": "1"}

    def yo(self, bin_path: str, state: Path, node: int, *args, check: bool = True):
        r = subprocess.run([bin_path, *map(str, args)], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           env=self.yo_env(state, node), timeout=120)
        lines = [line for line in r.stdout.splitlines() if line.strip()]
        try:
            out = json.loads(lines[-1]) if lines else {}
        except json.JSONDecodeError:
            out = {"stdout": r.stdout, "stderr": r.stderr}
        if check and r.returncode != 0:
            raise AssertionError(f"{bin_path} {args} failed (rc={r.returncode}): stdout={r.stdout!r} stderr={r.stderr!r}")
        return out

    def sync_events(self, bin_path: str, state: Path, node: int, wait: int = 0) -> list[dict]:
        args = ("sync", "--wait", str(wait)) if wait > 0 else ("sync",)
        out = self.yo(bin_path, state, node, *args)
        return out if isinstance(out, list) else out.get("events", [])

    def wait_messages(self, bin_path: str, state: Path, node: int, want: int, timeout: float = 30,
                      group: str | None = None) -> list[dict]:
        """Collects matching `message` events until at least `want` arrive."""
        got: list[dict] = []
        deadline = time.monotonic() + timeout
        while len(got) < want and time.monotonic() < deadline:
            events = self.sync_events(bin_path, state, node, wait=2)
            got.extend(e for e in events if e.get("type") == "message" and e.get("group") == group)
        return got

    def extra_messages(self, bin_path: str, state: Path, node: int, wait: int = 2,
                       group: str | None = None) -> list[dict]:
        """One more sync (through another node) to check that nothing is delivered a second time."""
        events = self.sync_events(bin_path, state, node, wait=wait)
        return [e for e in events if e.get("type") == "message" and e.get("group") == group]


@pytest.fixture(scope="module")
def mesh():
    # Short path under /tmp so any Unix socket inside an account state dir stays below 107 bytes.
    root = Path(tempfile.mkdtemp(prefix="oyold", dir="/tmp"))
    m = OldAppsMesh(root)
    try:
        m.start_mesh()
        yield m
    finally:
        m.finish()
        shutil.rmtree(root, ignore_errors=True)


PARAMS = (
    [pytest.param(idx, path, id=bin_label(path)) for idx, path in enumerate(OLD_BINS)]
    if OLD_BINS else [pytest.param(0, "", id="none")]
)


@pytest.mark.skipif(not OLD_BINS, reason="needs OY_OLD_YO_BINS (comma-separated old yo binaries)")
@pytest.mark.skipif(not (OY and CURRENT) and not os.environ.get("OY_LOCAL_E2E"),
                    reason="needs oy (OY_BIN) and the current yo (OY_TEST_YO_BIN)")
@pytest.mark.parametrize("index,old_path", PARAMS)
def test_old_app_sends_links_and_groups_across_the_mesh(mesh: OldAppsMesh, index: int, old_path: str, tmp_path: Path):
    """An old Yo CLI works against the 3-node mesh alongside the current CLI: registration, cross-node direct Yos
    (old->old, old->new, new->old) without loss or duplication, linking a second device and recovering friends from
    storage, and a mixed old/new group."""
    assert OY and CURRENT, "missing OY_BIN or OY_TEST_YO_BIN"
    started = time.monotonic()
    scratch = tmp_path / "bin"
    scratch.mkdir()
    old = runnable(old_path, scratch)
    label = bin_label(old_path)
    tag = letter_tag(index)

    ver_dir = tmp_path / "ver"
    ver_dir.mkdir()
    ver = mesh.yo(old, ver_dir, 1, "version")
    old_version = ver.get("version", "?")
    old_core = ver.get("core_version", "?")

    # 1. Register two accounts with the old CLI and one with the current CLI (12+ chars for older CLIs).
    a_dir, b_dir, c_dir, a2_dir = (tmp_path / n for n in ("old_a", "old_b", "new_c", "old_a_dev2"))
    for d in (a_dir, b_dir, c_dir, a2_dir):
        d.mkdir()
    name_a, name_b, name_c = f"oldalpha_{tag}aa", f"oldbravo_{tag}bb", f"newcarol_{tag}cc"

    acc_a = mesh.yo(old, a_dir, 1, "signup", name_a, "--human")
    acc_b = mesh.yo(old, b_dir, 2, "signup", name_b, "--human")
    acc_c = mesh.yo(CURRENT, c_dir, 3, "signup", name_c, "--human")
    uid_a, uid_b, uid_c = acc_a["user"], acc_b["user"], acc_c["user"]
    assert len({uid_a, uid_b, uid_c}) == 3

    # Add friends on the first device (and reciprocally so Yos and group invites are accepted directly).
    mesh.yo(old, a_dir, 1, "friends", "add", name_b)
    mesh.yo(old, a_dir, 1, "friends", "add", name_c)
    mesh.yo(old, b_dir, 2, "friends", "add", name_a)
    mesh.yo(old, b_dir, 2, "friends", "add", name_c)
    mesh.yo(CURRENT, c_dir, 3, "friends", "add", name_a)
    mesh.yo(CURRENT, c_dir, 3, "friends", "add", name_b)

    # 2. Direct Yos old->old, old->new, new->old through different nodes; fetched through different nodes, once each.
    assert mesh.yo(old, a_dir, 1, "send", name_b).get("sent") is True
    assert mesh.yo(old, a_dir, 2, "send", name_c).get("sent") is True
    assert mesh.yo(CURRENT, c_dir, 3, "send", name_b).get("sent") is True

    b_msgs = mesh.wait_messages(old, b_dir, 2, want=2)
    b_dups = mesh.extra_messages(old, b_dir, 3)
    c_msgs = mesh.wait_messages(CURRENT, c_dir, 1, want=1)
    c_dups = mesh.extra_messages(CURRENT, c_dir, 2)

    b_from = Counter(m["from"] for m in b_msgs + b_dups)
    c_from = Counter(m["from"] for m in c_msgs + c_dups)
    assert b_from == Counter({uid_a: 1, uid_c: 1}), f"{label}: old_b got {b_msgs + b_dups}"
    assert c_from == Counter({uid_a: 1}), f"{label}: new_c got {c_msgs + c_dups}"

    # 3. Link a second device to an old account (old CLI's signin --link and link-approve); check friends from storage.
    signin = subprocess.Popen(
        [old, "signin", "--link"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=mesh.yo_env(a2_dir, 2),
    )
    try:
        assert signin.stdout is not None
        first_line = signin.stdout.readline().strip()
        assert first_line, f"{label}: signin --link emitted no link (stderr={signin.stderr.read() if signin.stderr else ''!r})"
        code = json.loads(first_line)["link"]
        linked = mesh.yo(old, a_dir, 1, "link-approve", code)
        assert linked.get("linked") is True, linked
        rest_out, rest_err = signin.communicate(timeout=90)
        assert signin.returncode == 0, f"{label}: signin --link rc={signin.returncode}: {rest_out!r} {rest_err!r}"
    finally:
        if signin.poll() is None:
            signin.kill()
            signin.wait(timeout=10)
    a2_lines = [line for line in rest_out.splitlines() if line.strip()]
    acc_a2 = json.loads(a2_lines[-1])
    assert acc_a2["user"] == uid_a and acc_a2["device_id"] != acc_a["device_id"], acc_a2

    # Friends come from the storage record synced at link time; a sync on node 3 resolves their handles too.
    a2_friends_at_link = {f["user"]: f["name"] for f in mesh.yo(old, a2_dir, 3, "friends")}
    assert a2_friends_at_link.get(uid_b) == name_b, f"{label}: linked device missing old_b at link: {a2_friends_at_link}"
    assert a2_friends_at_link.get(uid_c) == name_c, f"{label}: linked device missing new_c at link: {a2_friends_at_link}"
    mesh.sync_events(old, a2_dir, 3)
    a2_friends = mesh.yo(old, a2_dir, 3, "friends")
    a2_friend_users = {f["user"]: f["name"] for f in a2_friends}
    assert a2_friend_users.get(uid_b) == name_b, f"{label}: linked device missing old_b after sync: {a2_friends}"
    assert a2_friend_users.get(uid_c) == name_c, f"{label}: linked device missing new_c after sync: {a2_friends}"

    # 4. A group with old and new members: a message to it reaches every other member once (no loss, no duplicate).
    created = mesh.yo(old, a_dir, 1, "groups", "create", f"mixed_{tag}", name_b, name_c)
    group_id = created["group"]
    assert group_id, created

    # Send from an old member (hub-1) and check every other member receives it once across different nodes.
    assert mesh.yo(old, a_dir, 1, "send", f"group:{group_id}").get("sent") is True
    b_g1 = mesh.wait_messages(old, b_dir, 3, want=1, group=group_id)
    b_g1_dups = mesh.extra_messages(old, b_dir, 2, group=group_id)
    c_g1 = mesh.wait_messages(CURRENT, c_dir, 2, want=1, group=group_id)
    c_g1_dups = mesh.extra_messages(CURRENT, c_dir, 1, group=group_id)
    assert [m["from"] for m in b_g1 + b_g1_dups] == [uid_a], f"{label}: old_b group from old_a: {b_g1 + b_g1_dups}"
    assert [m["from"] for m in c_g1 + c_g1_dups] == [uid_a], f"{label}: new_c group from old_a: {c_g1 + c_g1_dups}"

    # Send from the new member (hub-3) and check every other member (both old accounts, both devices of old_a) once.
    assert mesh.yo(CURRENT, c_dir, 3, "send", f"group:{group_id}").get("sent") is True
    a_g2 = mesh.wait_messages(old, a_dir, 2, want=1, group=group_id)
    a_g2_dups = mesh.extra_messages(old, a_dir, 1, group=group_id)
    a2_g2 = mesh.wait_messages(old, a2_dir, 1, want=1, group=group_id)
    a2_g2_dups = mesh.extra_messages(old, a2_dir, 3, group=group_id)
    b_g2 = mesh.wait_messages(old, b_dir, 1, want=1, group=group_id)
    b_g2_dups = mesh.extra_messages(old, b_dir, 3, group=group_id)
    assert [m["from"] for m in a_g2 + a_g2_dups] == [uid_c], f"{label}: old_a group from new_c: {a_g2 + a_g2_dups}"
    assert [m["from"] for m in a2_g2 + a2_g2_dups] == [uid_c], f"{label}: old_a_dev2 group from new_c: {a2_g2 + a2_g2_dups}"
    assert [m["from"] for m in b_g2 + b_g2_dups] == [uid_c], f"{label}: old_b group from new_c: {b_g2 + b_g2_dups}"

    elapsed = round(time.monotonic() - started, 2)
    report = {
        "binary": old_path,
        "label": label,
        "version": old_version,
        "core": old_core,
        "direct": {"old_to_old": b_from[uid_a], "old_to_new": c_from[uid_a], "new_to_old": b_from[uid_c],
                   "duplicates": len(b_dups) + len(c_dups)},
        "link": {"friends_restored": len(a2_friend_users)},
        "group": {"from_old": {"old_b": len(b_g1), "new_c": len(c_g1), "duplicates": len(b_g1_dups) + len(c_g1_dups)},
                  "from_new": {"old_a": len(a_g2), "old_a_dev2": len(a2_g2), "old_b": len(b_g2),
                               "duplicates": len(a_g2_dups) + len(a2_g2_dups) + len(b_g2_dups)}},
        "seconds": elapsed,
    }
    print(f"\nOLD-APP-REPORT {label} (yo {old_version}, core {old_core}, {elapsed:.2f}s): {json.dumps(report)}", flush=True)
