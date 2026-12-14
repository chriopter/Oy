"""The admin page's rows in the mesh's synced database (Oy's `ops_row`, server/src/db/admin_rows.rs), through an
environment's hub's admin socket: every node's figures, the incidents and their marks, the histories and the
collector's slow figures, so every node's page shows the same. Python's standard library only.

A hub of a release before them answers 404 (`Unavailable`): the page then keeps its own files, as before.

One node's page at a time writes what is the mesh's (the incidents, the histories, the collector's slow figures):
the first by name of those whose page wrote its heartbeat (`NODE/admin`) in the last HEARTBEAT_FRESH_MS (`writer`).
If it goes, the next takes over within that time."""

import http.client
import json
import os
import socket
import time
from urllib.parse import urlencode

HEARTBEAT_FRESH_MS = 180_000
# A node's figures older than this are old (the node does not write: down, cut off, or of a release before).
NODE_FRESH_MS = 180_000


class Unavailable(Exception):
    """The hub's socket cannot be opened or did not answer (try again), or it has no such routes (Unsupported)."""


class Unsupported(Unavailable):
    """The hub has no such routes: a release before them (its node's page keeps its own files)."""


MOST_WRITE = 900_000  # one call's JSON at most (the hub takes 1 MB): a larger change goes in several


class _Unix(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.unix_path)


class Hub:
    """An environment's hub's `/v1/admin/ops/*` routes over its admin socket."""

    def __init__(self, socket_path: str, timeout: float = 10):
        self.path, self.timeout = socket_path, timeout

    def usable(self) -> bool:
        return bool(self.path) and os.path.exists(self.path) and os.access(self.path, os.R_OK | os.W_OK)

    def _call(self, method: str, path: str, body: bytes | None = None):
        if not self.path:
            raise Unsupported("no admin socket configured")  # nothing of the mesh here: this node's files
        if not self.usable():
            raise Unavailable(f"no admin socket {self.path!r}")
        conn = _Unix(self.path, self.timeout)
        try:
            conn.request(method, path, body, {"Content-Type": "application/json"} if body is not None else {})
            r = conn.getresponse()
            data = r.read()
        except OSError as e:
            raise Unavailable(str(e)) from e
        finally:
            conn.close()
        if r.status == 404:
            raise Unsupported("the hub has no admin rows (a release before them)")
        if r.status >= 400:
            raise OSError(f"{method} {path}: HTTP {r.status} {data[:200]!r}")
        return json.loads(data) if data else None

    def rows(self, kinds, since: int = 0) -> dict:
        """{"node": this hub's node, "now": its clock, "rows": [[kind, key, at, weight, body], ...]}."""
        query = urlencode([("kind", k) for k in kinds] + ([("since", str(since))] if since else []))
        return self._call("GET", "/v1/admin/ops/rows?" + query)

    def change(self, put=(), delete=(), trim=(), most: int = 400_000) -> None:
        """put: [{"kind", "key", "body", "mode", "weight"}]; delete: [{"kind", "key"}]; trim: [{"kind", "prefix",
        "before"}]. Sent in pieces of at most `most` bytes (each a write of its own, in the order given)."""
        changes = [("put", p) for p in put] + [("delete", d) for d in delete] + [("trim", t) for t in trim]
        batch, size = {"put": [], "delete": [], "trim": []}, 0
        for what, item in changes:
            n = len(json.dumps(item, separators=(",", ":")))
            if size and (size + n > most or sum(map(len, batch.values())) >= 400):
                self._call("POST", "/v1/admin/ops/rows", json.dumps(batch, separators=(",", ":")).encode())
                batch, size = {"put": [], "delete": [], "trim": []}, 0
            batch[what].append(item)
            size += n
        if size:
            self._call("POST", "/v1/admin/ops/rows", json.dumps(batch, separators=(",", ":")).encode())

    def minutes(self, since: int) -> list:
        """Every node's live-strip minutes after `since`: [[node, minute, kind, n], ...]."""
        return self._call("GET", f"/v1/admin/ops/minutes?since={int(since)}")


def writer(heartbeats: dict, me: str, now_ms: int) -> bool:
    """Whether `me` writes what is the mesh's: the first by name of the nodes whose page's heartbeat ({node: ms}) is
    fresh. With none fresh but its own, it does."""
    fresh = sorted(n for n, at in heartbeats.items() if now_ms - (at or 0) < HEARTBEAT_FRESH_MS)
    return bool(fresh) and fresh[0] == me


def heartbeats(rows) -> dict:
    """{node: when its page last wrote its heartbeat} of a list of node rows."""
    return {key[:-len("/admin")]: at for kind, key, at, _, _ in rows if kind == "node" and key.endswith("/admin")}


def node_parts(rows) -> dict:
    """{node: {part: (at, body)}} of a list of node rows (key NODE/PART)."""
    out = {}
    for kind, key, at, _, body in rows:
        if kind == "node" and "/" in key:
            node, _, part = key.rpartition("/")
            out.setdefault(node, {})[part] = (at, body)
    return out


def now_ms() -> int:
    return int(time.time() * 1000)


PACK_OVER = 24_000  # a value whose JSON is longer goes compressed (gzip, base64): {"gz": "..."}


def pack(value):
    """A value as a row's body: as it is, or a long one compressed."""
    import base64
    import gzip
    text = json.dumps(value, separators=(",", ":"))
    if len(text) <= PACK_OVER:
        return {"v": value}
    return {"gz": base64.b64encode(gzip.compress(text.encode(), 6, mtime=0)).decode()}


def unpack(body):
    """`pack`'s value again (None for a body that is neither)."""
    import base64
    import gzip
    if isinstance(body, dict) and "v" in body:
        return body["v"]
    if isinstance(body, dict) and isinstance(body.get("gz"), str):
        try:
            return json.loads(gzip.decompress(base64.b64decode(body["gz"])))
        except (ValueError, OSError):
            return None
    return None
