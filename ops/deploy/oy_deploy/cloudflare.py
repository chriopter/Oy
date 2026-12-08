"""The tunnel's side at Cloudflare through its API: the routes (the remotely managed tunnel's ingress rules), a proxied
CNAME to the tunnel per hostname, an Access app per protected hostname ("only me": an allow policy for the listed
emails, the session's length), and a node's connector gone when it leaves.

Idempotent: every run reads the state and writes only what differs; `--dry-run` reads the same and prints the writes
instead of making them. The token (scopes: Account Cloudflare Tunnel Edit, Access: Apps and Policies Edit, Zone DNS
Edit) comes from $OY_DEPLOY_CLOUDFLARE_TOKEN or `token_command`, is held in memory and sent to the API only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import quote

from . import api

API = "https://api.cloudflare.com/client/v4"
TOKEN_ENV = "OY_DEPLOY_CLOUDFLARE_TOKEN"


@dataclass
class Route:
    hostname: str
    port: int
    path: str = ""  # a regex on the path; "" all of the hostname
    keepalive: int = 0  # seconds an idle connection to the origin is kept (originRequest.keepAliveTimeout); 0: default
    access: bool = False  # behind an Access app (only the [cloudflare.access] emails)

    def rule(self, current: dict | None = None) -> dict:
        """Its ingress rule; any other originRequest setting the rule has at Cloudflare is kept."""
        rule = {"hostname": self.hostname, **({"path": self.path} if self.path else {}),
                "service": f"http://127.0.0.1:{int(self.port)}"}
        origin = dict((current or {}).get("originRequest") or {})
        if self.keepalive:
            origin["keepAliveTimeout"] = int(self.keepalive)
        if origin:
            rule["originRequest"] = origin
        return rule


@dataclass
class Cloudflare:
    """[cloudflare] of the network config: ids and names only, no secret."""
    account: str  # the account id
    zone: str  # the zone's name, e.g. example.org: every hostname is in it
    tunnel: str  # the tunnel's name
    routes: list = field(default_factory=list)  # of Route, in order (the first match wins)
    token_command: list = field(default_factory=list)
    emails: list = field(default_factory=list)  # [cloudflare.access] emails: who passes an Access app
    session: str = "24h"  # [cloudflare.access] session: how long a login lasts
    policy: str = "Only me"  # [cloudflare.access] policy: the allow policy's name

    def token(self) -> str:
        t = api.token(TOKEN_ENV, self.token_command, "[cloudflare] token_command")
        if not t:
            raise api.Failed(f"no Cloudflare token: ${TOKEN_ENV} or [cloudflare] token_command")
        return t


def norm(rule: dict) -> dict:
    """An ingress rule as compared: without an empty path or originRequest (Cloudflare may list either)."""
    return {k: v for k, v in rule.items() if not (k in ("path", "originRequest") and not v)}


def same_rules(a: list[dict], b: list[dict]) -> bool:
    """The same ingress rules in an order that matches the same way: a rule is matched by its exact hostname, so only
    the order among one hostname's rules (its paths) and the catch-all last count; a wildcard hostname makes every
    rule's place count."""
    if any("*" in (r.get("hostname") or "") for r in a + b):
        return a == b
    def by_host(rules):
        out: dict = {}
        for r in rules:
            out.setdefault(r.get("hostname"), []).append(r)
        return out
    return by_host(a) == by_host(b) and (a[-1:] == b[-1:])


def hosts(app: dict) -> set[str]:
    """The hostnames an Access app covers (any path of them)."""
    domains = [app.get("domain")] + list(app.get("self_hosted_domains") or [])
    domains += [d.get("uri") for d in app.get("destinations") or [] if d.get("type", "public") == "public"]
    return {d.split("/", 1)[0] for d in domains if isinstance(d, str) and d}


def only(app: dict, host: str) -> bool:
    """Whether an Access app covers `host` alone: its domain, every self-hosted domain and every destination (a public
    one, any path of it) that host; anything else (another hostname, a private destination) is not oy-deploy's."""
    domains = [app.get("domain")] + list(app.get("self_hosted_domains") or [])
    for d in app.get("destinations") or []:
        if d.get("type", "public") != "public":
            return False
        domains.append(d.get("uri"))
    return all(isinstance(d, str) and d.split("/", 1)[0] == host for d in domains)


def parse_cloudflare(raw: dict) -> Cloudflare:
    raw = dict(raw)
    access = raw.pop("access", {}) or {}
    extra = set(access) - {"emails", "session", "policy"}
    if extra:
        raise SystemExit(f"oy-deploy: [cloudflare.access]: unknown keys {', '.join(sorted(extra))}")
    try:
        routes = [Route(**r) for r in raw.pop("routes", [])]
        cf = Cloudflare(**raw, routes=routes, **access)
    except TypeError as e:
        raise SystemExit(f"oy-deploy: [cloudflare]: {e}") from None
    if not (cf.account and cf.zone and cf.tunnel):
        raise SystemExit("oy-deploy: [cloudflare]: account (id), zone and tunnel (names) needed")
    for r in cf.routes:
        if r.hostname != cf.zone and not r.hostname.endswith("." + cf.zone):
            raise SystemExit(f"oy-deploy: [cloudflare] route {r.hostname}: not in the zone {cf.zone}")
    if any(r.access for r in cf.routes) and not cf.emails:
        raise SystemExit("oy-deploy: [cloudflare]: a route with access = true needs [cloudflare.access] emails")
    return cf


class Client:
    def __init__(self, cf: Cloudflare, log=print, dry_run: bool = False, token: str | None = None):
        self.cf, self.log, self.dry_run = cf, log, dry_run
        self._token = token
        self._ids: dict[str, str] = {}

    def token(self) -> str:
        if self._token is None:
            self._token = self.cf.token()
        return self._token

    def get(self, path: str):
        """The result; a list with every page of it."""
        out, page = [], 1
        while True:
            more = f"{'&' if '?' in path else '?'}page={page}" if page > 1 else ""
            r = api.call("GET", API + path + more, self.token())
            if not r.get("success", True):
                raise api.Failed(f"GET {path}: {r.get('errors')}")
            result = r.get("result")
            if not isinstance(result, list):
                return result
            out += result
            if page >= int((r.get("result_info") or {}).get("total_pages") or 1):
                return out
            page += 1

    def write(self, method: str, path: str, body: dict | None, what: str) -> None:
        if self.dry_run:
            self.log(f"{method} {API}{path}" + (f" {json.dumps(body, sort_keys=True)}" if body is not None else "")
                     + f"  # {what}")
            return
        r = api.call(method, API + path, self.token(), body)
        if not r.get("success", True):
            raise api.Failed(f"{method} {path}: {r.get('errors')}")
        self.log(what)

    # --- the ids, by name ---
    def zone_id(self) -> str:
        if "zone" not in self._ids:
            found = [z for z in self.get(f"/zones?name={quote(self.cf.zone)}") or [] if z.get("name") == self.cf.zone]
            if not found:
                raise api.Failed(f"no zone {self.cf.zone} for this token")
            self._ids["zone"] = found[0]["id"]
        return self._ids["zone"]

    def tunnel_id(self) -> str:
        if "tunnel" not in self._ids:
            found = [t for t in self.get(f"/accounts/{self.cf.account}/cfd_tunnel?name={quote(self.cf.tunnel)}&is_deleted=false")
                     or [] if t.get("name") == self.cf.tunnel and not t.get("deleted_at")]
            if len(found) != 1:
                raise api.Failed(f"tunnel {self.cf.tunnel}: {len(found)} found, expected one")
            self._ids["tunnel"] = found[0]["id"]
        return self._ids["tunnel"]

    # --- routes ---
    def routes(self) -> int:
        """The tunnel's ingress rules as the config lists them, then its catch-all (kept as it is, else a 404)."""
        path = f"/accounts/{self.cf.account}/cfd_tunnel/{self.tunnel_id()}/configurations"
        config = (self.get(path) or {}).get("config") or {}
        rules = [norm(r) for r in config.get("ingress") or []]
        by = {(r.get("hostname"), r.get("path", "")): r for r in rules if r.get("hostname")}
        catch_all = next((r for r in rules if not r.get("hostname")), {"service": "http_status:404"})
        want = [r.rule(by.get((r.hostname, r.path))) for r in self.cf.routes] + [catch_all]
        if same_rules(want, rules):
            self.log(f"tunnel {self.cf.tunnel}: {len(self.cf.routes)} routes as configured")
            return 0
        known = {(r["hostname"], r.get("path", "")) for r in want if r.get("hostname")}
        changes = [f"-{h}{p}" for h, p in by if (h, p) not in known]
        changes += [f"+{r['hostname']}{r.get('path', '')}" if (r["hostname"], r.get("path", "")) not in by else
                    f"~{r['hostname']}{r.get('path', '')}" for r in want[:-1]
                    if by.get((r["hostname"], r.get("path", ""))) != r]
        self.write("PUT", path, {"config": {**config, "ingress": want}},
                   f"tunnel {self.cf.tunnel}: routes " + (" ".join(changes) or "in another order"))
        return 1

    # --- DNS ---
    def dns(self) -> int:
        target = f"{self.tunnel_id()}.cfargotunnel.com"
        zone, changed = self.zone_id(), 0
        for host in dict.fromkeys(r.hostname for r in self.cf.routes):
            records = [r for r in self.get(f"/zones/{zone}/dns_records?name={quote(host)}") or [] if r.get("name") == host]
            cnames = [r for r in records if r.get("type") == "CNAME"]
            others = [r for r in records if r.get("type") != "CNAME"]
            if others and not cnames:
                raise api.Failed(f"{host}: a {others[0]['type']} record is there: take it out by hand, then again")
            if not cnames:
                self.write("POST", f"/zones/{zone}/dns_records",
                           {"type": "CNAME", "name": host, "content": target, "proxied": True, "ttl": 1,
                            "comment": "oy-deploy: tunnel " + self.cf.tunnel}, f"{host}: CNAME to the tunnel")
                changed += 1
            elif cnames[0].get("content") != target:  # another tunnel's, or anything else: never taken over
                raise api.Failed(f"{host}: a CNAME to {cnames[0].get('content')}, not to tunnel {self.cf.tunnel}: "
                                 "change it by hand, then again")
            elif not cnames[0].get("proxied"):
                self.write("PATCH", f"/zones/{zone}/dns_records/{cnames[0]['id']}", {"proxied": True},
                           f"{host}: CNAME to the tunnel, proxied")
                changed += 1
        if not changed:
            self.log(f"DNS: {len(dict.fromkeys(r.hostname for r in self.cf.routes))} hostnames to the tunnel")
        return changed

    # --- Access ---
    def access_app(self, host: str) -> dict:
        """The whole hostname behind one allow policy: no path of it public, no other policy."""
        return {"name": host, "domain": host, "type": "self_hosted", "session_duration": self.cf.session,
                "destinations": [{"type": "public", "uri": host}],
                "policies": [{"name": self.cf.policy, "decision": "allow", "precedence": 1,
                              "session_duration": self.cf.session,
                              "include": [{"email": {"email": e}} for e in self.cf.emails]}]}

    def policy_as_configured(self, p: dict) -> bool:
        emails = sorted((i.get("email") or {}).get("email", "") for i in p.get("include") or [])
        return (p.get("decision") == "allow" and emails == sorted(self.cf.emails) and not p.get("exclude")
                and not p.get("require") and p.get("session_duration") in (None, "", self.cf.session))

    def put_back(self, app: dict, host: str) -> dict:
        """An app that is there, made the configured one: its own settings kept (name, identity providers, cookies,
        ...: a PUT replaces the whole app), only the hostname, the session's length and the policy set. Its one policy
        is kept by reference when it is the configured one (a reusable policy is the account's: never changed here);
        else the configured policy, the app's own."""
        body = {k: v for k, v in app.items()
                if k not in ("id", "uid", "aud", "created_at", "updated_at", "policies", "self_hosted_domains")}
        body.update(domain=host, type="self_hosted", session_duration=self.cf.session,
                    destinations=[{"type": "public", "uri": host}])
        policies = app.get("policies") or []
        if len(policies) == 1 and policies[0].get("id") and self.policy_as_configured(policies[0]):
            body["policies"] = [{"id": policies[0]["id"], "precedence": 1}]
        else:
            body["policies"] = self.access_app(host)["policies"]
        return body

    def as_configured(self, app: dict, host: str) -> bool:
        """The app protects all of `host` with exactly the configured policy: one destination, the whole hostname,
        nothing else in it (an override that makes a path public is not), the session's length (the app's and the
        policy's, which wins), one allow policy for exactly the configured emails."""
        dests = [{k: v for k, v in d.items() if v not in (None, "", [], {})} for d in app.get("destinations") or []]
        if dests not in ([], [{"type": "public", "uri": host}]) or app.get("type", "self_hosted") != "self_hosted":
            return False
        policies = app.get("policies") or []
        if app.get("session_duration") != self.cf.session or len(policies) != 1:
            return False
        return self.policy_as_configured(policies[0])

    def access(self) -> int:
        changed = 0
        apps_path = f"/accounts/{self.cf.account}/access/apps"
        for host in dict.fromkeys(r.hostname for r in self.cf.routes if r.access):
            # every app on the hostname (Cloudflare's filter matches parts too): a path's own app (a public path, say)
            # beside the one for all of it is refused, as is an app that covers more than this hostname
            on = [a for a in self.get(f"{apps_path}?domain={quote(host)}") or [] if host in hosts(a)]
            apps = [a for a in on if a.get("domain") == host]
            if len(on) > min(len(apps), 1):
                raise api.Failed(f"{host}: {len(on)} Access apps on it ({', '.join(a.get('name', '?') for a in on)}): "
                                 "only one for all of it: the others by hand")
            want = self.access_app(host)
            if apps and not only(apps[0], host):
                raise api.Failed(f"{host}: its Access app covers more than {host}: not touched, by hand")
            if not apps:
                self.write("POST", apps_path, want, f"{host}: Access app ({self.cf.policy}, {self.cf.session})")
                changed += 1
            elif not self.as_configured(apps[0], host):
                self.write("PUT", f"{apps_path}/{apps[0]['id']}", self.put_back(apps[0], host),
                           f"{host}: Access app {apps[0].get('name')!r} ({self.cf.policy}, {self.cf.session})")
                changed += 1
            else:
                self.log(f"{host}: Access app as configured")
        return changed

    def sync(self) -> int:
        """Access, routes, DNS as the config says, in that order (a protected hostname is never routed before its
        Access app is there: a failure stops the rest); the number of writes (planned, with dry_run)."""
        changed = self.access()
        return changed + self.routes() + self.dns()

    # --- a node's relay (Oy spec 4.1 Relay): a tunnel of its own, its host name, never another's ---
    def find_tunnel(self, name: str) -> str | None:
        """The id of the tunnel of that name (not deleted); None if there is none."""
        found = [t for t in self.get(f"/accounts/{self.cf.account}/cfd_tunnel?name={quote(name)}&is_deleted=false")
                 or [] if t.get("name") == name and not t.get("deleted_at")]
        if len(found) > 1:
            raise api.Failed(f"tunnel {name}: {len(found)} found, expected one")
        return found[0]["id"] if found else None

    def cname(self, host: str, tunnel_id: str, tunnel: str) -> int:
        """`host` a proxied CNAME to the tunnel; one to anything else is never taken over."""
        zone, target = self.zone_id(), f"{tunnel_id}.cfargotunnel.com"
        records = [r for r in self.get(f"/zones/{zone}/dns_records?name={quote(host)}") or [] if r.get("name") == host]
        cnames = [r for r in records if r.get("type") == "CNAME"]
        if records and not cnames:
            raise api.Failed(f"{host}: a {records[0]['type']} record is there: take it out by hand, then again")
        if not cnames:
            self.write("POST", f"/zones/{zone}/dns_records",
                       {"type": "CNAME", "name": host, "content": target, "proxied": True, "ttl": 1,
                        "comment": "oy-deploy: tunnel " + tunnel}, f"{host}: CNAME to tunnel {tunnel}")
            return 1
        if cnames[0].get("content") != target:
            raise api.Failed(f"{host}: a CNAME to {cnames[0].get('content')}, not to tunnel {tunnel}: by hand, then again")
        if not cnames[0].get("proxied"):
            self.write("PATCH", f"/zones/{zone}/dns_records/{cnames[0]['id']}", {"proxied": True},
                       f"{host}: CNAME to tunnel {tunnel}, proxied")
            return 1
        return 0

    def relay(self, tunnel: str, host: str, service: str) -> str:
        """The node's relay as configured: its tunnel (made if missing, remotely managed), its one route (`host` to the
        hub, `service`; everything else 404), `host` a proxied CNAME to it. Its connector token; "" in a dry run of a
        tunnel not made yet."""
        acct = f"/accounts/{self.cf.account}/cfd_tunnel"
        tid = self.find_tunnel(tunnel)
        if tid is None:
            if self.dry_run:
                self.write("POST", acct, {"name": tunnel, "config_src": "cloudflare"}, f"tunnel {tunnel} made")
                self.log(f"then its route {host} -> {service}, and {host}: CNAME to it")
                return ""
            r = api.call("POST", API + acct, self.token(), {"name": tunnel, "config_src": "cloudflare"})
            if not r.get("success", True) or not (r.get("result") or {}).get("id"):
                raise api.Failed(f"POST {acct}: {r.get('errors')}")
            tid = r["result"]["id"]
            self.log(f"tunnel {tunnel} made")
        path = f"{acct}/{tid}/configurations"
        config = (self.get(path) or {}).get("config") or {}
        rules = [norm(r) for r in config.get("ingress") or []]
        current = next((r for r in rules if r.get("hostname") == host), None)
        want = [Route(hostname=host, port=0, keepalive=86400).rule(current) | {"service": service},
                {"service": "http_status:404"}]
        if rules != want:
            self.write("PUT", path, {"config": {**config, "ingress": want}}, f"tunnel {tunnel}: route {host} -> {service}")
        else:
            self.log(f"tunnel {tunnel}: route {host} as configured")
        self.cname(host, tid, tunnel)
        token = self.get(f"{acct}/{tid}/token")
        if not isinstance(token, str) or len(token) < 40:
            raise api.Failed(f"tunnel {tunnel}: no connector token")
        return token

    def relay_gone(self, tunnel: str, host: str) -> int:
        """The node's relay at Cloudflare gone: `host`'s CNAME (only one to that tunnel), the tunnel's connections, the
        tunnel. Each part already gone is skipped: safe to repeat."""
        acct = f"/accounts/{self.cf.account}/cfd_tunnel"
        tid, zone, changed = self.find_tunnel(tunnel), self.zone_id(), 0
        records = [r for r in self.get(f"/zones/{zone}/dns_records?name={quote(host)}") or [] if r.get("name") == host]
        for r in records:
            if tid and r.get("type") == "CNAME" and r.get("content") == f"{tid}.cfargotunnel.com":
                self.write("DELETE", f"/zones/{zone}/dns_records/{r['id']}", None, f"{host}: CNAME gone")
                changed += 1
            else:
                self.log(f"{host}: a {r.get('type')} record not to tunnel {tunnel}: left, by hand")
        if tid is None:
            self.log(f"tunnel {tunnel}: none (gone already)")
            return changed
        self.write("DELETE", f"{acct}/{tid}/connections", None, f"tunnel {tunnel}: connections closed")
        self.write("DELETE", f"{acct}/{tid}", None, f"tunnel {tunnel} gone")
        return changed + 2

    CACHE_PHASE = "http_request_cache_settings"

    def cache_ref(self) -> str:
        """The cache rule's reference: this deployment's own (by its tunnel), so another network in the same zone (a
        test network beside the live one) keeps its own rule."""
        return "oy_relay_no_cache_" + "".join(c if c.isalnum() else "_" for c in self.cf.tunnel)

    def relay_cache(self, hosts: list[str]) -> int:
        """A cache rule of oy-deploy's own for this deployment (`cache_ref`): nothing of the relay hosts cached, as the
        shared one's rule does for it. Made, or its host list set to `hosts` (taken out with none); no other rule
        touched."""
        zone = self.zone_id()
        entry = f"/zones/{zone}/rulesets/phases/{self.CACHE_PHASE}/entrypoint"
        try:
            ruleset = self.get(entry) or {}
        except api.Failed as e:
            if "404" not in str(e) and "could not find" not in str(e).lower():
                raise
            ruleset = {}
        mine = next((r for r in ruleset.get("rules") or [] if r.get("ref") == self.cache_ref()), None)
        if not hosts:
            if mine:
                self.write("DELETE", f"/zones/{zone}/rulesets/{ruleset['id']}/rules/{mine['id']}", None,
                           "cache rule of the relay hosts gone")
                return 1
            return 0
        rule = {"ref": self.cache_ref(),
                "description": f"oy-deploy ({self.cf.tunnel}): the relay hosts never cached (Oy spec 4.1 Relay)",
                "expression": "(http.host in {" + " ".join(f'"{h}"' for h in sorted(hosts)) + "})",
                "action": "set_cache_settings", "action_parameters": {"cache": False}, "enabled": True}
        if mine and all(mine.get(k) == v for k, v in rule.items()):
            self.log(f"cache rule: {len(hosts)} relay hosts not cached")
            return 0
        if not ruleset.get("id"):
            self.write("PUT", entry, {"rules": [rule]}, "cache rule of the relay hosts made")
        elif mine:
            self.write("PATCH", f"/zones/{zone}/rulesets/{ruleset['id']}/rules/{mine['id']}", rule,
                       f"cache rule: {', '.join(sorted(hosts))} not cached")
        else:
            self.write("POST", f"/zones/{zone}/rulesets/{ruleset['id']}/rules", rule,
                       f"cache rule: {', '.join(sorted(hosts))} not cached")
        return 1

    # --- a node's connector ---
    def connector_gone(self, node_id: str, connector: str, addresses: set[str]) -> int:
        """The connections at Cloudflare of the node's connector closed (Cloudflare's clean-up of a connector that went
        away), its connector stopped first on the node. Only ever by its id (`connector`, read on the node): without
        it, a connector still connected from the node's `addresses` is refused (it may be another node's behind the
        same address), none is done."""
        path = f"/accounts/{self.cf.account}/cfd_tunnel/{self.tunnel_id()}/connections"
        clients = self.get(path) or []
        if not connector:
            seen = [c["id"] for c in clients if any(x.get("origin_ip") in addresses for x in c.get("conns") or [])]
            if seen:
                raise api.Failed(f"{node_id}: its connector's id unknown and {', '.join(seen)} connected from its "
                                 "addresses: clean up by hand")
            self.log(f"{node_id}: no connector from its addresses at Cloudflare")
            return 0
        ids = [c["id"] for c in clients if c.get("id") == connector]
        for cid in ids:
            self.write("DELETE", f"{path}?client_id={cid}", None, f"{node_id}: connector {cid} cleaned up")
        if not ids:
            self.log(f"{node_id}: its connector {connector} is gone at Cloudflare")
        return len(ids)
