// Login: a word on why the last try did not work. Dashboard: the server every three seconds, the hubs every ten.
const $ = (id) => document.getElementById(id);

// <support-list> The support chat's list, pure (ops/admin/test_support.py runs it in node): the installs that wrote to
// the team, "open" (something of theirs not handled yet, the default) or "answered" (nothing open); newest first.
// A thread is a random install id (32 hex, hub schema 9), never an account: shown by its first 6 hex characters.
const installShort = (hex) => String(hex || "").slice(0, 6).toLowerCase();
const supportList = ({ threads, filter = "open" }) => threads
  .filter((t) => /^[0-9a-f]{32}$/i.test(t.install || "") && (filter === "open" ? t.unread > 0 : !(t.unread > 0)))
  .map((t) => { const id = t.install.toLowerCase(); return { id, name: installShort(id), thread: t, open: t.unread || 0, at: t.at || 0 }; })
  .sort((a, b) => b.at - a.at);
// Crash-free installs (estimated), in %: 1 - installs with a crash in the range / phones seen in it. The hub has no
// app start per install id, so the phones seen stand for the installs in use: an estimate; null without a count (an
// older hub) or without phones.
const crashFree = (installs, users) => (installs == null || !users ? null : Math.max(0, 100 - (100 * installs) / users));
// </support-list>
// <report-groups> The Reports view's grouping, pure (ops/admin/test_reports.py runs it in node): one row per REPORTED user
// (the hub's per-pair reports: who is reported, by how many installs, why), most reports first. Reporters are random
// install ids and stay that: never matched to an account. "open" = a report of theirs is not ticked handled yet.
const REASON_LABELS = { spam: "Spam", abuse: "Abuse", other: "Other" };
const reasonLabel = (r) => REASON_LABELS[r] || `Reason ${r}`;
const reportGroups = ({ reports, users = [], isDone = () => false }) => {
  const byId = new Map(users.map((u) => [u.id, u])), groups = new Map();
  for (const r of reports) {
    let g = groups.get(r.reported);
    if (!g) groups.set(r.reported, g = { id: r.reported, rows: [], reasons: new Map(), reporters: new Set(), first: r.at, last: r.at, open: false });
    g.rows.push(r);
    g.reasons.set(r.reason, (g.reasons.get(r.reason) || 0) + 1);
    g.reporters.add(r.reporter);
    g.first = Math.min(g.first, r.at); g.last = Math.max(g.last, r.at);
    g.open ||= !isDone(r);
  }
  return [...groups.values()].map((g) => {
    const u = byId.get(g.id), name = g.rows.find((r) => r.reported_name)?.reported_name || u?.name || null;
    return { id: g.id, name: name || g.id.slice(0, 8), named: !!name, count: g.rows.length, reporters: g.reporters.size,
      reasons: [...g.reasons].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))),
      first: g.first, last: g.last, open: g.open, rows: g.rows.slice().sort((a, b) => b.at - a.at),
      user: u ? { created: u.created, last_seen: u.last_seen, devices: u.devices } : null };
  }).sort((a, b) => b.count - a.count || b.last - a.last);
};
// </report-groups>
// <mesh-view> The Mesh card, pure (ops/admin/test_nodes.py runs it in node): yo-mesh's status on this server (its
// heartbeat to the other servers, with each peer's own view of its peers, rewritten every second) as three nodes and
// the lines between them: each line the round trip of both directions, green when both answer, red when one does
// not, grey when nothing is known. A status older than 10 s: yo-mesh here is down, all red.
// A node is labelled by its city (its zone small under it); an unknown zone by the zone itself, upper-cased.
const ZONE_CITY = { fsn1: "Falkenstein", nbg1: "Nuremberg", hel1: "Helsinki", ash: "Ashburn", hil: "Hillsboro",
  sin: "Singapore", nrt: "Tokyo", ord: "Chicago", fra: "Frankfurt", ams: "Amsterdam", lax: "Los Angeles",
  ewr: "New Jersey", sjc: "Silicon Valley", syd: "Sydney", lhr: "London", cdg: "Paris", icn: "Seoul", bom: "Mumbai" };
// "nbg1" or "nbg1/hub-7" (a zone with two members): the city, and the zone as given.
const zoneCity = (zone) => {
  const z = String(zone || "?"), [head, ...rest] = z.split("/"), city = ZONE_CITY[head.toLowerCase()];
  return city ? city + (rest.length ? " " + rest.join("/") : "") : z.toUpperCase();
};
// The mesh's members are named by zone (oy_status.py): by city, the zone small under it.
const meshShort = (n) => zoneCity(n);
const meshZone = (n) => String(n).toLowerCase();
const MESH_OLD_MS = 180000;
const meshView = (m, now) => {
  if (!m) return null;
  // A status of long ago says nothing ("unknown"), never that the nodes are down: it is written every 3 s while the page
  // is looked at and every 30 s else (oy_status.py), so a page just opened has one half a minute old (15 Dec: "0/3").
  const fresh = now - (m.at_ms || 0) < MESH_OLD_MS;
  // seen[a][b]: what a knows of b (this server's own view, the others' from their last answer).
  const seen = { [m.node]: m.peers || {} };
  for (const [n, p] of Object.entries(m.peers || {})) seen[n] = (p.online && p.view) || null;
  const names = [m.node, ...Object.keys(m.peers || {}).sort()];
  const dir = (a, b) => { const v = seen[a]?.[b]; return !fresh ? { state: "unknown" } : v ? { state: v.online ? "ok" : "bad", rtt: v.rtt_ms, last: v.last_ok_ms, error: v.error } : { state: "unknown" }; };
  const edges = [];
  names.forEach((a, i) => names.slice(i + 1).forEach((b) => {
    const ab = dir(a, b), ba = dir(b, a), states = [ab.state, ba.state];
    const rtts = [ab.rtt, ba.rtt].filter((x) => x != null);
    edges.push({ a, b, ab, ba, rtt: rtts.length ? Math.round(rtts.reduce((x, y) => x + y) / rtts.length) : null,
      state: states.includes("bad") ? "bad" : states.every((x) => x === "ok") ? "ok" : states.includes("ok") ? "ok" : "unknown" });
  }));
  const nodes = names.map((n) => ({ name: n, label: meshShort(n), zone: meshZone(n), state: !fresh ? "unknown" : n === m.node || names.some((o) => seen[o]?.[n]?.online) ? "ok" : "bad" }));
  const ago = (ms) => (ms ? `${Math.max(0, Math.round((now - ms) / 1000))} s ago` : "never");
  const rows = [], dirs = [], written = ago(m.at_ms), version = m.version || "–";
  for (const e of edges) for (const [from, to, d] of [[e.a, e.b, e.ab], [e.b, e.a, e.ba]]) {
    const label = `${meshShort(from)} → ${meshShort(to)}`, value = d.state === "bad" ? "down" : d.rtt == null ? "–" : `${Math.round(d.rtt)} ms`;
    const last = { label: "Last answer", value: ago(d.last) }, errors = d.error ? [{ label: "Error", value: d.error }] : [];
    const tip = { head: label, rows: [{ label: "Round trip", value }, last, ...errors, { label: "Status written", value: written }, { label: "yo-mesh", value: version }] };
    dirs.push({ from, to, label, state: d.state, rtt: d.rtt ?? null, value, last: d.last ?? null, error: d.error ?? null, tip });
    rows.push({ label, value, cls: d.state === "unknown" ? "" : d.state });
    if (d.state === "bad" && d.last !== undefined) rows.push(last, ...errors);
  }
  rows.push({ section: "Status" }, { label: "Written", value: written }, { label: "yo-mesh", value: version });
  // Each line's hover: both directions, why one is down, and when the status was written.
  for (const e of edges) {
    const both = dirs.filter((d) => (d.from === e.a && d.to === e.b) || (d.from === e.b && d.to === e.a));
    e.tip = { head: `${meshShort(e.a)} – ${meshShort(e.b)}`, rows: [...both.flatMap((d) => [{ label: d.label, value: d.value, cls: d.state === "unknown" ? "" : d.state },
      ...(d.state === "bad" ? [{ label: "Last answer", value: ago(d.last) }] : []), ...(d.error ? [{ label: "Error", value: d.error }] : [])]),
      { section: "Status" }, { label: "Written", value: written }, { label: "yo-mesh", value: version }] };
  }
  return { nodes, edges, rows, dirs, up: nodes.filter((n) => n.state === "ok").length, total: nodes.length, ok: nodes.every((n) => n.state === "ok") && edges.every((e) => e.state === "ok") };
};
// </mesh-view>
// <mesh-history-view>
const RTT_REGIONS = { eu: "Europe", am: "Americas", as: "Asia", other: "Other" };
const RTT_BUCKETS = ["< 50 ms", "50–100 ms", "100–200 ms", "200–400 ms", "> 400 ms"];
const userRttView = (buckets, names, region, formatShare) => {
  const totals = buckets.map(b => b.reduce((sum, n) => sum + n, 0));
  const values = buckets.map((b, i) => totals[i] ? 100 * (b[0] + b[1]) / totals[i] : null);
  const tip = i => ({ head: names[i], note: "Proxy region. Each app reports at most once every 10 minutes.", rows: [{ section: region }, { label: "Reports", value: totals[i] },
    { label: "Under 100 ms", value: values[i] == null ? "–" : formatShare(values[i]) },
    ...RTT_BUCKETS.map((label, j) => ({ label, value: buckets[i][j] }))] });
  return { values, tip };
};
// </mesh-history-view>
// <node-stats-view> Every node's own numbers (stats.json "nodes", oy_node_stats.py on each), pure
// (ops/admin/test_nodes.py runs it in node): the app-reported round trips per continent over all nodes and per node,
// each as 24 hourly shares under 100 ms (the running hour last), with the node's requests, 5xx, app errors and lag,
// and its probes: through Cloudflare to the public name, and over the mesh to the leader (ten-minute slots).
const nodeLabel = (n) => (n.zone ? zoneCity(n.zone) : String(n.id || n.name || "?").toUpperCase());
const nodeStatsView = (nodes, now) => {
  const list = (nodes || []).filter(Boolean);
  if (!list.length) return null;
  const end = Math.max(...list.map((n) => n.hour || 0));
  const hourly = (n, kind) => Array.from({ length: 24 }, (_, i) => n.counts?.[kind]?.[i + end - (n.hour || end)] || 0);
  const sum = (a) => a.reduce((x, y) => x + (y || 0), 0);
  // [24 hours][5 buckets] of a region, over the given nodes.
  const buckets = (ns, r) => Array.from({ length: 24 }, (_, h) => [0, 1, 2, 3, 4].map((b) => sum(ns.map((n) => hourly(n, `rtt-${r}-${b}`)[h]))));
  const regionRow = (ns, r, label) => {
    const hours = buckets(ns, r), all = [0, 1, 2, 3, 4].map((b) => sum(hours.map((h) => h[b]))), reports = sum(all);
    const share = (h) => (sum(h) ? (100 * (h[0] + h[1])) / sum(h) : null);
    return reports ? { region: r, label, reports, share: share(all), all, hours, shares: hours.map(share) } : null;
  };
  const regions = Object.entries(RTT_REGIONS).map(([r, label]) => regionRow(list, r, label)).filter(Boolean);
  const leader = list.find((n) => n.role === "leader");
  const rows = list.map((n) => {
    const p = n.probe || {}, toLeader = leader && leader !== n ? p.mesh?.[leader.id] : null;
    const slots = (s) => (s || []).map((x) => x?.[0] ?? null);
    const fails = (s) => sum((s || []).map((x) => x?.[1] || 0));
    return { id: n.id || n.name, label: nodeLabel(n), zone: n.zone || null, role: n.role || null, unreachable: n.unreachable || null,
      stale: !n.unreachable && now - (n.at_ms || 0) > 180000, at: n.at_ms || null,
      requests: sum(hourly(n, "http")), yosIn: sum(hourly(n, "yo-in")), yosOut: sum(hourly(n, "yo-out")), e5xx: sum(hourly(n, "http-5xx")), e4xx: sum(hourly(n, "http-4xx")), appErrors: sum(hourly(n, "error")),
      lag: n.lag ?? null, heard: n.leader_heard_ms ?? null, errors: n.errors || {}, serving: n.serving ?? null, holding: n.holding || null,
      regions: Object.entries(RTT_REGIONS).map(([r, label]) => regionRow([n], r, label)).filter(Boolean),
      start: p.start_min ?? null, step: p.step || 10,
      edge: { host: (() => { try { return new URL(p.url).host; } catch { return null; } })(), last: p.last?.warm ?? null, cold: p.last?.cold ?? null, colo: p.last?.colo || null, error: p.last?.error || null, slots: slots(p.edge), fails: fails(p.edge) },
      mesh: leader && leader !== n ? { to: nodeLabel(leader), last: p.last?.mesh?.[leader.id] ?? null, slots: slots(toLeader), fails: fails(toLeader) } : null,
      peers: Object.entries(p.last?.mesh || {}).map(([id, ms]) => ({ id, label: nodeLabel(list.find((m) => m.id === id) || { id }), ms })) };
  });
  return { end, regions, nodes: rows };
};
// One truth for "online", the Mesh card's header's: a node whose own figures are young (3 minutes) is online; if the mesh
// (`oy status`, meshView's nodes) does not see it from here all the same it is `unsure` until they are old. Without
// young figures: seen by the mesh is online (its numbers then missing, and said so), else figures that stopped coming are
// down. None at all and not seen (a page just opened, a read that failed, a node just added): `online` null, "loading", or
// "quiet" where the mesh says it does not see it; never "not reachable". { online, statsDown, unsure }.
const nodeState = (n, meshNodes) => {
  // The mesh names its members by zone (fra, nrt, ord; zone/id where one has two), the node stats by id: either.
  const seen = (meshNodes || []).find((m) => (n.zone && m.name === n.zone) || m.name === n.id || m.name === `${n.zone}/${n.id}`);
  const statsDown = !!(n.unreachable || n.stale);
  if (!statsDown) return { online: true, statsDown, unsure: seen?.state === "bad" };
  return { online: seen?.state === "ok" || n.reachable ? true : n.stale ? false : null, statsDown, unsure: !n.stale && !n.reachable && seen?.state === "bad" };
};
// Why a node without young figures is not down all the same: the mesh reaches it (its hub serves, its disk or CPU is
// taken: 15 Dec), so it is busy, yellow; null for one that reports, and for one nobody reaches (down, red).
const nodeBusy = (n, meshNodes, now) => {
  const age = n.at_ms ? now - n.at_ms : null;
  if (!n.unreachable && age != null && age <= 180000) return null;
  if (!nodeState({ ...n, stale: true }, meshNodes).online) return null;
  return age == null ? "online, no node stats" : `busy: no figures for ${Math.round(age / 60000)} min, the mesh reaches it`;
};
// What each node finds wrong with itself (oy_node_stats.py's health: a disk over 80 %, a clock not NTP-synchronized
// or more than 1 s off), for the Status: [{ label, text }]; a node not heard from in 3 minutes says nothing here (its
// services are down as a whole already).
const nodeWarnings = (nodes, now) => (nodes || []).filter((n) => n && !n.unreachable && now - (n.at_ms || 0) <= 180000)
  .flatMap((n) => (n.health?.warnings || []).map((text) => ({ label: nodeLabel(n), text })));
// Every node's server (oy_node_stats.py system: CPU, memory, disk, network) for the header's dials: CPU, memory
// and disk the busiest node's (each node's in the hover), the network all nodes' together. Nodes not heard from in 3
// minutes are left out; null with none (the dials stay this server's).
const meshSystem = (nodes, now) => {
  const list = (nodes || []).filter((n) => n && !n.unreachable && n.system && now - (n.at_ms || 0) <= 180000);
  if (!list.length) return null;
  const rows = list.map((n) => {
    const s = n.system, m = s.memory, d = s.disk;
    return { label: nodeLabel(n), cpu: s.cpu ?? null, mem: m?.total ? 100 * (m.total - m.available) / m.total : null,
      disk: d?.total ? 100 * d.used / d.total : null, rx: s.rx_per_s ?? null, tx: s.tx_per_s ?? null, load: s.load || null,
      cores: s.cores || null, memory: m || null, diskBytes: d || null };
  });
  const top = (k) => rows.reduce((best, r) => (r[k] != null && (best == null || r[k] > best[k]) ? r : best), null);
  const sum = (k) => (rows.some((r) => r[k] != null) ? rows.reduce((a, r) => a + (r[k] || 0), 0) : null);
  return { rows, cpu: top("cpu"), mem: top("mem"), disk: top("disk"), rx: sum("rx"), tx: sum("tx") };
};
// </node-stats-view>
// <sent-accounts-view> The Yos and Accounts cards' charts, pure (ops/admin/test_sent_accounts.py runs it in node): one
// series, its count per slot in the lower part as a bar a slot (Yos green, accounts purple), its running total over it
// as a thin line with dots, from its lowest to its highest value.
// `s`: runningTotal's { values (slots + 1, the first the total before), incs }.
const seriesPlot = ({ s, W, H }) => {
  const pad = 6, padTop = 14, B = H - 16, slots = Math.max(1, s.incs.length), gap = (W - 2 * pad) / slots;
  const room = (B - padTop) * 0.55, top = Math.max(1, ...s.incs.map((v) => v || 0));
  const bars = Array.from({ length: slots }, (_, i) => {
    const v = s.incs[i] || 0, h = v ? Math.max(2, (v / top) * room) : 1.5;
    return { i, v, x: pad + i * gap + 0.5, w: Math.max(0.5, gap - 1), y: B - h, h };
  });
  const values = s.values, have = values.filter((v) => v != null), lo = have.length ? Math.min(...have) : 0, hi = have.length ? Math.max(...have) : 0, n = values.length;
  const x = (k) => pad + (n === slots + 1 ? k * gap : (k * (W - 2 * pad)) / Math.max(1, n - 1));
  const y = (v) => padTop + (B - padTop - 3) * (hi === lo ? 0.5 : 1 - (v - lo) / (hi - lo));
  return { pad, padTop, B, slots, gap, bars, line: { lo, hi, points: values.map((v, k) => (v == null ? null : [x(k), y(v)])) } };
};
// Daily active (the Active card's row): today's count and the change against yesterday (users.py active_days, per UTC
// day; today's the larger of the kept count and the live one).
const dailyActive = (kept, activeDay, today) => {
  const now = Math.max(kept?.[today] || 0, activeDay || 0), before = kept?.[today - 1];
  return { today: now, yesterday: before ?? null, change: before == null ? null : now - before };
};
// </sent-accounts-view>
// <ping-row> The Performance card's Ping p90 row, pure (ops/admin/test_ping_row.py runs it in node): the mesh's ping
// p90 (users.py ping_series, every node's histograms merged) per finished hour for 1H and 1D (the last 24), per UTC day
// for 7D, 30D and Total (every day kept, from the first); each slot green under PING_OK ms, yellow under PING_SLOW,
// red from there. `current`: the last finished hour's (or the one before it), else null. Milliseconds only.
const PING_OK = 300, PING_SLOW = 500, PING_REGIONS = [["eu", "Europe"], ["am", "Americas"], ["as", "Asia"], ["other", "Other"]];
const pingLevel = (ms) => (ms == null ? null : ms < PING_OK ? "ok" : ms < PING_SLOW ? "warn" : "bad");
const pingRow = (series, range, nowMs) => {
  const hourNow = Math.floor(nowMs / 3600000), dayNow = Math.floor(nowMs / 86400000), hourly = range === 1 || range === -1;
  const src = (hourly ? series?.hours : series?.days) || {}, all = src.ping || {};
  const known = Object.keys(all).map(Number);
  const first = hourly ? hourNow - 24 : range > 0 ? dayNow - range + 1 : Math.min(dayNow, ...(known.length ? known : [dayNow]));
  const last = hourly ? hourNow - 1 : dayNow;
  const keys = Array.from({ length: last - first + 1 }, (_, i) => first + i);
  const values = keys.map((k) => all[k] ?? null);
  // The last finished hour's, or the one before while the nodes still write it (each minute); older is not current.
  const hours = series?.hours?.ping || {}, current = hours[hourNow - 1] ?? hours[hourNow - 2] ?? null;
  return { hourly, keys, values, levels: values.map(pingLevel), current, level: pingLevel(current),
    regions: PING_REGIONS.map(([r, label]) => ({ region: r, label, values: keys.map((k) => src[`ping-${r}`]?.[k] ?? null) })) };
};
// </ping-row>
// <incident-view> The outages (incidents.py, /incidents.json) as the page counts them, pure (ops/admin/
// test_incidents.py runs it in node): the unplanned ones (planned: our own restarts), `open` those going on (a failed
// backup's is the ops problem already: left out), `unseen` those of the last 24 hours not marked seen, and how long
// one lasted in words.
const incidentView = (list, nowMs) => {
  const outages = (list || []).filter((i) => !i.planned);
  return { outages, planned: (list || []).filter((i) => i.planned), open: outages.filter((i) => i.end == null && i.kind !== "backup"),
    unseen: outages.filter((i) => !i.seen && i.end != null && nowMs - i.end < 86400000) };
};
const lasted = (i, nowMs) => {
  const s = Math.max(1, Math.round(((i.end ?? nowMs) - i.start) / 1000));
  return s < 120 ? `${s} s` : s < 7200 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`;
};
// </incident-view>
// <problem-ring> The header's Problems ring, pure (ops/admin/test_problem_ring.py runs it in node), from what its
// number counts: `open` the open groups (not done, not expected: openProblemGroups), `ops` the ops problems
// (opsProblems). Red for an open cause or an ops failure (a failed backup or unit, a hub down), yellow for an ops
// warning alone (Mesh verify) or an outage of the last 24 hours not marked seen (`unseen`), green else; done groups still reported never colour it. Its trend: the open groups'
// reports per hour of the last 24 (hours_24h, the last the running hour).
const problemRing = (open, ops, unseen = 0) => {
  const hours = Array(24).fill(0);
  for (const d of open || []) (d.hours_24h || []).forEach((n, i) => { if (i < 24) hours[i] += n || 0; });
  const level = (open || []).length || (ops || []).some((o) => o.kind !== "warn") ? "bad" : (ops || []).length || unseen ? "warn" : "ok";
  return { level, hours };
};
// </problem-ring>
// <live-rate> The header's Yos/min, pure (ops/admin/test_problem_ring.py runs it in node): the Yos of the last 60
// seconds, from the per-minute counts (`minutes`, the last one UTC minute `minute`): the running minute's and the
// part of the minute before not yet a minute ago. 9 Dec: it showed the running minute alone, 0 at each minute's start
// while a few Yos a minute came in; counts kept from an older minute move along (a minute not in them counts 0).
const liveRate = (minutes, minute, nowMs) => {
  const cur = Math.floor(nowMs / 60000), frac = (nowMs % 60000) / 60000, n = (minutes || []).length;
  const at = (k) => { const i = n - 1 - (minute - k); return i >= 0 && i < n ? minutes[i] || 0 : 0; };
  return Math.round(at(cur) + at(cur - 1) * (1 - frac));
};
// Right after this node's hub started (`sinceS`, its unit's start, within LIVE_FRESH_S) its minutes are still filling:
// a 0 then is shown "–", not as a quiet minute (9 Dec: 0 twice, each just after a restart). null: "–".
const LIVE_FRESH_S = 180;
const liveShown = (rate, sinceS, nowMs) => (rate === 0 && sinceS && nowMs / 1000 - sinceS < LIVE_FRESH_S ? null : rate);
// </live-rate>
// <update-state> The Status' updates, pure (ops/admin/test_problem_ring.py runs it in node). unattended-upgrades
// installs security updates with a delay, which is fine: yellow only for one pending 24 hours or more on a node, red
// only for a reboot needed 24 hours or more (failed units are the caller's); a new LTS never colours it. `nodes` the
// environment's node stats (oy_node_stats.py "updates": security, packages, oldest_s, reboot_s; ages when its
// node.json was written, at_ms), `here` this node's id, `u` this server's collector (users.py updates): the ages from
// it where no node reports them yet. Returns { level, here: this node's {security, packages, oldest_s, reboot_s},
// late: [{ node, text, cls }] }.
const UPDATE_LATE_S = 86400;
const ageText = (sec) => (sec < 3600 ? `${Math.max(0, Math.floor(sec / 60))} min` : sec < 2 * 86400 ? `${Math.floor(sec / 3600)} h` : `${Math.floor(sec / 86400)} d`);
const updateState = (u, nodes, here, nowMs) => {
  const add = (n, v) => (v == null ? null : v + Math.max(0, (nowMs - (n.at_ms || nowMs)) / 1000));
  let rows = (nodes || []).filter((n) => n?.updates && !n.unreachable).map((n) => ({ node: n.name || n.id, id: n.id || n.name,
    security: n.updates.security || 0, packages: n.updates.packages, oldest_s: add(n, n.updates.oldest_s), reboot_s: add(n, n.updates.reboot_s) }));
  // This server without figures of its node stats (none yet, or an older oy-node-stats): its collector's, beside the others'.
  if (!rows.some((r) => r.id === here) && u && !u.stale && u.apt && !u.apt.error) {
    const now = nowMs / 1000;
    rows.push({ node: here || "this server", id: here, security: u.apt.security || 0, packages: u.apt.packages,
      oldest_s: u.apt.security > 0 && u.apt.security_since ? now - u.apt.security_since : null,
      reboot_s: u.reboot && u.reboot_since ? now - u.reboot_since : null });
  }
  const late = [];
  for (const r of rows) {
    if (r.reboot_s != null && r.reboot_s >= UPDATE_LATE_S) late.push({ node: r.node, text: `reboot needed for ${ageText(r.reboot_s)}`, cls: "bad" });
    if (r.oldest_s != null && r.oldest_s >= UPDATE_LATE_S) late.push({ node: r.node, text: `${r.security} security, oldest ${ageText(r.oldest_s)}`, cls: "warn" });
  }
  const level = late.some((l) => l.cls === "bad") ? "bad" : late.length ? "warn" : null;
  return { level, here: rows.find((r) => r.id === here) || null, late };
};
// </update-state>
// <mesh-globe-view> The Mesh card's globe, its data (pure; ops/admin/test_mesh_globe.py runs it in node): the
// environment's members from their node stats (stats.json "nodes") and from yo-mesh's status here (meshView's nodes,
// named by zone), each placed by its zone (ZONE_LL; an unknown zone at a place of its own, the same each time), its
// state as the header counts it (nodeState: "ok", "nostats" online without node stats, "busy" so for a while (nodeBusy), "unsure" not seen for a moment,
// "loading" nothing known yet, "quiet" that and not seen by the mesh, "down" not reachable), its
// Yos in the page's range (users.py node_ranges), its ping (answer_ranges), its holding, health and units; and a line
// for every pair with the round trip between them (each node's mesh probe, both directions averaged, else yo-mesh's).
// A node that joins or leaves the mesh is there or gone with the next stats.
const ZONE_LL = { fsn1: [50.5, 12.4], nbg1: [49.5, 11.1], hel1: [60.2, 24.9], ash: [39, -77.5], hil: [45.5, -122.9],
  sin: [1.35, 103.8], nrt: [35.7, 139.7], ord: [41.9, -87.6], fra: [50.1, 8.7], ams: [52.4, 4.9], lax: [34, -118.2],
  ewr: [40.7, -74.2], sjc: [37.3, -121.9], syd: [-33.9, 151.2], lhr: [51.5, -0.1], cdg: [48.9, 2.4], icn: [37.5, 126.9],
  bom: [19.1, 72.9] };
const zoneLL = (zone) => {
  const z = String(zone || "?").toLowerCase(), at = ZONE_LL[z.split("/")[0]];
  let hash = 2166136261;
  for (const c of z) hash = Math.imul(hash ^ c.charCodeAt(0), 16777619) >>> 0;
  // A second member of a zone ("nbg1/hub-7"): a little beside the first, so both show.
  if (at) return z.includes("/") ? [at[0] + 1.5 + (hash % 3), at[1] + 2 + (hash % 4)] : at;
  return [-35 + (hash % 9000) / 100, -180 + ((hash >>> 9) % 36000) / 100];
};
const meshSpan = (range) => (range === -1 ? "last hour" : range === 1 ? "24 h" : range ? `${range} days` : "all time");
// The hub's distance histogram (`colo-km10`, Oy spec 4.1 Relay: from the Cloudflare data centre a request came in
// through to the node that took it) is kept in tens of km: [answers, p50, p90, p99] in km.
const meshKm = (a) => (a ? [a[0], a[1] * 10, a[2] * 10, a[3] * 10] : null);
// The ping by the continent of that data centre (`ping-eu` …), and its labels.
const MESH_REGIONS = [["eu", "Europe"], ["am", "Americas"], ["as", "Asia"], ["other", "Other"]];
const meshRegions = (own) => Object.fromEntries(MESH_REGIONS.map(([r]) => [r, own[`ping-${r}`] || null]));
// What the card shows of the mesh after another answer `s` of /stats.json for environment `hub`: { hub, nodes, mesh, now }.
// Each answer may come from another node's page (the proxy picks one), which may know less for a moment: just started, its
// status idle, its copy of the mesh a little behind, a read that failed (nodes null). So each node keeps its newest
// figures and the mesh its newest status, whichever page said them; what does not come again gets old by itself
// (nodeState) by `now`, the answering server's clock at the last answer, not the browser's (a phone's may be off, and a
// tab back after an hour draws before it asks).
const keepMesh = (kept, s, hub) => {
  const was = kept?.hub === hub ? kept : { nodes: null, mesh: null }, at = (x) => x?.at_ms || 0;
  const known = new Map((was.nodes || []).map((n) => [n.id || n.name, n]));
  const nodes = s.nodes?.length ? s.nodes.map((n) => {
    const old = known.get(n.id || n.name);
    return old && !old.unreachable && (n.unreachable || at(old) > at(n)) ? old : n;
  }) : was.nodes;
  return { hub, nodes, mesh: s.mesh && at(s.mesh) >= at(was.mesh) ? s.mesh : was.mesh, now: s.now_ms || Date.now() };
};
const meshGlobeView = ({ stats, mesh, h, range, now, version, here, backups = true }) => {
  const sum = (a) => (a || []).reduce((x, y) => x + (y || 0), 0);
  const list = (stats || []).filter(Boolean), meshNodes = mesh?.nodes || [];
  const members = list.map((n) => ({ raw: n, id: String(n.id || n.name || "?"), zone: n.zone || null }));
  for (const m of meshNodes) if (!members.some((x) => x.zone === m.name || x.id === m.name)) members.push({ raw: null, id: m.name, zone: m.name });
  if (!members.length) return null;
  const end = Math.max(0, ...list.map((n) => n.hour || 0));
  const hourly = (n, kind) => Array.from({ length: 24 }, (_, i) => n.counts?.[kind]?.[i + end - (n.hour || end)] || 0);
  const day = h?.node_ranges?.[String(range)] || (range === 1 ? h?.node_24h : null) || null;
  const answers = h?.answer_ranges?.[String(range)] || {};
  const ops = Array.isArray(h?.ops_problems) ? h.ops_problems : null;
  const nodes = members.map((m, i) => {
    const n = m.raw || { id: m.id, zone: m.zone, unreachable: "no node stats" };
    const stale = !!m.raw && !n.unreachable && now - (n.at_ms || 0) > 180000;
    const st = nodeState({ ...n, stale }, meshNodes);
    const stats = st.online && !st.statsDown, loading = st.online === null;
    const [lat, lon] = zoneLL(m.zone || m.id);
    const units = Object.entries(n.units || {}), hub = units.find(([u]) => !/cloudflared/.test(u))?.[1];
    const cf = units.find(([u]) => /cloudflared/.test(u))?.[1];
    const sys = n.system || {}, mem = sys.memory, disk = sys.disk, own = answers[m.id] || {}, d = day?.[m.id];
    const taken = hourly(n, "yo-in"), fetched = hourly(n, "yo-out");
    return { id: m.id, zone: m.zone, city: zoneCity(m.zone || m.id), lat, lon, seed: 7 + 13 * i,
      state: loading ? (st.unsure ? "quiet" : "loading") : !st.online ? "down" : st.statsDown ? (stale ? "busy" : "nostats") : st.unsure ? "unsure" : "ok",
      role: n.role === "leader" ? "leader" : n.role === "learner" ? "learner" : n.role ? "voter" : null,
      yos: d ? d.yo_in || 0 : range === 1 && stats ? sum(taken) : null, yosOut: d ? d.yo_out || 0 : range === 1 && stats ? sum(fetched) : null,
      taken, fetched, req: sum(hourly(n, "http")), e4: sum(hourly(n, "http-4xx")), errs: sum(hourly(n, "error")),
      ping: own.ping || null, client: own["ping-client"] || null, edge: own["ping-edge"] || null, send: own.send || null,
      pingP90: own.ping?.[2] ?? null, gb: n.holding?.blob_bytes != null ? n.holding.blob_bytes / 1e9 : null,
      km: meshKm(own["colo-km10"]), regions: meshRegions(own),
      lag: n.lag ?? null, heard: n.leader_heard_ms ?? null, serving: n.serving ?? null, verify: n.verify_warnings ?? null,
      cpu: sys.cpu ?? null, cores: sys.cores ?? null,
      ramPct: mem?.total ? Math.round((100 * (mem.total - mem.available)) / mem.total) : null,
      diskPct: disk?.total ? Math.round((100 * disk.used) / disk.total) : null,
      since: hub?.since ?? null, restarts: hub?.restarts ?? null, cf: cf ? cf.state || null : null,
      backup: ops && backups ? (ops.some((o) => o.check === "backup" && o.node === m.id) ? "problem" : "ok") : null,
      ver: version && here && (m.zone === here || m.id === here) ? version : null,
      error: stale && st.online ? nodeBusy(n, meshNodes, now) : st.unsure && !loading ? "not seen from the page's node for a moment" : m.raw && !loading ? n.unreachable || (stale ? "no news for 3 minutes" : null) : null, at: n.at_ms || null,
      probes: n.probe?.last?.mesh || {} };
  });
  const key = (a, b) => [a, b].sort().join("|");
  const edge = (a, b) => (mesh?.edges || []).find((e) => key(e.a, e.b) === key(a.zone || a.id, b.zone || b.id));
  const pairs = [];
  nodes.forEach((a, i) => nodes.slice(i + 1).forEach((b) => {
    const probed = [a.probes[b.id], b.probes[a.id]].filter((x) => typeof x === "number" && x > 0), e = edge(a, b);
    pairs.push({ a: a.id, b: b.id, rtt: probed.length ? probed.reduce((x, y) => x + y) / probed.length : e?.rtt ?? null,
      down: a.state === "down" || b.state === "down" || e?.state === "bad" });
  }));
  for (const n of nodes) delete n.probes;
  const up = nodes.filter((n) => !["down", "loading", "quiet"].includes(n.state)).length, loads = nodes.filter((n) => n.state === "loading").length;
  const all = loads === nodes.length, down = nodes.some((n) => n.state === "down");
  return { span: meshSpan(range), pingSpan: range === -1 ? "last full hour" : meshSpan(range),
    status: { up, total: nodes.length, text: all ? "loading…" : `${up}/${nodes.length} online`,
      cls: all ? "" : down ? "bad" : up < nodes.length || nodes.some((n) => ["nostats", "unsure", "busy"].includes(n.state)) ? "warn" : "ok" },
    total: { yos: nodes.some((n) => n.yos != null) ? sum(nodes.map((n) => n.yos)) : null, ping: answers[""]?.ping?.[2] ?? null,
      km: meshKm(answers[""]?.["colo-km10"]), regions: meshRegions(answers[""] || {}),
      gb: h?.blobs?.[1] != null ? h.blobs[1] / 1e9 : nodes.some((n) => n.gb != null) ? sum(nodes.map((n) => n.gb)) : null },
    nodes, pairs };
};
// </mesh-globe-view>
// <mesh-globe> The Mesh card's globe (canvas, no library, nothing fetched): a globe of dots, the hubs on it by zone,
// an arc for each pair (brighter and thicker the shorter its round trip, red and dashed when one end is not
// reachable), Yo packets along them at the pace of the hubs' share of the Yos (and one for each Yo the live stream
// names), a ring circling the leader, a halo as wide as the hub's ping p90. Below it a row per hub; hover (or a tap:
// a bottom sheet on a phone) opens the hub's card. Dragging turns the globe. No motion with prefers-reduced-motion;
// nothing drawn while the tab is hidden or the card off screen. set(view) takes meshGlobeView's output.
const meshGlobeCard = (root) => {
  const TAU = Math.PI * 2, DEG = Math.PI / 180;
  const css = getComputedStyle(document.documentElement);
  const color = (name, fallback) => { const v = css.getPropertyValue(name).trim(); return /^#[0-9a-f]{6}$/i.test(v) ? v : fallback; };
  const COL = { card: color("--card", "#201a29"), accent: color("--amethyst-soft", "#b98bd0"), green: color("--ok", "#2ecc71"),
    yellow: color("--warn", "#f1c40f"), red: color("--bad", "#e74c3c"), text: color("--text", "#f4f0f8"), muted: color("--muted", "#9a90a8"),
    land: "#d2b6f0", ocean: "#7d6c95" };
  const FONT = getComputedStyle(document.body).fontFamily || "system-ui, sans-serif";
  const mqReduce = matchMedia("(prefers-reduced-motion: reduce)"), mqSheet = matchMedia("(max-width: 640px)");
  let reduced = mqReduce.matches;
  const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
  const fmt = (n) => (n == null ? "–" : Math.round(n).toLocaleString("en-US"));
  const easeInOut = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
  const DPR = () => Math.min(2.5, window.devicePixelRatio || 1);
  const hexA = (hex, a) => { const n = parseInt(hex.slice(1), 16); return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`; };
  const mix = (a, b, t) => { const A = parseInt(a.slice(1), 16), B = parseInt(b.slice(1), 16); const c = (s) => Math.round(((A >> s) & 255) + (((B >> s) & 255) - ((A >> s) & 255)) * t); return "#" + ((1 << 24) | (c(16) << 16) | (c(8) << 8) | c(0)).toString(16).slice(1); };
  // Fast: bright lavender; slow: a muted grey-purple. Green stays for "ok" alone.
  const latColor = (ms) => { const t = clamp(((ms ?? 250) - 90) / 160, 0, 1); return t < 0.5 ? mix("#d6b8f2", "#b48ad8", t * 2) : mix("#b48ad8", "#6f6480", (t - 0.5) * 2); };
  const pingColor = (t) => latColor(90 + t * 160);  // t: the ping p90 from 0 (fast) to 1 (slow)
  const stateColor = (s) => (s === "down" ? COL.red : ["nostats", "unsure", "quiet", "busy"].includes(s) ? COL.yellow : s === "loading" ? COL.muted : COL.green);
  const stateCls = (s) => (s === "down" ? "bad" : ["nostats", "unsure", "quiet", "busy"].includes(s) ? "warn" : s === "loading" ? "muted" : "ok");
  const stateText = (s) => (s === "down" ? "not reachable" : s === "nostats" ? "online · no node stats" : s === "busy" ? "online · busy, no figures" : s === "unsure" ? "online · not seen for a moment" : s === "loading" ? "loading…" : s === "quiet" ? "no figures yet" : "online");
  const hasStats = (n) => n && (n.state === "ok" || n.state === "unsure");
  const mk = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  // ---- the land: coarse continent outlines [lon, lat, ...], rasterised once to a 2° grid
  const POLYS = [
    [-168,66,-162,70,-140,70,-125,70,-95,72,-80,73,-62,66,-55,52,-66,45,-70,42,-76,35,-81,31,-80,25,-82,28,-84,30,-90,29,-97,27,-97,22,-92,18,-87,21,-88,16,-83,10,-78,8,-80,7,-86,12,-92,15,-105,20,-110,24,-112,30,-117,32,-121,35,-124,40,-124,47,-130,55,-140,60,-152,58,-165,55,-160,60,-166,62],
    [-73,78,-60,82,-30,83,-20,80,-20,70,-40,60,-50,62,-55,68,-70,76], [-24,64,-14,64,-14,66.5,-22,66.5],
    [-80,8,-72,12,-62,10,-52,5,-35,-5,-38,-13,-41,-22,-48,-26,-53,-34,-58,-38,-65,-42,-68,-50,-70,-55,-74,-50,-73,-40,-71,-30,-70,-18,-76,-14,-81,-5,-80,0,-77,4],
    [-10,36,-9,43,-2,44,-4,48,2,51,8,54,10,57,5,58,5,62,14,68,25,71,40,68,45,68,60,70,70,73,80,73,100,78,115,74,140,72,160,70,180,68,180,65,170,60,160,55,163,60,155,59,142,59,135,54,141,48,130,42,127,38,126,35,122,40,118,38,122,30,120,23,110,20,108,15,109,11,105,9,100,13,99,8,103,1,98,8,98,16,94,17,90,22,86,20,80,15,77,8,73,17,70,22,66,25,57,25,56,27,50,30,48,29,51,24,56,26,59,22,52,16,43,13,39,21,35,28,34,31,35,36,27,37,26,40,23,38,22,37,19,42,13,45,18,40,16,38,12,42,8,44,3,43,-1,37,-6,36],
    [-17,21,-16,28,-10,30,-6,36,10,37,11,33,20,31,32,31,34,28,38,18,43,12,51,12,49,6,40,-3,40,-15,35,-24,32,-29,27,-34,20,-35,18,-32,15,-27,12,-17,13,-8,9,-1,9,4,5,6,-4,5,-8,4,-13,8,-17,14],
    [44,-25,47,-25,50,-15,49,-12,44,-17], [-5,50,1,51,2,53,-2,57,-5,59,-6,56,-3,54,-5,52], [-10,52,-6,52,-6,55,-9,55],
    [130,31,136,34,140,35,142,40,141,45,145,44,140,41,138,37,132,35], [95,5,106,-6,104,-5,98,2], [109,2,117,7,119,1,116,-4,110,-3],
    [105,-6,115,-8,114,-9,106,-7], [131,-1,141,-3,150,-10,143,-9,138,-8], [120,18,122,18,126,7,125,6,121,13],
    [114,-22,122,-18,130,-12,137,-12,136,-15,141,-11,146,-19,153,-26,150,-37,141,-38,135,-35,131,-31,116,-35,114,-26],
    [172,-34,178,-38,174,-41,171,-45,167,-46,172,-41],
  ];
  const HOLES = [[-95,58,-82,56,-77,62,-80,66,-90,64], [47,37,54,37,53,45,47,46], [27,41,41,41,41,46,28,46]];
  const pip = (p, x, y) => {
    let c = false;
    for (let i = 0, j = p.length - 2; i < p.length; j = i, i += 2) {
      const xi = p[i], yi = p[i + 1], xj = p[j], yj = p[j + 1];
      if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) c = !c;
    }
    return c;
  };
  const MASK = new Uint8Array(180 * 90);
  for (let gy = 0; gy < 90; gy++) for (let gx = 0; gx < 180; gx++) {
    const lon = -179 + gx * 2, lat = -89 + gy * 2;
    let land = lat < -68;
    for (let k = 0; !land && k < POLYS.length; k++) land = pip(POLYS[k], lon, lat);
    if (land) for (const hole of HOLES) if (pip(hole, lon, lat)) land = false;
    MASK[gy * 180 + gx] = land ? 1 : 0;
  }
  const isLand = (lat, lon) => MASK[clamp(Math.floor((lat + 90) / 2), 0, 89) * 180 + ((Math.floor((lon + 180) / 2) % 180) + 180) % 180] === 1;
  const spheres = {};
  const sphere = (N) => {
    if (spheres[N]) return spheres[N];
    const ga = Math.PI * (3 - Math.sqrt(5)), d = { n: N, x: new Float32Array(N), y: new Float32Array(N), z: new Float32Array(N), land: new Uint8Array(N) };
    for (let i = 0; i < N; i++) {
      const y = 1 - ((i + 0.5) / N) * 2, r = Math.sqrt(1 - y * y), th = i * ga, x = Math.cos(th) * r, z = Math.sin(th) * r;
      d.x[i] = x; d.y[i] = y; d.z[i] = z; d.land[i] = isLand(Math.asin(y) / DEG, Math.atan2(x, z) / DEG) ? 1 : 0;
    }
    return (spheres[N] = d);
  };
  const llVec = (lat, lon) => [Math.cos(lat * DEG) * Math.sin(lon * DEG), Math.sin(lat * DEG), Math.cos(lat * DEG) * Math.cos(lon * DEG)];
  const STEPS = 56;
  const arcs = new Map();
  const buildArc = (a, b) => {
    const k = `${a.lat},${a.lon}|${b.lat},${b.lon}`;
    if (arcs.has(k)) return arcs.get(k);
    const A = llVec(a.lat, a.lon), B = llVec(b.lat, b.lon);
    const om = Math.max(1e-4, Math.acos(clamp(A[0] * B[0] + A[1] * B[1] + A[2] * B[2], -1, 1)));
    const lift = 0.05 + (0.16 * om) / Math.PI, pts = new Float32Array((STEPS + 1) * 3);
    for (let i = 0; i <= STEPS; i++) {
      const t = i / STEPS, s1 = Math.sin((1 - t) * om) / Math.sin(om), s2 = Math.sin(t * om) / Math.sin(om), hh = 1 + lift * Math.sin(Math.PI * t);
      for (let c = 0; c < 3; c++) pts[i * 3 + c] = (A[c] * s1 + B[c] * s2) * hh;
    }
    arcs.set(k, pts);
    return pts;
  };
  const sprites = {};
  const glow = (c) => {
    if (sprites[c]) return sprites[c];
    const s = document.createElement("canvas"); s.width = s.height = 64;
    const g = s.getContext("2d"), gr = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    gr.addColorStop(0, hexA(c, 0.9)); gr.addColorStop(0.18, hexA(c, 0.45)); gr.addColorStop(0.5, hexA(c, 0.12)); gr.addColorStop(1, hexA(c, 0));
    g.fillStyle = gr; g.fillRect(0, 0, 64, 64);
    return (sprites[c] = s);
  };
  const overlaps = (a, b) => a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y;
  const free = (r, list) => !list.some((o) => overlaps(r, o));
  const softText = (ctx, text, x, y, c, alpha) => {
    ctx.globalAlpha = alpha; ctx.shadowColor = "rgba(10,8,14,.95)"; ctx.shadowBlur = 4;
    ctx.fillStyle = c; ctx.fillText(text, x, y); ctx.fillText(text, x, y);
    ctx.shadowBlur = 0; ctx.shadowColor = "transparent"; ctx.globalAlpha = 1;
  };

  // ---- the card's parts
  root.replaceChildren();
  const canvas = mk("canvas", "mg-canvas"), ctx = canvas.getContext("2d");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", "Mesh globe: the hubs and the round trips between them; drag to turn");
  const sumEl = mk("div", "mg-sum"), hubsEl = mk("div", "mg-hubs"), empty = mk("div", "mg-empty", "No status from yo-mesh on this server");
  root.append(canvas, sumEl, hubsEl, empty);
  const scrim = mk("div", "mg-scrim"), card = mk("div", "mg-nc");
  card.setAttribute("role", "dialog");
  card.setAttribute("aria-label", "Hub details");
  document.body.append(scrim, card);

  const G = { view: null, nodes: [], pairs: [], total: {}, W: 460, H: 330, cx: 230, cy: 165, R: 100, zone: { top: 30, bottom: 260 },
    yaw: 0.2, pitch: 0.5, vyaw: 0, spin: 0.13, spinNow: reduced ? 0 : 0.13, hover: false, drag: null, focus: null, hot: null,
    proj: {}, pulses: [], acc: {}, t: 0, onScreen: true, d: sphere(1900), big: false, dpr: 1 };
  G.sx = new Float32Array(G.d.n); G.sy = new Float32Array(G.d.n); G.sz = new Float32Array(G.d.n); G.bk = new Int8Array(G.d.n);
  const node = (id) => G.nodes.find((n) => n.id === id);
  const pair = (a, b) => G.pairs.find((p) => (p.a === a && p.b === b) || (p.a === b && p.b === a));
  // What a hub's card shows: the hub, the others' cities and states, its round trips, the total and the range.
  const cardKey = (id) => JSON.stringify([node(id), G.nodes.map((m) => [m.id, m.city, m.state]),
    G.pairs.filter((p) => p.a === id || p.b === id).map((p) => [p.a, p.b, p.rtt && Math.round(p.rtt), p.down]), G.total, G.view?.span]);

  // ---- layout: the summary line on top, the hub row at the bottom, the globe between them
  const layoutFor = (avail, count, room = 0, headH = 22) => {
    const W = Math.max(240, avail), big = W >= 600, cols = Math.max(1, Math.min(count || 1, 4)), rows = Math.max(1, Math.ceil((count || 1) / 4));
    const natural = big ? Math.round(clamp(W * 0.6, 380, 470)) + (rows - 1) * 78 : Math.round(Math.max(300, W * 0.72)) + (rows - 1) * 66;
    // The card's whole height where its row is higher (another card taller), up to half as much again.
    const H = Math.round(clamp(room, natural, natural * 1.5));
    const hubH = (big ? 60 : 52) * rows + (rows - 1) * 10, zoneTop = headH + 4, hubTop = H - hubH, zoneBottom = hubTop - 6;
    const R = Math.min((zoneBottom - zoneTop) / 2 / 1.1, (W - 40) / 2 / 1.12);
    return { W, H, natural, big, cols, cx: W / 2, cy: (zoneTop + zoneBottom) / 2 + R * 0.04, R, zone: { top: zoneTop, bottom: zoneBottom }, hubTop };
  };
  let lastLayout = "";
  const layout = () => {
    const headH = Math.max(22, Math.ceil(sumEl.offsetHeight || 0));
    const L = layoutFor(Math.round(root.clientWidth || 460), G.nodes.length, Math.round(root.clientHeight), headH), key = `${L.W}/${L.H}/${L.cols}/${headH}`;
    if (key === lastLayout) return;
    lastLayout = key;
    Object.assign(G, { W: L.W, H: L.H, cx: L.cx, cy: L.cy, R: L.R, zone: L.zone, big: L.big });
    // Its own height a minimum only: the card grows it (flex) where its row is higher; a resize lays it out again.
    root.style.height = "";
    root.style.minHeight = `${L.natural}px`;
    root.classList.toggle("lg", L.big);
    root.classList.toggle("nr", L.W < 420 || L.W / L.cols < 125);  // narrow columns: the leader by its ring alone
    hubsEl.style.top = `${L.hubTop}px`;
    root.dataset.zoneTop = L.zone.top;  // where the globe's drawing starts: under the header (the page test reads it)
    hubsEl.style.gridTemplateColumns = `repeat(${L.cols}, minmax(0, 1fr))`;
    canvas.style.width = `${L.W}px`; canvas.style.height = `${L.H}px`;
    resize();
    kick();
  };
  const resize = () => { G.dpr = DPR(); canvas.width = Math.round(G.W * G.dpr); canvas.height = Math.round(G.H * G.dpr); };

  // ---- interaction
  const local = (e) => { const r = canvas.getBoundingClientRect(); return { x: ((e.clientX - r.left) * G.W) / (r.width || 1), y: ((e.clientY - r.top) * G.H) / (r.height || 1) }; };
  const inDisc = (p) => { const dx = p.x - G.cx, dy = p.y - G.cy, r = G.R * 1.12; return dx * dx + dy * dy < r * r; };
  const hit = (p, rad) => {
    let best = null, bd = rad * rad;
    for (const n of G.nodes) { const q = G.proj[n.id]; if (!q || q.occ) continue; const d = (q.x - p.x) ** 2 + (q.y - p.y) ** 2; if (d < bd) { bd = d; best = n.id; } }
    return best;
  };
  const setHot = (id) => {
    if (G.hot === id) return;
    G.hot = id;
    hubsEl.classList.toggle("dim", !!id);
    for (const c of hubsEl.children) c.classList.toggle("hot", c.dataset.id === id);
    kick();
  };
  const focusNode = (id) => {
    const n = node(id);
    if (!n) return;
    let d = -n.lon * DEG - G.yaw; d = (((d + Math.PI) % TAU) + TAU) % TAU - Math.PI;
    const tp = clamp(n.lat * DEG * 0.75, -1.1, 1.1);
    if (reduced) { G.yaw += d; G.pitch = tp; kick(); return; }
    G.focus = { y0: G.yaw, y1: G.yaw + d, p0: G.pitch, p1: tp, t: 0 }; G.vyaw = 0;
    kick();
  };
  canvas.addEventListener("touchstart", (e) => { const t = e.touches[0]; if (t && inDisc(local(t))) e.preventDefault(); }, { passive: false });
  canvas.addEventListener("touchmove", (e) => { if (G.drag) e.preventDefault(); }, { passive: false });
  canvas.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") G.hover = true; });
  canvas.addEventListener("pointerleave", (e) => {
    if (e.pointerType !== "mouse") return;
    G.hover = false; canvas.classList.remove("onnode");
    if (!NC.pinned && NC.id) NC.closeSoon(); else if (!NC.id) setHot(null);
    kick();
  });
  canvas.addEventListener("pointerdown", (e) => {
    const p = local(e);
    if (e.pointerType !== "mouse" && !inDisc(p)) { if (NC.id) NC.close(); return; }
    canvas.setPointerCapture(e.pointerId);
    G.drag = { x: p.x, y: p.y, moved: 0, t: performance.now() };
    G.vyaw = 0; G.focus = null; canvas.classList.add("dragging");
    kick();
  });
  canvas.addEventListener("pointermove", (e) => {
    const p = local(e);
    if (G.drag) {
      const dx = p.x - G.drag.x, dy = p.y - G.drag.y, at = performance.now(), dt = Math.max(1, at - G.drag.t) / 1000, k = 1 / G.R;
      G.drag.moved += Math.abs(dx) + Math.abs(dy);
      G.yaw += dx * k; G.pitch = clamp(G.pitch + dy * k, -1.25, 1.25);
      G.vyaw = G.vyaw * 0.6 + ((dx * k) / dt) * 0.4;
      G.drag.x = p.x; G.drag.y = p.y; G.drag.t = at;
      if (G.drag.moved > 6 && !NC.pinned && NC.id) NC.closeSoon();
      kick();
      return;
    }
    if (e.pointerType === "mouse") {
      const id = hit(p, 16);
      canvas.classList.toggle("onnode", !!id);
      if (id) NC.open(id, false); else if (!NC.pinned && NC.id) NC.closeSoon();
    }
  });
  canvas.addEventListener("pointerup", (e) => {
    if (!G.drag) return;
    const tap = G.drag.moved < 8;
    G.drag = null; canvas.classList.remove("dragging");
    if (reduced || tap) G.vyaw = 0;
    if (tap) { const id = hit(local(e), e.pointerType === "mouse" ? 16 : 26); if (id) NC.open(id, true); else if (NC.id) NC.close(); }
    kick();
  });
  canvas.addEventListener("pointercancel", () => { G.drag = null; canvas.classList.remove("dragging"); });

  // ---- motion
  const update = (dt) => {
    G.t += dt;
    const paused = G.hover || NC.id || G.drag || reduced || G.hot;
    G.spinNow += ((paused ? 0 : G.spin) - G.spinNow) * (1 - Math.exp(-dt * 2.5));
    if (G.focus) {
      const f = G.focus; f.t = Math.min(1, f.t + dt / 0.85); const e = easeInOut(f.t);
      G.yaw = f.y0 + (f.y1 - f.y0) * e; G.pitch = f.p0 + (f.p1 - f.p0) * e;
      if (f.t >= 1) G.focus = null;
    } else if (!G.drag) {
      G.yaw += (G.vyaw + G.spinNow) * dt; G.vyaw *= Math.exp(-dt * 3.2);
      if (!G.hover && !NC.id) G.pitch += (0.5 - G.pitch) * (1 - Math.exp(-dt * 0.6));
    }
    if (reduced) { G.pulses = []; return; }
    const total = G.total.yos || 0;
    for (const pr of G.pairs) {
      const A = node(pr.a), B = node(pr.b);
      if (!hasStats(A) || !hasStats(B) || !total) continue;
      const k = pr.a + "|" + pr.b, rate = (6 * ((A.yos || 0) + (B.yos || 0))) / total / 2;
      G.acc[k] = (G.acc[k] == null ? Math.random() : G.acc[k]) + dt * rate;
      while (G.acc[k] >= 1) { G.acc[k] -= 1; packet(pr, Math.random() < (A.yos || 0) / ((A.yos || 0) + (B.yos || 0) || 1) ? 1 : -1); }
    }
    for (const p of G.pulses) p.t += dt * p.speed;
    G.pulses = G.pulses.filter((p) => p.t < 1 && hasStats(node(p.pr.a)) && hasStats(node(p.pr.b)));
  };
  const packet = (pr, dir) => {
    if (G.pulses.length < 60) G.pulses.push({ pr, t: 0, dir, speed: ((0.6 * 110) / (pr.rtt || 150)) * (0.92 + Math.random() * 0.16) });
  };
  const rot = (x, y, z, out) => {
    const ca = Math.cos(G.yaw), sa = Math.sin(G.yaw), cp = Math.cos(G.pitch), sp = Math.sin(G.pitch);
    const x1 = x * ca + z * sa, z1 = z * ca - x * sa;
    out[0] = x1; out[1] = y * cp - z1 * sp; out[2] = y * sp + z1 * cp; return out;
  };
  const arcPoint = (pr, i, out) => { const p = pr.pts; rot(p[i * 3], p[i * 3 + 1], p[i * 3 + 2], out); out[0] = G.cx + out[0] * G.R; out[1] = G.cy - out[1] * G.R; return out; };
  const hidden = (px, py, z) => { if (z >= 0) return false; const dx = px - G.cx, dy = py - G.cy; return dx * dx + dy * dy < G.R * G.R; };

  // ---- drawing
  const draw = () => {
    const R = G.R, cx = G.cx, cy = G.cy, d = G.d, n = d.n, W = G.W, H = G.H;
    ctx.setTransform(G.dpr, 0, 0, G.dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    if (!G.nodes.length) return;
    let g = ctx.createRadialGradient(cx - R * 0.35, cy - R * 0.4, R * 0.1, cx, cy, R * 1.02);
    g.addColorStop(0, hexA(COL.accent, 0.085)); g.addColorStop(1, hexA(COL.accent, 0.015));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.fill();
    g = ctx.createRadialGradient(cx, cy, R * 0.9, cx, cy, R * 1.14);
    g.addColorStop(0, hexA(COL.accent, 0)); g.addColorStop(0.42, hexA(COL.accent, 0.1)); g.addColorStop(1, hexA(COL.accent, 0));
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, R * 1.14, 0, TAU); ctx.fill();
    const ca = Math.cos(G.yaw), sa = Math.sin(G.yaw), cp = Math.cos(G.pitch), sp = Math.sin(G.pitch);
    const B = 10, sx = G.sx, sy = G.sy, sz = G.sz, bk = G.bk;
    for (let i = 0; i < n; i++) {
      const x = d.x[i], y = d.y[i], z = d.z[i], x1 = x * ca + z * sa, z1 = z * ca - x * sa;
      const y2 = y * cp - z1 * sp, z2 = y * sp + z1 * cp;
      sx[i] = cx + x1 * R; sy[i] = cy - y2 * R; sz[i] = z2;
      bk[i] = z2 <= 0 ? -1 : Math.min(B - 1, (z2 * B) | 0);
    }
    const base = (R / 100) * (2200 / n) ** 0.5;
    ctx.fillStyle = COL.land; ctx.globalAlpha = 0.05; ctx.beginPath();
    { const r = base * 0.42; for (let i = 0; i < n; i++) if (bk[i] === -1 && d.land[i]) { ctx.moveTo(sx[i] + r, sy[i]); ctx.arc(sx[i], sy[i], r, 0, TAU); } }
    ctx.fill();
    for (let b = 0; b < B; b++) {
      const zc = (b + 0.5) / B;
      ctx.fillStyle = COL.ocean; ctx.globalAlpha = 0.05 + 0.24 * zc; ctx.beginPath();
      for (let i = 0; i < n; i++) if (bk[i] === b && !d.land[i]) { const r = base * (0.28 + 0.42 * sz[i]); ctx.moveTo(sx[i] + r, sy[i]); ctx.arc(sx[i], sy[i], r, 0, TAU); }
      ctx.fill();
      ctx.fillStyle = COL.land; ctx.globalAlpha = 0.16 + 0.84 * Math.pow(zc, 1.25); ctx.beginPath();
      for (let i = 0; i < n; i++) if (bk[i] === b && d.land[i]) { const r = base * (0.42 + 1.02 * sz[i]); ctx.moveTo(sx[i] + r, sy[i]); ctx.arc(sx[i], sy[i], r, 0, TAU); }
      ctx.fill();
    }
    ctx.globalAlpha = 1;
    const v = [0, 0, 0];
    for (const nd of G.nodes) { const p = llVec(nd.lat, nd.lon); rot(p[0], p[1], p[2], v); G.proj[nd.id] = { x: cx + v[0] * R, y: cy - v[1] * R, z: v[2], occ: v[2] < 0 }; }
    ctx.save(); ctx.beginPath(); ctx.rect(0, G.zone.top, W, G.zone.bottom - G.zone.top); ctx.clip();
    drawArcs(); drawPulses();
    ctx.restore();
    drawNodes(); drawLabels();
    if (NC.id) NC.follow();
  };
  const drawArcs = () => {
    const q = [0, 0, 0], prev = [0, 0, 0], s = clamp(G.R / 110, 0.8, 1.5);
    ctx.lineCap = "round";
    for (const pr of G.pairs) {
      const touches = G.hot && (G.hot === pr.a || G.hot === pr.b);
      let c = pr.color, width = pr.width * s, alpha = G.hot ? (touches ? 1 : 0.3) : 0.78;
      if (pr.down) { c = COL.red; alpha *= 0.55; width = 1.1; ctx.setLineDash([3, 4]); } else ctx.setLineDash([]);
      ctx.strokeStyle = c;
      for (const pass of [0, 1, 2]) {
        if (pass === 2 && pr.down) continue;
        ctx.lineWidth = pass === 2 ? width * 3.2 : width;
        ctx.globalAlpha = pass === 1 ? alpha : alpha * 0.12;
        ctx.beginPath();
        arcPoint(pr, 0, prev); let ph = hidden(prev[0], prev[1], prev[2]);
        for (let i = 1; i <= STEPS; i++) {
          arcPoint(pr, i, q); const hh = hidden(q[0], q[1], q[2]);
          if ((pass === 0) === (hh || ph)) { ctx.moveTo(prev[0], prev[1]); ctx.lineTo(q[0], q[1]); }
          prev[0] = q[0]; prev[1] = q[1]; prev[2] = q[2]; ph = hh;
        }
        ctx.stroke();
      }
    }
    ctx.setLineDash([]); ctx.globalAlpha = 1;
  };
  const drawPulses = () => {
    const a = [0, 0, 0], b = [0, 0, 0], s = G.R / 115;
    for (const p of G.pulses) {
      const spr = glow(p.pr.color), dim = G.hot && G.hot !== p.pr.a && G.hot !== p.pr.b ? 0.3 : 1;
      for (let k = 0; k < 5; k++) {
        const t = p.t - k * 0.02; if (t < 0) break;
        const fi = (p.dir > 0 ? t : 1 - t) * STEPS, i0 = Math.min(STEPS - 1, Math.floor(fi)), f = fi - i0;
        arcPoint(p.pr, i0, a); arcPoint(p.pr, i0 + 1, b);
        const x = a[0] + (b[0] - a[0]) * f, y = a[1] + (b[1] - a[1]) * f, z = a[2] + (b[2] - a[2]) * f;
        if (hidden(x, y, z)) continue;
        const fade = Math.sin(Math.PI * clamp(p.t, 0, 1)) ** 0.6 * dim, size = (k ? 7 - k : 15) * s;
        ctx.globalAlpha = fade * (k ? 0.5 - k * 0.08 : 1);
        ctx.drawImage(spr, x - size / 2, y - size / 2, size, size);
        if (!k) { ctx.fillStyle = "#fff"; ctx.globalAlpha = fade * 0.95; ctx.beginPath(); ctx.arc(x, y, 1.15 * Math.max(1, s), 0, TAU); ctx.fill(); }
      }
    }
    ctx.globalAlpha = 1;
  };
  const drawNodes = () => {
    const order = G.nodes.slice().sort((a, b) => G.proj[a.id].z - G.proj[b.id].z), k = clamp(G.R / 110, 0.85, 1.4);
    for (const nd of order) {
      const q = G.proj[nd.id], c = stateColor(nd.state), vis = q.occ ? 0.16 : 0.45 + 0.55 * clamp(q.z * 1.6, 0, 1);
      const sc = (q.occ ? 0.6 : 0.75 + 0.35 * clamp(q.z, 0, 1)) * k, hot = G.hot === nd.id;
      // The halo and its dashed ring grow with the ping p90 (60 ms small, 460 ms and more the largest).
      const ping = hasStats(nd) && nd.pingP90 != null ? clamp((nd.pingP90 - 60) / 400, 0, 1) : null;
      const hs = ping != null ? 14 + 30 * ping : 22, hcol = ping != null ? pingColor(ping) : c;
      ctx.globalAlpha = vis * (hot ? 1 : 0.8);
      const size = hs * sc * (hot ? 1.2 : 1);
      ctx.drawImage(glow(hcol), q.x - size, q.y - size, size * 2, size * 2);
      if (ping != null && !q.occ) {
        ctx.globalAlpha = vis * 0.7; ctx.strokeStyle = hexA(hcol, 0.8); ctx.lineWidth = 1; ctx.setLineDash([2, 3]);
        ctx.beginPath(); ctx.arc(q.x, q.y, (5 + 12 * ping) * sc, 0, TAU); ctx.stroke(); ctx.setLineDash([]);
      }
      if (!reduced && nd.state !== "down" && !q.occ) {
        const ph = (G.t * 0.55 + nd.seed * 0.13) % 1;
        ctx.strokeStyle = c; ctx.lineWidth = 1; ctx.globalAlpha = vis * (1 - ph) * 0.45;
        ctx.beginPath(); ctx.arc(q.x, q.y, (4 + ph * 15) * sc, 0, TAU); ctx.stroke();
      }
      if (nd.role === "leader" && nd.state !== "down") {
        const a0 = reduced ? 0 : G.t * 1.4;
        ctx.globalAlpha = vis; ctx.strokeStyle = COL.accent; ctx.lineWidth = 1.7; ctx.lineCap = "round";
        for (let j = 0; j < 3; j++) { ctx.beginPath(); ctx.arc(q.x, q.y, 10 * sc, a0 + (j * TAU) / 3, a0 + (j * TAU) / 3 + 1.4); ctx.stroke(); }
        const ax = q.x + Math.cos(-a0 * 0.7) * 14 * sc, ay = q.y + Math.sin(-a0 * 0.7) * 14 * sc;
        ctx.fillStyle = COL.accent; ctx.beginPath(); ctx.arc(ax, ay, 1.6 * sc, 0, TAU); ctx.fill();
        ctx.globalAlpha = vis * 0.28; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(q.x, q.y, 14 * sc, 0, TAU); ctx.stroke();
      }
      ctx.globalAlpha = vis; ctx.fillStyle = c; ctx.beginPath(); ctx.arc(q.x, q.y, (hot ? 4.3 : 3.5) * sc, 0, TAU); ctx.fill();
      ctx.fillStyle = "#fff"; ctx.globalAlpha = vis * 0.85; ctx.beginPath(); ctx.arc(q.x - 0.6 * sc, q.y - 0.6 * sc, 1.2 * sc, 0, TAU); ctx.fill();
      if (nd.state === "down") {
        ctx.strokeStyle = COL.card; ctx.lineWidth = 1.3; ctx.globalAlpha = vis; const r = 1.8 * sc;
        ctx.beginPath(); ctx.moveTo(q.x - r, q.y - r); ctx.lineTo(q.x + r, q.y + r); ctx.moveTo(q.x + r, q.y - r); ctx.lineTo(q.x - r, q.y + r); ctx.stroke();
      }
      if (hot) { ctx.globalAlpha = vis; ctx.strokeStyle = "#ffffffcc"; ctx.lineWidth = 1.2; ctx.beginPath(); ctx.arc(q.x, q.y, 18 * sc, 0, TAU); ctx.stroke(); }
    }
    ctx.globalAlpha = 1;
  };
  // The cities first, then the round trips on the front arcs; each tries a few places, and stays out where all collide.
  const drawLabels = () => {
    const W = G.W, z = G.zone, placed = [{ x: 0, y: 0, w: W, h: z.top - 2 }, { x: 0, y: z.bottom + 2, w: W, h: G.H }];
    const inside = (r) => r.x >= 4 && r.x + r.w <= W - 4, k = clamp(G.R / 110, 0.85, 1.4);
    for (const n of G.nodes) { const q = G.proj[n.id]; if (!q.occ) placed.push({ x: q.x - 7 * k, y: q.y - 7 * k, w: 14 * k, h: 14 * k }); }
    // The front arcs, as small boxes: a city's name is never put on one (9 Dec: "Tokyo" under its arc).
    const arcs = [], am = [0, 0, 0];
    for (const pr of G.pairs) for (let i = 1; i < STEPS; i += 2) {
      arcPoint(pr, i, am);
      if (am[2] > 0.02 && !hidden(am[0], am[1], am[2])) arcs.push({ x: am[0] - 3, y: am[1] - 3, w: 6, h: 6 });
    }
    const fs = G.big ? 11.5 : 10.5;
    ctx.font = `600 ${fs}px ${FONT}`; ctx.textBaseline = "middle"; ctx.textAlign = "left";
    const cities = G.nodes.filter((n) => G.proj[n.id].z > -0.12).sort((a, b) => (b.id === G.hot) - (a.id === G.hot) || G.proj[b.id].z - G.proj[a.id].z);
    for (const n of cities) {
      const q = G.proj[n.id], w = ctx.measureText(n.city).width, h = fs + 3, gap = 15 * k;
      const spots = [[q.x - w / 2, q.y - gap - h + 3], [q.x + gap, q.y - h / 2], [q.x - gap - w, q.y - h / 2], [q.x - w / 2, q.y + gap - 3]];
      // Off the arcs where it can be; else the first free spot, still on its plate above them.
      const spot = spots.find(([x, y]) => { const r = { x: x - 4, y, w: w + 8, h }; return inside(r) && free(r, placed) && free(r, arcs); })
        || spots.find(([x, y]) => { const r = { x: x - 4, y, w: w + 8, h }; return inside(r) && free(r, placed); });
      if (spot) {
        const [x, y] = spot, r = { x: x - 4, y, w: w + 8, h };
        placed.push(r);
        const a = clamp((q.z + 0.12) / 0.35, 0, 1) * (G.hot && G.hot !== n.id ? 0.5 : 1);
        ctx.globalAlpha = a * 0.82; ctx.fillStyle = "rgba(16,13,22,0.88)";
        ctx.beginPath(); ctx.roundRect ? ctx.roundRect(r.x, r.y, r.w, r.h, 4) : ctx.rect(r.x, r.y, r.w, r.h); ctx.fill(); ctx.globalAlpha = 1;
        softText(ctx, n.city, x, y + h / 2, n.state === "ok" ? COL.text : stateColor(n.state), a);
      }
    }
    const rs = G.big ? 10.5 : 9.5;
    ctx.font = `600 ${rs}px ${FONT}`;
    const m = [0, 0, 0], m2 = [0, 0, 0];
    const front = G.pairs.map((pr) => { arcPoint(pr, STEPS / 2, m); return { pr, z: m[2] }; }).filter((o) => o.z > 0.08)
      .sort((a, b) => (b.pr.a === G.hot || b.pr.b === G.hot) - (a.pr.a === G.hot || a.pr.b === G.hot) || b.z - a.z);
    for (const { pr } of front) {
      if (!pr.down && pr.rtt == null) continue;
      const text = pr.down ? "timeout" : `${Math.round(pr.rtt)} ms`, w = ctx.measureText(text).width, h = rs + 3;
      const touches = !G.hot || G.hot === pr.a || G.hot === pr.b;
      let done = false;
      for (const ti of [28, 24, 32, 20, 36]) {
        arcPoint(pr, ti, m); arcPoint(pr, ti + 1, m2);
        if (hidden(m[0], m[1], m[2]) || m[2] < 0.05) continue;
        let nx = -(m2[1] - m[1]), ny = m2[0] - m[0]; const l = Math.hypot(nx, ny) || 1; nx /= l; ny /= l;
        for (const side of [1, -1]) {
          const off = (6 + pr.width * 1.5) * side, lx = m[0] + nx * (off + side * h * 0.35), ly = m[1] + ny * (off + side * h * 0.35);
          const r = { x: lx - w / 2 - 2, y: ly - h / 2, w: w + 4, h };
          if (!inside(r) || !free(r, placed)) continue;
          placed.push(r);
          softText(ctx, text, lx - w / 2, ly, pr.down ? COL.red : pr.color, clamp((m[2] - 0.05) / 0.3, 0, 1) * (touches ? 0.95 : 0.35));
          done = true; break;
        }
        if (done) break;
      }
    }
    ctx.textBaseline = "alphabetic";
  };

  // ---- the hub's card (a popover beside the hub; a bottom sheet on a phone)
  const NC = { id: null, pinned: false, timer: 0, key: "",
    get sheet() { return mqSheet.matches; },
    open(id, pinned) {
      clearTimeout(this.timer);
      const changed = this.id !== id, was = this.pinned;
      this.id = id; this.pinned = pinned || (this.pinned && !changed) || this.sheet;
      setHot(id);
      card.classList.toggle("sheet", this.sheet); card.classList.toggle("pinned", this.pinned);
      scrim.classList.toggle("show", this.sheet);
      if (changed || was !== this.pinned || !card.classList.contains("show")) this.render();
      this.follow();
      requestAnimationFrame(() => card.classList.add("show"));
      kick();
    },
    closeSoon() { clearTimeout(this.timer); this.timer = setTimeout(() => this.close(), 140); },
    close() {
      clearTimeout(this.timer);
      setHot(null);
      card.classList.remove("show", "pinned"); scrim.classList.remove("show");
      this.id = null; this.pinned = false; this.key = "";
      kick();
    },
    follow() {
      if (!this.id || this.sheet) return;
      const q = G.proj[this.id]; if (!q) return;
      const r = canvas.getBoundingClientRect(), px = r.left + (q.x * r.width) / G.W, py = r.top + (q.y * r.height) / G.H;
      const w = card.offsetWidth, h = card.offsetHeight, vw = document.documentElement.clientWidth, vh = window.innerHeight;
      let left = px + 24; if (left + w > vw - 10) left = px - 24 - w;
      card.style.left = `${clamp(left, 10, Math.max(10, vw - w - 10)).toFixed(1)}px`;
      card.style.top = `${clamp(py - h * 0.3, 10, Math.max(10, vh - h - 10)).toFixed(1)}px`;
    },
    render() {
      const n = node(this.id); if (!n) return this.close();
      this.key = cardKey(this.id);
      const st = hasStats(n), on = n.state !== "down", D = "–", v = (x) => (st ? x : D), view = G.view;
      const row = (k, val, c) => { const r = mk("div"), b = mk("b", null, val); if (c) b.style.color = c; r.append(mk("span", null, k), b); return r; };
      const sec = (title, sub, rows, wide) => {
        const s = mk("div", `sec${wide ? " wide" : ""}`), h4 = mk("h4", null, title);
        if (sub) h4.append(mk("small", null, sub));
        const kv = mk("div", "kv"); kv.append(...rows); s.append(h4, kv); return s;
      };
      const chip = (cls, text, dot) => { const c = mk("span", `chip ${cls || ""}`.trim()); if (dot) c.append(mk("span", "dot")); c.append(text); return c; };
      const pp = (a) => (a ? `${fmt(a[1])} / ${fmt(a[2])} ms` : D);
      const head = mk("div", "hd2"), left = mk("div", "hl"), ttl = mk("div", "ttl"), chips = mk("div", "chips");
      const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      icon.setAttribute("viewBox", "0 0 24 24"); icon.setAttribute("class", "mg-ico"); icon.setAttribute("aria-hidden", "true");
      for (const [tag, attrs] of [["circle", { cx: 12, cy: 12, r: 9 }], ["ellipse", { cx: 12, cy: 12, rx: 3.8, ry: 9 }], ["path", { d: "M3.5 9h17M3.5 15h17" }]]) {
        const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
        for (const [a, val] of Object.entries(attrs)) e.setAttribute(a, val);
        icon.append(e);
      }
      ttl.append(icon, mk("span", null, n.city), mk("small", null, [n.id, n.zone, on ? n.ver : null].filter((x, i, a) => x && a.indexOf(x) === i).join(" · ")));
      if (n.role) chips.append(chip(n.role === "leader" ? "leader" : "", n.role));
      chips.append(chip(stateCls(n.state), stateText(n.state), true));
      if (st && n.serving != null) chips.append(chip(n.serving ? "ok" : "warn", n.serving ? "serving" : "not serving"));
      if (n.cf) chips.append(chip(n.cf === "active" ? "" : "bad", `cloudflared ${on ? n.cf : "down"}`));
      left.append(ttl, chips);
      const big = mk("div", "bign"), share = view?.total.yos ? (100 * (n.yos || 0)) / view.total.yos : null;
      big.append(mk("div", "n", n.yos != null ? fmt(n.yos) : D),
        mk("div", `s${n.yos != null ? "" : " mut"}`, n.yos != null ? `${share == null ? "–" : share.toFixed(1)} % of ${fmt(view.total.yos)} Yos, ${view.span}` : n.state === "down" ? "not reachable" : n.state === "loading" ? "loading…" : "sends no node stats"));
      head.append(left, big);
      const chart = mk("div", "chart"), cv = mk("canvas"), axis = mk("div", "axis"), legend = mk("span", "lg");
      const key = (cls, text) => { const s = mk("span"); s.append(mk("i", cls), text); return s; };
      legend.append(key(null, "Yos in / h"), key("b", "Yos out / h"));
      axis.append(mk("span", null, "24 hours ago"), legend, mk("span", null, "now"));
      chart.append(cv, axis);
      const others = G.nodes.filter((m) => m.id !== n.id);
      const up = st && n.since ? Math.max(0, Math.round(Date.now() / 1000 - n.since)) : null;
      const cols = mk("div", "cols");
      cols.append(
        sec("Traffic · 24 h", null, [row("Yos in", v(fmt(n.taken.reduce((a, b) => a + b, 0)))), row("Yos out", v(fmt(n.fetched.reduce((a, b) => a + b, 0)))),
          row("Requests", v(fmt(n.req))), row("HTTP 4xx", v(fmt(n.e4))), row("Errors", v(fmt(n.errs)), st && n.errs > 300 ? COL.yellow : ""),
          row("Photo data", n.gb != null && st ? `${n.gb.toFixed(2)} GB` : D)]),
        sec("Latency", ` p50 / p90, ${view?.pingSpan || ""}`, [row("Ping", pp(n.ping)), row("Phone ↔ CF", pp(n.client)), row("CF ↔ node", pp(n.edge)),
          ...MESH_REGIONS.filter(([r]) => n.regions?.[r]).map(([r, label]) => row(`Ping, ${label}`, pp(n.regions[r]))),
          row("Yo send", pp(n.send)), row("Answers", n.ping ? fmt(n.ping[0]) : D),
          // From the Cloudflare data centre a request came in through to this node: small once each app goes to its
          // nearest node (Oy spec 4.1 Relay).
          row("CF entry → node", n.km ? `${fmt(n.km[1])} / ${fmt(n.km[2])} / ${fmt(n.km[3])} km` : D)]),
        sec("Health", null, [row("CPU", st && n.cpu != null ? `${Math.round(n.cpu)} %${n.cores ? ` · ${n.cores} ${n.cores > 1 ? "cores" : "core"}` : ""}` : D),
          row("RAM · Disk", st && n.ramPct != null ? `${n.ramPct} · ${n.diskPct ?? "–"} %` : D, st && n.diskPct > 80 ? COL.yellow : ""),
          row("Uptime", up != null ? `${Math.floor(up / 3600)} h ${Math.floor((up % 3600) / 60)} m · ${n.restarts ?? 0}×` : D, st && n.restarts ? COL.yellow : ""),
          row("Verify warn.", v(n.verify ?? D), st && n.verify ? COL.yellow : ""),
          row("Backup", n.backup === "problem" ? "problem" : n.backup === "ok" ? "ok" : D, n.backup === "problem" ? COL.red : "")]),
        sec("Mesh", null, [row("Raft lag", v(n.lag ?? D), st && n.lag ? COL.yellow : ""),
          row("Leader heard", st ? (n.role === "leader" ? "self" : n.heard == null ? D : `${fmt(n.heard)} ms ago`) : D),
          ...others.map((m) => { const p = pair(n.id, m.id); return row(`RTT → ${m.city}`, p?.down ? "timeout" : p?.rtt != null ? `${Math.round(p.rtt)} ms` : D, p?.down ? COL.red : p?.rtt != null ? latColor(p.rtt) : ""); })]));
      const close = mk("button", "x", "×");
      close.type = "button"; close.setAttribute("aria-label", "Close");
      close.addEventListener("click", () => this.close());
      const parts = [mk("div", "grab"), close, head, chart, cols];
      if (n.error && n.state !== "ok") parts.push(mk("div", "err", n.error));
      card.replaceChildren(...parts);
      drawChart(cv, n);
    },
  };
  document.addEventListener("pointerdown", (e) => {
    if (!NC.id || !NC.pinned || card.contains(e.target) || e.target === canvas || hubsEl.contains(e.target)) return;
    NC.close();
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && NC.id) NC.close(); });
  scrim.addEventListener("click", () => NC.close());
  mqSheet.addEventListener?.("change", () => { if (NC.id) NC.close(); });
  const drawChart = (cv, n) => {
    const dpr = DPR(), w = Math.max(200, cv.parentNode.clientWidth || 348), h = 78, c = cv.getContext("2d");
    cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr); cv.style.height = `${h}px`;
    c.setTransform(dpr, 0, 0, dpr, 0, 0);
    const top = 5, bot = h - 3, L = 2, Rr = w - 2;
    c.strokeStyle = "rgba(255,255,255,.05)"; c.lineWidth = 1;
    for (let k = 0; k < 4; k++) { const y = Math.round(top + ((bot - top) * k) / 3) + 0.5; c.beginPath(); c.moveTo(L, y); c.lineTo(Rr, y); c.stroke(); }
    const max = Math.max(1, ...n.taken, ...n.fetched) * 1.14;
    if (!hasStats(n) || max <= 1.14) {
      c.setLineDash([3, 4]); c.strokeStyle = hexA(stateColor(n.state), 0.5);
      c.beginPath(); c.moveTo(L, bot - 1); c.lineTo(Rr, bot - 1); c.stroke(); c.setLineDash([]);
      c.font = `500 11px ${FONT}`; c.fillStyle = COL.muted; c.textAlign = "center";
      c.fillText(hasStats(n) ? "no Yos in 24 h" : stateText(n.state), w / 2, h / 2 + 2);
      return;
    }
    const step = (Rr - L) / 24, X = (i) => L + step * (i + 0.5), Y = (val) => bot - ((bot - top) * val) / max;
    c.fillStyle = hexA(COL.green, 0.26);
    n.fetched.forEach((val, i) => { const bw = step * 0.56, y = Y(val); c.fillRect(X(i) - bw / 2, y, bw, bot - y); });
    const g = c.createLinearGradient(0, top, 0, bot); g.addColorStop(0, hexA(COL.green, 0.22)); g.addColorStop(1, hexA(COL.green, 0));
    c.beginPath(); c.moveTo(X(0), bot); n.taken.forEach((val, i) => c.lineTo(X(i), Y(val))); c.lineTo(X(23), bot); c.closePath(); c.fillStyle = g; c.fill();
    c.beginPath(); n.taken.forEach((val, i) => (i ? c.lineTo(X(i), Y(val)) : c.moveTo(X(i), Y(val))));
    c.strokeStyle = COL.green; c.lineWidth = 1.7; c.lineJoin = "round"; c.stroke();
    n.taken.forEach((val, i) => { c.beginPath(); c.arc(X(i), Y(val), i === 23 ? 3.2 : 1.8, 0, TAU); c.fillStyle = i === 23 ? COL.green : COL.card; c.fill(); c.lineWidth = 1.3; c.strokeStyle = COL.green; c.stroke(); });
    const pk = n.taken.indexOf(Math.max(...n.taken));
    c.font = `600 10px ${FONT}`; c.fillStyle = COL.muted; c.textAlign = pk > 18 ? "right" : "left";
    c.fillText(`peak ${fmt(n.taken[pk])}/h`, X(pk) + (pk > 18 ? -7 : 7), Y(n.taken[pk]) + 3);
  };

  // ---- the hub row and the summary line
  const hubCol = (n) => {
    const c = mk("div", "hc"), leader = n.role === "leader" && n.state !== "down";
    c.dataset.id = n.id; c.tabIndex = 0; c.setAttribute("role", "button"); c.setAttribute("aria-label", `${n.city}: ${stateText(n.state)}`);
    const c1 = mk("div", "c1"), dot = mk("span", `dot ${stateCls(n.state)}${leader ? " leader" : ""}`);
    c1.append(dot, mk("span", "city", n.city));
    if (leader) c1.append(mk("span", "ldr", "leader"));
    c.append(c1);
    const bar = mk("div", "bar"), fill = mk("i");
    bar.append(fill);
    if (!hasStats(n)) {
      c.append(mk("div", `m ${stateCls(n.state)}`, n.state === "down" ? "not reachable" : n.state === "loading" ? "loading…" : "no node stats"), bar);
    } else {
      const share = G.total.yos ? (100 * (n.yos || 0)) / G.total.yos : null, pc = mk("div", "pc", share == null ? "–" : `${share.toFixed(0)}%`);
      c.setAttribute("aria-label", `${n.city}: ${stateText(n.state)}, ${pc.textContent}, ${fmt(n.yos)} Yos`);
      fill.style.width = `${share || 0}%`;
      c.append(pc, bar);
    }
    c.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse" && !NC.sheet && !NC.pinned) NC.open(n.id, false); });
    c.addEventListener("pointerleave", () => { if (!NC.pinned && NC.id === n.id) NC.closeSoon(); });
    c.addEventListener("click", () => { focusNode(n.id); NC.open(n.id, true); });
    c.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); focusNode(n.id); NC.open(n.id, true); } });
    if (n.id === G.hot) c.classList.add("hot");
    return c;
  };
  let drawnRow = "";
  // Keep the summary control mounted across live updates so focus and open details survive.
  const info = mk("button", "mg-info", "i"), detail = mk("div", "mg-detail");
  info.type = "button";
  info.setAttribute("aria-label", "Mesh latency and distance");
  detail.id = "mesh-latency";
  info.setAttribute("aria-controls", detail.id);
  const showDetail = (open) => {
    detail.hidden = !open;
    info.setAttribute("aria-expanded", String(open));
  };
  showDetail(false);
  info.addEventListener("click", () => showDetail(detail.hidden));
  info.addEventListener("blur", () => showDetail(false));
  info.addEventListener("keydown", (e) => { if (e.key === "Escape") showDetail(false); });
  const unit = (...parts) => { const u = mk("span", "mg-u"); u.append(...parts); return u; };
  const renderRow = () => {
    const t = G.total;
    if (!sumEl.contains(info)) sumEl.append(mk("div", "mg-main"), info, detail);
    sumEl.firstChild.replaceChildren(unit(mk("b", null, fmt(t.yos)), " Yos"),
      unit(mk("b", null, t.gb == null ? "–" : t.gb.toFixed(1)), " GB"), mk("span", "span", G.view.span));
    const regions = MESH_REGIONS.filter(([r]) => t.regions?.[r]);
    detail.replaceChildren(mk("div", null, G.view.pingSpan), unit("Ping p90 ", mk("b", null, `${fmt(t.ping)} ms`)),
      ...regions.map(([r, label]) => unit(`${label} `, mk("b", null, `${fmt(t.regions[r][2])} ms`))));
    if (t.km) detail.append(mk("div", null, "CF → node · p50 / p90 / p99"), mk("b", null, `${t.km.slice(1).map(fmt).join(" / ")} km`));
    layout();
    const key = JSON.stringify([G.nodes.map((n) => [n.id, n.state, n.role, n.yos, n.city]), t.yos]);
    if (key === drawnRow) return;
    drawnRow = key;
    const focused = hubsEl.contains(document.activeElement) ? document.activeElement.dataset.id : null;
    hubsEl.replaceChildren(...G.nodes.map(hubCol));
    if (focused) [...hubsEl.children].find((c) => c.dataset.id === focused)?.focus({ preventScroll: true });
    hubsEl.classList.toggle("dim", !!G.hot);
  };

  // ---- the loop: frames while something moves, the card on screen and the tab visible; none otherwise
  let raf = 0, lastFrame = 0;
  const moving = () => !reduced || G.drag || G.focus || Math.abs(G.vyaw) > 1e-3;
  const frame = (at) => {
    raf = 0;
    const dt = Math.min(0.05, lastFrame ? (at - lastFrame) / 1000 : 0); lastFrame = at;
    if (DPR() !== G.dpr) resize();
    update(dt);
    if (G.onScreen || NC.id) draw();
    if (document.visibilityState === "visible" && G.onScreen && moving()) raf = requestAnimationFrame(frame);
    else lastFrame = 0;
  };
  const kick = () => { if (!raf && document.visibilityState === "visible") raf = requestAnimationFrame(frame); };
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState !== "visible") { if (raf) cancelAnimationFrame(raf); raf = 0; lastFrame = 0; } else kick();
  });
  mqReduce.addEventListener?.("change", (e) => { reduced = e.matches; G.spinNow = reduced ? 0 : G.spinNow; kick(); });
  if ("IntersectionObserver" in window) new IntersectionObserver((es) => es.forEach((e) => { G.onScreen = e.isIntersecting; kick(); })).observe(root);
  if ("ResizeObserver" in window) new ResizeObserver(() => layout()).observe(root); else addEventListener("resize", layout);

  return {
    // The view (meshGlobeView), or null: nothing known of the mesh here.
    set(view) {
      G.view = view;
      G.nodes = view?.nodes || [];
      G.total = view?.total || {};
      G.pairs = (view?.pairs || []).map((p) => {
        const A = node(p.a), B = node(p.b);
        return { ...p, pts: buildArc(A, B), color: latColor(p.rtt), width: p.rtt == null ? 1.2 : 1 + 3 * clamp((250 - p.rtt) / 160, 0, 1) };
      });
      G.pulses = G.pulses.filter((p) => G.pairs.some((q) => q.a === p.pr.a && q.b === p.pr.b));
      for (const p of G.pulses) p.pr = G.pairs.find((q) => q.a === p.pr.a && q.b === p.pr.b);
      root.classList.toggle("none", !G.nodes.length);
      empty.hidden = !!G.nodes.length;
      layout();
      if (view) renderRow(); else { sumEl.replaceChildren(); hubsEl.replaceChildren(); drawnRow = ""; }
      if (NC.id) { const n = node(NC.id); if (!n) NC.close(); else if (cardKey(NC.id) !== NC.key) NC.render(); }
      kick();
    },
    // A Yo the live stream says `id` took: a packet from it along one of its lines.
    yo(id) {
      if (reduced || document.visibilityState !== "visible") return;
      const mine = G.pairs.filter((p) => !p.down && (p.a === id || p.b === id));
      const p = mine[Math.floor(Math.random() * mine.length)];
      if (p) { packet(p, p.a === id ? 1 : -1); kick(); }
    },
  };
};
// </mesh-globe>
// @seen-day
// Last seen is kept to the day (the hub's device_seen: a UTC day; the synced row and a node's own: the hour), so it
// shows as a day: "today" and "yesterday" by the UTC day, then the date; "–" without any.
const seenDayOf = (ms, now) => {
  if (!ms) return "–";
  const ago = Math.floor(now / 86400000) - Math.floor(ms / 86400000);
  if (ago <= 0) return "today";
  if (ago === 1) return "yesterday";
  return new Date(ms).toLocaleDateString("en", { day: "numeric", month: "short", timeZone: "UTC",
    ...(new Date(ms).getUTCFullYear() !== new Date(now).getUTCFullYear() ? { year: "numeric" } : {}) });
};
// @end
// @push-state
// An account's push (users.py push_state): a token ("on"), F-Droid's or GitHub's build woken by its own connection
// ("connection"), or none ("off"); true/false from a collector before. Its tag's text and class.
// "con" for connection: the pill stays narrow; its hover says what it is (PUSH_CON_TITLE).
const PUSH_TAGS = { token: ["on", "ok"], connection: ["con", "info"], off: ["off", "muted"] };
const PUSH_CON_TITLE = "Persistent connection: an F-Droid or GitHub build without FCM, no push token, woken by its own connection";
const pushTag = (p) => PUSH_TAGS[p === true ? "token" : p === false || p == null ? "off" : p] || PUSH_TAGS.off;
// The push share (users.py push_share): token of token and off, per platform and all; F-Droid/GitHub builds
// (connection) and bots/CLI are counted apart, never in it.
const pushShareOf = (ps) => {
  const rows = Object.entries(ps?.platforms || {}).map(([p, r]) => ({ platform: p, ...r, share: r.token + r.off ? (100 * r.token) / (r.token + r.off) : null }));
  const sum = (k) => rows.reduce((a, r) => a + r[k], 0), token = sum("token"), off = sum("off");
  return { rows, token, off, connection: sum("connection"), bots: ps?.bots || 0, share: token + off ? (100 * token) / (token + off) : null };
};
// @end
// @stale
// Why an account is stale (users.py is_stale), for its tag and the filter chip.
const staleTitle = (weeks) => `Stale: older than ${weeks ?? 8} weeks, never active after the UTC day it signed up on (last seen, a device added, backup, storage). Shown only, nothing is deleted.`;
// @end
// A crash or error group's title and text from its payload; "expected" ones (known to happen) count but stay hidden:
// the report says so (its severity), or the collector's rules do (users.py EXPECTED_REPORTS, as `d.expected`).
// @diag-info
const diagPayload = (d) => {
  try { return JSON.parse(d.payload) ?? {}; } catch { return d.payload ?? {}; }
};
const diagInfo = (d) => {
  const p = diagPayload(d), domain = p.domain || "", code = String(p.code ?? "");
  let name = p.message || domain || "Error";
  if (/AuthenticationServices|ASAuthorizationError/i.test(domain) && code === "1004") name = "Passkey: request failed";
  if (domain === "NSURLErrorDomain" && code === "-1009") name = "Offline";
  if (domain === "SharedAccess" && code === "35") name = "Shared state busy";
  // The apps' stuck "Offline" (StuckOffline): "running" (on screen past 30 s) or "relaunched" (the app ended in it).
  if (domain === "StuckOffline") name = "Stuck offline";
  if (/^HTTP$/i.test(domain)) name = ({409: "Request conflict", 410: "Resource gone", 429: "Too many requests"})[code]
    || (/^5\d\d$/.test(code) ? "Server error" : "HTTP request failed");
  const title = d.kind === "crash" ? [p.exception, p.termination].filter(Boolean).join(" · ") || "Crash"
    : code ? `${name} (${code})` : name;
  return { title, expected: p.severity === "expected" || d.expected === true };
};
// @diag-trail
// A stuck "Offline" group's reports as text to read: per report its facts line and the app's trail (one event a
// line, "-12.0 s phase active"), newest report first; "" for any other group (its raw JSON says it all).
const diagTrail = (payloads) => {
  const trails = payloads.filter((p) => p && p.domain === "StuckOffline" && p.details);
  return trails.map((p) => [`${p.code || "?"} · ${p.app || "?"} · ${p.os || "?"} · ${p.model || "?"}`,
    String(p.details)].join("\n")).join("\n\n");
};
// @end
// Match the collector's cause key across builds and source line changes.
const diagCause = (d) => {
  const p = diagPayload(d);
  const place = String(p.place ?? "").replace(/^\w+\//, "").replace(/:\d+/g, "");
  return JSON.stringify(d.kind === "crash" ? [d.kind, p.exception ?? "", p.termination ?? ""] : [d.kind, p.domain ?? "", p.code ?? "", place]);
};

if (document.body.classList.contains("login")) {
  const q = location.search, note = $("note");
  if (q.includes("wrong")) { note.textContent = "Wrong user or password."; note.hidden = false; }
  if (q.includes("locked")) { note.textContent = "Too many tries. Wait 15 minutes."; note.hidden = false; }
} else {
  // ---- small helpers ----------------------------------------------------------------------------------------------
  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  };
  const set = (id, text) => { const e = $(id); if (e) e.textContent = text; else console.warn(`no #${id}`); };
  const part = (fn) => { try { fn(); } catch (e) { console.warn(e); } };
  const state = (id, cls) => { $(id).classList.remove("ok", "bad", "warn"); if (cls) $(id).classList.add(cls); };
  // Summarize the four service indicators in the header.
  const SVCS = [["t-hub", "Hub"], ["t-tunnel", "Tunnel"], ["t-bots", "Bots"]];
  // The mesh's services (each node's oy, a learner's tunnel connector), from every node's stats: [svcInfo id, name].
  let MESH_SVCS = [];
  // Each node's own warnings (disk, clock): nodeWarnings.
  let MESH_WARN = [];
  const svcSum = () => {
    const n = $("svc-n");
    if (!n) return;
    const down = SVCS.filter(([id]) => $(id)?.classList.contains("bad")).map(([, name]) => name)
      .concat(MESH_SVCS.filter(([id]) => svcInfo[id]?.ok === false).map(([, name]) => name));
    const known = SVCS.every(([id]) => $(id)?.classList.contains("ok") || svcInfo[id.slice(2)]?.off);
    const failed = srvNow?.failed_units;
    const reboot = srvNow?.reboot?.needed ?? (!updData?.stale && updData?.reboot);
    // Updates colour it only when late (updateState: pending 24 h, a reboot needed 24 h); a new LTS never.
    const upd = updateState(updData, srvNow?.nodes, srvNow?.node_id, srvTime());
    const level = down.length || failed > 0 || upd.level === "bad" ? "bad" : upd.level || MESH_WARN.length ? "warn" : null;
    const healthy = known && failed === 0 && updData && !updData.unavailable;
    n.textContent = level ? "!" : healthy ? "✓" : "–";
    state("c-svc", level);
    $("c-svc").setAttribute("aria-label", ["Status", down.length ? "Down: " + down.join(", ") : known ? "Services running" : "Services unknown", updData?.summary || "Updates unknown", failed > 0 && `${failed} failed units`, reboot && "Reboot needed", ...MESH_WARN.map((w) => `${w.label}: ${w.text}`)].filter(Boolean).join(" · "));
  };
  new MutationObserver(svcSum).observe(document.querySelector(".svcbar") || document.body, { subtree: true, attributes: true, attributeFilter: ["class"] });
  const bytes = (n) => {
    if (n == null) return "–";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(n < 10 && i ? 1 : 0)} ${u[i]}`;
  };
  const rate = (n) => (n == null ? "–" : `${bytes(n)}/s`);
  const num = (n) => (n == null ? "–" : Number(n).toLocaleString());
  const span = (s) => {
    s = Math.floor(s);
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  };
  const date = (ms) => (ms ? new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "–");
  // "5 min", "3 h", "2 days", "3 weeks", "2 months"; the exact time goes in a tooltip.
  const rel = (ms) => {
    if (!ms) return "–";
    const m = Math.max(0, (Date.now() - ms) / 60000), d = m / 1440;
    if (m < 1) return "just now";
    if (m < 60) return `${Math.floor(m)} min`;
    if (d < 1) return `${Math.floor(m / 60)} h`;
    const unit = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
    if (d < 7) return unit(Math.floor(d), "day");
    if (d < 60) return unit(Math.floor(d / 7), "week");
    return unit(Math.floor(d / 30), "month");
  };
  // Last seen counts to the day only (the hub writes it once a day, on purpose).
  const seenDay = (ms) => seenDayOf(ms, Date.now());
  const clock = (ms) => {
    if (!ms) return "";
    const d = new Date(ms), today = new Date().toDateString() === d.toDateString();
    return today ? d.toLocaleTimeString(undefined, { timeStyle: "short" }) : d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
  };
  const cell = (tr, text, cls, title) => {
    const td = tr.insertCell();
    if (text instanceof Node) td.append(text); else td.textContent = text ?? "–";
    if (cls) td.className = cls;
    if (title) hint(td, title);
    return td;
  };
  const tag = (text, cls) => el("span", `tag ${cls || ""}`, text);
  // A name or an id in a table: frosted by the Database widget's eye (a span: a cell's own filter is not drawn by
  // every browser). PII_COL: the columns holding names, ids, keys or someone's words.
  const pii = (text) => el("span", "pii", text);
  const PII_COL = /(^|_)(id|uuid|name|spelling|skeleton|handle|username|key|token|hash|text|title|note|payload|body|commitment)s?($|_)/i;
  // A round tick: done or not; a click toggles it (the change is the caller's).
  const tickButton = (done, label, onToggle) => {
    const b = el("button", `tick${done ? " on" : ""}`);
    b.type = "button";
    b.setAttribute("aria-pressed", String(done));
    b.setAttribute("aria-label", label);
    b.title = done ? "done (click to reopen)" : "mark done";
    b.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7"/></svg>';
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      b.disabled = true;
      try { await onToggle(!done); } finally { b.disabled = false; }
    });
    return b;
  };
  // Initials on a colour picked from the name: the same person, the same colour.
  const avatar = (node, name, team) => {
    node.replaceChildren();
    node.className = node.className.replace(/\bteam\b/, "").trim();
    if (team) { node.classList.add("team"); node.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6h11M9 12h11M9 18h11M3.5 6l1.2 1.2L7 5M3.5 12l1.2 1.2L7 11M3.5 18l1.2 1.2L7 17"/></svg>'; return node; }
    const words = (name || "?").replace(/[^\p{L}\p{N} ]/gu, " ").trim().split(/\s+/);
    node.textContent = ((words[0] || "?")[0] + (words[1] ? words[1][0] : (words[0] || "")[1] || "")).toUpperCase();
    let h = 0;
    for (const c of name || "") h = (h * 31 + c.codePointAt(0)) % 360;
    node.style.setProperty("--h", h);
    return node;
  };
  const postJSON = async (path, data) => {
    const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
    if (!r.ok) throw new Error("Change failed. Try again.");
    return r;
  };

  // ---- the environment shown (an Oy service: its hub, data and nodes), from the admin's configuration (the body's
  // data-envs, the default first); the choice is remembered in this browser; the switcher in the top bar, key 0 the next.
  const ENVS = (() => { try { const e = JSON.parse(document.body.dataset.envs || "[]"); return e.length ? e : null; } catch { return null; } })()
    || [{ name: "live", label: "Live", bots: {}, services: [] }];
  const envOf = (name) => ENVS.find((e) => e.name === name) || ENVS[0];
  // @env-short
  // Short names in the bar (never wrapping): the first environment "Live", a dev one "Dev", each after its label's
  // first word when that names the product ("Yo" → "Yo Live", "Yo dev" → "Yo Dev"); any other its label.
  const envShort = (e, first) => {
    const word = String(e.label || "").trim().split(/\s+/)[0];
    const brand = word && !/^(live|dev)$/i.test(word) && word !== e.name ? word + " " : "";
    return e.short || (e.name === first ? brand + "Live" : /dev/i.test(e.name) ? brand + "Dev" : e.label);
  };
  // @end
  let which = ENVS[0].name, last = null, lastDone = new Set(), incidents = [];
  try { const saved = localStorage.getItem("env"); if (ENVS.some((e) => e.name === saved)) which = saved; } catch {}
  const switchHub = (to) => {
    const i = ENVS.findIndex((e) => e.name === which);
    const next = typeof to === "string" ? to : ENVS[(i + 1) % ENVS.length].name;
    if (next === which) return;
    which = next;
    incidents = [];
    try { localStorage.setItem("env", which); } catch {}
    devAsked = false;
    tick();
    showHub();
    liveConnect();
    if (last) render();
    refresh();
    if (location.pathname === "/support") supportRefresh();
  };
  // The logo names the environment (a click: the next one); the switcher beside it shows them all. Any but the default
  // in the other accent colour, so the default is never mistaken for another.
  function showHub() {
    const env = envOf(which);
    const short = (e) => envShort(e, ENVS[0].name);
    set("hub-word", short(env));
    $("hub-word").classList.toggle("long", short(env).length > 4);
    document.body.classList.toggle("alt-env", which !== ENVS[0].name);
    document.title = `${env.label} · Oy admin`;
    const sw = $("env-switch");
    if (sw) {
      sw.hidden = ENVS.length < 2;
      sw.replaceChildren(...ENVS.map((e) => {
        const b = el("button", e.name === which ? "on" : "", short(e));
        b.type = "button";
        b.setAttribute("role", "tab");
        b.setAttribute("aria-selected", String(e.name === which));
        b.title = `${e.label} (${e.name})`;
        b.addEventListener("click", () => switchHub(e.name));
        return b;
      }));
    }
  }
  showHub();
  $("hub-word").addEventListener("click", () => switchHub());
  const setRange = (r) => {
    if (r === range) return;
    range = r;
    try { localStorage.setItem("range", String(range)); } catch {}
    drawRange();
    if (last) render();
    part(drawGlobe);
  };
  $("range").addEventListener("click", (e) => { const b = e.target.closest("button[data-r]"); if (b) setRange(+b.dataset.r); });

  // ---- server: every three seconds --------------------------------------------------------------------------------
  const serverPercent = (key, percent) => {
    const value = $(`${key}-n`);
    value.textContent = Number.isFinite(percent) ? Math.round(percent) : "–";
    if (Number.isFinite(percent)) value.append(el("small", "", "%"));
    const dial = $(`c-${key}`);
    dial.classList.toggle("filled", percent > 0);
    dial.style.setProperty("--fill", Number.isFinite(percent) ? Math.max(0, Math.min(100, percent)) : 0);
    state(dial.id, percent > 90 ? "bad" : percent > 70 ? "warn" : null);
  };
  // A service chip: its dot; state, uptime, memory, restarts and version in its card.
  const svcInfo = {};
  let srvNow = null, updData = null, meshKept = null;
  const srvTime = () => meshKept?.now || Date.now();  // the servers' clock at their last answer (keepMesh)
  // The tab's title counts only what does not run (a service down), never reports or crash groups.
  const svcDown = {};
  const drawTitle = () => { const n = Object.values(svcDown).filter(Boolean).length, t = `${envOf(which).label} · Oy admin`; document.title = n ? `(${n} down) ${t}` : t; };
  // A unit stopped on purpose (`off`: its node out of rotation, or the tunnel served by connectors on other members)
  // is grey, never down.
  const service = (id, u) => {
    u = u || {};
    const off = u.off || null;
    const ok = off ? null : u.state ? u.state === "active" : null;
    svcDown[id] = ok === false; drawTitle();
    if ($(`t-${id}`)) state(`t-${id}`, ok == null ? null : ok ? "ok" : "bad");
    svcInfo[id] = { ok, off, rows: [
      ["State", off || (ok ? "running" : u.state || "unknown"), off || ok == null ? "" : ok ? "ok" : "bad"],
      ["Up", ok && u.since ? span(Date.now() / 1000 - u.since) : "–"],
      ["Memory", u.memory != null ? bytes(u.memory) : "–"],
      ["Restarts", num(u.restarts || 0), u.restarts ? "warn" : ""],
      ...(u.version ? [["Version", u.version.split(" ")[0]]] : []),
    ] };

  };
  // Each node's oy and tunnel connector as services (oy-node-stats: their states once a minute); a node that does not
  // answer, or whose numbers are older than 3 minutes, is down as a whole, unless the mesh reaches it: then it is only
  // busy (nodeBusy), said as a warning.
  let tunnelNow = null;
  const meshServices = (list) => {
    MESH_SVCS = [];
    const now = srvTime();
    // This node's tunnel connector stopped while the members' connectors (the same tunnel) run: "on" them, not down.
    const fresh = (list || []).filter((n) => !n.unreachable && now - (n.at_ms || 0) <= 180000);
    const runs = fresh.filter((n) => Object.entries(n.units || {}).some(([unit, u]) => /cloudflared/.test(unit) && u.state === "active"));
    if (tunnelNow && tunnelNow.state !== "active" && !tunnelNow.off && runs.length)
      service("tunnel", { ...tunnelNow, off: `on ${runs.map(nodeLabel).join(", ")}` });
    MESH_WARN = nodeWarnings(list, now);
    const reached = meshView(meshKept?.mesh, now)?.nodes;
    for (const n of list || []) {
      const label = nodeLabel(n);
      if (n.unreachable && nodeState(n, reached).online === null) continue;  // nothing known of it yet
      const busy = nodeBusy(n, reached, now);
      if (busy) {
        MESH_WARN.push({ label, text: busy });
        continue;
      }
      if (n.unreachable || now - (n.at_ms || 0) > 180000) {
        const id = `m-${n.id || n.name}`;
        service(id, { state: n.unreachable ? "unreachable" : "stale" });
        MESH_SVCS.push([id, `${label} node`]);
        continue;
      }
      for (const [unit, u] of Object.entries(n.units || {})) {
        const id = `m-${n.id}-${unit}`;
        service(id, u);
        MESH_SVCS.push([id, `${label} ${unit.replace(/\.service$/, "")}`]);
      }
    }
    svcSum();
  };
  // Bots: the selected environment's bot services (its [environment.services] units); the chip hidden without any.
  // OTHER_HUBS: the other environments' hubs on this server, listed in Status.
  let OTHER_HUBS = [];
  // With the services' runner (admin.py service_units): the runner, then each service's instance on this node
  // (users.py service_health), up or linking running, down not; a per-bot fallback unit left stopped is not listed.
  function drawBots(units, hubs) {
    const list = [...(units || [])], here = srvNow?.node_id, health = last?.[which]?.service_health;
    if (list.some((u) => u.runner) && health) {
      for (const s of health.services) {
        const n = s.nodes.find((x) => x.node === here);
        if (n) list.push({ label: s.name, state: n.state === "down" ? "inactive" : "active", sub: n.state === "linking" ? "linking" : n.state === "up" ? "running" : "dead" });
      }
    }
    // A shorter list than before (a service gone): its old rows' down marks go too.
    for (const id of Object.keys(svcDown)) if (/^bot\d+$/.test(id) && +id.slice(3) >= list.length) delete svcDown[id];
    const parts = list.map((u, i) => { service(`bot${i}`, u); return [u.label, svcInfo[`bot${i}`]]; });
    $("t-bots").hidden = !parts.length;
    state("t-bots", !parts.length ? null : parts.some(([, p]) => p?.ok === false) ? "bad" : parts.every(([, p]) => p?.ok) ? "ok" : null);
    svcInfo.bots = { parts };
    OTHER_HUBS = Object.entries(hubs || {}).map(([name, u]) => { service(`hub:${name}`, u); return [`hub:${name}`, `Hub ${envOf(name).label}`]; });
  }
  let meshNow = null, globe = null;
  // The Mesh card: the globe (meshGlobeCard) from yo-mesh's status here, every node's stats (stats.json) and the
  // environment's collected numbers (users.json) in the page's range; the header counts online as its rows do.
  const drawGlobe = () => {
    globe ||= meshGlobeCard($("mesh-globe"));
    const kept = meshKept?.hub === which ? meshKept : null;
    const v = meshGlobeView({ stats: kept?.nodes, mesh: kept && meshNow, h: last?.[which], range, now: srvTime(), backups: envOf(which).backups !== false,
      version: srvNow?.hub?.version || null, here: srvNow?.mesh?.node || null });
    const count = $("mesh-n");
    count.textContent = v ? v.status.text : "–";
    count.className = v ? v.status.cls : "";
    globe.set(v);
  };
  const drawMesh = (m) => { meshNow = meshView(m, srvTime()); drawGlobe(); };
  let statsBusy = false, slowAt = 0, slow = null, typesSeen = "null";
  async function tick() {
    if (document.hidden || statsBusy) return;
    statsBusy = true;
    const hub = which;
    // Every 3 s the server's own figures (a few KB); each node's stats and the server's day and month (once a minute
    // new anyway) every 30 s, kept in between.
    const full = !slow || slow.hub !== hub || Date.now() - slowAt >= 30000;
    let s;
    try {
      const r = await fetch("/stats.json?" + new URLSearchParams({ hub, nodes: full ? "1" : "0" }), { cache: "no-store" });
      if (r.status === 401 || r.status === 403) { location.reload(); return; }
      s = await r.json();
      $("stale").hidden = true;
    } catch { $("stale").hidden = false; return; }
    finally { statsBusy = false; }
    meshKept = keepMesh(meshKept, s, hub);
    const read = s.nodes !== null;  // null: that page could not read the nodes' figures just now: asked again next time
    s.nodes = meshKept.nodes;
    if (full) { slow = { hub, history_day: s.history_day, history_days: s.history_days, table_types: s.table_types }; slowAt = read ? Date.now() : 0; }
    else Object.assign(s, { history_day: slow.history_day, history_days: slow.history_days, table_types: slow.table_types });
    set("host", s.host || "");
    const firstSample = !srvNow;
    srvNow = s;
    // The tables' types came (or changed): the Database widget's icons.
    if (full && JSON.stringify(s.table_types || null) !== typesSeen) { typesSeen = JSON.stringify(s.table_types || null); tablesDrawn = ""; part(drawTables); }
    // The whole mesh's servers where their node stats come in (meshSystem), else this one's.
    const ms = meshSystem(s.nodes, srvTime());
    s.meshSystem = ms;
    const m = s.memory, d = s.disk;
    serverPercent("cpu", ms?.cpu ? ms.cpu.cpu : s.cpu?.percent);
    serverPercent("mem", ms?.mem ? ms.mem.mem : m?.total ? 100 * (m.total - m.available) / m.total : null);
    serverPercent("disk", ms?.disk ? ms.disk.disk : d?.total ? 100 * d.used / d.total : null);
    // Which node each dial shows: the busiest (the network: the mesh's), or this server where there are no node
    // stats; and the node this page runs on, by the environment switcher.
    s.here = s.mesh?.node ? zoneCity(s.mesh.node) : "";
    part(() => {
      const n = ms && ms.rx != null ? { rx_per_s: ms.rx, tx_per_s: ms.tx } : s.network || {};
      // Below 100 KB/s in KB/s ("79K"), from there in Mbit/s with one decimal ("1.4M").
      const k = v => {
        if (v == null) return "–";
        if (v < 100000) return Math.round(v / 1000) + "K";
        let speed = v * 8 / 1e6;
        for (const suffix of ["M", "G", "T"]) {
          if (speed < 999.5) return speed.toFixed(speed < 9.95 ? 1 : 0) + suffix;
          speed /= 1000;
        }
        return "999T+";
      };
      const line = (arrow, value) => {
        const row = el("span");
        row.append(el("small", "", arrow), k(value));
        return row;
      };
      $("net-n").replaceChildren(line("↓", n.rx_per_s), line("↑", n.tx_per_s));
    });
    part(() => {
      const version = s.hub && s.hub.version;
      service("hub", s.hub);
      set("foot-hub", version ? ` · hub ${version.split(" ")[0]}` : "");
    });
    part(() => { tunnelNow = s.tunnel; service("tunnel", s.tunnel); });
    part(() => drawBots(s.services, s.hubs));
    part(() => drawMesh(meshKept.mesh));
    part(() => meshServices(s.nodes));
    if (hub !== which) tick();
    redrawDetail(["server", "svc"]);
    if (firstSample && pinned?.dataset.detail) landing();
  }

  // Updates: a dot in the row (green: all fine, no package updates); a click opens its detail.
  const updates = (u) => {
    const stale = !u || Date.now() / 1000 - u.at > 1800;
    const summary = stale ? "Update data unavailable" : u.apt.error || u.apt.packages == null ? "Package check unavailable"
      : u.apt.packages ? `${u.apt.packages} updates (${u.apt.security} security)` : "Up to date";
    const unavailable = stale || u.apt.error || u.apt.packages == null;
    updData = u ? { ...u, summary, stale, unavailable } : null;
    svcSum();
  };

  // @platforms
  // A person's device platforms (the app's "platform/build"), in the page's order: key and label. The watches: the hub
  // takes `watchos/…` and `wearos/…` builds (users.py DEVICE_PLATFORMS). Each has its colour (app.css `p-<key>`) and icon
  // (ICONS[key]); the Devices bar sorts the bots and the CLI after them.
  const PLATFORMS = [["ios", "iOS"], ["android", "Android"], ["watchos", "Apple Watch"], ["wearos", "Wear OS"]];
  const PLATFORM = Object.fromEntries(PLATFORMS);
  const PLAT_ORDER = [...PLATFORMS.map(([, label]) => label), "Bot", "CLI"];
  // A label's key for its colour: "Apple Watch" is `p-watchos`; a label no platform has, `p-other`.
  const platKey = (label) => ({ Bot: "bot", CLI: "cli" })[label] ?? PLATFORMS.find(([, l]) => l === label)?.[0] ?? "other";
  const onDevice = (app) => PLATFORMS.some(([p]) => String(app || "").startsWith(`${p}/`));
  // @end
  // ---- app builds: the platform word ("iOS", "Android", "Bot"), green when current, yellow when an update is out,
  // plain when unknown; build and current build only in the tooltip. Worked out by the collector: current is the highest
  // iOS build two users report; a build only one user has is "fresh" (counts as current).
  const build = (app) => (app || "").split("/").pop();
  const parse = (app) => {
    const [p, b] = (app || "").split("/");
    return p && /^\d+$/.test(b || "") ? [p, Number(b)] : null;
  };
  // The hub's minimum (YO_MIN_APP, "ios/…"): a build below it is refused by the hub and must update.
  let minApp = [];
  const findNewest = (h) => { minApp = String(h?.min_app || "").split(",").map((m) => parse(m.trim())).filter(Boolean); };
  const appInfo = (app) => last?.app_builds?.[app] || (app ? { label: build(app), state: null, title: app } : null);
  const belowMin = (app) => { const v = parse(app); return !!v && minApp.some((m) => m[0] === v[0] && v[1] < m[1]); };
  // "fresh", "current", "update" or null (unknown, or no app).
  const appState = (app) => (belowMin(app) ? "update" : appInfo(app)?.state || null);
  const appTitle = (app, uid) => {
    const i = appInfo(app);
    return i ? `${i.title}${belowMin(app) ? " · below the hub's minimum: refused, must update" : ""}` : "";
  };

  // ---- small charts (SVG, drawn to the size of their viewBox) ---------------------------------------------------
  const SVG = "http://www.w3.org/2000/svg";
  const svg = (name, attrs) => {
    const e = document.createElementNS(SVG, name);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
    return e;
  };
  const days14 = () => Array.from({ length: 14 }, (_, i) => Math.floor(Date.now() / 86400000) - 13 + i);
  const dayName = (d) => new Date(d * 86400000).toLocaleDateString(undefined, { day: "numeric", month: "short" });
  // The last 24 hours, the current one last: their clock times.
  const hourNames = () => {
    const hour0 = Math.floor(Date.now() / 3600000) - 23;
    return Array.from({ length: 24 }, (_, i) => new Date((hour0 + i) * 3600000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }));
  };
  // One count row: the number, and small bars (one per hour or day, an empty one a faint dash); over the bars, the
  // slot under the pointer or finger shows its time and value in place ("14:00 · 12").
  // CUM: rows whose bars rise with the running total over the range (Media: GB sent so far).
  // The bars of a row in a W x H box: rounded, small gaps, an empty slot a faint dash (also the live strip's).
  const bars = (values, W, H, scale) => {
    const slot = W / values.length, top = scale || Math.max(1, ...values.map((v) => v || 0));
    return values.map((v, i) => {
      const h = v ? Math.max(2, (v / top) * (H - 2)) : 1.5;
      return svg("rect", { x: (i * slot + slot * 0.16).toFixed(1), width: (slot * 0.68).toFixed(1), y: (H - h).toFixed(1), height: h.toFixed(1), rx: 1.2, class: v ? "b" : "b zero" });
    });
  };
  let problemTotals = null;
  const sparkData = {}, FMT = { md: bytes }, CUM = { md: true };
  const spark = (key, big, values, names, tip, title, scale) => {
    if (CUM[key]) { let t = 0; values = values.map((v) => (v == null ? v : (t += v))); }
    if (big !== null) set(`${key}-n`, big === undefined ? "–" : (FMT[key] || num)(big));
    if (title !== undefined) $(`c-${key}`).dataset.tip = title || "";
    $(`${key}-spark`).replaceChildren(...bars(values, 140, 28, scale));
    sparkData[key] = { values, names, tip, scale, fmt: FMT[key] };
  };
  // The one range of Usage and Attention (H: the last hour; 1, 7 or 30 days; 0: since the start), kept in this browser;
  // the switch next to the logo.
  const H = -1;
  const RANGES = [H, 1, 7, 30, 0];
  let range = 7;
  try {
    const saved = localStorage.getItem("range");
    if (saved !== null && RANGES.includes(+saved)) range = +saved;
  } catch {}
  const today0 = () => Math.floor(Date.now() / 86400000);
  // 1H: the last 60 minutes from the hub's per-minute counts (an event's `minutes`, the running minute last), in 12
  // bars of five minutes. What the hub keeps per hour or day only has no 1H value: "–".
  const last60 = (v) => (Array.isArray(v) ? v.slice(-60) : null);
  const fiveMin = () => {
    const m0 = Math.floor(Date.now() / 60000) - 59;
    return Array.from({ length: 12 }, (_, b) => [`${clock((m0 + b * 5) * 60000)} – ${clock((m0 + b * 5 + 5) * 60000)}`, null, null, [0, 1, 2, 3, 4].map((i) => b * 5 + i)]);
  };
  // A list of the last days' values (today last) as a map by UTC day.
  const year = (arr) => (Array.isArray(arr) ? new Map(arr.map((v, i) => [today0() - arr.length + 1 + i, v])) : new Map());
  // A row in the range: the total with its trend against the range before, and bars (a day each; a month each for a
  // year). out: a second count for the hover. bad: more is worse (Attention: red bars, a rise in red).
  // hours: the last 24 hours (the current one last) for the 1-day range: a bar per four hours, the total of those 24 hours;
  // a row without hours (the hub keeps errors per day only) shows today's count and no bars.
  const rangeRow = (key, perDay, word, tip, out, bad, hours, outHours, total, minutes) => {
    if (range === H) {
      // Twelve bars of five minutes; a row the hub keeps per hour or day only: "–", no bars.
      const has = Array.isArray(minutes), m = last60(minutes) || [], slots = fiveMin();
      $(`${key}-spark`).toggleAttribute("hidden", !has);
      const values = has ? slots.map((s) => s[3].reduce((n, i) => n + (m[i] || 0), 0)) : Array(12).fill(null);
      spark(key, has ? values.reduce((n, v) => n + v, 0) : undefined, values, slots.map(([n]) => n), (i, v) => `${(FMT[key] || num)(v)}${word ? ` ${word}` : ""}`, `${tip} · ${has ? "last hour" : "not counted per minute"}`);
      $(`c-${key}`).classList.toggle("bad-up", !!bad);
      return;
    }
    // No bars where there is nothing to draw (a row kept per day only, over the last 24 hours).
    $(`${key}-spark`).toggleAttribute("hidden", range === 1 && !Array.isArray(hours));
    if (range === 1) {
      // Six blocks of four hours, the current one last.
      const h0 = Math.floor(Date.now() / 3600000) - 23, has = Array.isArray(hours);
      const block = (arr) => Array.from({ length: 6 }, (_, b) => arr.slice(-24).slice(b * 4, b * 4 + 4).reduce((n, v) => n + (v || 0), 0));
      const names = Array.from({ length: 6 }, (_, b) => `${clock((h0 + b * 4) * 3600000)} – ${clock((h0 + b * 4 + 4) * 3600000)}`);
      const values = has ? block(hours) : Array(6).fill(null), outs = Array.isArray(outHours) ? block(outHours) : [];
      const now = has ? values.reduce((n, v) => n + v, 0) : perDay?.get(today0()) || 0;
      spark(key, now, values, names, (i, v) => `${(FMT[key] || num)(v)}${word ? ` ${word}` : ""}${out ? ` · ${num(outs[i] || 0)} out` : ""}`, `${tip} · ${has ? "last 24 hours" : "today (per day only)"}`);
      $(`c-${key}`).classList.toggle("bad-up", !!bad);
      return;
    }
    const val = (m, d) => m?.get(d) || 0, sum = (ds, m) => ds.reduce((n, d) => n + val(m, d), 0);
    if (range === 0) {
      // Since the start: from the first day with a count, at most 12 bars of equal length (a week each while that fits).
      const first = Math.min(today0() - 6, ...[...(perDay?.keys() || [])].filter((d) => perDay.get(d) > 0));
      const span = today0() - first + 1, n = Math.min(12, Math.ceil(span / 7)), size = Math.max(7, Math.ceil(span / n));
      const slots = Array.from({ length: Math.ceil(span / size) }, (_, i) => {
        const end = today0() - (Math.ceil(span / size) - 1 - i) * size;
        const ds = Array.from({ length: size }, (_, j) => end - size + 1 + j);
        return [`${dayName(ds[0])} – ${dayName(end)}`, ds];
      });
      const values = slots.map(([, ds]) => sum(ds, perDay)), outs = slots.map(([, ds]) => sum(ds, out));
      const all = total ?? [...(perDay?.values() || [])].reduce((a, v) => a + (v || 0), 0);
      spark(key, all, values, slots.map(([x]) => x), (i, v) => `${(FMT[key] || num)(v)}${word ? ` ${word}` : ""}${out ? ` · ${num(outs[i])} out` : ""}`, `${tip} · since ${dayName(first)}`);
      $(`c-${key}`).classList.toggle("bad-up", !!bad);
      return;
    }
    const days = Array.from({ length: range }, (_, i) => today0() - range + 1 + i), before = days.map((d) => d - range);
    let slots;
    if (range <= 30) slots = days.map((d) => [dayName(d), [d]]);
    else {
      const months = new Map();
      for (const d of days) { const k = new Date(d * 86400000).toLocaleDateString(undefined, { month: "short", year: "2-digit" }); (months.get(k) || months.set(k, []).get(k)).push(d); }
      slots = [...months];
    }
    const values = slots.map(([, ds]) => sum(ds, perDay)), outs = slots.map(([, ds]) => sum(ds, out));
    const now = sum(days, perDay), was = sum(before, perDay);
    spark(key, now, values, slots.map(([n]) => n), (i, v) => `${(FMT[key] || num)(v)}${word ? ` ${word}` : ""}${out ? ` · ${num(outs[i])} out` : ""}`, `${tip} · ${range} days · before: ${(FMT[key] || num)(was)}`);
    const row = $(`c-${key}`);
    row.classList.toggle("bad-up", !!bad);
  };
  // The range's bars as rangeRow draws them: [name, days] each, or for 1 day [name, null, its 4 of the last 24 hours].
  const rangeSlots = (perDay) => {
    if (range === H) return fiveMin();
    if (range === 1) {
      const h0 = Math.floor(Date.now() / 3600000) - 23;
      return Array.from({ length: 6 }, (_, b) => [`${clock((h0 + b * 4) * 3600000)} – ${clock((h0 + b * 4 + 4) * 3600000)}`, null, [0, 1, 2, 3].map((i) => b * 4 + i)]);
    }
    if (range === 0) {
      const first = Math.min(today0() - 6, ...[...(perDay?.keys() || [])].filter((d) => perDay.get(d) > 0));
      const span = today0() - first + 1, size = Math.max(7, Math.ceil(span / Math.min(12, Math.ceil(span / 7)))), n = Math.ceil(span / size);
      return Array.from({ length: n }, (_, i) => {
        const end = today0() - (n - 1 - i) * size, ds = Array.from({ length: size }, (_, j) => end - size + 1 + j);
        return [`${dayName(ds[0])} – ${dayName(end)}`, ds];
      });
    }
    return Array.from({ length: range }, (_, i) => today0() - range + 1 + i).map((d) => [dayName(d), [d]]);
  };
  // A slot's count: its minutes (1H), its hours (1D) or its days. 1H without minutes: null ("–").
  const slotSum = ([, ds, hs, ms], perDay, hours, minutes) => (ms ? (Array.isArray(minutes) ? ms.reduce((n, i) => n + (last60(minutes)[i] || 0), 0) : null)
    : hs ? hs.reduce((n, i) => n + ((hours || []).slice(-24)[i] || 0), 0)
    : ds.reduce((n, d) => n + (perDay?.get(d) || 0), 0));
  const weekStarts = () => Array.from({ length: 28 }, (_, i) => hubNow.week.start + i * 6);
  const weekNames = () => weekStarts().map(h => new Date(h * 3600000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric" }));
  const weekEvent = key => hubNow?.week?.events && (hubNow.week.events[key] || Array(28).fill(0));
  const pctText = (x) => (x == null ? "–" : x > 0 && x < 0.1 ? "< 0.1 %" : `${x >= 99.95 || x < 10 ? x.toFixed(x >= 99.95 || x === 0 ? 0 : 1) : Math.round(x)} %`);
  // Health rows in the counts card, graph only (the value on hover): Delivery (p95 of how long a Yo took to its device),
  // Push (the share the services took), Hub errors (5xx answers), in the range; with nothing counted yet, no bars and
  // "no data yet" in the hover. The rest goes into hovers: Deleted (in the range) and DAU/MAU under Accounts,
  // retention D1/D7/D30 under Yos, crash-free (est.) with Problems.
  // Speed: how long from the hub taking a Yo to the friend's phone having it, in four buckets; the last one is mostly a
  // phone that was offline (the Yo waited at the hub), not a slow hub.
  // The hub's finer buckets past a minute (10 min, 1 h, 6 h, 24 h; latency-slow since then later than a day) fold into
  // "Later" here, so the four stay comparable with the counts from before them.
  const LAT = ["latency-1s", "latency-5s", "latency-60s", "latency-slow"], LAT_LATER = ["latency-10m", "latency-1h", "latency-6h", "latency-24h"];
  const LAT_NAME = ["Within 1 s", "1–5 s", "5–60 s", "Later (phone offline)"];
  let speedData = null, healthData = null, pushData = null;
  const areaSub = {};
  const healthRows = (h, ym, yh, yn) => {
    const span = range === H ? "last hour" : range === 1 ? "last 24 hours" : range ? `${range} days` : "since the start";
    const all = (key) => ym(key), yo = ym("yo-out"), weekly = range === 7 && h.week?.events, names24 = hourNames(), slots = range === 1 ? names24.map((n, i) => [n, null, [i]]) : rangeSlots(yo), names = weekly ? weekNames() : slots.map(([n]) => n);
    const sums = (keys) => weekly ? names.map((_, i) => keys.map(k => h.week.events[k]?.[i] || 0)) : slots.map((s) => keys.map((k) => slotSum(s, all(k), yh(k), yn(k)) || 0));
    const whole = (rows) => rows.reduce((a, r) => a.map((v, i) => v + r[i]), rows[0].map(() => 0));
    const none = (key, what) => { sparkData[key].empty = `No data yet: the hub has counted no ${what} in this range`; $(`c-${key}`).dataset.tip = "no data yet"; };
    // Speed: per bar the share of Yos on the friend's phone within 1 s (higher is better); the hover splits them all.
    const lat = sums([...LAT, ...LAT_LATER]).map((b) => [b[0], b[1], b[2], b.slice(3).reduce((a, v) => a + v, 0)]), latAll = whole(lat), latN = (b) => b.reduce((a, v) => a + v, 0);
    const fast = (b) => (latN(b) ? (100 * b[0]) / latN(b) : 0);
    spark("dl", null, lat.map(fast), names, (i) => (latN(lat[i]) ? `${num(latN(lat[i]))} Yos · ${pctText(fast(lat[i]))} within 1 s` : "no Yos"),
      latN(latAll) ? `${pctText(fast(latAll))} within 1 s` : "", 100);
    speedData = { lat, all: latAll, names, span, slots };
    if (!latN(latAll)) none("dl", "delivered Yos");
    // Push: the share the services took.
    const ps = sums(["push-ok", "push-fail"]), psAll = whole(ps), share = ([ok, bad]) => (ok + bad ? (100 * ok) / (ok + bad) : null);
    spark("ps", null, ps.map((p) => share(p) ?? 0), names,
      (i) => (ps[i][0] + ps[i][1] ? `${pctText(share(ps[i]))} taken · ${num(ps[i][1])} failed of ${num(ps[i][0] + ps[i][1])}` : "no pushes"),
      `Push: taken by APNs, FCM and UnifiedPush · ${pctText(share(psAll))} · ${num(psAll[1])} failed (in Problems) · ${span}`, 100);
    if (!(psAll[0] + psAll[1])) none("ps", "pushes");
    // Push pacing (spec 4.2): kept for the card inside Sent's detail.
    pushData = { sent: ps.map(([a, b]) => a + b), folded: sums(["push-folded"]).map(([n]) => n), paced: sums(["push-paced"]).map(([n]) => n), names, span };
    // Hub errors: 5xx answers per bar (a bar's height its count); their share, 4xx and 429 in the hover.
    const he = sums(["http-5xx", "http", "http-4xx", "http-429"]), heAll = whole(he), rate = ([e, n]) => (n ? (100 * e) / n : 0);
    spark("he", null, he.map(([e]) => e), names,
      (i) => (he[i][1] ? `${num(he[i][0])} 5xx (${pctText(rate(he[i]))}) · ${num(he[i][2])} 4xx · ${num(he[i][3])} 429 of ${num(he[i][1])}` : "no answers"),
      `Hub errors: answers that were 5xx · ${num(heAll[0])} (${pctText(rate(heAll))}) of ${num(heAll[1])} · ${span}`);
    if (!heAll[1]) none("he", "answers");
    // The same by why (the hub's http-5xx:REASON, most first); what a hub from before named no reason for is "not named".
    const heWhy = Object.keys(h.events || {}).filter((k) => k.startsWith("http-5xx:")).map((k) => [k.slice(9), whole(sums([k]))[0]]).filter(([, n]) => n).sort((a, b) => b[1] - a[1]);
    const unnamed = heAll[0] - heWhy.reduce((n, [, v]) => n + v, 0);
    if (unnamed > 0) heWhy.push(["not named", unnamed]);
    $("c-he").classList.add("bad-up");
    // Accounts' detail: DAU/MAU (users seen today of those seen in 30 days) and the accounts deleted in the range.
    const gone = sums(["account-gone"]).reduce((a, [n]) => a + n, 0);
    const dau = h.active_day ?? 0, mau = h.active_month ?? 0, stick = mau ? (100 * dau) / mau : null;
    areaSub.uc = [["DAU / MAU", `${pctText(stick)}`, stick == null ? null : stick / 100], [`Deleted, ${span}`, num(gone), null]];
    // Yos' detail: retention, of the accounts made 1 (7, 30) to 90 days ago those seen that many days after signing up.
    const rt = h.retention || {};
    areaSub.yc = ["d1", "d7", "d30"].map((k) => [`Retention ${k.toUpperCase()}`, rt[k]?.[1] ? pctText((100 * rt[k][0]) / rt[k][1]) : "–", rt[k]?.[1] ? rt[k][0] / rt[k][1] : null]);
    // Problems' detail: crash-free installs (est.) in the range, the installs with a crash against the phones seen in it.
    const cf = h.crash_free?.[String(range)] || null, crashInstalls = cf ? cf[0] : null, seen = cf ? cf[1] : 0;
    const pi = h.problem_installs?.[String(range)] || null, days = { 1: 2, 7: 7, 30: 30, 0: 90 }[range], from = today0() - days + 1;
    // Reports are kept per day: none for the last hour.
    const reports = (kind) => (days ? (h.diagnostic_days || []).filter((r) => r.day >= from && (!kind || r.kind === kind)).reduce((n, r) => n + r.count, 0) : null);
    const cb = h.current_build_installs || null;
    problemTotals = { current: cb ? [[cb[0], cb[1]], [cb[2], cb[3]], [cb[4], cb[5]]] : null, reports: reports(), installs: pi ? pi[1] : null, seen, errInstalls: pi ? pi[0] : null, crashInstalls, platforms: pi ? [["iOS", pi[2], pi[3], pi[4]], ["Android", pi[5], pi[6], pi[7]]] : [] };
    healthData = { span, ps, psAll, psRejected: whole(sums(["push-token-rejected"]))[0], he, heAll, names, crashInstalls, seen, free: crashFree(crashInstalls, seen), gone, dau, mau, stick, heRate: rate(heAll), heWhy };
  };
  // The two chart widgets: a running total over the range (a point an hour, a day, or for Total up to 60 points),
  // ending at the total since the start; a click opens their detail.
  const areaData = {};
  const runningTotal = (perDay, hours, total, week, minutes, first0) => {
    let names, incs, hourStarts, hourEnds;
    const nowH = Math.floor(Date.now() / 3600000);
    if (range === H) {
      // Twelve stretches of five minutes, each named by its end.
      const slots = fiveMin(), m0 = Math.floor(Date.now() / 60000) - 59;
      names = slots.map((_, b) => clock((m0 + b * 5 + 5) * 60000));
      incs = slots.map((s) => slotSum(s, null, null, minutes) || 0);
      hourStarts = slots.map(() => nowH);
      hourEnds = slots.map(() => nowH + 1);
    } else if (range === 1) {
      const h0 = nowH - 23;
      hourStarts = Array.from({ length: 24 }, (_, i) => h0 + i);
      hourEnds = hourStarts.map(h => h + 1);
      names = Array.from({ length: 24 }, (_, i) => clock((h0 + i + 1) * 3600000));
      incs = Array.isArray(hours) ? hours.slice(-24).map((v) => v || 0) : Array(24).fill(0);
    } else if (range === 7 && week) {
      incs = week;
      names = weekNames();
      hourStarts = weekStarts();
      hourEnds = hourStarts.map(h => Math.min(h + 6, nowH));
    } else {
      const first = range ? today0() - range + 1 : first0 ?? Math.min(today0() - 6, ...[...(perDay?.keys() || [])].filter((d) => perDay.get(d) > 0));
      const span = today0() - first + 1, step = Math.max(1, Math.ceil(span / 60)), n = Math.ceil(span / step);
      const ends = Array.from({ length: n }, (_, i) => today0() - (n - 1 - i) * step);
      names = ends.map(dayName);
      hourStarts = ends.map(e => (e + 1 - step) * 24);
      hourEnds = ends.map((e) => Math.min((e + 1) * 24, nowH));
      incs = ends.map((e) => { let t = 0; for (let d = e - step + 1; d <= e; d++) t += perDay?.get(d) || 0; return t; });
    }
    const values = []; let v = total;
    for (let i = incs.length - 1; i >= 0; i--) { values[i] = v; v -= incs[i]; }
    return { names, incs, hourStarts, hourEnds, values: [Math.max(0, v), ...values], labels: [range === H ? "an hour ago" : range === 1 ? "24 hours ago" : "before", ...names] };
  };
  // The hover popup of every chart: the slot under the pointer with its values (text "slot · value · value"; the first
  // line bold), beside the pointer; mark(i) highlights that slot in the chart (-1 when the pointer leaves).
  const tipBox = el("div", "ctip"), closeTip = el("button", "tip-close", "×");
  closeTip.type = "button";
  closeTip.setAttribute("aria-label", "Close card");
  tipBox.hidden = true;
  document.body.append(tipBox);
  // A popup row: the series' colour (a swatch) or a symbol, what it is, its value. A long value (a list
  // of packages) wraps beside its label.
  const tipRow = ({ ico, color, label, sub, value, cls, section, line }) => {
    if (section) return el("div", "tsec", section);
    const r = el("div", `tr${cls ? ` ${cls}` : ""}${typeof value === "string" && value.length > 24 ? " long" : ""}`), mark = el("span", "tm"), l = el("span", "tl", label);
    if (color) { mark.classList.add("sw"); if (line) mark.classList.add("ln"); mark.style.background = color; } else if (ico) mark.append(icon(ico));
    if (sub) l.append(el("small", "tsub", sub));
    r.append(mark, l, el("b", "tv", value));
    return r;
  };
  const SERIES = { "": "var(--ok)", cool: "#5dade2", bad: "#e67e22", acc: "var(--amethyst-soft)" };
  const slotWord = () => (range === H ? "These five minutes" : range === 1 ? "This hour" : range ? "This day" : "This stretch");
  let tipAnchor, tipX, tipY;
  const showTip = (t, x, y, node) => {
    if (typeof t === "string") {
      const [head, ...rest] = t.split(" · ");
      t = { head, note: rest.join(" · ") };
    }
    tipBox.replaceChildren(el("b", "th", t.head), ...(t.def ? [el("span", "tdef", t.def)] : []), ...(t.nodes || []).filter(Boolean), ...(t.rows || []).filter(Boolean).map(tipRow), ...(t.note ? [el("span", "tn", t.note)] : []));
    if (t.action) tipBox.append(t.action);
    tipBox.append(closeTip);
    tipBox.hidden = false;
    tipAnchor = node;
    tipX = x;
    tipY = y;
    fitTip();
  };
  // An element that explains itself: the chart popup instead of a native title; on hover, keyboard focus and tap.
  // t: a text ("head · line · line") or { head, note, rows }.
  // The card a click or tap pins open (a row with something to operate in it); it closes on a click outside or Escape.
  let pinned = null, clearMark;
  const cardTriggers = new WeakSet();
  let preview;
  const cancelPreview = () => {
    if (!preview) return;
    preview = null;
    tipBox.hidden = true;
  };
  const bindPreview = (node, show, leave) => {
    cardTriggers.add(node);
    const schedule = (point, source) => {
      if (pinned) return;
      preview = { node, source };
      show(point);
    };
    const mouse = e => {
      if (pinned || e.pointerType !== "mouse" || e.composedPath().find(el => cardTriggers.has(el)) !== node) return;
      schedule(e, "mouse");
    };
    node.addEventListener("pointerenter", mouse);
    node.addEventListener("pointermove", mouse);
    node.addEventListener("pointerleave", e => {
      if (pinned || e.pointerType !== "mouse") return;
      if (preview?.node === node && preview.source === "mouse") cancelPreview();
      leave?.(-1);
    });
    node.addEventListener("focus", () => {
      if (!node.matches(":focus-visible")) return;
      const r = node.getBoundingClientRect();
      schedule({ clientX: r.left + r.width / 2, clientY: r.top }, "focus");
    });
    node.addEventListener("blur", () => {
      if (preview?.node === node && preview.source === "focus") { cancelPreview(); leave?.(-1); }
    });
  };
  const unpin = (restore = true) => {
    if (restore && pinned?.dataset.detail && location.pathname.startsWith("/detail/")) {
      history.replaceState(null, "", history.state?.from || "/");
    }
    pinned = null;
    clearMark?.(-1);
    clearMark = null;
    tipBox.classList.remove("pin");
    tipBox.hidden = true;
  };
  closeTip.addEventListener("click", unpin);
  const fitTip = () => {
    if (tipBox.hidden) return;
    const r = tipAnchor.getBoundingClientRect(), w = tipBox.offsetWidth, h = tipBox.offsetHeight;
    const clamp = (v, max) => Math.max(8, Math.min(v, max - 8));
    let x = clamp(tipX - w / 2, innerWidth - w), y;
    if (r.top >= h + 16) y = r.top - h - 8;
    else if (innerHeight - r.bottom >= h + 16) y = r.bottom + 8;
    else {
      y = clamp(tipY - h / 2, innerHeight - h);
      if (innerWidth - r.right >= w + 16) x = r.right + 8;
      else if (r.left >= w + 16) x = r.left - w - 8;
      else y = clamp(r.top > innerHeight - r.bottom ? r.top - h - 8 : r.bottom + 8, innerHeight - h);
    }
    tipBox.style.left = x + "px";
    tipBox.style.top = clamp(y, innerHeight - h) + "px";
  };
  new ResizeObserver(fitTip).observe(tipBox);
  window.addEventListener("resize", fitTip);
  const pinCard = (node, show, mark) => {
    if (node.tabIndex < 0 || node.tabIndex == null) node.tabIndex = 0;
    if (!node.matches("button, a[href], input, select")) node.addEventListener("keydown", event => {
      if (event.target !== node || !["Enter", " "].includes(event.key)) return;
      event.preventDefault();
      const r = node.getBoundingClientRect();
      node.dispatchEvent(new MouseEvent("click", { bubbles: true, clientX: r.left + r.width / 2, clientY: r.top }));
    });
    node.addEventListener("click", (event) => {
      if (pinned) return;
      cancelPreview();
      tipBox.classList.add("pin");
      if (show(event) === false) { unpin(); return; }
      if (node.dataset.detail) navigate("/detail/" + node.dataset.detail, { from: location.pathname + location.search });
      pinned = node;
      clearMark = mark;
    });
  };
  const hint = (node, t) => {
    if (!t) return node;
    const tv = () => (typeof t === "function" ? t() : t);
    const at = () => { const r = node.getBoundingClientRect(); showTip(tv(), r.left + r.width / 2, r.top, node); };
    bindPreview(node, e => showTip(tv(), e.clientX, e.clientY, node));
    pinCard(node, at);
    return node;
  };
  document.addEventListener("click", (e) => { if (pinned && !tipBox.contains(e.target) && !pinned.contains(e.target)) unpin(); }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && pinned) unpin(); });
  // The header gauges show server details: CPU, memory and LAN with their history over the range
  // (the bars the detail cards drew), disk with its sizes, updates and services with what they hold.
  const serverSeries = (col) => {
    const s = srvNow || {}, now = Date.now();
    // The server's samples are hourly at the finest: none for the last hour.
    if (range === H) return { values: [], names: [] };
    // One point a day for 7 and 30 days (and Total): its day number stands for its UTC midnight.
    const [pts, size, count] = range === 1 ? [s.history_day || [], 3600000, 24]
      : [(s.history_days || []).map((p) => [p[0] * 86400000, ...p.slice(1)]), 86400000, range || Math.max(1, today0() - (s.history_days?.[0]?.[0] ?? today0()) + 1)];
    const first = Math.floor(now / size) - count + 1, sums = Array.from({ length: count }, () => [0, 0]);
    for (const p of pts) { const k = Math.floor(p[0] / size) - first; if (k >= 0 && k < count) { sums[k][0] += col(p); sums[k][1]++; } }
    return { values: sums.map(([t, n]) => (n ? t / n : null)), names: sums.map((_, k) => (size === 86400000 ? dayName(first + k) : clock((first + k + 1) * size))) };
  };
  const plotWithAxis = (chart, from, to) => {
    const plot = el("div", "tip-plot"), axis = el("div", "chart-axis");
    axis.append(el("span", null, from), el("span", null, to));
    plot.append(chart, axis);
    return plot;
  };
  const historyPlot = (values, names, cls, line = false) => {
    const first = values.findIndex(v => v != null);
    if (first < 0) return el("span", "tn", "No recorded samples in range");
    if (values.filter(v => v != null).length < 3) return null;
    const data = values.slice(first), from = (first ? "since " : "") + names[first];
    if (line) return liveChart({ line: data, from, to: names.at(-1), level: true }, cls);
    return plotWithAxis(sparkBars(data, cls), from, names.at(-1));
  };
  const histNode = (col, fmt) => {
    const { values, names } = serverSeries(col), g = historyPlot(values, names, "cool");
    const latest = values.findLast(v => v != null);
    return [g, tipRow({ label: "Latest sample", value: latest == null ? "–" : fmt(latest) })];
  };
  let problemCard;
  const serverHints = () => {
    hint($("problem-dial"), () => problemCard || { head: "Problems", note: "Waiting for data" });
    const pct = (v) => `${Math.round(v)} %`;
    // Each node's figure under a dial's own (meshSystem), the busiest marked; none on a server without node stats.
    const perNode = (key, fmt) => {
      const ms = srvNow?.meshSystem;
      if (!ms) return srvNow?.here ? [{ label: "Node", value: srvNow.here }] : [];
      const top = ms[key];
      return [{ section: key === "net" ? "Per node (the ring: all together)" : `Per node (the ring: the busiest${top ? `, ${top.label}` : ""})` },
        ...ms.rows.map((r) => ({ label: r.label + (top && r === top ? " ●" : ""), value: fmt(r) }))];
    };
    const sysPct = (k) => (r) => (r[k] == null ? "–" : pct(r[k]));
    hint($("c-cpu"), () => { const s = srvNow || {}, c = s.cpu || {};
      return { cap: 1, head: "CPU", nodes: histNode((p) => p[1] ?? 0, pct), rows: [c.cores ? { label: "Cores", value: String(c.cores) } : null, c.load?.length ? { label: "Load", value: c.load.map((x) => x.toFixed(2)).join(" · ") } : null, s.uptime == null ? null : { label: "Up", value: span(s.uptime) }, ...perNode("cpu", (r) => `${r.cpu == null ? "–" : pct(r.cpu)}${r.load ? ` · load ${r.load[0].toFixed(2)}` : ""}`)] }; });
    hint($("c-mem"), () => { const m = (srvNow || {}).memory, used = m ? m.total - m.available : 0;
      return { cap: 1, head: "Memory", nodes: histNode((p) => p[2] ?? 0, pct), rows: m ? [{ label: "Used", value: `${bytes(used)} of ${bytes(m.total)}` }, m.swap_total ? { label: "Swap", value: bytes(m.swap_total - m.swap_free) } : null, ...perNode("mem", (r) => `${sysPct("mem")(r)}${r.memory ? ` of ${bytes(r.memory.total)}` : ""}`)] : perNode("mem", sysPct("mem")) }; });
    hint($("c-disk"), () => { const d = (srvNow || {}).disk;
      return { cap: 1, head: "Disk", rows: d ? [{ label: "Used", value: bytes(d.used) }, { label: "Free", value: bytes(d.free) }, { label: "Size", value: bytes(d.total) }, ...perNode("disk", (r) => `${sysPct("disk")(r)}${r.diskBytes ? ` of ${bytes(r.diskBytes.total)}` : ""}`)] : [{ label: "Disk", value: "unknown" }] }; });
    hint($("c-net"), () => {
      const n = srvNow?.network || {}, recent = srvNow?.history || [];
      const throughput = (p) => (p[4] || 0) + (p[5] || 0);
      const nodes = histNode(throughput, rate);
      if (recent.length >= 3) {
        const chart = sparkBars(recent.map(throughput), "cool", null);
        const caption = el("span", "tn", "Last hour");
        const readSample = (event) => {
          const rect = chart.getBoundingClientRect();
          const i = Math.floor((event.clientX - rect.left) * recent.length / rect.width);
          const sample = recent[Math.max(0, Math.min(i, recent.length - 1))];
          caption.textContent = `${clock(sample[0])} · ↓${rate(sample[4])} ↑${rate(sample[5])}`;
        };
        chart.addEventListener("pointermove", readSample);
        chart.addEventListener("click", readSample);
        nodes.push(plotWithAxis(chart, clock(recent[0][0]), clock(recent.at(-1)[0])), caption);
      }
      return { cap: 1, head: "LAN", note: "K = KB/s · M = Mbit/s", nodes,
        rows: [{ label: "Down (this server)", value: rate(n.rx_per_s) }, { label: "Up (this server)", value: rate(n.tx_per_s) },
          ...perNode("net", (r) => `↓${rate(r.rx)} ↑${rate(r.tx)}`)] };
    });
    const updateDetails = () => {
      const u = updData;
      if (!u) return { cap: 1, head: "Updates", rows: [{ label: "Collector", value: "unavailable" }] };
      const st = updateState(u, srvNow?.nodes, srvNow?.node_id, srvTime());
      const kernel = !!(u.installed_kernel && u.running_kernel && u.installed_kernel !== u.running_kernel), lts = !!(u.release?.result && !/no new release/i.test(u.release.result));
      const yn = (b) => (b ? "yes" : "no");
      return { cap: 1, head: "Updates", note: u.unavailable ? u.summary : null, rows: [{ label: "Updates", value: u.stale || u.apt.error || u.apt.packages == null ? "unknown" : u.apt.packages ? `${num(u.apt.packages)}${u.apt.security ? ` (${num(u.apt.security)} security)` : ""}${st.here?.oldest_s != null && u.apt.security ? `, oldest ${ageText(st.here.oldest_s)}` : ""}` : "none", cls: st.level === "warn" && st.here?.oldest_s >= UPDATE_LATE_S ? "warn" : "" },
        ...st.late.filter((l) => l.node !== st.here?.node || l.cls === "bad").map((l) => ({ label: l.node, value: l.text, cls: l.cls })),
        { label: "Reboot needed", value: yn(srvNow?.reboot?.needed ?? u.reboot) }, u.reboot_packages?.length ? { label: "Packages", value: u.reboot_packages.join(", ") } : null, { label: "Kernel update", value: yn(kernel) }, { label: "New Ubuntu LTS", value: yn(lts) }] };
    };
    hint($("c-svc"), () => {
      const svcRow = ([id, name]) => {
        const i = svcInfo[id], r = (k) => i?.rows?.find(([n]) => n === k)?.[1], up = r("Up"), row = el("div", "tr"), mark = el("span", "tm");
        mark.append(el("span", `dot ${i?.ok == null ? "" : i.ok ? "ok" : "bad"}`));
        row.append(mark, el("span", "tl", name), el("b", "tv", i?.ok == null ? "unknown" : i.ok ? (up && up !== "–" ? up : "running") : r("State") || "off"));
        if (!i?.rows?.length) return row;
        const detail = el("details", "tip-details"), summary = el("summary");
        summary.append(row);
        detail.append(summary, ...i.rows.map(([label, value, cls]) => tipRow({ label, value, cls })));
        return detail;
      };
      const rows = [["hub", "Hub"], ...OTHER_HUBS, ["tunnel", "Tunnel"], ...(svcInfo.bots?.parts || []).map(([label], i) => [`bot${i}`, label])].map(svcRow);
      const meshRows = MESH_SVCS.length ? [tipRow({ section: "Mesh services" }), ...MESH_SVCS.map(svcRow)] : [];
      if (MESH_WARN.length) meshRows.unshift(tipRow({ section: "Node warnings" }), ...MESH_WARN.map((w) => tipRow({ label: w.label, value: w.text, cls: "warn" })));
      const u = updateDetails(), extra = el("details", "tip-details");
      extra.append(el("summary", null, "Package and release details"));
      extra.addEventListener("toggle", () => {
        if (extra.open && extra.childElementCount === 1) extra.append(...DETAIL.upd());
      });
      return { head: "Status", nodes: [...(srvNow?.here ? [tipRow({ label: "Page served by", value: srvNow.here })] : []), tipRow({ section: "Updates" }), ...u.rows.filter(Boolean).map(tipRow),
        ...(u.note ? [el("span", "tn", u.note)] : []), extra, tipRow({ section: "Services" }), ...rows, tipRow({ label: "Failed units", value: num(srvNow?.failed_units) }), ...meshRows] };
    });
  };
  document.addEventListener("pointerdown", (e) => { if (e.pointerType !== "mouse" && !pinned) cancelPreview(); }, true);
  const hoverTip = (node, count, text, mark) => {
    const slots = () => typeof count === "function" ? count() : count;
    const slotAt = (e, n) => {
      const r = node.getBoundingClientRect();
      return n && r.width ? Math.min(n - 1, Math.max(0, Math.floor((e.clientX - r.left) * n / r.width))) : -1;
    };
    const show = (e) => {
      const n = slots(), i = slotAt(e, n), t = i >= 0 && text(i);
      if (!t) { tipBox.hidden = true; mark?.(-1); return false; }
      mark?.(i);
      const card = typeof t === "string" ? { head: t } : t;
      if (Number(node.dataset.samples ?? n) < 3) {
        showTip(card, e.clientX, e.clientY, node);
        return;
      }
      const chart = node.cloneNode(true);
      chart.removeAttribute("id");
      chart.removeAttribute("hidden");
      chart.querySelectorAll("[id]").forEach(el => el.removeAttribute("id"));
      const first = Number(node.dataset.first || 0);
      if (first > 0 && first < n && chart.classList.contains("spark")) {
        const offset = 140 * first / n;
        chart.setAttribute("viewBox", `${offset} 0 ${140 - offset} 28`);
      }
      chart.querySelectorAll("text.ax").forEach(label => label.remove());
      const plot = plotWithAxis(chart, (first > 0 || node.dataset.since ? "since " : "") + (text(first)?.head || ""), text(n - 1)?.head || "");
      if (node.closest(".area")) plot.classList.add("area", node.closest("#t-uc") ? "c-acc" : "c-green");
      showTip({ ...card, nodes: [plot, ...(card.nodes || [])] }, e.clientX, e.clientY, node);
    };
    bindPreview(node, show, mark);
    pinCard(node, show, mark);
  };
  window.addEventListener("scroll", () => { if (!pinned) cancelPreview(); }, { passive: true, capture: true });
  // The painter of every running-total chart (the overview's two and the details'): bars (each slot's count, between
  // the line's points when there is one point more, else under them; up to half the height under a line), the line with
  // its dots over them, the first and last slot as the axis. Sized to its svg in pixels, so text stays text-sized.
  const paintCombo = (node, { line, line2, bars, from, to, max, level = false, pick = -1, hover = -1 }) => {
    const W = node.clientWidth, H = node.clientHeight;
    if (!W || !H) return;
    const pad = 6, padTop = 14, B = H - 16, between = line && bars && bars.length === line.length - 1;
    const slots = bars ? bars.length : line.length, np = line ? line.length : 0, gap = (W - 2 * pad) / Math.max(1, slots);
    const px = (i) => pad + (between ? i : i + 0.5) * gap, out = [];
    if (bars) {
      const top = max || Math.max(1, ...bars.map((v) => v || 0)), room = (B - padTop) * (line ? 0.55 : 1);
      bars.forEach((v, i) => {
        const h = v ? Math.max(2, (v / top) * room) : 1.5;
        out.push(svg("rect", { x: (pad + i * gap + 0.5).toFixed(1), width: Math.max(0.5, gap - 1).toFixed(1), y: (B - h).toFixed(1), height: h.toFixed(1), rx: 1.5,
          class: `cb${v ? "" : " zero"}${i === pick || (pick < 0 && i === bars.length - 1) ? " now" : ""}` }));
      });
    }
    if (line) {
      const have = line.filter((v) => v != null), lo = level ? 0 : Math.min(...have), hi = Math.max(level ? 1 : -Infinity, ...have);
      const y = (v) => padTop + (B - padTop - 3) * (hi === lo ? 0.5 : 1 - (v - lo) / (hi - lo));
      const pts = line.map((v, i) => (v == null ? null : `${px(i).toFixed(1)},${y(v).toFixed(1)}`)).filter(Boolean);
      if (level && pts.length > 1) out.push(svg("polygon", { class: "level-fill", points: [`${px(0)},${B}`, ...pts, `${px(np - 1)},${B}`].join(" ") }));
      if (pts.length > 1) out.push(svg("path", { class: "line", d: `M${pts.join(" L")}` }));
      const every = Math.max(1, Math.ceil(np / 16));
      line.forEach((v, i) => { if (v != null) out.push(svg("circle", { class: i % every && i !== np - 1 && i !== pick ? "dot hide" : "dot", cx: px(i).toFixed(1), cy: y(v).toFixed(1), r: 2.6 })); });
    }
    // Active share uses the full 0–100 % range and leaves unsampled slots empty.
    if (line2) {
      const have = line2.filter((v) => v != null);
      if (have.length) {
        const y = (v) => padTop + (B - padTop - 3) * (1 - v / 100);
        const pts = [], dots = [];
        line2.forEach((v, i) => {
          if (v == null) return;
          const cx = px(i).toFixed(1), cy = y(v).toFixed(1);
          pts.push(`${line2[i - 1] == null ? "M" : "L"}${cx},${cy}`);
          const visible = line2[i - 1] == null || line2[i + 1] == null || i === pick;
          dots.push(svg("circle", { class: visible ? "dot act" : "dot act hide", cx, cy, r: 2.6 }));
        });
        if (pts.length > 1) out.push(svg("path", { class: "line act", d: pts.join(" ") }));
        out.push(...dots);
      }
    }
    if (hover >= 0) { const hx = (bars ? pad + hover * gap + gap / 2 : px(hover)).toFixed(1); out.push(svg("line", { x1: hx, x2: hx, y1: padTop - 6, y2: B, class: "hmark" })); }
    const ax = (tx, text, anchor) => { const t = svg("text", { x: tx, y: H - 2, "text-anchor": anchor, class: "ax" }); t.textContent = text || ""; return t; };
    node.setAttribute("viewBox", `0 0 ${W} ${H}`);
    node.replaceChildren(svg("line", { x1: pad, x2: W - pad, y1: B, y2: B, stroke: "var(--line)" }), ...out, ax(pad, from, "start"), ax(W - pad, to, "end"));
  };
  // Accounts: the active accounts (the hub's active-48h, hourly, then daily) at the end of each slot; none before sampling began.
  const activeSlots = (d, samples) => d.hourEnds?.map((end, i) => {
    const total = d.values[i + 1];
    let count = null;
    for (const [hour, n] of samples) {
      if (hour > end) break;
      if (hour > d.hourStarts[i]) count = n;
    }
    return count != null && total > 0 ? { count, total, percent: 100 * count / total } : null;
  });
  const drawArea = (key) => {
    const d = areaData[key], node = $(`${key}-svg`);
    if (!d || !node) return;
    const W = node.clientWidth, H = node.clientHeight;
    if (!W || !H) return;
    // A second series: on its own scale (Active over Accounts) or on the same one (Media under Yos, their ratio).
    const o = d.overlay && areaData[d.overlay], same = o && SAME[key];
    // Room above the curve's top (14 px, its max there).
    const combo = COMBO[key], foot = combo ? 16 : 0;
    const both = same ? [...d.values, ...o.values] : d.values, lo = Math.min(...both), hi = Math.max(...both), pad = 6, padTop = 14, n = d.values.length, B = H - foot;
    const x = (i) => pad + (i * (W - 2 * pad)) / Math.max(1, n - 1), y = (v) => padTop + (B - padTop - 3) * (hi === lo ? 0.5 : 1 - (v - lo) / (hi - lo));
    const pts = d.values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
    const fill = svg("path", { class: "fill", d: `M${x(0)},${B} L${pts.join(" L")} L${x(n - 1)},${B} Z` });
    const line = svg("path", { class: "line", d: `M${pts.join(" L")}` });
    const every = Math.max(1, Math.ceil(n / 16));
    const dots = d.values.map((v, i) => svg("circle", { class: i % every && i !== n - 1 ? "dot hide" : "dot", cx: x(i).toFixed(1), cy: y(v).toFixed(1), r: 2.6 }));
    // A second series on its own scale, drawn as a plain line (Active over Accounts).
    const extra = [];
    if (o) {
      // Per slot (one value per point after "before") it starts one point in; else across the width.
      const olo = same ? lo : Math.min(...o.values), ohi = same ? hi : Math.max(...o.values), on = o.values.length, shift = on === n - 1 ? 1 : 0;
      const op = o.values.map((v, i) => `${(shift ? x(i + 1) : pad + (i * (W - 2 * pad)) / Math.max(1, on - 1)).toFixed(1)},${(padTop + (B - padTop - 3) * (ohi === olo ? 0.5 : 1 - (v - olo) / (ohi - olo))).toFixed(1)}`);
      extra.push(svg("path", { class: "line overlay", d: `M${op.join(" L")}` }));
    }
    node.setAttribute("viewBox", `0 0 ${W} ${H}`);
    if (key === "yc" || key === "uc") { paintSeries(node, d, key === "yc" ? "yos" : "acc", areaHover[key] ?? -1); return; }
    if (combo) {
      const hv = areaHover[key] ?? -1;
      paintCombo(node, { line: d.values, line2: d.active && [null, ...d.active.map(slot => slot?.percent)], bars: d.incs, pick: hv, hover: hv, from: range === 1 ? "24 hours ago" : d.names[0], to: range === 1 ? "now" : d.names[d.names.length - 1] });
      return;
    }
    // No numbers in the plot: the total is the title's, the time is on the axis under the bars.
    node.replaceChildren(fill, line, ...extra, ...dots);
  };
  // The Yos card and the Accounts card, each its count per slot as bars and its running total (seriesPlot).
  const paintSeries = (node, d, kind, hover) => {
    const W = node.clientWidth, H = node.clientHeight;
    if (!W || !H) return;
    const p = seriesPlot({ s: d, W, H }), out = [], pick = hover >= 0 ? hover : p.slots - 1;
    for (const b of p.bars) out.push(svg("rect", { x: b.x.toFixed(1), width: b.w.toFixed(1), y: b.y.toFixed(1), height: b.h.toFixed(1), rx: 1.5,
      class: `cb ${kind}${b.v ? "" : " zero"}${b.i === pick ? " now" : ""}` }));
    const pts = p.line.points.filter(Boolean), n = p.line.points.length, every = Math.max(1, Math.ceil(n / 16));
    if (pts.length > 1) out.push(svg("path", { class: `line ${kind}`, d: `M${pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" L")}` }));
    p.line.points.forEach((q, k) => { if (q) out.push(svg("circle", { class: `dot ${kind}${k % every && k !== n - 1 && k !== pick + 1 ? " hide" : ""}`, cx: q[0].toFixed(1), cy: q[1].toFixed(1), r: 2.6 })); });
    if (hover >= 0) { const hx = (p.pad + hover * p.gap + p.gap / 2).toFixed(1); out.push(svg("line", { x1: hx, x2: hx, y1: p.padTop - 6, y2: p.B, class: "hmark" })); }
    const text = (x, y, t, anchor) => { const e = svg("text", { x, y, "text-anchor": anchor, class: "ax" }); e.textContent = t || ""; return e; };
    node.setAttribute("viewBox", `0 0 ${W} ${H}`);
    node.replaceChildren(svg("line", { x1: p.pad, x2: W - p.pad, y1: p.B, y2: p.B, stroke: "var(--line)" }), ...out,
      text(p.pad, H - 2, range === 1 ? "24 hours ago" : d.names[0], "start"), text(W - p.pad, H - 2, range === 1 ? "now" : d.names[d.names.length - 1], "end"));
  };
  // A second series drawn over a chart: Active over Accounts, Media over Yos (on the Yos' scale).
  const OVERLAY = {}, SAME = {}, COMBO = { yc: true, uc: true }, WORD = { yc: "Yos", uc: "accounts" };
  // Each curve's legend, under it: what its two lines are.
  const LEGEND = { yc: [], uc: [] };  // one series a card: no legend, the hover tells the rest
  const areaTips = {}, areaHover = {};
  let sentMode = (() => { try { return localStorage.getItem("sentMode") === "delivered" ? "delivered" : "sent"; } catch { return "sent"; } })();
  // The Sent card's pill: ↑ sent, ↓ delivered.
  const drawSentPill = () => {
    const head = $("t-yc").querySelector(".gh");
    head.querySelector(".pill-toggle")?.remove();
    head.children[1].textContent = sentMode === "sent" ? "Sent" : "Delivered";
    head.children[1].after(pillOf([["sent", "↑", "Sent"], ["delivered", "↓", "Delivered"]], sentMode, (v) => {
      sentMode = v; try { localStorage.setItem("sentMode", v); } catch {}
      if (last) render();
    }));
  };
  const areaChart = (key, total, perDay, hours, today, week, minutes, first) => {
    set(`${key}-n`, num(total));
    if (!areaTips[key] && $(`${key}-svg`)) {
      areaTips[key] = true;
      hoverTip($(`${key}-svg`), () => areaData[key]?.incs?.length || 0, (i) => {
        const d = areaData[key], what = { yc: sentMode === "sent" ? "sent" : "delivered", uc: "signed up" }[key] || "";
        const active = d?.active?.[i];
        const c = key === "uc" ? "var(--amethyst-soft)" : "var(--ok)";
        return d ? { head: d.names[i], rows: [{ section: range === 7 && d.incs.length === 28 ? "These six hours" : slotWord() }, { color: c, label: what[0].toUpperCase() + what.slice(1), value: num(d.incs[i]) },
          { section: "In all" }, { color: c, line: true, label: "Total", value: num(d.values[i + 1]) },
          ...(key === "yc" && sentMode !== "sent" ? [{ section: "One per device; before 2026-11-21 incl. bots" }] : []),
          ...(active ? [{ color: "var(--ok)", line: true, label: "Active", value: `${Math.round(active.percent)} % (${num(active.count)} of ${num(active.total)})` }] : [])] } : "";
      }, (i) => { areaHover[key] = i; drawArea(key); });
    }
    areaData[key] = { ...runningTotal(perDay, hours, total || 0, week, minutes, first), overlay: OVERLAY[key] || null, word: WORD[key] };
    drawArea(key);
    // The growth over the range is the big number (a day: the last 24 hours), the total small under it.
    const grown = range === 1 || !range ? (today ?? 0) : areaData[key].incs.reduce((a, v) => a + v, 0);
    if ($(`${key}-t`)) { set(`${key}-t`, num(grown)); set(`${key}-w`, range === H ? "in 1 h" : range === 7 ? "in 7 d" : range === 30 ? "in 30 d" : "in 24 h"); }
    // Accounts are drawn in the Sent & Accounts card: it again, with them.
    // Under the chart, its activity as bars: per hour (1 day), per six hours (7), per day (30), per stretch of days (Total).
    const st = $(`${key}-strip`), inc = areaData[key].incs, top = Math.max(1, ...inc), sl = 140 / inc.length;
    if (!st) return;
    if (COMBO[key]) {
      st.style.display = "none";
      // The legend under the chart: the two series of each colour.
      if ((LEGEND[key] || []).length && !$(`${key}-area`).nextElementSibling?.classList.contains("cfoot")) {
        const legend = el("div", "cfoot sa-legend");
        for (const [t, c] of LEGEND[key] || []) legend.append(el("span", `key ${c}`, t));
        $(`${key}-area`).after(legend);
      }
      return;
    }
    const bars = inc.map((v, i) => {
      const h = fixedMax ? (v / top) * 26 : v ? Math.max(2, (v / top) * 26) : 1.5;
      return svg("rect", { x: (i * sl + sl * 0.16).toFixed(2), width: (sl * 0.68).toFixed(2), y: (28 - h).toFixed(1), height: h.toFixed(1), rx: 1, class: v ? "b" : "b zero" });
    });
    st.replaceChildren(...bars);
    const names = areaData[key].names, what = { yc: "Yos", uc: "sign-ups" }[key] || "";
    // Two charts, each three parts: the curve with its legend under it, then the bars under a heading of their own
    // (what they count, today's count since UTC midnight on the right) with the first and last slot as their axis.
    let box = st.parentElement;
    if (!box.classList.contains("stripbox")) {
      box = el("div", "stripbox"); st.replaceWith(box); box.append(st, el("span", "sfrom"), el("span", "sto"));
      const legend = el("div", "cfoot");
      for (const [t, c] of LEGEND[key] || []) legend.append(el("span", `key ${c}`, t));
      $(`${key}-area`).after(legend);
      const head = el("div", "shead");
      head.append(el("span", null, { yc: "Sent", uc: "Sign-ups" }[key] || ""), el("b"));
      box.before(head);
    }
    box.previousElementSibling.querySelector("b").textContent = `${num(today ?? 0)} today`;
    box.querySelector(".sfrom").textContent = range === 1 ? clock((Math.floor(Date.now() / 3600000) - 23) * 3600000) : names[0] || "";
    box.querySelector(".sto").textContent = range === 1 || range === H ? "now" : names[names.length - 1] || "";
    for (const [k, d] of Object.entries(areaData)) if (d?.overlay === key) drawArea(k);
  };
  // Active: one value per day, drawn over Accounts.
  const seriesChart = (key, series, headline) => {
    areaData[key] = series;
    if (headline != null) set(`${key}-n`, headline);
    drawArea(key);
    for (const [k, d] of Object.entries(areaData)) if (d?.overlay === key) drawArea(k);
  };
  let platData = null;
  const charts = ["yc", "uc"];
  if (window.ResizeObserver) { const ro = new ResizeObserver(() => charts.forEach(drawArea)); charts.forEach((k) => ro.observe($(`${k}-area`))); }
  const drawRange = () => {
    for (const b of $("range").querySelectorAll("button[data-r]")) { b.classList.toggle("on", +b.dataset.r === range); b.setAttribute("aria-pressed", String(+b.dataset.r === range)); }
  };
  const last24 = (v) => (Array.isArray(v) ? v.slice(-24) : Array(24).fill(null));
  const last14 = (v) => (Array.isArray(v) ? v.slice(-14) : Array(14).fill(null));

  // ---- overview: the newest users, a name with small icons (platform coloured by its build, a lock when secured) --
  const ICONS = {
    apple: '<path d="M12 7.5c-1.3-1.2-4.2-1.4-5.600.8C5 10.600 6 15.500 8 18c1 1.300 2 1.500 4 .8 2 .7 3 .5 4-.8 1.200-1.500 2-3.200 2.200-4.200-2-.8-2.700-3.300-1-5-1.300-1.500-3.500-1.500-5.200-.3z"/><path d="M12 7.5c0-2 1-3.500 3-4.500"/>',
    ios: '<rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M11 18.5h2"/>',
    android: '<path d="M5 17V11a7 7 0 0 1 14 0v6z"/><path d="M8 5 6.5 3M16 5l1.5-2"/><path d="M9.5 10v.5M14.5 10v.5"/>',
    watchos: '<rect x="6.5" y="6" width="11" height="12" rx="3"/><path d="M9 6l.6-3h4.8l.6 3M9 18l.6 3h4.8l.6-3"/><path d="M17.5 10.5h1"/>',
    wearos: '<circle cx="12" cy="12" r="6"/><path d="M9 6.8 9.6 3h4.8l.6 3.8M9 17.2l.6 3.8h4.8l.6-3.8"/><path d="M12 9v3l2 1.5"/>',
    bot: '<rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 7V4"/><path d="M9 12.5v1M15 12.5v1"/>',
    cli: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="m7 10 3 2.5L7 15"/><path d="M12.5 15h4"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    shield: '<path d="M12 3 5 6v5.5c0 4.2 3 7.8 7 9.5 4-1.7 7-5.3 7-9.5V6z"/>',
    devices: '<rect x="3" y="7" width="12" height="13" rx="2"/><path d="M9 7V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-4"/>',
    "shield-check": '<path d="M12 3 5 6v5.5c0 4.2 3 7.8 7 9.5 4-1.7 7-5.3 7-9.5V6z"/><path d="m9 12 2 2 4-4"/>',
  };
  const icon = (name, cls, title) => {
    const s = svg("svg", { viewBox: "0 0 24 24", class: `ico ${cls || ""}`.trim() });
    s.innerHTML = ICONS[name];
    if (title) { const t = svg("title"); t.textContent = title; s.prepend(t); }
    return s;
  };
  // ---- versions: current (green), update out (yellow), must update (red: below the hub's minimum), unknown (grey) --
  const VSTATES = { current: "current", update: "update", must: "must", unknown: "unknown" }, VKEYS = Object.keys(VSTATES);
  const platLine = (l, p) => `${l} ${num(p.all)}${VKEYS.filter((k) => p[k] && k !== "unknown").map((k) => ` · ${num(p[k])} ${k}`).join("")}`;
  // One stacked bar of shares, current at the top; an empty slot a faint dash.
  const vStack = (row, x, w, H, top) => {
    const all = row ? row.reduce((a, v) => a + v, 0) : 0;
    if (!all) return [svg("rect", { x: x.toFixed(1), width: w.toFixed(1), y: (H - 1.5).toFixed(1), height: 1.5, rx: 1, class: "b zero" })];
    let y = top;
    return VKEYS.map((k, i) => {
      const hh = (row[i] / all) * (H - top);
      const bandTop = y;
      y += hh;
      return row[i] ? svg("rect", { x: x.toFixed(1), width: w.toFixed(1), y: bandTop.toFixed(1), height: hh.toFixed(1), class: `v-${k}` }) : null;
    }).filter(Boolean);
  };
  // ---- overview ---------------------------------------------------------------------------------------------------
  // Active, a tile of the top grid like Sent and Accounts: who was here per day (bars) and the share of them who came
  // back (line); the number and its share of the month in the header, retention and the rest in the hover.
  let activeSpec = null;
  const drawActive = (h) => {
    const slot = $("ac-area");
    if (!slot || !h || h.error) return;
    const t = today0(), mau = h.active_month || 0, ds = Array.from({ length: 14 }, (_, i) => t - 13 + i), kept = h.active_days || {};
    const active = ds.map((d) => (d === t ? Math.max(kept[d] || 0, h.active_day || 0) : kept[d] || 0)), su = new Map(h.signup_days || []);
    const back = ds.map((d, i) => (active[i] ? (100 * Math.max(0, active[i] - (su.get(d) || 0))) / active[i] : null));
    const ret = Object.fromEntries((areaSub.yc || []).map(([l, v]) => [String(l).replace(/^Retention /, ""), v]));
    const stick = mau ? (100 * (h.active_day || 0)) / mau : null;
    set("ac-n", `DAU ${num(h.active_day)} · MAU ${num(mau)}`);
    set("ac-s", `${pctText(stick)} stickiness`);
    activeSpec = { ds, active, back, su, ret };
    // Bars: users seen per day (DAU). The line: the month's users (MAU, the last 30 days), one level: the collector keeps
    // each day's count, not who, so a rolling MAU per day cannot be told. Daily points on every range (no hourly counts).
    const level = ds.map(() => mau);
    slot.replaceChildren(liveChart({ bars: active, line: level, from: dayName(ds[0]), to: "today" }, "", null, (i) => { const s = activeSpec;
      return { head: dayName(s.ds[i]), rows: [{ section: "This day" }, { color: "var(--ok)", label: "DAU", value: num(s.active[i]) }, { ico: "user", label: "New", value: num(s.su.get(s.ds[i]) || 0) },
        { color: "var(--ok)", line: true, label: "MAU (30 days, now)", value: num(mau) }, { label: "Stickiness today", value: pctText(stick) }, { label: "Came back", value: pctText(s.back[i]) }, { section: "Retention" }, ...["D1", "D7", "D30"].map((k) => ({ label: k, value: s.ret[k] ?? "–" }))] }; }));
  };
  const reportKey = (r) => `${which}:r${r.id}`;
  let hubNow = null;
  const overview = (h) => {
    const ok = h && !h.error;
    hubNow = ok ? h : null;
    if (!hubNow) {
      set("problem-n", "–");
      state("problem-dial", null);
      $("problem-trend").replaceChildren();
      problemCard = null;
    }
    // Services: the queue at the bottom.
    const blobs = ok && h.blobs;
    set("q-n", ok ? num(h.messages) : "–");
    $("c-q").dataset.tip = ok ? `${num(h.messages)} messages waiting for their device${h.messages && h.oldest_waiting ? `, oldest ${rel(h.oldest_waiting)}` : ""} · ${blobs ? `${num(blobs[0])} images waiting: ${bytes(blobs[1])}` : "images unknown"}` : "";

    // Users: ten, by the chosen column (last seen first); a click opens the user in the Users tab.

    part(drawGlobe);

    // Activity: active users and the sign-ups of the last 24 hours, each value on hover.
    if (ok) {
      // Usage, in the chosen range: totals and bars. Yos and Media count what went in (sent, uploaded; a bot's inbox
      // left out since the hub counts it apart); what went out (fetched) is in the hover.
      const ev = h.events, ym = (k) => year(ev?.[k]?.year), yh = (k) => ev?.[k]?.hours, yt = (k) => ev?.[k]?.total, yn = (k) => ev?.[k]?.minutes;
      // Media: the volume uploaded (the hub's media-in-bytes, per hour and day, kept for good); the count is the
      // second line of the Yos chart.
      rangeRow("md", ym("media-in-bytes"), "", "Media: photos and videos uploaded", null, false, yh("media-in-bytes"), null, yt("media-in-bytes"), yn("media-in-bytes"));
      // Media's running total over Yos on its own scale; in the hover with its share of Yos.
      const mdTotal = yt("media-in") ?? 0, md = runningTotal(ym("media-in"), yh("media-in"), mdTotal, weekEvent("media-in"), yn("media-in"));
      seriesChart("ym", { values: md.values, labels: md.labels, word: "media", share: true },
        null);
      rangeRow("gr", ym("group-create"), "made", "Groups: made", null, false, yh("group-create"), null, yt("group-create"), yn("group-create"));
      part(() => healthRows(h, ym, yh, yn));
      // Running totals: Yos into users' inboxes (a bot's inbox apart), accounts without bots.
      // Sent (into inboxes) or Delivered (acknowledged by a device): the pill in the header chooses, the choice is kept.
      const yk = sentMode === "sent" ? "yo-in" : "yo-out";
      drawSentPill();
      const sud = new Map(h.signup_days || []), yd = ym(yk), weekBoth = weekEvent(yk) && h.week?.signups;
      const firstDay = (m) => Math.min(...[...m.keys()].filter((d) => m.get(d) > 0));
      const first = range ? null : Math.min(today0() - 6, firstDay(yd), firstDay(sud));
      areaChart("yc", yt(yk) ?? 0, yd, yh(yk), last24(yh(yk)).reduce((n, v) => n + (v || 0), 0), weekBoth ? weekEvent(yk) : null, yn(yk), first);
      areaChart("uc", [...sud.values()].reduce((a, v) => a + v, 0), sud, h.signups_hours, last24(h.signups_hours).reduce((n, v) => n + (v || 0), 0), weekBoth ? h.week.signups : null, h.signup_minutes, first);
      const signups = range ? sumOf(perSlot(sud, h.signups_hours, h.signup_minutes)) : [...sud.values()].reduce((a, v) => a + v, 0);
      const dn14 = days14().map(dayName);
      // Health: secured (of each sign-up day's accounts, the share with a backup now), active (per UTC day), and the
      // app versions per platform as one stacked bar (current, update out, unknown).
      const sd = h.secured_days || Array(14).fill(null), pct = (d) => (d && d[0] ? Math.round((100 * d[1]) / d[0]) : null);
      const scAll = h.total ? Math.round((100 * (h.secured || 0)) / h.total) : null;
      spark("sc", null, sd.map((d) => pct(d) ?? 0), dn14, (i) => (sd[i] == null ? "not recorded" : `${pct(sd[i]) ?? 0} % (${num(sd[i][1])} of ${num(sd[i][0])})`),
        `Secured: ${scAll ?? "–"} % of users (a backup)`);
      set("sc-n", scAll == null ? "–" : `${scAll} %`);
      // Secured as one bar: the share of all accounts with a backup; the hover adds the last 7 days' sign-ups.
      $("sc-bar").firstChild.style.width = `${scAll ?? 0}%`;
      const wk = sd.slice(-7).filter(Boolean), made = wk.reduce((n, d) => n + d[0], 0), withKey = wk.reduce((n, d) => n + d[1], 0);
      $("c-sc").dataset.tip = `${scAll ?? "–"} % of ${num(h.total)} secured${made ? ` · new this week: ${Math.round((100 * withKey) / made)} %` : ""}`;
      const kept = h.active_days || {}, a14 = days14().map((d) => kept[d] ?? null);
      if (h.active_day != null) a14[13] = Math.max(a14[13] ?? 0, h.active_day);
      seriesChart("ac", { values: a14.map((v) => v || 0), labels: dn14, word: "active" }, null);
      // Platforms: one stacked bar, a share per platform; its versions (current, update out, must update: below the
      // hub's minimum, unknown) in the hover.
      const per = {};
      for (const [app, c] of h.apps || []) {
        const st0 = belowMin(app) ? "must" : appInfo(app)?.state || "unknown", st = st0 === "fresh" ? "current" : st0, l = appInfo(app)?.label || "unknown";
        (per[l] ||= { current: 0, update: 0, must: 0, unknown: 0, all: 0 })[st in VSTATES ? st : "unknown"] += c;
        per[l].all += c;
      }
      const devices = Object.values(per).reduce((n, p) => n + p.all, 0), order = PLAT_ORDER;
      const plats = Object.entries(per).sort((x, y) => (order.indexOf(x[0]) + 1 || 9) - (order.indexOf(y[0]) + 1 || 9));
      set("pl-n", num(devices));
      $("pl-bar").replaceChildren(...plats.map(([l, p]) => {
        const x = el("span", `p-${platKey(l)}`);
        x.style.flexGrow = p.all;
        x.dataset.tip = platLine(l, p);
        return x;
      }));
      $("c-pl").dataset.tip = plats.map(([l, p]) => `${l} ${num(p.all)}`).join(" · ");
      platData = { plats, min: h.min_app, devices };
    }
  };

  // ---- support chat (the Database widget, support): the people who wrote on the left, "Open" or
  // "Answered"; the chosen one's conversation on the right, under one line of facts. Each message of theirs is ticked
  // handled by hand; a reply ticks the ones it answers.
  let supportInstall = null, supportHub = null, supportName = "", supportSeen = null, supportBusy = false, supportThreads = [];
  let supportWant = null, listDrawn = "", supportMessages = [], userFilter = "open";
  const supportRequests = new Map();
  const supportGet = (install) => {
    const url = `/support.json?${new URLSearchParams({ hub: which, ...(install ? { install } : {}) })}`;
    if (!supportRequests.has(url)) {
      const response = fetch(url, { cache: "no-store" }).then(r => {
        if (!r.ok) throw new Error("Could not load messages.");
        return r.json();
      }).finally(() => supportRequests.delete(url));
      supportRequests.set(url, response);
    }
    return supportRequests.get(url);
  };
  const reportsBy = (install) => (last?.[which]?.reports || []).filter((r) => String(r.reporter).toLowerCase() === install);
  const drawList = () => {
    const box = $("person-list"), lastLines = last?.[which]?.support_last || {};
    const rows = supportList({ threads: supportThreads, filter: userFilter });
    const drawn = JSON.stringify([which, supportInstall, userFilter, rows.map((p) => [p.id, p.open, p.at, lastLines[p.id], reportsBy(p.id).length])]);
    if (drawn === listDrawn && box.childElementCount) return;
    listDrawn = drawn;
    box.replaceChildren();
    for (const p of rows) {
      const b = el("button", `thread${p.open ? " unread" : ""}${supportInstall === p.id ? " on" : ""}`);
      b.type = "button"; b.title = `Install ${p.id}`;
      // One line: a dot while open, the install's short id, a flag if it reported someone, the time on the right.
      b.append(el("i", "odot"), el("b", "name mono", p.name));
      if (reportsBy(p.id).length) b.append(el("span", "flag", "⚑"));
      b.append(el("time", null, clock(p.at)));
      b.addEventListener("click", () => select(p.id, p.name));
      box.append(b);
    }
    if (!box.childElementCount) box.append(el("p", "empty", userFilter === "open" ? "Nothing open. 🎉" : "Nothing answered yet."));
  };
  const setFilter = (f) => {
    userFilter = f;
    for (const x of document.querySelectorAll("#people .seg [data-filter]")) x.classList.toggle("on", x.dataset.filter === f);
    listDrawn = "";
  };
  for (const b of document.querySelectorAll("#people .seg [data-filter]")) b.addEventListener("click", () => { setFilter(b.dataset.filter); part(drawList); });

  const supportDone = async (ids, done) => {
    const hub = which, user = supportInstall;
    try {
      await Promise.all(ids.map((id) => postJSON("/support/done", { hub, id, done })));
      if (which === hub && supportInstall === user) await supportOpen(user);
      await supportRefresh();
      await refresh((last?.at || 0) + 1);
    } catch (e) { set("support-error", e.message); }
  };
  const drawThread = (messages) => {
    const box = $("support-history"), atEnd = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
    box.replaceChildren();
    if (!messages.length) box.append(Object.assign(el("div", "empty-state"), { textContent: "No messages." }));
    let lastDay = "", lastFrom = null;
    for (const m of messages) {
      const dayKey = new Date(m.created_at).toDateString();
      if (dayKey !== lastDay) { box.append(el("div", "day", new Date(m.created_at).toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short", year: "numeric" }))); lastDay = dayKey; lastFrom = null; }
      const from = m.from_team ? "team" : "user";
      const row = el("div", `msg ${from}${from === lastFrom ? " cont" : ""}${m.done_at != null ? " done" : ""}`);
      const bubble = el("div", "bubble", m.text), meta = el("span", "meta");
      const t = el("time", null, new Date(m.created_at).toLocaleTimeString(undefined, { timeStyle: "short" }));
      t.title = date(m.created_at) + (m.from_team ? (m.read_at ? " · read by the user" : " · not read yet") : "");
      meta.append(t);
      if (m.from_team) meta.append(el("span", `seen${m.read_at ? " on" : ""}`, m.read_at ? "✓✓" : "✓"));
      bubble.append(meta);
      row.append(bubble);
      if (!m.from_team) row.append(tickButton(m.done_at != null, "Message handled", (d) => supportDone([m.id], d)));
      box.append(row);
      lastFrom = from;
    }
    if (atEnd || box.dataset.user !== supportInstall) box.scrollTop = box.scrollHeight;
    box.dataset.user = supportInstall;
  };
  const growComposer = () => {
    const t = $("support-text");
    if (!t.offsetParent) { t.style.height = ""; return; }
    t.style.height = "auto"; t.style.height = `${Math.min(Math.max(t.scrollHeight, 22), 180)}px`;
  };
  // The chosen install in one line of facts: its short id (the full one on hover), its messages, first and last;
  // the people it reported folded below, each ticked handled here. Installs are random, no account behind them.
  const drawPerson = () => {
    const id = supportInstall, facts = $("p-facts");
    facts.replaceChildren();
    $("p-extra").hidden = !id;
    if (!id) return;
    const fact = (k, v, cls, title) => { const f = el("span", `fact ${cls || ""}`); f.append(el("small", null, k), el("b", null, v)); if (title) hint(f, title); facts.append(f); };
    const mine = supportHub === which ? supportMessages : [], theirs = mine.filter((m) => !m.from_team);
    fact("install", installShort(id), "mono", `Install ${id} (random, no account)`);
    fact("messages", num(theirs.length), "", "");
    if (theirs.length) fact("first", rel(theirs[0].created_at), "", date(theirs[0].created_at));
    const app = [...theirs].reverse().find((m) => m.app_version)?.app_version;
    if (app) fact("app", appInfo(app)?.label || app, "", app);
    const more = el("button", "fact more");
    more.type = "button";
    more.addEventListener("click", () => { $("p-extra").open = !$("p-extra").open; more.classList.toggle("open", $("p-extra").open); });
    more.classList.toggle("open", $("p-extra").open);
    facts.append(more);
    const reps = $("p-reports");
    reps.replaceChildren();
    const by = reportsBy(id);
    for (const r of by) {
      const done = lastDone.has(reportKey(r)), row = el("div", `drow${done ? " done" : ""}`), line = el("span");
      line.append(reasonTag(r.reason), document.createTextNode(` reported ${r.reported_name ?? r.reported.slice(0, 8)}`));
      if (r.id != null) row.append(tickButton(done, "Report handled", (d) => reportDone(r, d)));
      row.append(line, el("span", "muted", rel(r.at)));
      reps.append(row);
    }
    if (!reps.childElementCount) reps.append(el("p", "empty", "No reports."));
    const n = by.filter((r) => !lastDone.has(reportKey(r))).length;
    more.textContent = by.length ? `${by.length} report${by.length === 1 ? "" : "s"}${n ? ` (${n} open)` : ""}` : "no reports";
    more.classList.toggle("alert", n > 0);
  };
  const convoHead = (messages) => {
    $("support-reply").hidden = !supportInstall || !messages.length;
    $("support-text").placeholder = `Reply to ${supportName} (Enter sends, Shift+Enter new line)`;
    growComposer();
  };
  const select = (id, name) => {
    toInbox();
    supportOpen(id, name, true);
  };
  const supportOpen = async (user, title, chosen) => {
    const hub = which;
    if (chosen || supportWant === null) supportWant = user;
    if (chosen) {
      if (supportInstall !== user || supportHub !== hub) {
        $("support-text").value = ""; growComposer(); supportSeen = null; $("support-history").replaceChildren();
        $("support-reply").hidden = true;
      }
      supportInstall = user; supportHub = hub; supportName = title || user;
      part(drawPerson); part(drawList);
    }
    try {
      const data = await supportGet(user);
      if (which !== hub || supportWant !== user) return;
      supportInstall = user; supportHub = hub; supportName = title || supportName || user;
      supportMessages = data.messages;
      convoHead(data.messages);
      part(drawPerson);
      const seen = data.messages.map((m) => `${m.id}:${m.read_at ? 1 : 0}:${m.done_at}`).join(",");
      if (seen !== supportSeen) { supportSeen = seen; drawThread(data.messages); }
      if (chosen && !$("support-reply").hidden) $("support-text").focus({ preventScroll: true });
      set("support-error", "");
    } catch (e) { set("support-error", e.message); }
  };
  const supportRefresh = async () => {
    if (supportBusy) return;
    supportBusy = true;
    const hub = which;
    if (supportHub !== hub) {
      supportInstall = null; supportWant = null; supportSeen = null; $("support-reply").hidden = true;
      $("support-history").replaceChildren();
    }
    try {
      const threads = (await supportGet()).filter((t) => /^[0-9a-f]{32}$/i.test(t.install || ""));
      if (hub !== which) return;
      supportThreads = threads;
      part(drawList);
      part(drawPerson);
      // Nothing chosen yet: the newest open conversation, else the newest one.
      if (supportWant === null) {
        const t = [...threads].sort((a, b) => (b.unread > 0) - (a.unread > 0) || b.at - a.at)[0];
        if (t) supportOpen(t.install.toLowerCase(), installShort(t.install), true);
      }
      set("support-error", "");
    } catch (e) { set("support-error", e.message); }
    finally { supportBusy = false; }
  };
  const supportSend = async () => {
    const text = $("support-text").value;
    if (!supportInstall || supportHub !== which || !text.trim()) return;
    const button = $("support-reply").querySelector("button"), user = supportInstall, hub = supportHub;
    button.disabled = true;
    try {
      await postJSON("/support", { hub, install: user, action: "reply", text });
      // The reply answers the user's open messages in this thread: they are marked handled.
      const open = which !== hub ? [] : (await supportGet(user)).messages.filter((m) => !m.from_team && m.done_at == null);
      await Promise.all(open.map((m) => postJSON("/support/done", { hub, id: m.id, done: true })));
      if (which !== hub || supportInstall !== user) return;
      $("support-text").value = ""; growComposer();
      await supportRefresh();
      await refresh((last?.at || 0) + 1);
      await supportOpen(user);
      part(drawPerson);
    } catch (e) { set("support-error", e.message); }
    finally { button.disabled = false; $("support-text").focus({ preventScroll: true }); }
  };
  $("support-reply").addEventListener("submit", (e) => { e.preventDefault(); supportSend(); });
  $("support-text").addEventListener("input", growComposer);
  $("support-text").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); supportSend(); }
  });
  // ---- users: every user in one sortable table (the Database widget, users) -------------------------------------------
  // The users, a page at a time from the admin's backend (/people.json: sorted and searched there, 100 a page), asked
  // only while the Users view is open; again when the collector has published since (its time, last.at).
  let allSort = { key: "created", dir: -1 };  // newest sign-ups first
  const people = { hub: null, offset: 0, q: "", only: "", data: null, key: "", busy: false, failed: "" };
  const peopleKey = () => JSON.stringify([which, people.offset, allSort, people.q, people.only, last?.at]);
  const loadPeople = async () => {
    const key = peopleKey();
    if (people.busy || (people.key === key && people.data)) return;
    people.busy = true;
    try {
      const q = new URLSearchParams({ hub: which, offset: people.offset, sort: allSort.key, dir: allSort.dir > 0 ? "asc" : "desc", q: people.q, only: people.only });
      const r = await fetch("/people.json?" + q, { cache: "no-cache" });
      if (r.ok) { people.data = await r.json(); people.key = key; people.hub = which; }
      else people.failed = key;
    } catch { people.failed = key; } finally { people.busy = false; }
    // Asked again only for a key not tried yet: a failed one waits for the collector's next publish (its time is in the
    // key). 9 Dec: a 503 asked again at once, 141 times in 17 s.
    if (people.key !== peopleKey() && people.failed !== peopleKey()) return loadPeople();
    part(() => drawAllUsers(last?.[which]));
  };
  for (const th of document.querySelectorAll("#all-users-table th[data-sort]")) {
    th.tabIndex = 0;
    const go = () => {
      const key = th.dataset.sort;
      allSort = { key, dir: allSort.key === key ? -allSort.dir : key === "name" ? 1 : -1 };
      people.offset = 0;
      loadPeople();
    };
    th.addEventListener("click", go);
    th.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
  }
  // Above the table: a search by name (or id); below it: the page's place and its neighbours.
  const peopleSearch = el("input", "people-search");
  peopleSearch.type = "search"; peopleSearch.placeholder = "Search a name"; peopleSearch.setAttribute("aria-label", "Search users by name");
  let searchTimer = null;
  peopleSearch.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { people.q = peopleSearch.value.trim(); people.offset = 0; loadPeople(); }, 250);
  });
  // Stale (users.py is_stale): a chip with their count beside the search; on, the table shows them alone. Shown only:
  // nothing is deleted from here.
  const staleChip = el("button", "pill stale-filter");
  staleChip.type = "button";
  staleChip.setAttribute("aria-pressed", "false");
  staleChip.addEventListener("click", () => {
    people.only = people.only === "stale" ? "" : "stale"; people.offset = 0;
    staleChip.classList.toggle("on", !!people.only); staleChip.setAttribute("aria-pressed", String(!!people.only));
    loadPeople();
  });
  const drawStaleChip = (h) => {
    const s = h?.stale;
    staleChip.hidden = !s;
    if (!s) return;
    staleChip.textContent = `Stale ${num(s.count)}`;
    staleChip.title = staleTitle(s.weeks);
  };
  $("all-users").prepend(peopleSearch, staleChip);
  const pager = el("div", "pager");
  $("all-users").append(pager);
  const drawPager = (d) => {
    pager.replaceChildren();
    if (!d) return;
    const from = d.total ? d.offset + 1 : 0, to = Math.min(d.total, d.offset + d.page);
    const button = (label, offset, on) => {
      const b = el("button", "pill", label); b.type = "button"; b.disabled = !on;
      b.addEventListener("click", () => { people.offset = offset; loadPeople(); $("all-users").scrollIntoView({ block: "start" }); });
      return b;
    };
    pager.append(button("‹ Previous", Math.max(0, d.offset - d.page), d.offset > 0),
      el("span", "state", `${num(from)}–${num(to)} of ${num(d.total)}${people.only ? " stale" : ""}${people.q ? ` matching “${people.q}”` : ""}`),
      button("Next ›", d.offset + d.page, to < d.total));
  };
  const drawAllUsers = (h) => {
    for (const th of document.querySelectorAll("#all-users-table th[data-sort]")) {
      th.classList.toggle("sorted", th.dataset.sort === allSort.key);
      th.dataset.dir = th.dataset.sort === allSort.key ? (allSort.dir > 0 ? "▲" : "▼") : "";
    }
    if (people.key !== peopleKey() && people.failed !== peopleKey()) loadPeople();
    drawStaleChip(h);
    const d = people.hub === which ? people.data : null;
    const list = d?.users || [];
    const releases = releaseBands(h || {});
    drawPager(d);
    const body = $("all-users-body");
    body.replaceChildren();
    // "newest": the newest release (RC) of the build's platform, or anything after it. A platform no release is known
    // of goes by the newest release at all, whose builds are made within the hour.
    const newestRelease = {};
    const releasesKnown = Object.entries(last?.app_builds || {}).filter(([a, b]) => b.version && /^\d{12}$/.test(build(a)));
    for (const [p] of PLATFORMS) {
      const own = releasesKnown.filter(([a]) => a.startsWith(`${p}/`)).map(([a]) => build(a)).sort().at(-1);
      const any = releasesKnown.map(([a]) => build(a)).sort().at(-1);
      newestRelease[p] = any && (!own || own.slice(0, 8) < any.slice(0, 8)) ? String(+any - 100) : own;
    }
    for (const u of list) {
      // No click: a name opens nothing (the support chat is reached from its own table).
      const tr = body.insertRow();
      // Two or more devices: a pill after the name with the count; each device (build, push, added, last seen) in its hover.
      const who = el("span", "uicons");
      who.append(pii(u.name ?? "–"));
      if (u.stale) { tr.classList.add("stale"); who.append(hint(tag("stale", "bad"), staleTitle(last?.[which]?.stale?.weeks))); }
      if (u.devices >= 2) {
        const many = tag("", "devs");
        many.append(icon("devices"), String(u.devices));
        hint(many, { head: `${num(u.devices)} devices`, rows: (u.device_list || []).map((d) => ({ ico: ICONS[(d.app || "").split("/")[0]] ? (d.app || "").split("/")[0] : "chart",
          label: appInfo(d.app)?.label || "unknown build", value: `seen ${d.last_seen ? seenDay(d.last_seen) : "never"}${d.push ? ` · push ${d.push}` : ""}${d.created ? ` · added ${date(d.created)}` : ""}` })) });
        who.append(many);
      }
      cell(tr, who, "name", u.id);
      // Platform: its icon alone. Release: a pill with "newest" or the build's age (its id is its time), coloured as in the App card;
      // its hover names the build (label, version, state, below the hub's minimum).
      const platform = (u.app || "").split("/")[0], band = releases.get(u.app), info = appInfo(u.app);
      const age = band && (band.ageH < 24 ? `${Math.floor(band.ageH)} h` : `${Math.floor(band.ageH / 24)} d`);
      const newest = !!band && !belowMin(u.app) && build(u.app) >= (newestRelease[platform] ?? Infinity);
      const app = tag(band ? (newest ? "newest" : age) : info?.label ?? "–", `app-pill ${band ? "release" : { update: "warn", current: "ok", fresh: "ok" }[appState(u.app, u.id)] || "muted"}`);
      if (band) app.style.setProperty("--release-color", band.color);
      const bot = envOf(which).bots?.[platform], known = platform in PLATFORM || bot != null;
      const plat = el("span", known ? "uicons" : "muted", known ? null : "–");
      if (known) plat.append(bot != null ? icon(platform === "cli" ? "cli" : "bot", "", bot) : icon(platform, "", PLATFORM[platform]));
      cell(tr, plat, "group");
      hint(app, info ? [info.label, appTitle(u.app, u.id), band && `${age} old`, band?.behind && !newest ? `${num(band.behind)} builds behind the newest` : ""].filter(Boolean).join(" · ") : "Unknown build");
      cell(tr, app);
      // The lock (a backup), then the shield (attestation, spec 4.2, measured, never enforced): checked green when
      // attested, grey when failed (the reason in its hover), none when not measured yet.
      const iconCell = (ico, cls) => {
        const holder = el("span", ico ? "uicons" : "muted", ico ? null : "–");
        if (ico) holder.append(ico);
        cell(tr, holder, cls);
      };
      iconCell(u.secured ? icon("lock", "secured", u.backup_at ? `backup ${date(u.backup_at)}` : "secured") : null, "group");
      const at = u.attest_at ? " " + date(u.attest_at) : "";
      iconCell(u.attest === "attested" ? icon("shield-check", "secured", `attested${at}`)
        : u.attest === "failed" ? icon("shield", "", `attestation failed${u.attest_reason ? ": " + u.attest_reason : ""}${at}`) : null);
      // Doors: the vault's mailboxes, the kinds in the hover; one way back alone (or none) stands out.
      if (u.doors == null) cell(tr, "–", "num muted");
      else {
        const ways = Object.entries(u.door_kinds || {}).filter(([k]) => k !== "device").reduce((a, [, n]) => a + n, 0);
        const d = el("span", null, num(u.doors));
        hint(d, { head: `${num(u.doors)} doors`, rows: [...Object.entries(u.door_kinds || {}).map(([k, n]) => ({ label: k[0].toUpperCase() + k.slice(1), value: num(n) })),
          { section: "Ways back" }, { label: "Recovery key, passkey or keychain", value: num(ways) }],
          note: ways < 2 ? (ways ? "One way back only: no second." : "No way back but a signed-in device.") : null });
        cell(tr, d, ways < 2 ? "num warn" : "num");
      }
      const [pushText, pushCls] = pushTag(u.push);
      cell(tr, hint(tag(pushText, pushCls), pushText === PUSH_TAGS.connection[0] ? PUSH_CON_TITLE : null));
      cell(tr, u.queued ? num(u.queued) : "–", "num muted group");
      // Signed requests to strangers in 24 h (spec 3.3): a flood by a stranger stands out; contacts' are never counted.
      cell(tr, u.requests_24h ? num(u.requests_24h) : "–", u.requests_24h >= 100 ? "num bad" : "num muted");
      cell(tr, rel(u.created), "group", date(u.created));
      cell(tr, seenDay(u.last_seen), null, u.last_seen ? `${new Date(u.last_seen).toLocaleDateString(undefined, { timeZone: "UTC" })} (UTC day)` : "never seen");
    }
    if (!list.length) cell(body.insertRow(), !d || d.pending ? "Loading…" : people.q ? "Nobody by that name." : people.only ? "No stale accounts." : h && !h.error ? "No users yet." : (h?.error || "No data"), "empty").colSpan = 11;
  };

  // ---- reports: handled is kept by the admin page (done.json); ticked in a user's details
  const reportDone = async (r, done) => {
    await fetch("/feedback/done", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: `hub=${which}&id=r${r.id}&done=${done ? 1 : 0}` });
    await refresh((last?.at || 0) + 1);
  };
  const reasonTag = (reason) => tag(reason, reason === "abuse" ? "bad" : reason === "spam" ? "warn" : "muted");

  // ---- database: every table, grouped by topic; reserved names --------------------------------
  // Tables grouped by their name's prefix (the hub names each by its area: account_device under "account"), the
  // prefix the heading; the hub's areas in this order, any other prefix after them, Litestream's and SQLite's
  // bookkeeping under internal.
  const TABLE_AREAS = ["account", "name", "message", "grp", "support", "diag", "stat"];
  Object.assign(ICONS, {
    // The tables' types (Murmur): synced a crown (one order, the leader's), stray a bird (copies that fly to a few
    // nodes), local a house (this node's own).
    "t-synced": '<path d="M4 18h16"/><path d="M5 15 4 7l4.500 3.500L12 5l3.500 5.500L20 7l-1 8z"/>',
    "t-stray": '<path d="M3 12.500c3 .500 6-1 8-4.500.500 3.500 3.500 6 8.500 5.500-2.500 3.500-6 5-9.500 4.500C7 17.500 4.500 15.500 3 12.500z"/><path d="M11 8c.500-2 2-3.500 4-3.500"/>',
    "t-local": '<path d="M4 11.500 12 5l8 6.500"/><path d="M6 10v9.500h12V10"/><path d="M10 19.500v-5h4v5"/>',
    node: '<rect x="3.5" y="4" width="17" height="7" rx="1.5"/><rect x="3.5" y="13" width="17" height="7" rx="1.5"/><path d="M7 7.5h.01M7 16.5h.01"/>',
    user: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20a7 7 0 0 1 14 0"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8-8M16 7l2 2M14 9l2 2"/>',
    mail: '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="m3.5 7 8.5 6 8.5-6"/>',
    group: '<circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M15.5 5.2a3.5 3.5 0 0 1 0 6.6"/><path d="M18 14.3a6.5 6.5 0 0 1 3.5 5.7"/>',
    disk: '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6"/>',
    chat: '<path d="M5 5h14a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H10l-4 3.5V16H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1z"/>',
    flag: '<path d="M5 21V4c5-4 9 4 15 0v10c-6 4-10-4-15 0"/>',
    warn: '<path d="M12 3.5 2.5 20h19z"/><path d="M12 10v4.5"/><path d="M12 17.2v.3"/>',
    chart: '<path d="M4 20V10M10 20V4M16 20v-7M21 20H3"/>',
    check: '<path d="M4.5 12.5l4.5 4.5L19.5 6.5"/>',
    speed: '<path d="M3 12h11"/><path d="m10 7.5 4.5 4.5-4.5 4.5"/><path d="M18 5v14"/>',
    clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    image: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="10" r="1.6"/><path d="M21 16l-5-5-8 8"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
    stay: '<path d="M4 12a8 8 0 1 0 2.3-5.6"/><path d="M4 4v4h4"/>',
    ratio: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5V12h8.5"/>',
    send: '<path d="M21 3 10 14M21 3l-7 18-4-7-7-4 18-7z"/>',
    sum: '<path d="M17 5H7l6 7-6 7h10"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>',
  });
  // The views over the tables, at the top of the sidebar: key, label, icon, what it is.
  const VIEWS = [
    ["people", "Users", "user", "Accounts with their devices, app, push and backup, put together"],
    ["v-support", "Support", "chat", "The support chat: who wrote, open or answered, and the conversation"],
    ["v-errors", "Problems", "warn", "App problems grouped by cause, open first, with Done and Reopen"],
    ["v-reports", "Reports", "flag", "Reported users: how many reports, from how many installs, why; the raw table is under Database"],
    ["v-services", "Services", "bot", "The environment's bot services: their traffic, and who they will Yo later"],
  ];
  const VIEW_TABLE = { people: "account", "v-support": "support", "v-errors": "diag", "v-reports": "support_report", "v-services": "services_yos" };
  // What each table is for, from the hub's schema (server/hub/src/db.rs); "(?)" marks a guess.
  const TABLE_INFO = {
    account: "Accounts: id, account key, sign-up time",
    account_name: "Usernames by skeleton, as their owners spell them",
    account_key: "Every account key a user ever had",
    account_device: "Each user's devices: keys, push, app, last seen",
    account_contact_key: "Checks of users' access keys, never the keys",
    account_retired_key: "Checks of access keys users had before, never the keys",
    device_takes_earlier: "Devices that know what comes with a key of before",
    group_first_build: "First build per app and platform that reads messages to several accounts",
    group_look: "Nodes that look for messages to several accounts",
    device_build: "A build each device's app is known not to be below",
    account_profile: "Users' profile key commitments, for credentials",
    account_prekey: "Devices' prekeys, to start encrypted sessions",
    account_storage: "Each user's sealed storage, versioned writes",
    account_backup: "Each user's backup record; it secures the name",
    account_attestation: "Each user's last device attestation verdict",
    name_reserved: "Usernames nobody may claim: exact names by skeleton, and the name rules (contains, word, allow)",
    account_device_gone: "Replaced devices; their requests answer 410",
    message: "Encrypted envelopes waiting for their device",
    message_blob: "Photos and videos until their last fetch",
    message_blob_quota: "Uploads per user and day, kept two days",
    grp: "Groups: encrypted state, revision (Signal Groups v2)",
    grp_gone: "Ended groups, never made again",
    support: "Support chat messages, by random install id (no account)",
    support_report: "Users reported by installs (random id, no account), latest per pair",
    diag: "App problems, one row per signature",
    diag_seen: "Report ids already counted, never counted twice",
    diag_install: "Which install sent a group on which day, kept 90 days",
    diag_build: "A problem's reports per build",
    stat: "The hub's hourly summaries, kept for good: counts only",
    stat_minute: "Events per minute for the live strip, kept 2 hours",
    stat_request: "Signed requests (to strangers) per sender and hour, kept 25 hours",
    services_yos: "The services' own database: a row per Yo of a bot, its time and its reminder",
    _litestream_lock: "Litestream replication bookkeeping (?)",
    _litestream_seq: "Litestream replication bookkeeping (?)",
  };
  const tableArea = (name) => /^(_|sqlite_)/.test(name) ? "internal" : name.split("_")[0];
  const tableGroups = (list) => {
    const groups = new Map();
    for (const t of [...list].sort((x, y) => x.name.localeCompare(y.name))) {
      const area = tableArea(t.name);
      if (!groups.has(area)) groups.set(area, []);
      groups.get(area).push(t);
    }
    const rank = (area) => area === "internal" ? Infinity : TABLE_AREAS.includes(area) ? TABLE_AREAS.indexOf(area) : TABLE_AREAS.length;
    return [...groups].sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b));
  };
  // Install id columns (help, spec 4.2) in their short form.
  const INSTALL_COL = /^(install|reporter)$/;
  // A timestamp column (…_at, ms since 1970) as a readable date, the raw value on hover.
  const isTime = (col, v) => /_at$/.test(col) && typeof v === "number" && v > 1e11 && v < 1e14;
  let tableOpen = null, tablesDrawn = "";
  const reservedCall = async (data) => {
    const r = await fetch("/reserved", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hub: which, ...data }) });
    if (!r.ok) throw new Error(r.status === 400 ? "Not accepted: check the entries (a rule needs letters)." : `Could not save (${r.status}).`);
    return r.json();
  };
  const changeReserved = async (data) => {
    const answer = await reservedCall(data);
    await refresh((last?.at || 0) + 1);
    return answer;
  };
  // Reserved names (exact, by skeleton) and the name rules beside them (server/src/names.rs): contains (anywhere in
  // the name), word (a whole word of it, or the whole name), allow (excuses what the others find inside it).
  const RESERVED_KINDS = [["exact", "Exact name"], ["contains", "Contains"], ["word", "Whole word"], ["allow", "Allow (exception)"]];
  const reservedBar = () => {
    const wrap = el("div", "reserved-bar"), err = el("small", "error");
    const form = el("form", "add");
    const input = el("input"); input.placeholder = "Add names or patterns (comma separated)"; input.setAttribute("aria-label", "Names or patterns to add");
    const kind = el("select"); kind.setAttribute("aria-label", "Kind");
    for (const [value, label] of RESERVED_KINDS) { const o = el("option", null, label); o.value = value; kind.append(o); }
    const reason = el("input"); reason.placeholder = "Reason"; reason.maxLength = 200; reason.setAttribute("aria-label", "Reason for adding them");
    const add = el("button", "pill", "Add"); add.type = "submit";
    form.append(input, kind, reason, add);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const note = reason.value.trim(), k = kind.value;
      const names = input.value.split(/[,\n]/).map((n) => n.trim()).filter(Boolean)
        .map((name) => (k === "exact" && !note ? name : { name, ...(note ? { note } : {}), ...(k === "exact" ? {} : { kind: k }) }));
      if (!names.length) return;
      try { await changeReserved({ action: "add", names }); input.value = ""; reason.value = ""; err.textContent = ""; } catch (x) { err.textContent = x.message; }
    });
    // Test a name: what a new account would get, and why.
    const test = el("form", "add"), tname = el("input"), tgo = el("button", "pill", "Test"), tout = el("small", "state");
    tname.placeholder = "Test a name"; tname.setAttribute("aria-label", "Name to test"); tgo.type = "submit";
    test.append(tname, tgo, tout);
    test.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!tname.value.trim()) return;
      try {
        const t = await reservedCall({ action: "test", name: tname.value.trim() });
        tout.textContent = t.rule ? `Refused by rule ${t.rule.line} (${t.rule.kind}${t.rule.note ? `, ${t.rule.note}` : ""})`
          : t.taken_or_reserved ? "Refused: taken or reserved" : "Allowed";
        tout.title = `Read as: ${t.folded.join(" / ") || "–"}`;
      } catch (x) { tout.textContent = x.message; }
    });
    // The accounts whose names a rule matches: for the owner to decide; nothing is changed.
    const report = el("details"), rsum = el("summary", null, "Existing accounts matching the rules"), rout = el("div");
    report.append(rsum, rout);
    report.addEventListener("toggle", async () => {
      if (!report.open) return;
      rout.textContent = "…";
      try {
        const r = await reservedCall({ action: "report" });
        rout.textContent = `${num(r.matching.length)} of ${num(r.accounts)} accounts (${num(r.rules)} rules)`;
        const list = el("table", "list data"), body = list.createTBody();
        for (const m of r.matching) { const tr = body.insertRow(); cell(tr, m.name, "mono"); cell(tr, m.rule.line, "mono"); cell(tr, m.rule.note || "–"); }
        rout.append(list);
      } catch (x) { rout.textContent = x.message; }
    });
    // A rules file pasted (server/names/rules.txt): what is missing is added, the rest stays.
    const imp = el("details"), isum = el("summary", null, "Import rules"), text = el("textarea"), igo = el("button", "pill", "Import"), iout = el("small", "state");
    text.rows = 6; text.placeholder = "One rule per line: porn (contains), =ass (whole word), +scunthorpe (allow); [en] sets the reason"; igo.type = "button";
    imp.append(isum, text, igo, iout);
    igo.addEventListener("click", async () => {
      if (!text.value.trim()) return;
      try { const r = await changeReserved({ action: "import", text: text.value }); iout.textContent = `${num(r.added)} new of ${num(r.given)}`; text.value = ""; } catch (x) { iout.textContent = x.message; }
    });
    wrap.append(form, test, report, imp, err);
    return wrap;
  };
  const diagnosticBuild = (d, payload) => {
    const app = d.app || payload.app || "";
    const rc = [payload.release, payload.version, app].join(" ").match(/\bRC(?:[ -]?\d+)?\b/i);
    const stamp = build(app), dated = /^\d{12}$/.test(stamp);
    const dateLabel = dated ? buildDate(app) : "";
    const label = dated && versionOf(app) ? buildLabel(app) : rc && dated ? `${rc[0]} (${dateLabel})` : rc?.[0] || dateLabel || app;
    return { key: app || label, label, oldest: dated ? dateLabel.replace(/ \d\d:\d\d$/, "") : label,
      full: dated ? `${label} · ${app} UTC` : app || label,
      time: dated ? Date.UTC(+stamp.slice(0, 4), +stamp.slice(4, 6) - 1, +stamp.slice(6, 8),
        +stamp.slice(8, 10), +stamp.slice(10)) : d.first_seen };
  };
  // The operator's checks that are problems now (users.py ops_problems): a backup or its off-site copy that failed, went
  // stale or was never reported. Red, at the top of Problems, counted with them.
  const OPS_NAMES = { backup: "Backup", offsite: "Off-site copy", verify: "Mesh verify", restart: "Hub down",
    incident: "Incident" };
  // Murmur's checks of what members say (`[cluster] verify`), one row for the mesh: each node's count since its start
  // (oy_node_stats.py, `oy status`). Yellow while every node only warns, red once one enforces.
  const verifyProblem = (nodes) => {
    const counted = (nodes || []).filter((n) => n.verify_warnings > 0);
    if (!counted.length) return [];
    const enforce = (nodes || []).some((n) => n.verify === "enforce");
    return [{ check: "verify", node: counted.map((n) => `${n.name} ${n.verify_warnings}`).join(", "),
      kind: enforce ? "refused" : "warn" }];
  };
  // <restart-problem>
  // A hub that does not come up, from its node's own stats (oy_node_stats.py, a unit of its own: it reports while the
  // hub is down; its first unit is the hub's): restarting in a loop (systemd's auto-restart, a few restarts in), or
  // stopped by the unit's start limit (StartLimitBurst) or failed. 8 Dec: a hub.toml it refused, 72 restarts unseen.
  // A hub stopped on purpose (inactive) or one restart of an update is no problem.
  const restartProblem = (nodes, now) => (nodes || []).flatMap((n) => {
    if (n.unreachable || now - (n.at_ms || 0) > 180000) return [];
    const [unit, u] = Object.entries(n.units || {})[0] || [];
    if (!u) return [];
    const journal = `journalctl -u ${unit.replace(/\.service$/, "")}`;
    if (u.state === "failed") {
      const why = u.result === "start-limit-hit" ? `stopped after ${u.restarts ?? "too many"} restarts (start limit)`
        : `failed (${u.result || "see its log"})`;
      return [{ check: "restart", node: n.name, kind: "down", reason: `${why}: ${journal}; fixed, systemctl reset-failed and start` }];
    }
    if (u.sub === "auto-restart" && (u.restarts || 0) >= 3)
      return [{ check: "restart", node: n.name, kind: "down", reason: `restarting in a loop (${u.restarts} restarts): ${journal}` }];
    return [];
  });
  // </restart-problem>
  const opsProblems = (h) => [...(h?.ops_problems || []), ...incidentView(incidents, Date.now()).open.map((i) => ({ check: "incident", node: i.nodes.join(", "), kind: "down", reason: i.cause, at: i.start })),
    ...(srvNow?.env === which ? [...verifyProblem(srvNow?.nodes), ...restartProblem(srvNow?.nodes, srvTime())] : [])];
  const opsState = (p) => ({ failed: "failed", stale: "stale", missing: "never reported" })[p.kind] || p.kind;
  const opsText = (p) => p.check === "restart" || p.check === "incident" ? p.reason : p.check === "verify" ? (p.kind === "refused"
      ? "refused what did not check (verify = enforce): a member without its authorization? see the node's log"
      : "taken what did not check (verify = warn): nodes without their authorization yet; 0 before enforce")
    : p.kind === "failed" ? `failed: ${p.reason || "no reason given"}`
    : p.kind === "stale" ? `no success for ${p.last_ok ? rel(p.last_ok) : "ever"}` : "never reported";
  const opsList = (rows) => {
    const list = el("div", "diag-list ops-list");
    for (const p of rows) {
      const item = el("article", "diag-item ops-item"), title = el("div", "diag-title");
      title.dataset.status = p.kind === "warn" ? "Warn" : "Bad";
      if (p.kind === "warn") item.classList.add("warn-item");
      title.append(el("b", null, `${OPS_NAMES[p.check] || p.check} · ${p.node}`), el("span", null, opsText(p)));
      item.append(title);
      // A failure's time (its last success in the tooltip); a stale or missing one says it in its text.
      if (p.kind === "failed") {
        const when = el("small", "ops-when", `${rel(p.at)} ago`);
        when.title = `${date(p.at)} · last success: ${p.last_ok ? date(p.last_ok) : "never"}`;
        item.append(when);
      }
      list.append(item);
    }
    return list;
  };
  // The incidents: the outages (the last 20; going on red, not seen yellow with its button), then our own restarts folded.
  const INCIDENT_KINDS = { mesh: "Mesh", hub: "Hub", node: "Node", edge: "Public address", tunnel: "Tunnel", service: "Services", unit: "Unit", backup: "Backup", maintenance: "Maintenance" };
  const incidentList = (previous) => {
    const now = Date.now(), v = incidentView(incidents, now), hub = which, box = el("div", "diag-list ops-list incidents");
    const row = (i) => {
      const item = el("article", "diag-item ops-item incident"), title = el("div", "diag-title"), open = i.end == null, fresh = v.unseen.includes(i);
      title.dataset.status = i.planned ? "Planned" : open ? "Bad" : fresh ? "Warn" : "Done";
      item.classList.add(i.planned ? "calm" : open ? "open" : fresh ? "warn-item" : "calm");
      title.append(el("b", null, `${INCIDENT_KINDS[i.kind] || i.kind}${i.nodes.length && !i.planned ? " · " + i.nodes.join(", ") : ""}`), el("span", null, i.cause));
      const when = el("small", "ops-when", `${new Date(i.start).toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })} · ${open ? "going on for " : ""}${lasted(i, now)}`);
      when.title = `${new Date(i.start).toLocaleString()} – ${open ? "now" : new Date(i.end).toLocaleString()}`;
      const side = el("div", "incident-side");
      side.append(when);
      if (fresh) {
        const b = el("button", "pill", "Mark seen");
        b.type = "button";
        b.addEventListener("click", async () => {
          b.disabled = true;
          try { await postJSON("/incidents/seen", { hub, id: i.id, seen: true }); i.seen = true; tablesDrawn = ""; render(); }
          catch (e) { b.disabled = false; item.append(el("span", "error", e.message)); }
        });
        side.append(b);
      }
      item.append(title, side);
      return item;
    };
    box.append(...v.outages.filter((i, idx) => idx < 20 || i.end == null || v.unseen.includes(i)).map(row));
    if (!v.outages.length) box.append(el("p", "empty", "No incidents."));
    if (v.planned.length) {
      const more = el("details", "planned"), list = el("div", "diag-list");
      more.open = !!previous.querySelector("details.planned[open]");
      list.append(...v.planned.slice(0, 20).map(row));
      more.append(el("summary", null, `Planned restarts (${v.planned.length})`), list);
      box.append(more);
    }
    return box;
  };
  const diagnosticList = (rows, previous) => {
    const list = el("div", "diag-list"), groups = new Map(), hub = which;
    const expanded = new Set([...previous.querySelectorAll("details[data-cause][open]")].map(d => d.dataset.cause));
    const done = el("details", "diag-done"), doneList = el("div", "diag-list");
    done.open = !!previous.querySelector(".diag-done[open]");
    for (const d of rows) {
      const key = diagCause(d);
      if (!groups.has(key)) groups.set(key, { key, rows: [], open: false, expected: true, recent: 0, recentApps: new Set(), first: d.first_seen, last: d.last_seen });
      const g = groups.get(key);
      g.rows.push(d);
      g.open ||= !d.done && !diagInfo(d).expected;
      g.expected &&= diagInfo(d).expected;
      // Its reports in the last 24 hours and the builds they came from (the hub's diagnostic_hours and _builds).
      g.recent += (d.hours_24h || []).reduce((a, n) => a + n, 0);
      for (const [app, , seen] of d.builds || []) if (seen > Date.now() - 864e5) g.recentApps.add(app);
      g.first = Math.min(g.first, d.first_seen);
      g.last = Math.max(g.last, d.last_seen);
    }
    const still = el("div", "diag-list diag-still"), expectedList = el("div", "diag-list");
    const expected = el("details", "diag-done diag-expected");
    expected.open = !!previous.querySelector(".diag-expected[open]");
    let expectedRecent = 0;
    for (const g of [...groups.values()].sort((a, b) => b.open - a.open || b.recent - a.recent || b.last - a.last)) {
      const details = el("details"), summary = el("summary"), item = el("article", "diag-item");
      details.dataset.cause = g.key;
      details.open = expanded.has(g.key);
      const places = new Map(), builds = new Map();
      for (const d of g.rows) {
        const p = diagPayload(d);
        const source = [p.file, p.line].filter(Boolean).join(":");
        const place = [source, p.place || p.function].filter(Boolean).join(" ") || p.endpoint
          || String(p.frames || "").split("\n").find(line => /\bYo\b/.test(line));
        if (place) places.set(place, (places.get(place) || 0) + d.count);
        const version = diagnosticBuild(d, p);
        if (version.key && !builds.has(version.key)) builds.set(version.key, version);
      }
      const locations = [...places.keys()].sort((a, b) => places.get(b) - places.get(a));
      const versions = [...builds.values()].sort((a, b) => b.time - a.time);
      const first = g.rows[0], reports = g.rows.reduce((sum, d) => sum + d.count, 0);
      const title = el("strong", "diag-title", diagInfo(first).title);
      title.dataset.status = g.open ? "Open" : "Done";
      const stats = el("div", "diag-stats"), phones = first.cause_installs;
      const seen = last?.[hub]?.crash_free?.["0"]?.[1], age = rel(g.last);
      const share = el("span", null, pctText(seen && phones != null ? 100 * phones / seen : null));
      share.title = "Share of phones seen in 90 days";
      const recent = el("span", null, age === "just now" || !g.last ? age : age + " ago");
      recent.title = "Last seen " + date(g.last);
      stats.append(el("span", null, `${num(reports)} occurrence${reports === 1 ? "" : "s"}`),
        el("span", null, `${num(phones)} phone${phones === 1 ? "" : "s"}`), share, recent);
      if (g.recent) stats.append(el("span", "diag-recent", `${num(g.recent)} in 24 h`));
      const placeLine = el("div", "diag-place");
      const main = locations[0]?.replace(/^\S*\/([^/\s]+\.swift:\d+)/, "$1").replace(/^\d+\s+Yo\s+/, "");
      placeLine.append(el("span", null, main || "Location unknown"));
      if (locations.length > 1) placeLine.append(el("small", null, `+${locations.length - 1} more`));
      summary.textContent = versions.length > 1
        ? `${versions.length} builds · newest ${versions[0].label} · oldest ${versions.at(-1).oldest}`
        : versions.length ? "1 build · " + versions[0].label : "Build unknown";
      const facts = el("dl", "diag-facts");
      for (const [name, values] of [["Builds", versions.map(v => v.full)], ["Places", locations], ["First seen", [date(g.first)]]]) {
        facts.append(el("dt", null, name));
        for (const value of values.length ? values : ["Unknown"]) facts.append(el("dd", null, value));
      }
      const raw = el("pre", "pii");
      // The reports as the hub keeps them; their whole payloads (details, frames) asked for when the group opens.
      const showRaw = async () => {
        if (!details.open || raw.textContent) return;
        let full = {};
        if (g.rows.some((d) => d.light)) {
          raw.textContent = "Loading the reports…";
          try {
            const r = await fetch("/diag.json?" + new URLSearchParams({ hub: which, ids: g.rows.map((d) => d.id).join(",") }), { cache: "no-cache" });
            if (r.ok) full = await r.json();
          } catch { /* the light ones then */ }
        }
        const shown = g.rows.map(({ light, ...d }) => ({ ...d, payload: diagPayload(full[String(d.id)] != null ? { payload: full[String(d.id)] } : d) }));
        // A stuck "Offline": its trail readable first (line by line), the raw reports after it.
        const trail = diagTrail([...shown].sort((a, b) => b.last_seen - a.last_seen).map((d) => d.payload));
        raw.textContent = (trail ? trail + "\n\n" : "") + JSON.stringify(shown, null, 2);
      };
      details.addEventListener("toggle", showRaw);
      showRaw();
      details.append(summary, facts, raw);
      const button = el("button", "pill", g.open ? "Mark done" : "Reopen");
      button.type = "button";
      button.addEventListener("click", async () => {
        button.disabled = true;
        try {
          for (const d of g.rows.filter(d => !!d.done !== g.open))
            await postJSON("/diagnostics/done", { hub, id: d.id, done: g.open });
        } catch (error) { item.append(el("span", "error", error.message)); }
        finally { await refresh((last?.at || 0) + 1); button.disabled = false; }
      });
      item.append(title, stats, button, placeLine);
      // Done and still coming in: from builds it was marked done in (a newer build opens it again, spec 4.2).
      const stillIn = !g.open && !g.expected && g.recent > 0;
      if (stillIn) {
        const newest = [...g.recentApps].sort((a, b) => build(b).localeCompare(build(a)));
        const names = PLATFORMS.map(([p]) => newest.find(a => a.startsWith(`${p}/`))).filter(Boolean)
          .map(a => `≤ ${/^\d{12}$/.test(build(a)) && versionOf(a) ? `${a.startsWith("ios/") ? "" : `${PLATFORM[a.split("/")[0]]} `}${versionOf(a)}` : buildDate(a)}`);
        item.append(el("div", "diag-place diag-still-note", `Still reported: ${num(g.recent)} in 24 h, only on old builds${names.length ? ` (${names.join(", ")})` : ""}`));
      }
      item.append(details);
      if (g.expected) expectedRecent += g.recent;
      (g.open ? list : stillIn ? still : g.expected ? expectedList : doneList).append(item);
    }
    if (still.childElementCount) list.append(el("h4", "diag-head", `Acknowledged, still coming in (${still.childElementCount})`), still);
    if (expectedList.childElementCount) {
      expected.append(el("summary", null, `Expected (${expectedList.childElementCount}) · ${num(expectedRecent)} in 24 h`), expectedList);
      list.append(expected);
    }
    if (doneList.childElementCount) {
      done.append(el("summary", null, `Done (${doneList.childElementCount})`), doneList);
      list.append(done);
    }
    if (!groups.size) list.append(el("p", "empty", "No diagnostics."));
    return list;
  };
  const openSupportCount = h => h?.support_unread_days?.at(-1) ?? 0;
  const reportList = (h, previous) => {
    const list = el("div", "diag-list"), done = el("details", "diag-done"), doneList = el("div", "diag-list");
    const expanded = new Set([...previous.querySelectorAll("details[data-reported][open]")].map(d => d.dataset.reported));
    done.open = !!previous.querySelector(".diag-done[open]");
    const groups = reportGroups({ reports: h?.reports || [], users: Object.entries(h?.report_users || {}).map(([id, u]) => ({ id, ...u })), isDone: (r) => lastDone.has(reportKey(r)) });
    for (const g of groups) {
      const item = el("article", "diag-item"), details = el("details"), title = el("strong", "diag-title");
      title.dataset.status = g.open ? "Open" : "Done";
      title.append(g.named ? pii(g.name) : el("span", "mono", g.name));
      const stats = el("div", "diag-stats");
      stats.append(el("span", null, `${num(g.count)} report${g.count === 1 ? "" : "s"}`),
        el("span", null, `${num(g.reporters)} reporter${g.reporters === 1 ? "" : "s"}`),
        el("span", null, g.reasons.map(([r, n]) => `${reasonLabel(r)} ${num(n)}`).join(" · ")));
      const lastSpan = el("span", null, rel(g.last) + (rel(g.last) === "just now" ? "" : " ago"));
      stats.append(lastSpan);
      hint(stats, { cap: 1, head: g.name, rows: [{ label: "Reports", value: num(g.count) }, { label: "Distinct reporters", value: num(g.reporters) },
        ...g.reasons.map(([r, n]) => ({ label: reasonLabel(r), value: num(n) })),
        { label: "First report", value: date(g.first) }, { label: "Last report", value: date(g.last) },
        { label: "Signed up", value: g.user ? date(g.user.created) : "unknown" }, { label: "Last seen", value: g.user ? date(g.user.last_seen) : "unknown" },
        { label: "Devices", value: g.user ? num(g.user.devices) : "unknown" }] });
      details.dataset.reported = g.id; details.open = expanded.has(g.id);
      const status = g.user ? `signed up ${date(g.user.created)} · last seen ${g.user.last_seen ? date(g.user.last_seen) : "never"} · ${g.user.devices} device${g.user.devices === 1 ? "" : "s"}` : "account not in the user list";
      details.append(el("summary", null, `${status} · ${g.rows.length} individual report${g.rows.length === 1 ? "" : "s"}`));
      for (const r of g.rows) {
        const row = el("div", "drow"), line = el("span");
        line.append(reasonTag(r.reason), document.createTextNode(" by "), el("span", "mono", installShort(r.reporter)));
        line.title = `Reporter install ${r.reporter}`;
        row.append(line, el("span", "muted", date(r.at)));
        details.append(row);
      }
      const button = el("button", "pill", g.open ? "Mark handled" : "Reopen");
      button.type = "button";
      button.addEventListener("click", async () => {
        button.disabled = true;
        // The rows still to change: open ones to mark handled, handled ones to reopen (8 Dec: it took the opposite, sent nothing).
        try { for (const r of g.rows.filter((r) => lastDone.has(reportKey(r)) !== g.open)) await reportDone(r, g.open); }
        catch (error) { item.append(el("span", "error", error.message)); }
        finally { await refresh((last?.at || 0) + 1); button.disabled = false; }
      });
      item.append(title, stats, button, details);
      (g.open ? list : doneList).append(item);
    }
    if (doneList.childElementCount) { done.append(el("summary", null, `Handled (${doneList.childElementCount})`), doneList); list.append(done); }
    if (!groups.length) list.append(el("p", "empty", "No reports."));
    return list;
  };
  const openReportCount = h => reportGroups({ reports: h?.reports || [], isDone: (r) => lastDone.has(reportKey(r)) }).filter(g => g.open).length;
  const openProblemGroups = h => (h?.diagnostics || []).filter(d => !d.done && !diagInfo(d).expected);
  // Done, no expected one, and still reported in the last 24 hours (on the builds it was marked done in).
  const stillProblemGroups = h => (h?.diagnostics || []).filter(d => d.done && !diagInfo(d).expected
    && (d.hours_24h || []).some(n => n > 0));
  const causeCount = groups => new Set(groups.map(diagCause)).size;
  $("tables").addEventListener("scroll", ({ target }) => {
    if (target.matches(".scroll")) target.classList.toggle("scrolled-x", target.scrollLeft > 0);
  }, { capture: true, passive: true });
  // The Services view: a row per bot, then its reminders; who they are for only after a click.
  let whoShown = false;
  const serviceList = (data) => {
    const wrap = el("div", "services"), s = data?.services, sh = data?.service_health;
    // The svc-host services, per service and node: its instance, its last answer, the last 24 hours' Yos to it.
    if (sh) {
      const ago = (t) => (t ? rel(t) : "–"), STATE = { up: "up", linking: "linking", down: "down" };
      const table = el("table", "list data"), head = table.createTHead().insertRow(), body = table.createTBody(), scroll = el("div", "scroll grid");
      table.dataset.name = "service_health";
      for (const h of ["service", "node", "instance", "seen", "last handled", "handled 24 h", "not handled 24 h"]) head.append(el("th", null, h));
      for (const svc of sh.services) for (const [i, n] of svc.nodes.entries()) {
        const tr = body.insertRow();
        cell(tr, i ? "" : svc.name, "mono");
        cell(tr, n.node, "mono");
        cell(tr, STATE[n.state] || n.state, n.state === "up" ? "ok" : n.state === "linking" ? "warn" : "bad");
        cell(tr, ago(n.seen_at), "muted");
        cell(tr, i ? "" : ago(svc.last_answer), "muted");
        cell(tr, i ? "" : num(svc.answered), "num");
        cell(tr, i ? "" : num(svc.unanswered), svc.unanswered && !i ? "num warn" : "num");
      }
      scroll.append(table);
      wrap.append(el("p", "state", `${sh.fine} of ${sh.total} services fine: an instance up on every node, none of its triggers (Yos, timers, web calls) unhandled in the last hour`), scroll);
    }
    if (!s) { if (!sh) wrap.append(el("p", "muted", "No book of the services here.")); return wrap; }
    const grid = (name, heads, rows) => {
      const scroll = el("div", "scroll grid"), table = el("table", "list data"), head = table.createTHead().insertRow();
      table.dataset.name = name;
      for (const h of heads) head.append(el("th", null, h));
      const body = table.createTBody();
      for (const row of rows) { const tr = body.insertRow(); for (const v of row) cell(tr, v == null ? "–" : String(v), "mono"); }
      scroll.append(table);
      return scroll;
    };
    const when = (t) => t == null ? null : date(t * 1000);
    wrap.append(grid("services", ["bot", "received 24 h", "sent 24 h", "received", "sent", "last", "waiting", "next", "done", "missed"],
      s.bots.map((b) => [b.bot, num(b.received_day), num(b.sent_day), num(b.received), num(b.sent), when(b.last), num(b.waiting), when(b.next), num(b.done), num(b.missed)])));
    const bar = el("div", "reserved-bar"), show = el("button", "pill", whoShown ? "Hide users" : "Show users");
    show.type = "button";
    show.addEventListener("click", () => { whoShown = !whoShown; tablesDrawn = ""; drawTables(); });
    bar.append(el("span", "state", `Showing ${num(s.reminders.length)} reminders`), show);
    const names = new Map(Object.entries(data.services?.names || {}));
    wrap.append(bar, grid("reminders", ["bot", ...(whoShown ? ["user"] : []), "since", "due", "done"],
      s.reminders.map((m) => [m.bot, ...(whoShown ? [m.user == null ? "–" : names.get(m.user) || m.user.slice(0, 6)] : []), when(m.at), when(m.due), m.done ? when(m.done) : m.due < Date.now() / 1000 - 86400 ? "missed" : "waiting"])));
    return wrap;
  };
  const tableCache = new Map(), tablePending = new Set();
  const fetchTable = async (hub, name) => {
    const key = `${hub}/${name}`;
    if (tablePending.has(key)) return;
    tablePending.add(key);
    try {
      const r = await fetch("/table.json?" + new URLSearchParams({ hub, name }), { cache: "no-cache" });
      if (r.ok) tableCache.set(key, { got: Date.now(), data: await r.json() });
    } catch { /* drawn again on the next refresh */ } finally { tablePending.delete(key); }
    if (hub === which && (VIEW_TABLE[tableOpen] || tableOpen) === name) { tablesDrawn = ""; part(drawTables); }
  };
  const drawTables = () => {
    const book = last?.[which]?.services?.table;
    const box = $("tables"), list = [...(last?.[which]?.tables || []), ...(book ? [book] : [])];
    const openGroups = openProblemGroups(last?.[which]), openCauses = causeCount(openGroups);
    const stillCauses = causeCount(stillProblemGroups(last?.[which]).filter(d => !openGroups.some(o => diagCause(o) === diagCause(d))));
    const openSupport = openSupportCount(last?.[which]), openReports = openReportCount(last?.[which]);
    const occurrences = openGroups.reduce((n, d) => n + (d.count || 0), 0);
    const opsCount = opsProblems(last?.[which]).length;
    const drawn = JSON.stringify([which, tableOpen, opsProblems(last?.[which]), tableOpen === "v-errors" && incidents, tableOpen === "v-services" && [whoShown, last?.[which]?.services, last?.[which]?.service_health], openSupport, openReports, openCauses, openGroups.length, occurrences, tableOpen === "v-errors" && last?.[which]?.diagnostics?.map(d => [d.id, d.last_seen, d.count, d.done, d.cause_installs]), tableOpen === "v-reports" && [(last?.[which]?.reports || []).map(r => [r.id, r.at, lastDone.has(reportKey(r))]), last?.[which]?.users_total], list.map((t) => [t.name, t.count]),
      (list.find((t) => t.name === (VIEW_TABLE[tableOpen] || tableOpen)) || {}).rows?.length, tableOpen === "name_reserved" ? list.find((t) => t.name === "name_reserved")?.rows : 0, Object.keys(srvNow?.table_types || {}).length]);
    if (drawn === tablesDrawn && box.childElementCount) return;
    tablesDrawn = drawn;
    // The views at the top, each over one table (Users put together from several); below, every table as it is, by name.
    const real = (n) => VIEW_TABLE[n] || n;
    const sel = list.find((x) => x.name === real(tableOpen));
    set("tables-note", `${list.length} tables · ${num(list.reduce((n, t) => n + (t.count || 0), 0))} rows${sel ? ` · ${sel.name}: ${num(sel.count)} rows${sel.rows && sel.count > sel.rows.length ? `, first ${num(sel.rows.length)} shown` : ""}` : ""}`);
    // The Services view also without the services' book: the svc-host services' health (users.py service_health).
    const health = tableOpen === "v-services" && last?.[which]?.service_health;
    if (!tableOpen || (list.length && !list.some((t) => t.name === real(tableOpen)) && !health)) tableOpen = "people";
    const side = el("nav", "tside"), pane = el("div", "tpane");
    const count = (name) => list.find((x) => x.name === name)?.count || 0;
    // The views count what is open, not their table's rows: unanswered conversations, open error groups.
    const viewCount = (key) => key === "v-support" ? openSupport
      : key === "v-reports" ? openReports
      : key === "v-errors" ? (stillCauses ? `${num(openCauses + opsCount)} · ${num(stillCauses)} still` : openCauses + opsCount)
      : key === "v-services" ? (last?.[which]?.services?.bots.length || last?.[which]?.service_health?.total || 0)
      : count(VIEW_TABLE[key]);
    for (const [key, label, ico, tip] of VIEWS) {
      const b = el("button", `main view${tableOpen === key ? " on" : ""}`), name = el("span", null, label);
      b.type = "button";
      if (key === "v-errors") {
        // Groups (a row per build and line), causes (what they are about) and reports (the sum of counts), open ones.
        hint(b, { cap: 1, head: "Problems", rows: [{ label: "Backups, restore and mesh", value: num(opsCount) }, { label: "Groups", value: num(openGroups.length) }, { label: "Causes", value: num(openCauses) }, { label: "Occurrences", value: num(occurrences) }, { label: "Done, still reported in 24 h", value: num(stillCauses) }] });
      } else b.title = tip;
      name.prepend(icon(ico));
      const n = viewCount(key);
      b.append(name, el("small", null, typeof n === "string" ? n : num(n)));
      b.addEventListener("click", () => { unpin(); showTable(key, false); });
      side.append(b);
    }
    // The hub's database, then the services' own (another SQLite).
    // Each table's type as Murmur runs it (oy status, via stats.json's table_types): synced (the same on every node,
    // in the leader's order), stray (copies on some nodes) or local (this node's own); its icon, and in its hover what
    // that means here: a stray table's copies on each node and the mesh's own count (every row once) where it is kept.
    const types = srvNow?.table_types || {}, nodesNow = srvNow?.nodes || [];
    const hw = last?.[which];
    const meshOnce = { message: hw?.messages, message_blob: hw?.blobs?.[0], support_report: count("support_report") };
    const typeHint = (t, ty) => {
      const rows = [{ label: "Rows here", value: num(t.count) }, ...(ty.file ? [{ label: "File", value: ty.file }] : [])];
      if (ty.type === "synced") return { head: `${t.name} · synced`, note: "The same on every node, ordered by the leader.", rows };
      if (ty.type === "local") return { head: `${t.name} · local`, note: "This node only.", rows };
      const held = nodesNow.filter((n) => n?.holding?.rows?.[t.name] != null);
      return { head: `${t.name} · stray`, note: `${ty.copies ? `${ty.copies} copies in ${ty.zones} zones` : "Copies on some nodes"}: each row lives on that many nodes.`,
        rows: [...held.map((n) => ({ label: `${nodeLabel(n)}, copies`, value: num(n.holding.rows[t.name]) })),
          ...(meshOnce[t.name] != null && t.name in meshOnce ? [{ label: "Mesh, each row once", value: num(meshOnce[t.name]) }] : []),
          ...(ty.file ? [{ label: "File", value: ty.file }] : [])] };
    };
    const rawTables = (tables) => {
      for (const t of tables) {
        const b = el("button", `sub raw${t.name === tableOpen ? " on" : ""}`), ty = types[t.name];
        b.type = "button";
        const label = el("span", null, t.name);
        if (ty) { label.prepend(icon(`t-${ty.type}`, `tkind ${ty.type}`)); hint(b, typeHint(t, ty)); } else b.title = TABLE_INFO[t.name] || t.name;
        b.append(label, el("small", null, num(t.count)));
        b.addEventListener("click", () => { showTable(t.name, false); });
        side.append(b);
      }
    };
    side.append(el("div", "tside-h", "Database"));
    for (const [kind, ts] of tableGroups(list.filter((t) => t !== book))) {
      side.append(el("div", "tside-k", kind));
      rawTables(ts);
    }
    if (book) {
      side.append(el("div", "tside-h", "Database Services"));
      rawTables([book]);
    }
    // On a phone the list is a row of chips: the chosen one scrolled into view.
    requestAnimationFrame(() => { const on = side.querySelector(".on"); if (on && side.scrollWidth > side.clientWidth) side.scrollLeft = on.offsetLeft - side.offsetLeft - 12; });
    // A table's rows come when it is opened (/table.json, the collector's detail database), kept 30 s.
    const listed = list.find((x) => x.name === real(tableOpen));
    const cached = listed && !listed.rows ? tableCache.get(`${which}/${listed.name}`) : null;
    if (listed && !listed.rows && (!cached || Date.now() - cached.got > 30000)) fetchTable(which, listed.name);
    const t = (listed && (listed.rows ? listed : cached ? { ...listed, ...cached.data } : { ...listed, columns: [], rows: [], loading: true }))
      || (health ? { name: "services_yos", columns: [], rows: [], count: 0 } : null);
    // Views: Support is the support chat (people on the left, the conversation and a reply box on the right; moved here,
    // never rebuilt), Users the enriched sortable users table; Errors its table with its tools.
    const chat = tableOpen === "v-support", usersView = tableOpen === "people";
    const view = chat ? "chat" : usersView ? "users" : "list";
    // Support and Users keep their pane (only the side list is new) while it holds them; a pane drawn before the data
    // came (a #db or #users link opens the Database before the first /users.json) is empty and drawn again.
    if (view !== "list" && box.dataset.name === tableOpen && box.dataset.view === view && box.firstChild
      && box.querySelector(view === "chat" ? ".tpane #people" : ".tpane #all-users")) { box.firstChild.replaceWith(side); return; }
    box.dataset.name = tableOpen; box.dataset.view = view;
    if (view !== "chat" && box.querySelector("#people")) $("chat-home").append($("people"));
    if (view !== "users" && box.querySelector("#all-users")) $("chat-home").append($("all-users"));
    if (t) {
      if (chat) pane.append($("people"));
      if (usersView) pane.append($("all-users"));
      if (t.name === "name_reserved") pane.append(reservedBar());
      if (tableOpen === "v-errors") {
        const ops = opsProblems(last?.[which]);
        const checks = ops.filter((p) => p.check !== "incident");  // (an open incident stands under Incidents)
        if (checks.length) pane.append(el("h3", "ops-head", "Backups, restore and mesh"), opsList(checks));
        if (incidents.length) pane.append(el("h3", "ops-head", "Incidents"), incidentList(box));
        if (checks.length || incidents.length) pane.append(el("h3", "ops-head", "App problems"));
        pane.append(diagnosticList(last?.[which]?.diagnostics || [], box));
      }
      else if (tableOpen === "v-reports") pane.append(reportList(last?.[which], box));
      else if (tableOpen === "v-services") pane.append(serviceList(last?.[which]));
      else if (view === "list") {
      if (t.loading) pane.append(el("p", "muted", "Loading the table…"));
      const wrap = el("div", "scroll grid"), table = el("table", "list data");
      table.dataset.name = t.name;
      const hr = table.createTHead().insertRow();
      for (const c of t.columns) hr.append(el("th", null, c));
      if (t.name === "name_reserved") hr.append(el("th"));
      const body = table.createTBody();
      for (const row of t.rows) {
        const tr = body.insertRow();
        row.forEach((v, i) => {
          // A reserved name's reason: edited in place, saved on Enter or leaving the field.
          if (t.name === "name_reserved" && t.columns[i] === "note") {
            const name = row[t.columns.indexOf("spelling")], note = el("input", "note");
            const kind = row[t.columns.indexOf("kind")] || "exact";
            note.value = v ?? ""; note.maxLength = 200; note.placeholder = "Add a reason"; note.setAttribute("aria-label", `Reason for ${name}`);
            note.addEventListener("change", async () => {
              note.disabled = true;
              try { await changeReserved({ action: "add", names: [{ name, note: note.value.trim(), ...(kind === "exact" ? {} : { kind }) }] }); } catch { note.disabled = false; note.classList.add("failed"); }
            });
            cell(tr, note);
            return;
          }
          if (t.name === "services_yos" && /^(at|cron_due|cron_done)$/.test(t.columns[i]) && v) cell(tr, date(v * 1000), "mono", String(v));
          else if (isTime(t.columns[i], v)) cell(tr, date(v), "mono", String(v));
          // A random install id (support, support_report, diag_install): its first 6 hex, the full one on hover.
          else if (INSTALL_COL.test(t.columns[i]) && typeof v === "string" && /^[0-9a-f]{32}$/i.test(v)) cell(tr, installShort(v), "mono", v);
          else if (v != null && PII_COL.test(t.columns[i])) cell(tr, pii(String(v)), "mono", String(v).length > 40 ? String(v) : "");
          else cell(tr, v == null ? "–" : String(v), "mono", v != null && String(v).length > 40 ? String(v) : "");
          tr.lastChild.dataset.col = t.columns[i];
        });
        if (t.name === "name_reserved") {
          const name = row[t.columns.indexOf("spelling")] ?? row[0], kind = row[t.columns.indexOf("kind")] || "exact";
          const x = el("button", "ghost-x", "Remove"); x.type = "button";
          x.addEventListener("click", async () => { x.disabled = true; try { await changeReserved({ action: "remove", name, ...(kind === "exact" ? {} : { kind }) }); } catch { x.disabled = false; } });
          cell(tr, x);
        }
      }
      if (!t.rows.length) cell(body.insertRow(), "Empty.", "empty").colSpan = t.columns.length + (t.name === "name_reserved" ? 1 : 0);
      wrap.append(table);
      pane.append(wrap);
      }
    }
    const keep = box.querySelector(".tpane .grid"), scroll = keep ? [keep.scrollLeft, keep.scrollTop, box.querySelector(".tpane").dataset.name] : null;
    box.replaceChildren(side, pane);
    if (usersView) part(() => drawAllUsers(last?.[which]));
    if (t) pane.dataset.name = t.name;
    if (scroll && t && scroll[2] === t.name) { const g = pane.querySelector(".grid"); if (g) { g.scrollLeft = scroll[0]; g.scrollTop = scroll[1]; } }
  };

  // ---- live Yos in the header: collector minute buckets, updated immediately by the hub stream -------------------
  const LIVE_SPREAD = 10000, LIVE_CAP = 30, LIVE_BARS = 10, LIVE_FLY = 540;
  const LIVE_DEAD = 35000, LIVE_RETRY = 2000, LIVE_RETRY_MAX = 30000, LIVE_DIM = 6000;
  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  let liveSeen = null, liveTimers = [], liveData = null, liveStreamed = 0;
  let liveSource = null, liveOpen = false, liveRetry = null, liveBack = LIVE_RETRY, liveHeard = 0, liveLost = 0;
  const liveStop = () => {
    liveTimers.forEach(clearTimeout);
    liveTimers = [];
    $("live-lane").replaceChildren();
  };
  const liveLater = (ms, f) => {
    const t = setTimeout(() => { liveTimers = liveTimers.filter((x) => x !== t); f(); }, ms);
    liveTimers.push(t);
  };
  // @live-from
  // The arc's start: the first of the given rects that is drawn (a hidden element's rect is all zero, and a start at
  // the page's corner makes the dots fall from the top instead of flying their arc).
  const liveFrom = (rects) => rects.find((r) => r && (r.width > 0 || r.height > 0)) || null;
  // @end
  // One dot from the environment's right edge (the badge, or the switcher's chosen one when the badge is hidden) into
  // the last bar (rects read once, then transform and opacity only).
  const liveFly = (bot) => {
    const lane = $("live-lane"), bar = $("live-spark").lastElementChild;
    if (!bar || document.visibilityState !== "visible") return;
    const from = [$("hub-word"), document.querySelector("#env-switch button.on"), $("env-switch")].filter(Boolean);
    const rects = from.map((e) => e.getBoundingClientRect()), l = liveFrom(rects);
    if (!l) return;
    const logo = from[rects.indexOf(l)];
    const o = lane.getBoundingClientRect(), b = bar.getBoundingClientRect();
    const sx = l.right - o.left - 7, sy = l.top + l.height / 2 - o.top;
    const ex = b.left + b.width / 2 - o.left + (Math.random() - 0.5) * Math.min(3, b.width * 0.5), ey = b.top - o.top;
    // The arc: up from the logo over the rate, a little above the bars, to just over the bar; then the fall.
    const hy = Math.min(sy, ey) - 9 - Math.random() * 5, hx = ex - 2 + Math.random() * 4, cx = (sx + hx) / 2, cy = hy - 10;
    const frames = [], ARC = 0.62;
    for (let i = 0; i <= 8; i++) {
      const t = i / 8, u = 1 - t;
      frames.push({ offset: ARC * t, transform: `translate(${(u * u * sx + 2 * u * t * cx + t * t * hx).toFixed(1)}px, ${(u * u * sy + 2 * u * t * cy + t * t * hy).toFixed(1)}px) scale(${(0.5 + 0.5 * Math.min(1, t * 4)).toFixed(2)})`,
        opacity: 1, easing: "linear" });
    }
    frames[frames.length - 1].easing = "cubic-bezier(.5, 0, .9, .6)";
    frames.push({ offset: 0.96, transform: `translate(${ex.toFixed(1)}px, ${(ey - 1).toFixed(1)}px) scale(.8, 1.15)`, opacity: 1, easing: "ease-out" });
    frames.push({ offset: 1, transform: `translate(${ex.toFixed(1)}px, ${(ey + 1).toFixed(1)}px) scale(.4)`, opacity: 0 });
    const s = el("i", bot ? "yo-spark bot" : "yo-spark");
    lane.append(s);
    s.animate(frames, { duration: LIVE_FLY * (0.92 + Math.random() * 0.16), easing: "cubic-bezier(.3, .1, .6, 1)", fill: "forwards" })
      .finished.then(() => s.remove(), () => s.remove());
    if (!logo.getAnimations().length) logo.animate([{ transform: "scale(1)" }, { transform: "scale(1.045)" }, { transform: "scale(1)" }], { duration: 320, easing: "ease-out" });
  };
  // The running minute's bar takes a Yo: a tiny bump from its foot.
  const liveBump = () => {
    const bar = $("live-spark").lastElementChild;
    if (bar && !calm.matches) bar.animate([{ transform: "scaleY(1)" }, { transform: "scaleY(1.22)" }, { transform: "scaleY(1)" }], { duration: 260, easing: "ease-out" });
  };
  const liveSpark = (bot) => {
    if (calm.matches || document.visibilityState !== "visible") return;
    liveFly(bot);
    liveBump();
  };
  // The Mesh card's dot of the node that took a Yo blinks once, every Yo (a new one starts it again).
  const meshBlink = (node) => {
    if (document.visibilityState !== "visible") return;
    for (const dot of document.querySelectorAll(".mblink")) {
      if (dot.dataset.node === node) dot.animate([{ opacity: 1 }, { opacity: 1, offset: 0.3 }, { opacity: 0 }], { duration: 700, easing: "ease-out" });
    }
  };
  const paintLive = () => {
    const box = $("live"), d = liveData;
    box.hidden = !d;
    if (!d) return;
    const m = d.minutes, rate = liveRate(m, d.minute, Date.now());
    const shown = liveShown(rate, srvNow?.env === which ? srvNow?.hub?.since : null, Date.now());
    set("live-n", shown == null ? "–" : num(shown));
    const hour = m.reduce((a, b) => a + b, 0);
    if (!box._h) {
      box._h = 1;
      hint(box, () => {
        const minutes = liveData.minutes, full = minutes.slice(-6, -1);
        const avg = full.reduce((a, b) => a + b, 0) / Math.max(1, full.length);
        return { head: "Yos per minute", nodes: [plotWithAxis(sparkBars(minutes, ""), "Last hour", "now")],
          rows: [{ label: "Last 60 seconds", value: num(liveRate(minutes, liveData.minute, Date.now())) }, { label: "This minute", value: num(minutes.at(-1)) }, { label: "Per minute (5 min average)", value: avg.toFixed(1) },
            { label: "Last hour", value: num(minutes.reduce((a, b) => a + b, 0)) },
            { label: "Of them bots' (blue)", value: num((liveData.bots || []).reduce((a, b) => a + b, 0)) }], note: box.dataset.state || "" };
      });
    }
    box.setAttribute("aria-label", `${num(rate)} Yos in the last minute, ${num(hour)} in the last hour`);
    // The last ten minutes as bars like Problems', the running minute (bright) at the right.
    $("live-spark").replaceChildren(...bars(m.slice(-LIVE_BARS), LIVE_BARS * 10, 24));
  };
  const drawLive = (h) => {
    const d = h?.live;
    if (liveData?.hub !== which) { liveStop(); liveData = null; }
    if (!d?.minutes?.length) { paintLive(); return; }
    // A refresh may lag the stream. Merge overlapping buckets by minute to avoid losing or double counting Yos.
    const minute = Math.max(d.minute, liveData?.minute ?? d.minute);
    const minutes = d.minutes.map((_, i) => {
      const k = minute - d.minutes.length + 1 + i;
      const snapshot = d.minutes[d.minutes.length - 1 + k - d.minute] ?? 0;
      const streamed = liveData?.minutes[liveData.minutes.length - 1 + k - liveData.minute] ?? 0;
      return Math.max(snapshot, streamed);
    });
    const bots = d.minutes.map((_, i) => {
      const k = minute - d.minutes.length + 1 + i;
      const snapshot = d.bots?.[d.minutes.length - 1 + k - d.minute] ?? 0;
      const streamed = liveData?.bots?.[liveData.minutes.length - 1 + k - liveData.minute] ?? 0;
      return Math.max(snapshot, streamed);
    });
    liveData = { hub: which, minute, minutes, bots };
    paintLive();
    const m = d.minutes, n = m.length;
    // New Yos by the minutes: what this refresh counts above the last one (the running minute only on the first look).
    // The stream, while open, shows them instead.
    const key = `${which}`, byMinute = new Map(m.map((v, i) => [d.minute - (n - 1) + i, v]));
    let fresh = 0;
    if (liveSeen?.key === key) for (const [k, v] of byMinute) fresh += Math.max(0, v - (liveSeen.m.get(k) ?? (k > liveSeen.minute ? 0 : v)));
    else fresh = m[n - 1];
    liveSeen = { key, minute: d.minute, m: byMinute };
    // The stream is this node's hub's alone; the minutes are the whole mesh's: while it is open, the mesh's Yos beyond
    // what it showed since the refresh before.
    if (liveOpen) fresh = Math.max(0, fresh - liveStreamed);
    liveStreamed = 0;
    if (calm.matches || document.visibilityState !== "visible") return;
    fresh = Math.min(LIVE_CAP, fresh);
    for (let i = 0; i < fresh; i++) liveLater(Math.round(((i + Math.random()) / fresh) * LIVE_SPREAD), () => liveSpark());
  };
  // The strip dims (a quiet "reconnecting" in its tip) while the stream of a visible page is away.
  const liveState = () => {
    const box = $("live"), away = document.visibilityState === "visible" && typeof EventSource !== "undefined" &&
      !liveOpen && liveLost && Date.now() - liveLost > LIVE_DIM;
    if (box.classList.contains("away") === !!away) return;
    box.classList.toggle("away", !!away);
    box.dataset.state = away ? "live feed reconnecting…" : "";
    if (liveData) paintLive();
  };
  const liveClose = () => {
    clearTimeout(liveRetry);
    liveRetry = null;
    liveSource?.close();
    liveSource = null;
    liveOpen = false;
  };
  const liveDown = () => {
    if (liveOpen || !liveLost) liveLost = Date.now();
    liveOpen = false;
  };
  // The stream of the hub shown, while the page is visible; the minutes' counts meanwhile.
  const liveConnect = () => {
    liveClose();
    if (document.visibilityState !== "visible" || typeof EventSource === "undefined") return;
    const hub = which, source = new EventSource(`/live?hub=${hub}`);
    liveSource = source;
    liveHeard = Date.now();
    const mine = () => hub === which && source === liveSource;
    source.onopen = () => {
      if (!mine()) return;
      liveOpen = true;
      liveLost = 0;
      liveStop();
      liveBack = LIVE_RETRY;
      liveHeard = Date.now();
      liveState();
    };
    source.addEventListener("ping", () => { if (mine()) liveHeard = Date.now(); });
    source.onmessage = (e) => {
      if (!mine()) return;
      let bot = false, node = null;
      try { const d = JSON.parse(e.data); bot = d.k === "bot"; node = d.n || null; } catch { /* an old hub's event: a person's Yo */ }
      if (node) { meshBlink(node); globe?.yo(node); }
      liveHeard = Date.now();
      liveOpen = true;
      const minute = Math.floor(Date.now() / 60000);
      if (liveData?.hub !== hub) liveData = { hub, minute, minutes: Array(60).fill(0), bots: Array(60).fill(0) };
      liveData.bots ||= Array(liveData.minutes.length).fill(0);
      const elapsed = Math.min(liveData.minutes.length, minute - liveData.minute);
      if (elapsed > 0) {
        liveData.minutes.splice(0, elapsed);
        liveData.minutes.push(...Array(elapsed).fill(0));
        liveData.bots.splice(0, elapsed);
        liveData.bots.push(...Array(elapsed).fill(0));
        liveData.minute = minute;
      }
      liveData.minutes[liveData.minutes.length - 1]++;
      liveStreamed++;
      if (bot) liveData.bots[liveData.bots.length - 1]++;
      paintLive();
      liveSpark(bot);
    };
    source.onerror = () => {
      if (!mine()) return;
      liveDown();
      // Refused (signed out, the hub away, a Cloudflare error page): the browser gives up, so try again, later each time.
      if (source.readyState === EventSource.CLOSED) {
        liveSource = null;
        liveRetry = setTimeout(liveConnect, liveBack);
        liveBack = Math.min(LIVE_RETRY_MAX, liveBack * 2);
      }
      liveState();
    };
  };
  // The watchdog: a stream silent too long (neither Yo nor ping) is cut and opened again.
  const liveWatchdog = () => {
    if (liveSource && Date.now() - liveHeard > LIVE_DEAD) { liveDown(); liveConnect(); }
    else if (!liveSource && !liveRetry) liveConnect();
    liveState();
  };
  // Back on the page (another tab, back from the cache, the network again): a fresh stream; the bars come from
  // refresh. Wall-clock times: a laptop's sleep counts as silence.
  const liveWake = () => {
    if (document.visibilityState !== "visible") { liveStop(); liveClose(); liveLost = 0; liveState(); return; }
    if (!liveOpen || Date.now() - liveHeard > LIVE_DEAD) { liveBack = LIVE_RETRY; liveConnect(); }
  };
  document.addEventListener("visibilitychange", liveWake);
  addEventListener("pageshow", (e) => { if (e.persisted) liveWake(); });
  addEventListener("online", () => { liveBack = LIVE_RETRY; liveConnect(); });
  calm.addEventListener?.("change", () => { if (calm.matches) liveStop(); });
  liveConnect();

  // ---- everything from the collector -------------------------------------------------------------------------------
  const render = () => {
    const h = last?.[which];
    part(() => drawLive(h));
    findNewest(h);
    part(() => overview(h));
    part(drawPerson);
    if (tableOpen === "people") part(() => drawAllUsers(h));
    part(drawTables);
    redrawDetail();
  };
  // The list (MBs on the live hub) comes again only when it changed: asked with its ETag, a 304 keeps the one shown
  // and only moves the collector's time on (Yo-At).
  let peopleRequest = null, usersTag = null, devAsked = false;
  async function refresh(after) {
    if (document.hidden) return;
    if (peopleRequest) {
      if (after === undefined) return;
      await peopleRequest;
      return refresh(after);
    }
    const hub = which;
    peopleRequest = readUsers(hub, after);
    try { await peopleRequest; } finally { peopleRequest = null; }
    if (hub !== which) return refresh();
    if (hub !== ENVS[0].name && !devAsked && after === undefined && last && Date.now() - (last.collected?.[hub] || 0) >= 30000) {
      devAsked = true;
      return refresh((last.at || 0) + 1);
    }
  }
  async function readUsers(hub, after) {
    const status = $("collection-status");
    if (!last) status.textContent = "Loading fresh data…";
    try {
      const query = new URLSearchParams();
      if (hub !== ENVS[0].name) query.set("hub", hub);
      if (after !== undefined) query.set("after", after);
      const r = await fetch("/users.json" + (query.size ? "?" + query : ""), { cache: "no-store", headers: last && usersTag ? { "If-None-Match": usersTag } : {} });
      let changed = r.status !== 304;
      if (!changed) {
        const at = Number(r.headers.get("Yo-At"));
        if (at) { last.at = at; if (last.updates) last.updates.at = at / 1000; }
      } else {
        if (!r.ok) throw new Error("collector unavailable");
        last = await r.json();
        usersTag = r.headers.get("ETag");
      }
      last.stale = r.headers.get("Yo-Stale") === "1";
      updates(last.updates);
      const doneResponse = await fetch("/done.json", { cache: "no-store" });
      const done = doneResponse.ok ? new Set(await doneResponse.json()) : lastDone;  // not read now: as before
      if (done.size !== lastDone.size || [...done].some((k) => !lastDone.has(k))) changed = true;
      lastDone = done;
      const outages = await fetch("/incidents.json?" + new URLSearchParams({ hub }), { cache: "no-cache" }).then((x) => (x.ok ? x.json() : null)).catch(() => null);
      if (outages && hub === which && JSON.stringify(outages) !== JSON.stringify(incidents)) { incidents = outages; changed = true; }
      if (changed) render();
      // Each node counts what it took itself; the totals are the members' sum: say so when one is left out.
      const left = (last[which]?.counted || []).filter((c) => c.error);
      const partial = left.length ? `Counts without ${left.map((c) => `${c.id} (${c.error})`).join(", ")}` : "";
      status.textContent = last.stale ? "Stale data · waiting for the collector" : partial;
    } catch (e) {
      // A fault of the page's own drawing shows in the console, not only as "refresh failed".
      if (!(e instanceof TypeError && /fetch|network/i.test(e.message)) && e?.message !== "collector unavailable") console.warn(e);
      status.textContent = last ? "Stale data · refresh failed" : "Waiting for fresh data…";
    }
  }

  // ---- one page of widgets; the Database widget is always open. Rows of Attention and Usage jump there: Feedback to
  // the support chat, Errors to diagnostics, Reports to reports, Sign-ups (and the Users card's title) to the users
  // table. Services is one row in Server, opened in place (on its own while something is down). Keys: 1 top, 2 chat, 3 diagnostics, 4 users, 5 database, 0 the hub.
  const viewPaths = { people: "/users", "v-support": "/support", "v-errors": "/diagnostics", reserved: "/reserved" };
  const tablePath = key => viewPaths[key] || "/db?" + new URLSearchParams({ table: key });
  const navigate = (path, state = null) => {
    if (location.pathname + location.search !== path) history.pushState(state, "", path);
  };
  const showTable = (key, scroll = true, path = tablePath(key)) => {
    navigate(path);
    const entering = tableOpen !== "v-support" && key === "v-support";
    tableOpen = key; tablesDrawn = ""; part(drawTables);
    if (entering && !document.hidden) supportRefresh();
    if (scroll) $("t-db").scrollIntoView({ behavior: "smooth", block: "start" });
  };
  const toInbox = () => {
    showTable("v-support", false);
    const r = $("people").getBoundingClientRect();
    if (r.bottom < 120 || r.top > innerHeight - 120) $("t-db").scrollIntoView({ behavior: "smooth", block: "start" });
  };
  // The Database widget's eye: names and ids frosted for a screenshot, remembered in this browser.
  let dbBlur = false;
  try { dbBlur = localStorage.getItem("db-blur") === "1"; } catch {}
  const drawDbBlur = () => { $("t-db").classList.toggle("blur", dbBlur); $("db-blur").setAttribute("aria-pressed", String(dbBlur)); };
  drawDbBlur();
  const toggleBlur = () => { dbBlur = !dbBlur; drawDbBlur(); try { localStorage.setItem("db-blur", dbBlur ? "1" : "0"); } catch {} };
  $("db-blur").addEventListener("click", toggleBlur);
  // A click on a name or id in the tables frosts them all (for a screenshot), a second click clears them.
  $("t-db").addEventListener("click", (e) => { if (e.target.closest(".tpane .pii")) toggleBlur(); });
  // ---- the detail: a click on a row, a service or a chart opens up to four cards about it between the widgets and the
  // Database, in the range above (the server's own last 24 hours); the same click again, × or Escape closes it.
  // Closed by default; the address remembers it (/detail/speed).
  const short = (v) => { const a = Math.abs(v); return a >= 1e9 ? `${(v / 1e9).toFixed(1)}G` : a >= 1e6 ? `${(v / 1e6).toFixed(a >= 1e7 ? 0 : 1)}M` : a >= 1e4 ? `${Math.round(v / 1e3)}k` : a >= 1e3 ? `${(v / 1e3).toFixed(1)}k` : `${Math.round(v)}`; };
  // Every chart in the detail is three parts: the title with its value, the chart (its first and last slot as the only
  // axis), and one quiet line under it: the legend or a short note. A click on a slot names it in that line instead;
  // a second click on it gives the legend back. The pick (by slot name) survives the redraws while the detail is open.
  const picks = {};
  const cfoot = (...home) => {
    const f = el("div", "cfoot"), kids = home.flat().filter((x) => x != null && x !== "").map((x) => (typeof x === "string" ? el("span", null, x) : x));
    f.home = () => f.replaceChildren(...kids);
    f.home();
    return f;
  };
  // A legend entry: a small swatch (its colour from the class or --c) and a word.
  const key = (text, cls, color) => { const k = el("span", `key ${cls || ""}`.trim(), text); if (color) k.style.setProperty("--c", color); return k; };
  const pickAt = (s, names, groups, foot, id, say) => {
    const n = names.length;
    const show = (i) => {
      s.classList.toggle("picking", i >= 0);
      groups.forEach((g, k) => g.classList.toggle("on", k === i));
      if (i >= 0) foot.replaceChildren(el("span", "pick", say(i))); else foot.home();
    };
    s.addEventListener("click", (e) => {
      const r = s.getBoundingClientRect(), i = Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - r.left) / r.width) * n)));
      picks[id] = picks[id] === names[i] ? null : names[i];
      show(names.indexOf(picks[id]));
    });
    show(picks[id] == null ? -1 : names.indexOf(picks[id]));
  };
  const axis = (s, W, H, from, to) => {
    const label = (x, text, anchor) => { const t = svg("text", { x, y: H - 4, "text-anchor": anchor, class: "ax" }); t.textContent = text; return t; };
    s.append(label(0, from || "", "start"), label(W, to || "", "end"));
  };
  // Bars on a base line, no numbers in the plot; the first and last slot named below.
  const barChart = (d, cls, foot, id) => {
    const W = 264, H = 96, top = 4, bottom = 18, n = d.values.length, slot = W / Math.max(1, n);
    const max = d.scale || Math.max(1, ...d.values.map((v) => v || 0)), s = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: `hc-chart ${cls || ""}` });
    s.append(svg("line", { x1: 0, x2: W, y1: H - bottom + .5, y2: H - bottom + .5, class: "base" }));
    const bars = d.values.map((v, i) => {
      const h = v ? Math.max(2, (v / max) * (H - top - bottom)) : 1.5, x = i * slot + slot * 0.14;
      return svg("rect", { x: x.toFixed(1), width: (slot * 0.72).toFixed(1), y: (H - bottom - h).toFixed(1), height: h.toFixed(1), rx: 2, class: v ? "b" : "b zero" });
    });
    s.prepend(...bars);
    axis(s, W, H, d.names[0], d.names[n - 1]);
    pickAt(s, d.names, bars, foot, id, (i) => `${d.names[i]} · ${d.values[i] == null ? "–" : d.tip ? d.tip(i, d.values[i]) : (d.fmt || num)(d.values[i])}`);
    return s;
  };
  // Rows with a bar: [label, value, share 0–1 or null for no bar].
  const barRows = (rows) => {
    const box = el("div", "hc-plats");
    for (const [l, v, f] of rows) {
      const row = el("div", "hc-plat"), bar = el("span", "hc-pbar");
      if (f != null) { const x = el("span", "current"); x.style.width = `${Math.max(0, Math.min(1, f)) * 100}%`; bar.append(x); } else bar.classList.add("none");
      row.append(el("b", null, l), bar, el("span", "hc-pn", v));
      box.append(row);
    }
    return box;
  };
  const kvRows = (rows) => {
    const dl = el("dl", "hc-kv");
    for (const [k, v, c] of rows) dl.append(el("dt", null, k), el("dd", c || null, v));
    return dl;
  };
  // Platforms: a share per platform in the row's colours (iOS amethyst, Android green, Apple Watch lilac, Wear OS lime,
  // Bot grey, CLI yellow).
  const platCard = () => {
    // One bar of the split as parts of 100 %; each platform's count and share in its hover.
    const plats = platData?.plats || [], all = Math.max(1, plats.reduce((n, [, p]) => n + p.all, 0)), bar = el("span", "hc-pbar plats");
    for (const [l, p] of plats) {
      const x = el("span", `p-${platKey(l)}`); x.style.width = `${(100 * p.all) / all}%`;
      hint(x, { cap: 1, head: l, rows: [{ label: "Devices", value: num(p.all) }, { label: "Share", value: `${Math.round((100 * p.all) / all)} %` }] });
      bar.append(x);
    }
    const box = el("div", "hc-plats");
    box.append(bar);
    return box;
  };
  const vLegend = () => {
    return cfoot(["current", "update", "must", "unknown"].map((k) => key(k, k)));
  };
  const VNAME = { current: "Current", update: "Update out", must: "Must update", unknown: "Unknown" }, VCLS = { current: "ok", update: "warn", must: "bad", unknown: "" };
  // One bar of a platform's versions: current, update out, must update, unknown.
  const verBar = (p) => { const b = el("span", "hc-pbar dbar"); for (const k of VKEYS) if (p[k]) { const x = el("span", k); x.style.flexGrow = p[k]; b.append(x); } return b; };
  // Releases over time, stacked by build with the newest at the top.
  // @build-label
  // A release's build by its version and build ("1.0.0-RC36 (202611241344)", "Android 1.0.0-RC36 (…)"): the version
  // the app sent (Yo-App, spec 4.1) or users.py's RELEASES; any other dated build by its UTC minute ("Nov 24 07:54").
  const buildDate = (app) => {
    const b = build(app), p = (app || "").split("/")[0], word = { ios: "", android: "Android " }[p] ?? (envOf(which).bots?.[p] != null && p !== "cli" ? "Bot " : `${appInfo(app)?.label || p} `);
    if (!/^\d{12}$/.test(b)) return app === "unknown" ? "unknown" : `${word || "iOS "}${b}`.trim();
    const mon = new Date(Date.UTC(2000, +b.slice(4, 6) - 1, 1)).toLocaleDateString("en", { month: "short", timeZone: "UTC" });
    return `${word}${mon} ${+b.slice(6, 8)} ${b.slice(8, 10)}:${b.slice(10, 12)}`;
  };
  const versionOf = (app) => last?.app_versions?.[app] || null;
  const buildLabel = (app) => {
    const b = build(app), v = /^\d{12}$/.test(b) && versionOf(app);
    return v ? `${(app || "").startsWith("android/") ? "Android " : ""}${v} (${b})` : buildDate(app);
  };
  // @end
  // @release-color
  // By support: of a platform's builds the hub still takes (YO_MIN_APP), the newest green through the oldest yellow
  // (rank `i` of `n`, 0 the newest); below the minimum (refused with 426, must update) red.
  const buildAgeH = (b) => (Date.now() - Date.UTC(+b.slice(0, 4), +b.slice(4, 6) - 1, +b.slice(6, 8), +b.slice(8, 10), +b.slice(10, 12))) / 36e5;
  const releaseColor = (i, n, below) => below ? "hsl(4 75% 50%)"
    : `hsl(${Math.round(135 - 85 * (n > 1 ? i / (n - 1) : 0))} 70% 42%)`;
  // @end
  const releaseBands = (h) => {
    const apps = new Set(Object.keys(h.user_apps || {}));
    for (const [app] of [...(h.apps || []), ...(h.apps_today || [])]) apps.add(app);
    for (const history of [h.build_days, h.build_hours, h.build_levels]) {
      for (const row of Object.values(history || {})) {
        for (const [app, count] of Object.entries(row || {})) if (count > 0) apps.add(app);
      }
    }
    const bands = new Map();
    for (const [platform] of PLATFORMS) {
      const dated = [...apps].filter(app => app?.startsWith(platform + "/") && /^\d{12}$/.test(app.slice(platform.length + 1))).sort().reverse();
      // Colour by the build's age (builds are dated ids); behind = rank, newest first, for sorting.
      const allowed = dated.filter(app => !belowMin(app));
      dated.forEach((app, behind) => {
        const ageH = Math.max(0, buildAgeH(app.slice(platform.length + 1)));
        bands.set(app, { behind, ageH, color: releaseColor(allowed.indexOf(app), allowed.length, belowMin(app)) });
      });
    }
    return bands;
  };
  // @release-groups
  // The App card's bands, newest first, the same in the chart and its hover: one per release (its version; in All iOS
  // and Android together); a build of main counts with the last release of its platform before it ("RC38 +": what
  // it builds on), only one before any release as "Dev builds"; builds without a date "Unknown"; then "Below minimum"
  // (YO_MIN_APP: refused, must update), always last. With `state` (a build's: "current", "fresh", "update"; users.py
  // app_builds) the colours say where a band stands: on the current release (or a fresher one) green, one release
  // behind yellow, two amber, more orange; else each band its own shade, the newest green through the oldest yellow.
  // Below the minimum red, unknown grey.
  const RELEASE_STAND = { current: "hsl(135 60% 40%)", fresh: "hsl(160 50% 55%)", behind: ["hsl(60 70% 45%)", "hsl(40 80% 50%)", "hsl(22 75% 50%)"] };
  const releaseGroups = (apps, versionOf, below, state) => {
    const stamp = (app) => (app || "").split("/").pop(), dated = (app) => /^\d{12}$/.test(stamp(app));
    const groups = [], byVersion = new Map(), add = (name, kind) => { const g = { name, kind, apps: [] }; groups.push(g); return g; };
    let dev = null, unknown = null;
    const low = { name: "Below minimum", kind: "below", apps: [] };
    const sorted = apps.filter(dated).sort((a, b) => stamp(b).localeCompare(stamp(a)) || a.localeCompare(b));
    const platform = (app) => app.split("/")[0];
    // The release a build of main builds on: the newest released build of its platform at or before it.
    const released = sorted.filter(a => !below(a) && versionOf(a));
    const base = (app) => released.find(r => platform(r) === platform(app) && stamp(r) <= stamp(app));
    for (const app of sorted) {
      const v = versionOf(app) || (!below(app) && base(app) && versionOf(base(app)));
      if (below(app)) low.apps.push(app);
      else if (v) {
        if (!byVersion.has(v)) byVersion.set(v, add(v, "release"));
        const g = byVersion.get(v);
        g.apps.push(app);
        if (!versionOf(app) && !g.name.endsWith(" +")) g.name = `${v} +`;
      }
      else (dev ||= add("Dev builds", "dev")).apps.push(app);
    }
    for (const app of apps.filter(a => !dated(a)).sort()) (unknown ||= add("Unknown", "unknown")).apps.push(app);
    groups.push(low);
    const taken = groups.filter(g => g.kind !== "below" && g.kind !== "unknown");
    const on = (g) => g.apps.some(a => state(a) === "current" || state(a) === "fresh");
    const top = state ? taken.reduce((k, g, j) => (on(g) ? j : k), -1) : -1;
    for (const g of groups) {
      const j = taken.indexOf(g);
      g.color = g.kind === "below" ? releaseColor(0, 1, true) : g.kind === "unknown" ? "var(--muted)"
        : top < 0 ? releaseColor(j, taken.length)
        : j <= top ? (g.apps.every(a => state(a) === "fresh") ? RELEASE_STAND.fresh : RELEASE_STAND.current)
        : RELEASE_STAND.behind[Math.min(j - top, 3) - 1];
    }
    return groups;
  };
  // A hover's rows ({kind, …}, newest first): past `most` the oldest the hub still takes fold into one "Older" (their
  // sum, the oldest's colour); "Below minimum" stays last.
  const foldRows = (rows, most = 8) => {
    const below = rows.filter(r => r.kind === "below"), rest = rows.filter(r => r.kind !== "below");
    if (rest.length <= most) return [...rest, ...below];
    const old = rest.slice(most - 1);
    const on = {};
    for (const r of old) for (const [p, v] of Object.entries(r.on || {})) on[p] = (on[p] || 0) + v;
    return [...rest.slice(0, most - 1), { kind: "older", name: "Older", color: old[old.length - 1].color,
      n: old.reduce((a, r) => a + r.n, 0), on }, ...below];
  };
  // @end
  const relData = (h, plat) => {
    // Points by the hour: the hub's hourly `build:` levels first (devices seen within 48 hours, 24 before 2026-11-24; 30 days by the hour,
    // then the day's last), else the admin's own hours (48) and days (the day's at its next midnight, today's now).
    const t = today0(), h1 = Math.floor(Date.now() / 3600000), at = new Map();
    const days = { ...(h.build_days || {}) };
    if (Array.isArray(h.apps_today) && h.apps_today.length) days[t] = Object.fromEntries(h.apps_today.filter(([a]) => String(a).split("/")[0] !== "cli"));
    for (const [d, row] of Object.entries(days)) if (+d <= t) at.set(Math.min((+d + 1) * 24, h1), row);
    for (const [x, row] of Object.entries(h.build_hours || {})) at.set(+x, row);
    for (const [x, row] of Object.entries(h.build_levels || {})) at.set(+x, row);
    // Each slot ends at its hour and takes the latest point within it: 1D and 7D by the hour, 30D every 4 hours,
    // Total by the day (at most 60 slots).
    const time = (x) => new Date(x * 3600000).toLocaleTimeString(undefined, { timeStyle: "short" });
    let stepH, n, ends, name;
    if (range === 0) {
      const first = Math.min(h1, ...at.keys()), span = Math.max(7, t - Math.floor((first - 1) / 24) + 1), step = Math.max(1, Math.ceil(span / 60));
      stepH = 24 * step; n = Math.ceil(span / step);
      ends = (i) => Math.min(h1, (t + 1) * 24 - (n - 1 - i) * stepH);
      name = (x) => { const d = Math.floor((x - 1) / 24); return x === h1 ? "today" : dayName(d); };
    } else {
      // 1H: the levels are hourly, so the latest one alone.
      stepH = range === 30 ? 4 : 1; n = range === H ? 1 : (range === 1 ? 24 : range * 24) / stepH;
      ends = (i) => h1 - (n - 1 - i) * stepH;
      name = range === 1 || range === H
        ? (x) => `${new Date(x * 3600000).toDateString() === new Date().toDateString() ? "" : "yesterday "}${time(x)}`
        : (x) => `${dayName(Math.floor(x / 24))} ${time(x)}`;
    }
    const slots = Array.from({ length: n }, (_, i) => ends(i)).map((e) => {
      let row = null;
      for (let x = e; x > e - stepH && !row; x--) row = at.get(x) || null;
      return [e, e === h1 ? "now" : name(e), row];
    });
    if (range === 0) slots[n - 1][1] = "today";
    const mine = (a) => plat === "all" ? a === "unknown" || onDevice(a) : a.startsWith(`${plat}/`);
    const apps = new Set();
    for (const [, , row] of slots) {
      for (const [app, count] of Object.entries(row || {})) if (count > 0 && mine(app)) apps.add(app);
    }
    const current = (app) => !belowMin(app) && ["current", "fresh"].includes(appInfo(app)?.state);
    const bands = releaseGroups([...apps], versionOf, belowMin, (app) => (belowMin(app) ? "update" : appInfo(app)?.state || null));
    const rows = slots.map(([, , row]) => {
      const counts = bands.map(b => b.apps.reduce((sum, app) => sum + (row?.[app] || 0), 0));
      return counts.some(v => v > 0) ? counts : null;
    });
    // Per slot the devices on the current release of their platform or newer (users.py app_builds: the newest build
    // two users report, or fresher): the card's "current".
    const fresh = slots.map(([, , row]) => Object.entries(row || {}).reduce((sum, [app, count]) =>
      sum + (mine(app) && current(app) ? count : 0), 0));
    return { slots, bands, rows, fresh };
  };
  // A monotone cubic through points sorted by x (Fritsch–Carlson): smooth, never overshooting between two points.
  const smooth = (pts, start) => {
    const n = pts.length, f = (v) => v.toFixed(1);
    if (n < 3) return pts.map(([a, b], i) => `${i ? "L" : start}${f(a)},${f(b)}`).join(" ");
    const rev = pts[0][0] > pts[n - 1][0], q = rev ? [...pts].reverse() : pts;
    const dx = [], m = [];
    for (let i = 0; i < n - 1; i++) { dx[i] = q[i + 1][0] - q[i][0]; m[i] = dx[i] ? (q[i + 1][1] - q[i][1]) / dx[i] : 0; }
    const t = q.map((_, i) => (i === 0 ? m[0] : i === n - 1 ? m[n - 2] : m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2));
    for (let i = 0; i < n - 1; i++) {
      if (!m[i]) { t[i] = t[i + 1] = 0; continue; }
      const a = t[i] / m[i], b = t[i + 1] / m[i], h = a * a + b * b;
      if (h > 9) { const k = 3 / Math.sqrt(h); t[i] = k * a * m[i]; t[i + 1] = k * b * m[i]; }
    }
    const seg = [];
    for (let i = 0; i < n - 1; i++) {
      const [x0, y0] = q[i], [x1, y1] = q[i + 1], h = dx[i] / 3;
      seg.push([[x0 + h, y0 + h * t[i]], [x1 - h, y1 - h * t[i + 1]], [x1, y1]]);
    }
    if (!rev) return `${start}${f(q[0][0])},${f(q[0][1])} ` + seg.map(([c1, c2, e]) => `C${f(c1[0])},${f(c1[1])} ${f(c2[0])},${f(c2[1])} ${f(e[0])},${f(e[1])}`).join(" ");
    // Drawn right to left: the same curves, each segment walked backwards.
    let out = `${start}${f(q[n - 1][0])},${f(q[n - 1][1])}`;
    for (let i = n - 2; i >= 0; i--) { const [c1, c2] = seg[i]; out += ` C${f(c2[0])},${f(c2[1])} ${f(c1[0])},${f(c1[1])} ${f(q[i][0])},${f(q[i][1])}`; }
    return out;
  };
  const relChart = (h, plat, titleText) => {
    const d = relData(h, plat), n = d.slots.length, W = 264, B = 96;
    const s = svg("svg", { viewBox: `0 0 ${W} ${B + 1}`, preserveAspectRatio: "none", class: "hc-chart rchart" });
    const have = d.rows.map((r, i) => (r ? i : -1)).filter((i) => i >= 0), f0 = have[0] ?? 0, span = Math.max(1, n - 1 - f0);
    const xs = (i) => (n - 1 > f0 ? ((i - f0) * W) / span : W / 2);
    s.append(svg("line", { x1: 0, x2: W, y1: B + 0.5, y2: B + 0.5, class: "base" }));
    if (!have.length) return dcard(titleText, null, note("No builds kept yet: counted per hour and day from now on."));
    // The bands' edges at each kept slot (a lone slot drawn as a thin column), top band first.
    const pts = have.length > 1 ? have : [have[0], have[0]];
    const x = (k, i) => (have.length > 1 ? xs(i) : xs(i) + (k ? 3 : -3));
    const polys = [];
    const tops = pts.map((i) => { const r = d.rows[i], all = r.reduce((a, v) => a + v, 0); let y = 0; return r.map((v) => (y += v / all)); });
    d.bands.forEach((b, j) => {
      if (!tops.some((c) => c[j] - (j ? c[j - 1] : 0) > 0)) return;
      const up = pts.map((i, k) => [x(k, i), 2 + tops[k][j] * (B - 2)]);
      const down = pts.map((i, k) => [x(k, i), 2 + (j ? tops[k][j - 1] : 0) * (B - 2)]).reverse();
      // Smooth edges (monotone cubic): the same curve for a band's top and the next band's bottom, so they still meet.
      const p = svg("path", { d: `${smooth(up, "M")} ${smooth(down, "L")} Z`, class: "rb" });
      p.setAttribute("fill", b.color);
      polys[j] = p;
      s.append(p);
    });
    const mark = svg("line", { y1: 0, y2: B, class: "rmark" });
    s.append(mark);
    const axis = el("div", "chart-axis");
    axis.append(el("span", null, (f0 ? "since " : "") + d.slots[f0][1]), el("span", null, d.slots[n - 1][1]));
    const pick = d.rows[have[have.length - 1]], pickAll = pick.reduce((sum, count) => sum + count, 0);
    const current = d.fresh[have[have.length - 1]];
    const share = `${Math.round(100 * current / pickAll)} % current`;
    if (f0) s.dataset.since = "true";
    // One hover only, the grouped list (no copy of the chart in it), of the nearest slot with builds kept; the band
    // under the pointer lit in the chart and in the list.
    s.dataset.samples = "0";
    let pointerY = null, lit = -1;
    s.addEventListener("pointermove", (e) => { const r = s.getBoundingClientRect(); pointerY = r.height ? (e.clientY - r.top) / r.height : null; });
    const light = (j) => { lit = j; polys.forEach((p, k) => p?.classList.toggle("dim", j >= 0 && k !== j)); };
    s.addEventListener("pointerleave", () => light(-1));
    hoverTip(s, n - f0, (k) => {
      const i = have.reduce((a, b) => Math.abs(b - f0 - k) < Math.abs(a - f0 - k) ? b : a, have[0]);
      const r = d.rows[i], all = r.reduce((x, v) => x + v, 0), c = tops[Math.max(0, have.indexOf(i))];
      const y = pointerY == null ? -1 : ((pointerY * (B + 1)) - 2) / (B - 2);
      light(y < 0 ? -1 : c.findIndex((top, j) => r[j] > 0 && y <= top + 1e-9));
      const row = d.slots[i][2] || {}, pct = (v) => v ? `${Math.round(100 * v / all) || "<1"} %` : "0 %";
      const on = (b, p) => b.apps.reduce((sum, app) => sum + (app.startsWith(`${p}/`) ? row[app] || 0 : 0), 0);
      const rows = foldRows(d.bands.flatMap((b, j) => r[j] > 0 || b.kind === "below"
        ? [{ kind: b.kind, name: b.name, color: b.color, n: r[j], on: Object.fromEntries(PLATFORMS.map(([p]) => [p, on(b, p)])), lit: j === lit }] : []));
      // In All, each row's share per platform beneath it.
      const split = (x) => plat !== "all" ? null : PLATFORMS.map(([p, label]) => [label, x.on?.[p] || 0]).filter(([, v]) => v > 0)
        .map(([p, v]) => `${p} ${pct(v)}`).join(" · ") || null;
      return { head: d.slots[i][1], rows: rows.map((x) => ({ color: x.color, label: x.name, sub: split(x), value: pct(x.n), cls: x.lit ? "on" : "" })) };
    }, (i) => { if (!(i >= 0)) light(-1); });
    // The legend: the newest slot's bands, newest first, with their shares (the oldest folded past five).
    const legend = el("div", "hc-legend rlegend");
    const latest = d.rows[have[have.length - 1]];
    for (const r of foldRows(d.bands.flatMap((b, j) => (latest[j] > 0 ? [{ kind: b.kind, name: b.name, color: b.color, n: latest[j] }] : [])), 5)) {
      const item = el("span", null, `${r.name} ${Math.round(100 * r.n / pickAll) || "<1"} %`);
      item.style.setProperty("--c", r.color);
      legend.append(item);
    }
    const card = dcard(titleText, share, s, axis, legend);
    return card;
  };
  // A small pill of choices in a card's header (the chosen one lit); `change(value)` when another is chosen.
  const pillOf = (options, current, change) => {
    const p = el("span", "pill-toggle");
    p.setAttribute("role", "group");
    for (const [value, label, title] of options) {
      const b = el("button", value === current ? "on" : null, label);
      b.type = "button"; if (title) b.setAttribute("aria-label", title);
      b.setAttribute("aria-pressed", String(value === current));
      b.addEventListener("click", (e) => { e.stopPropagation(); change(value); });
      p.append(b);
    }
    return p;
  };
  const saved = (k, fallback, allowed) => { try { const v = localStorage.getItem(k); return allowed.includes(v) ? v : fallback; } catch { return fallback; } };
  const save = (k, v) => { try { localStorage.setItem(k, v); } catch {} };
  let relPlat = saved("relPlat", "all", ["all", ...PLATFORMS.map(([p]) => p)]);
  // The App card's filter: All, iOS, Android, then a watch platform once the hub has seen a build of it (or it is the
  // one chosen).
  const relOptions = (h, chosen) => {
    const apps = [...Object.keys(h.user_apps || {}), ...(h.apps || []).map(([a]) => a)];
    return [["all", "All"], ...PLATFORMS.filter(([p], i) => i < 2 || p === chosen || apps.some((a) => String(a).startsWith(`${p}/`)))];
  };
  // Goals under the App widget, one chip each, coloured by progress toward 80 % (the gate); the details in the hover.
  const goalChips = (h) => {
    const share = (a, b) => (b ? (100 * a) / b : null);
    const tone = (p) => (p == null ? "" : p >= 80 ? "ok" : p >= 40 ? "mid" : "bad");
    const chip = (label, progress, tip) => {
      const c = el("button", `chip goal ${tone(progress)}`);
      c.type = "button";
      c.append(el("span", "dot"), label);
      return hint(c, tip);
    };
    const chips = [];
    if (h.multi_device) {
      // Multi-device's gate (#4): phones seen in 30 days on a build with it (YO_MULTI_DEVICE_APP).
      const rows = Object.entries(h.multi_device), shares = rows.map(([, r]) => (r.min == null ? null : share(r.ready, r.seen) ?? 0));
      chips.push(chip("Multi-device " + shares.map((p) => (p == null ? "–" : pctText(p))).join(" / "),
        shares.includes(null) ? null : Math.min(...shares), { head: "Multi-device ready (30 days)", rows: rows.flatMap(([p, r]) => [
          { section: PLATFORM[p] }, { label: "Ready", value: `${num(r.ready)} of ${num(r.seen)} · ${r.min == null ? "–" : pctText(share(r.ready, r.seen) ?? 0)}` },
          { label: "Build", value: r.min == null ? "not set" : `${r.min} or newer` }]),
          note: "Gate: 80 % per platform (iOS / Android) before YO_MIN_APP is raised." }));
    }
    if (h.ohttp) {
      // OHTTP's share (#8): phones seen in 30 days that came via /v1/ohttp in that time.
      const rows = Object.entries(h.ohttp), all = rows.reduce((a, [, r]) => [a[0] + r.ohttp, a[1] + r.seen], [0, 0]);
      const total = share(...all);
      chips.push(chip("OHTTP " + (total == null ? "–" : pctText(total)), total, { head: "On OHTTP (30 days)", rows: [
        ...rows.map(([p, r]) => ({ label: PLATFORM[p], value: `${num(r.ohttp)} of ${num(r.seen)} · ${r.seen ? pctText(share(r.ohttp, r.seen)) : "–"}` })),
        { label: "All", value: `${num(all[0])} of ${num(all[1])}` }],
        note: "Devices seen in 30 days whose requests came via /v1/ohttp, recorded by the hub at most once a day." }));
    }
    if (h.new_ways) {
      // The new ways (#29): phones seen in 30 days on a version that knows each; the chip says the newest one's.
      const rows = Object.entries(h.new_ways), newest = rows.map(([, r]) => share(r.ways.at(-1)[2], r.seen));
      chips.push(chip("New ways " + newest.map((p) => (p == null ? "–" : pctText(p))).join(" / "),
        newest.includes(null) ? null : Math.min(...newest), { head: "Phones that know the new ways (30 days)", rows: rows.flatMap(([p, r]) => [
          { section: PLATFORM[p] },
          ...r.ways.map(([since, what, n]) => ({ label: `${since}: ${what}`, value: `${num(n)} of ${num(r.seen)} · ${r.seen ? pctText(share(n, r.seen)) : "–"}` })),
          { label: "Named no version", value: num(r.unnamed) }]).concat(h.group_ways ? [{ section: "Group Yos, by account reached" },
          { label: "Several in one request", value: num(h.group_ways.once) },
          { label: "One by one, on a group's token", value: h.group_ways.alone == null ? "–" : num(h.group_ways.alone) }] : []),
          note: "Phones by the version the app names. Group Yos to friends look like any other Yo to the hub and are not counted; a Yo to one fellow member who is no friend may be." }));
    }
    if (h.attestation) {
      // Attestation (spec 4.2), measured only: accounts attested, of those with a verdict or seen without one.
      const rows = Object.entries(h.attestation), sum = (k) => rows.reduce((a, [, r]) => a + r[k], 0);
      const attested = sum("attested"), all = attested + sum("failed") + sum("unknown");
      chips.push(chip("Attested " + num(attested), share(attested, all), { head: "Attested / failed / unknown", rows: rows.flatMap(([p, r]) => [
        { section: PLATFORM[p] }, { label: "Attested / failed / unknown", value: `${num(r.attested)} / ${num(r.failed)} / ${num(r.unknown)}` },
        ...[...Object.entries(r.reasons), ...Object.entries(r.levels)].map(([k, n]) => ({ label: k, value: num(n) })),
        { label: "Last", value: r.last ? new Date(r.last).toLocaleString() : "none yet" }]),
        note: "Unknown counts phone accounts seen within 48 hours without a verdict." }));
    }
    if (h.push_share) {
      // Push (accounts seen in 30 days): a token of those that could have one; F-Droid/GitHub builds (woken by their
      // connection, by design without a token) and bots/CLI counted apart, never in the share.
      const p = pushShareOf(h.push_share), label = (k) => PLATFORM[k] || k;
      chips.push(chip("Push " + pctText(p.share), p.share, { head: `Push token (seen in ${h.push_share.days} days)`, rows: [
        ...p.rows.map((r) => ({ label: label(r.platform), value: `${num(r.token)} of ${num(r.token + r.off)} · ${pctText(r.share)}` })),
        { label: "All", value: `${num(p.token)} of ${num(p.token + p.off)}` },
        { section: "Left out" },
        { label: "Connection (F-Droid, GitHub)", value: num(p.connection) },
        { label: "Bots and CLI", value: num(p.bots) }],
        note: "On: a device has a push token (APNs, FCM, UnifiedPush). F-Droid and GitHub builds have none by design." }));
    }
    if (!chips.length) return null;
    const row = el("div", "goals");
    row.append(...chips);
    return row;
  };
  const relCard = (h) => {
    const card = relChart(h, relPlat, "App");
    card.querySelector("h3")?.children[0]?.after(pillOf(relOptions(h, relPlat), relPlat, (v) => { relPlat = v; save("relPlat", v); drawDetail(); }));
    const goals = goalChips(h);
    if (goals) card.append(goals);
    return [card];
  };
  const deviceRow = () => {
    const devices = platData?.devices, plats = platData?.plats || [];
    return { ico: "ios", label: "Devices", value: devices == null ? "–" : num(devices),
      node: platCard().firstChild, title: { head: "Devices", rows: plats.map(([label, p]) => ({
        label, value: `${num(p.all)} · ${pctText(100 * p.all / Math.max(1, devices))}` })) } };
  };
  // @install-sources
  // Devices seen in 48 hours by install source (`source:*` hourly levels): latest hour's counts in display order.
  const SOURCES = [
    ["play", "Play", "#2ecc71"],
    ["fdroid", "F-Droid", "#1abc9c"],
    ["github", "GitHub APK", "#5dade2"],
    ["android", "Android (unknown)", "#7f8c8d"],
    ["ios", "iOS", "var(--amethyst)"],
    ["watchos", "Apple Watch", "var(--watchos)"],
    ["wearos", "Wear OS", "var(--wearos)"],
    ["cli", "CLI", "var(--warn)"],
  ];
  // `sampled`: the hub's newest hourly sample (any level); a source level older than it is no current count.
  const latestSources = (levels, sampled) => {
    const hours = Object.keys(levels || {}).map(Number).filter(Number.isFinite);
    if (!hours.length) return null;
    const hour = Math.max(...hours), row = levels[String(hour)] || {};
    if (sampled != null && hour < sampled) return null;
    const entries = SOURCES.map(([key, label, color]) => ({ key, label, color, n: row[key] || 0 }));
    const total = entries.reduce((sum, x) => sum + x.n, 0);
    return total ? { hour, total, entries } : null;
  };
  // @end
  // Sources (48 h, latest hour's `source:*` level): where the builds seen came from, one stacked bar under Devices;
  // counts in the hover.
  const sourceRow = (h) => {
    const data = latestSources(h.source_levels, (h.active48 || []).at(-1)?.[0]);
    if (!data) return null;
    const bar = el("span", "hc-pbar plats");
    for (const s of data.entries) {
      if (!s.n) continue;
      const x = el("span");
      x.style.width = `${(100 * s.n) / data.total}%`;
      x.style.background = s.color;
      hint(x, { cap: 1, head: s.label, rows: [{ label: "Devices (48 h)", value: num(s.n) },
        { label: "Share", value: pctText((100 * s.n) / data.total) }] });
      bar.append(x);
    }
    return { ico: "devices", label: "Sources", value: num(data.total), node: bar,
      title: { cap: 1, head: "Installed from (48 h)", note: "Phones, watches and CLIs seen within 48 hours by the source their build reports (Yo-App), latest hourly sample.",
        rows: data.entries.map((s) => ({ color: s.color, label: s.label,
          value: `${num(s.n)} · ${pctText((100 * s.n) / data.total)}` })) } };
  };
  // Speed: the range's split in one bar with its four shares named.
  const latPct = (b, i) => { const t = b.reduce((a, v) => a + v, 0); return t ? (100 * b[i]) / t : 0; };
  const speedSplit = () => {
    const d = speedData, tot = d.all.reduce((a, v) => a + v, 0), bar = el("div", "hc-pbar sp-bar");
    d.all.forEach((v, i) => { if (v) { const x = el("span", `sp${i}`); x.style.flexGrow = v; bar.append(x); } });
    const legend = el("dl", "hc-kv sp-kv");
    LAT_NAME.forEach((name, i) => legend.append(el("dt", `sp${i}`, name), el("dd", null, pctText(latPct(d.all, i)))));
    return [el("div", "sp-big", `${pctText(latPct(d.all, 0))} within 1 s`), el("div", "hc-note", `${num(tot)} Yos · ${d.span}`), bar, legend];
  };
  // The same split per bar; a bar under the pointer names its time, its Yos and its share within 1 s.
  const speedBars = (foot) => {
    const d = speedData, n = d.lat.length, W = 264, H = 96, bottom = 18, B = H - bottom, slot = W / n;
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "hc-chart vchart" });
    const groups = d.lat.map((b, i) => {
      const g = svg("g", { class: "vb" }), t = b.reduce((a, v) => a + v, 0), x = (i * slot + slot * 0.14).toFixed(1), w = (slot * 0.72).toFixed(1);
      if (!t) g.append(svg("rect", { x, width: w, y: B - 1.5, height: 1.5, rx: 1, class: "b zero" }));
      let y = B;
      b.forEach((v, k) => { if (!v) return; const hh = (v / t) * (B - 2); y -= hh; g.append(svg("rect", { x, width: w, y: y.toFixed(1), height: hh.toFixed(1), class: `sp${k}` })); });
      return g;
    });
    s.append(...groups);
    axis(s, W, H, d.names[0], d.names[n - 1]);
    pickAt(s, d.names, groups, foot, "split", (i) => { const t = d.lat[i].reduce((a, v) => a + v, 0); return `${d.names[i]} · ${t ? `${num(t)} Yos · ${pctText(latPct(d.lat[i], 0))} within 1 s` : "no Yos"}`; });
    return s;
  };

  // A small table: a head row, then a label and its values per row (the distributions of acks and of the queue).
  const kvTable = (head, rows) => {
    const dl = el("dl", "hc-kv hc-kvt");
    dl.style.gridTemplateColumns = `auto repeat(${head.length}, 1fr)`;
    dl.append(el("dt"), ...head.map((x) => el("dd", "hc-kvh", x)));
    for (const [k, ...vs] of rows) dl.append(el("dt", null, k), ...vs.map((v) => el("dd", null, v)));
    return dl;
  };
  // When a Yo reached its device: the share acknowledged within each time, of the Yos acknowledged in the last 24 hours
  // and 7 days (users.py ack_times). Yos never acknowledged are not in it: they are the queue (ageCard).
  const ACK_NAME = ["1 s", "5 s", "60 s", "10 min", "1 h", "6 h", "24 h"];
  const ackCard = (h) => {
    const a = h.ack_times;
    if (!a) return null;
    const tot = (b) => b.reduce((x, v) => x + v, 0), within = (b, i) => (tot(b) ? pctText((100 * b.slice(0, i + 1).reduce((x, v) => x + v, 0)) / tot(b)) : "–");
    const rows = ACK_NAME.map((name, i) => [`Within ${name}`, within(a["24h"], i), within(a["7d"], i)]);
    rows.push(["Later", ...["24h", "7d"].map((k) => (tot(a[k]) ? pctText((100 * a[k][7]) / tot(a[k])) : "–"))], ["Yos acknowledged", num(tot(a["24h"])), num(tot(a["7d"]))]);
    return dcard("Acknowledged within", null, kvTable(["24 h", "7 d"], rows),
      note("Of the Yos acknowledged in the time. The bands past 60 s are counted since 28 Nov 2026; before, all later Yos count as Later."));
  };
  // The Yos waiting, by how long they have waited: the hub's last hourly sample and the mean of its samples (users.py queue_ages).
  const AGE_NAME = ["Under 1 h", "1–6 h", "6–24 h", "1–7 days", "Older"];
  const ageCard = (h) => {
    const q = h.queue_ages;
    if (!q) return dcard("Waiting by age", null, note("Kept from now on: the hub samples it every hour."));
    const n = (v) => (v == null ? "–" : num(v)), sum = (b) => (b.some((v) => v == null) ? null : Math.round(b.reduce((x, v) => x + v, 0)));
    const rows = AGE_NAME.map((name, i) => [name, n(q.now[i]), n(q["24h"][i]), n(q["7d"][i])]);
    rows.push(["All", n(sum(q.now)), n(sum(q["24h"])), n(sum(q["7d"]))]);
    return dcard("Waiting by age", null, kvTable([clock(q.hour * 3600000), "Mean 24 h", "Mean 7 d"], rows), note("Yos not yet acknowledged, counts only."));
  };
  // A detail card: a title, its value on the right, then charts, rows and a note.
  const dcard = (title, value, ...kids) => {
    const c = el("section", "dcard"), h = el("h3");
    h.append(el("span", null, title));
    if (value instanceof Node) h.append(value); else if (value != null && value !== "") h.append(el("b", "dval", value));
    c.append(h, ...kids.flat().filter(Boolean));
    return c;
  };
  const note = (text) => (text ? el("div", "hc-lines", text) : null);
  // A chart in a detail card, drawn by the overview's painter at the card's size (again on every resize): bars and/or a
  // line, the first and last slot as the axis. A click on a slot names it in the card's line under the chart; the same
  // click again gives the line back.
  const COLORS = { "": "c-green", cool: "c-blue", bad: "c-orange", acc: "c-acc" };
  const liveChart = (spec, cls, foot, say) => {
    const box = el("div", `area dchart ${COLORS[cls || ""] || "c-green"}`), node = svg("svg", { "aria-hidden": "true" }), n = (spec.bars || spec.line).length;
    box.append(node);
    let pick = -1, seen = false;
    const ro = new ResizeObserver(() => { if (!box.isConnected) { if (seen) ro.disconnect(); return; } seen = true; paintCombo(node, { ...spec, pick }); });
    ro.observe(box);
    if (say) hoverTip(node, n, say, (i) => paintCombo(node, { ...spec, pick: i >= 0 ? i : pick, hover: i }));
    if (foot && say) node.addEventListener("click", (e) => {
      const r = node.getBoundingClientRect(), i = Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - r.left) / r.width) * n)));
      pick = pick === i ? -1 : i;
      paintCombo(node, { ...spec, pick });
      const t = say(i);
      if (pick < 0) foot.home(); else foot.replaceChildren(el("span", "pick", typeof t === "string" ? t : [t.head, ...t.rows.filter(Boolean).map((r) => `${r.label} ${r.value}`)].join(" · ")));
    });
    return box;
  };
  const axisOf = (names) => (range === 1 && names.length === 24 ? { from: "24 hours ago", to: "now" } : { from: names[0], to: names[names.length - 1] });
  const sayOf = (d) => (i) => `${d.names[i]} · ${d.values[i] == null ? "–" : d.tip ? d.tip(i, d.values[i]) : (d.fmt || num)(d.values[i])}`;
  // The total large, under it what came today (green), as on the overview's tiles.
  const dnums = (big, sub, cls = "", bigCls = "") => { const v = el("span", "dnums"); v.append(el("b", bigCls ? `dval ${bigCls}` : "dval", big)); if (sub) v.append(el("small", cls || null, sub)); return v; };
  const todayOf = (vals) => (range === H ? vals : range === 1 ? vals.slice(-(new Date().getUTCHours() + 1)) : vals.slice(-1)).reduce((a, v) => a + (v || 0), 0);
  // Levels (open problems, CPU, shares): bars only.
  const chartCard = (title, value, d, cls, ...more) => {
    if (!d?.values?.length) return dcard(title, value, note("No data yet."), ...more);
    const foot = cfoot();
    const say = (i) => ({ head: d.names[i], rows: [{ color: SERIES[cls] || SERIES[""], label: title, value: d.values[i] == null ? "–" : d.tip ? d.tip(i, d.values[i]) : (d.fmt || num)(d.values[i]) }] });
    return dcard(title, value, liveChart({ bars: d.values.map((v) => v || 0), max: d.scale, ...axisOf(d.names) }, cls, foot, say), foot,
      ...more.filter((x) => x && !x.classList?.contains("hc-lines")));
  };
  // Counts: each slot's as a bar under the running total (to `total` at the end), like the overview's tiles.
  // lineVals/lineFmt: the line of another measure (Media: the size over the count).
  const comboCard = (title, d, { total, cls = "", fmt = num, lineVals, lineFmt, sub, subCls, more, moreAll, unit = "" } = {}) => {
    if (!d?.values?.length) return dcard(title, null, note("No data yet."));
    const inc = (lineVals || d.values).map((v) => v || 0), added = inc.reduce((a, v) => a + v, 0), end = total ?? added, lf = lineFmt || fmt;
    let run = end - added;
    const line = [run, ...inc.map((v) => (run += v))], foot = cfoot();
    const c = SERIES[cls] || SERIES[""];
    const say = (i) => ({ head: d.names[i], rows: [
      { section: slotWord() },
      { color: c, label: unit ? unit[0].toUpperCase() + unit.slice(1) : title, value: fmt(d.values[i] || 0) },
      ...(lineVals ? [{ ico: "disk", label: "Size", value: lf(lineVals[i] || 0) }] : []),
      ...(more ? more(i) : []),
      { section: "In all" },
      { color: c, line: true, label: "Total", value: lf(line[i + 1]) },
      ...(moreAll ? moreAll(i) : []),
    ] });
    // The growth is the big green number (the range's, a day: the last 24 hours), the total small and muted under it.
    const grown = d.values.reduce((a, v) => a + (v || 0), 0), word = range === H ? "in 1 h" : range === 7 || range === 30 ? `in ${range} d` : d.day24 != null ? "in 24 h" : "today";
    const big = sub !== undefined ? null : `+${fmt(range === H || range === 7 || range === 30 ? grown : d.day24 ?? todayOf(d.values))} ${word}`;
    return dcard(title, big ? dnums(big, `${lf(end)} total`, "muted", "grow") : dnums(lf(end), sub, subCls),
      liveChart({ line, bars: d.values.map((v) => v || 0), ...axisOf(d.names) }, cls, foot, say), foot);
  };
  // The queue: Yos waiting for offline phones (the line) and the size of the photos and videos waiting (the bars), as
  // the hub keeps them (users.py from its levels: per hour for the week, then per day, now live).
  const queueSlots = (h) => {
    // The queue's levels are hourly: 1H shows the latest.
    if (range === H) {
      const h1 = Math.floor(Date.now() / 3600000);
      return { names: ["now"], rows: [h.queue_hours?.[h1] || h.queue_hours?.[h1 - 1] || null] };
    }
    if (range === 1) {
      const h1 = Math.floor(Date.now() / 3600000), q = h.queue_hours || {}, hrs = Array.from({ length: 24 }, (_, i) => h1 - 23 + i);
      return { names: hrs.map((x) => clock(x * 3600000)), rows: hrs.map((x) => q[x] || null) };
    }
    if (range === 7 && h.week && h.queue_week) {
      const rows = weekStarts().map(start => {
        for (let hour = start + 5; hour >= start; hour--) if (h.queue_week[hour]) return h.queue_week[hour];
        return null;
      });
      return { names: weekNames(), rows };
    }
    const t = today0(), n = range || 30, q = h.queue_days || {}, ds = Array.from({ length: n }, (_, i) => t - n + 1 + i);
    return { names: ds.map(dayName), rows: ds.map((d) => q[d] || null) };
  };
  // A sparkline like the overview's rows: a bar per slot (the last one full), no axis.
  // top: a second list stacked on the first (the first from the bottom in cls, this one above it in red).
  const sparkBars = (values, cls, tip, top2, recorded, fixedMax) => {
    const n = Math.max(1, values.length), sl = 140 / n, tot = values.map((v, i) => (v || 0) + (top2?.[i] || 0)), top = fixedMax ?? Math.max(1e-9, ...tot);
    const s = svg("svg", { class: "spark", viewBox: "0 0 140 28", preserveAspectRatio: "none", "aria-hidden": "true" });
    const rect = (i, y, h, c) => svg("rect", { x: (i * sl).toFixed(2), width: sl.toFixed(2), y: y.toFixed(1), height: h.toFixed(1), rx: 1, class: c });
    values.forEach((v, i) => {
      if (v == null && !top2) { s.append(svg("g", {})); return; }
      const c = typeof cls === "function" ? cls(i, v) : cls;
      if (!top2) { const h = fixedMax ? Math.min(26, Math.max(v ? 2 : 0, (v / top) * 26)) : v ? Math.max(2, (v / top) * 26) : 1.5; s.append(rect(i, 28 - h, h, v ? `b ${c || ""}`.trim() : "b zero")); return; }
      const g = svg("g", {}), h = tot[i] ? Math.max(2, (tot[i] / top) * 26) : 1.5, hb = tot[i] ? (h * (v || 0)) / tot[i] : 0;
      if (recorded && !recorded[i]) { s.append(g); return; }
      if (!tot[i]) g.append(rect(i, 28 - h, h, "b zero"));
      if (hb) g.append(rect(i, 28 - hb, hb, `b ${cls || ""}`.trim()));
      if (h - hb > 0 && tot[i]) g.append(rect(i, 28 - h, h - hb, "b hot"));
      s.append(g);
    });
    s.dataset.samples = values.filter((v, i) => recorded ? recorded[i] : v != null).length;
    s.dataset.first = Math.max(0, values.findIndex((v, i) => recorded ? recorded[i] : v != null));
    if (tip) hoverTip(s, values.length, tip, (k) => [...s.children].forEach((r, j) => r.classList.toggle("on", j === k)));
    return s;
  };
  const meshSeries = (label, value, chart) => {
    const row = el("div", "mesh-series");
    row.append(el("span", "", label), el("span", "mesh-share", value), chart);
    return row;
  };
  // A line over the slots (ms), each slot's popup on hover; a sample with no neighbour is a dot.
  const traceSvg = (values, tip) => {
    const seen = values.filter((v) => v != null);
    const line = svg("svg", { class: "spark mesh-trace", viewBox: "0 0 140 28", preserveAspectRatio: "none" });
    if (!seen.length) return line;
    const lo = Math.min(...seen), hi = Math.max(...seen);
    let path = "";
    values.forEach((v, i) => {
      if (v == null) return;
      const x = 140 * (i + 0.5) / values.length, y = hi === lo ? 14 : 25 - 22 * (v - lo) / (hi - lo);
      path += (values[i - 1] == null ? "M" : "L") + x + " " + y + " ";
      if (values[i - 1] == null && values[i + 1] == null) line.append(svg("circle", { cx: x, cy: y, r: 2 }));
    });
    if (path.includes("L")) line.append(svg("path", { d: path }));
    line.dataset.samples = seen.length;
    line.dataset.first = Math.max(0, values.findIndex((v) => v != null));
    hoverTip(line, values.length, tip);
    return line;
  };
  // Every node's numbers (stats.json "nodes"): the app-reported round trips per continent over all nodes, then per
  // node its requests, errors and lag, its continents, and its probes. Without node stats the section stays as it was.
  // A sparkline of stacked bars: per slot the series (each 0 to 100) one on the other from the bottom.
  const stackBars = (series, colors, tip) => {
    const n = Math.max(1, series[0]?.length || 1), W = 140, H = 28, sl = W / n, s = svg("svg", { class: "spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
    for (let i = 0; i < n; i++) {
      const g = svg("g", {}); let y = H;
      series.forEach((v, k) => { const hh = ((v[i] || 0) / 100) * H; if (hh <= 0) return; y -= hh; g.append(svg("rect", { x: (i * sl).toFixed(1), width: sl.toFixed(1), y: y.toFixed(1), height: hh.toFixed(1), class: "segment", fill: colors[k] })); });
      if (y === H) g.append(svg("rect", { x: (i * sl).toFixed(1), width: sl.toFixed(1), y: H - 1.5, height: 1.5, class: "b zero" }));
      s.append(g);
    }
    if (tip) hoverTip(s, n, tip, (k) => [...s.children].forEach((r, j) => r.classList.toggle("on", j === k)));
    return s;
  };
  // A card of rows like the overview's: an icon, the label, its value and a sparkline (each slot's popup on hover);
  // a rule before a row marked sep. Rows: { ico, label, value, cls, values, scls, tip, sep }.
  // What each row of the three cards measures, one line (shown under its hover card's head).
  const ROW_DEFS = {
    Problems: "Open causes of app errors and crashes, plus failed operations checks (backups, hubs).",
    Support: "Support messages from users not yet handled.",
    Reports: "Users reported by others (spam, abuse, …), not yet marked handled.",
    "Error-free": "Share of the phones seen in 24 h that sent no error or crash report in those 24 h; what is expected (no network, a busy server, a locked phone) does not count.",
    Services: "Bot services up on every node, of those configured; the bars: the share of their triggers handled per hour.",
    Incidents: "Outages found by themselves (mesh, hubs, services, backups), our own restarts left out; kept 90 days.",
    "Ping p90": "90 % of the apps' pings to the hub are answered within this time (the last finished hour).",
    "Delivered < 1 s": "Share of Yos the recipient's device acknowledged within 1 s of the hub accepting them.",
    Queue: "Yos accepted and still waiting for their recipient's device.",
    "Media queue": "Photos and videos stored and still waiting to be fetched.",
    Push: "Push notifications sent to Apple and Google in the range.",
    "Daily active": "Accounts seen this UTC day, and the change against yesterday.",
    Active: "Daily over monthly active: accounts seen in 24 h, of those seen in 30 days.",
    "Yos / user": "Accepted Yos per active account in the range.",
    Devices: "Devices of all accounts, by platform.",
    Groups: "Groups created in the range.",
    Sources: "Devices seen in 48 h by where the app was installed from.",
    Secured: "Share of all accounts with a backup.",
    Vault: "Share of all accounts with a vault backup.",
    Attested: "Share of all accounts with an attested device (App Attest, Play Integrity).",
    Media: "Share of Yos with a photo or video.",
    Bots: "Share of the Yos sent by the operator's bots; not in Sent, Media or Accounts.",
  };
  // A card's small heading over its rows (the cards by topic).
  const cardCap = (text) => el("h2", "card-cap", text);
  const sparkRows = (rows, heading = false) => {
    const box = el("div", "srows");
    for (const r of rows) {
      const first = heading && !box.childElementCount;
      const row = el(first ? "h2" : "div", `srow${first ? " gh" : ""}${r.keepValueColumn || r.values || r.bar != null || r.stack || r.node ? "" : " wide"}${r.go ? " go" : ""}`);
      let cachedCard;
      if (r.title || r.values?.length || r.def || ROW_DEFS[r.label]) hint(row, () => {
        if (cachedCard) return cachedCard;
        const card = typeof r.title === "string" ? { head: r.label, note: r.title, rows: [{ label: r.label, value: r.value }] }
          : r.title || { head: r.label, rows: [{ label: r.label, value: r.value }] };
        const nodes = [...(card.nodes || [])];
        if (!nodes.length && r.values?.length && r.tip) {
          const levels = r.values.map((v, i) => v == null || (r.recorded && !r.recorded[i]) ? null : v + (r.top?.[i] || 0));
          nodes.push(historyPlot(levels, levels.map((_, i) => r.tip(i)?.head || ""), typeof r.scls === "function" ? "" : r.scls));
        }
        cachedCard = { ...card, nodes, def: card.def ?? r.def ?? ROW_DEFS[r.label] };
        if (!r.go) return cachedCard;
        const action = el("button", "hc-hint", r.goTitle);
        action.type = "button";
        action.onclick = () => { unpin(); r.go(); };
        cachedCard.action = action;
        return cachedCard;
      });
      row.append(icon(r.ico || "chart"), el("span", "sl", r.label), el("b", `sv ${r.cls || ""}`.trim(), r.value ?? "–"));
      if (r.values) row.append(sparkBars(r.values, r.scls, r.tip, r.top, r.recorded, r.fixedMax));
      else if (r.node) row.append(r.node);
      else if (r.stack) row.append(stackBars(r.stack, r.stackColors, r.tip));
      else if (r.bar != null) { const b = shareBar(r.bar, "current"); b.classList.add("srow-bar"); row.append(b); }
      box.append(row);
    }
    return box;
  };
  const sparkCard = (title, rows) => dcard(title, null, sparkRows(rows));
  const pushRow = (h) => {
    const p = pushData, counts = healthData.ps, sum = (v) => v.reduce((x, y) => x + y, 0), at = (i) => ({ head: p.names[i], rows: [{ ico: "send", label: "Pushes sent", value: num(p.sent[i]) },
      { label: "Taken", value: p.sent[i] ? pctText(100 * counts[i][0] / p.sent[i]) : "–" }, { label: "Failed", value: num(counts[i][1]) }, { label: "Folded, 1 s window", value: num(p.folded[i]) }, { label: "Folded, backlog", value: num(p.paced[i]) },
      { label: "In backlog pacing now", value: h.push_backlog_devices == null ? "–" : num(h.push_backlog_devices) }] });
    const sent = sum(p.sent), [ok, failed] = healthData.psAll;
    const taken = evSlots("push-ok"), failures = evSlots("push-fail");
    const bars = taken.values.map((v, i) => (v || 0) + (failures.values[i] || 0));
    let running = 0;
    const line = [0, ...bars.map(v => (running += v))];
    const chart = liveChart({ bars, line, ...axisOf(taken.names) }, "cool");
    return { ico: "send", label: "Push", title: { head: "Push", nodes: bars.length >= 3 ? [chart] : [],
      rows: [{ label: "Sent", value: num(sent) }, { label: "Taken", value: sent ? pctText(100 * ok / sent) : "–" },
        { label: "Failed", value: num(failed) },
        // Dead tokens the services named (gone, another app's): forgotten, out of Taken and Failed (hub v0.6.8 on).
        { label: "Tokens forgotten", value: num(healthData.psRejected || 0), cls: healthData.psRejected > Math.max(10, sent / 100) ? "warn" : "" }] },
      value: num(sent), values: p.sent, scls: "cool", tip: at };
  };
  // Ping p90 (pingRow): the bars as high as the ms (a fixed floor of 600 ms, so the thresholds read the same), coloured
  // by its thresholds; the hover a slot's p90 and per region.
  const pingSparkRow = (h) => {
    const p = pingRow(h.ping_series, range, Date.now()), have = p.values.filter((v) => v != null);
    const name = (k) => (p.hourly ? clock((k + 1) * 3600000) : dayName(k)), names = p.keys.map(name);
    const ms = (v) => (v == null ? "–" : `${num(v)} ms`), color = (lv) => ({ ok: "var(--ok)", warn: "var(--warn)", bad: "var(--bad)" })[lv] || "var(--muted)";
    const inRange = h.answer_ranges?.[String(range)]?.[""]?.ping?.[2] ?? null;
    return { ico: "speed", label: "Ping p90", value: ms(p.current), cls: p.level === "ok" ? "ok" : p.level || "", values: p.values, recorded: p.values.map((v) => v != null),
      fixedMax: Math.max(600, ...have), scls: (i) => `lat-${p.levels[i] || "none"}`,
      tip: (i) => ({ head: names[i], rows: [{ color: color(p.levels[i]), label: "p90", value: ms(p.values[i]) },
        ...p.regions.filter((r) => r.values[i] != null).map((r) => ({ label: r.label, value: ms(r.values[i]) }))] }),
      title: { cap: 1, head: "Ping p90",
        rows: [{ label: "Last finished hour", value: ms(p.current), cls: p.level || "" }, { label: `In ${spanWord()}`, value: ms(inRange) },
          ...p.regions.map((r) => ({ label: r.label, value: ms([...r.values].reverse().find((v) => v != null)) })).filter((r) => r.value !== "–")],
        note: `Green under ${PING_OK} ms, yellow under ${PING_SLOW} ms, red from ${PING_SLOW} ms. ${p.hourly ? "Per hour" : "Per day"}; empty: not recorded.` } };
  };
  const perfRows = (h) => {
    const d = speedData, tot = (b) => b.reduce((a, v) => a + v, 0), { names, rows } = queueSlots(h);
    return ([
      ...(h.ping_series ? [pingSparkRow(h)] : []),
      { ico: "check", label: "Delivered < 1 s", value: d && tot(d.all) ? pctText(latPct(d.all, 0)) : "–", values: d ? d.lat.map((b) => (tot(b) ? latPct(b, 0) : 0)) : [],
        title: d && tot(d.all) ? (() => {
          // The whole range: each slot's split into the four buckets as stacked bars, the share within 1 s as the line over them.
          const first = d.lat.findIndex(b => tot(b) > 0), samples = d.lat.slice(first);
          const W = 240, H = 70, n = samples.length, g = svg("svg", { class: "spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" }), colors = ["var(--ok)", "#a3e4b8", "var(--warn)", "var(--muted)"];
          samples.forEach((b, i) => { let y = H; if (!tot(b)) return; LAT.forEach((_, k) => { const hh = (latPct(b, k) / 100) * H; y -= hh; if (hh > 0) g.append(svg("rect", { x: ((i + 0.12) * W) / n, width: (0.76 * W) / n, y, height: hh, fill: colors[k], opacity: ".85" })); }); });
          g.append(svg("path", { fill: "none", stroke: "var(--text)", "stroke-width": 1.5, "vector-effect": "non-scaling-stroke", "stroke-linejoin": "round",
            d: samples.map((b, i) => (tot(b) ? `${i && tot(samples[i - 1]) ? "L" : "M"}${(((i + 0.5) * W) / n).toFixed(1)},${(H - (latPct(b, 0) / 100) * H).toFixed(1)}` : null)).filter(Boolean).join(" ") }));
          return { cap: 1, head: "Delivery speed", nodes: samples.filter(b => tot(b)).length < 3 ? [] : [plotWithAxis(g, (first ? "since " : "") + d.names[first], d.names.at(-1))],
            rows: [{ label: "Within 1 s", value: pctText(latPct(d.all, 0)) }, { label: "Within 5 s", value: pctText(latPct(d.all, 0) + latPct(d.all, 1)) }, { section: "Delivery times" }, ...LAT_NAME.map((nm, k) => ({ color: colors[k], label: nm, value: pctText(latPct(d.all, k)) })), { ico: "send", label: "Yos", value: num(tot(d.all)) }] };
        })() : null,
        tip: (i) => ({ head: d.names[i], rows: tot(d.lat[i]) ? [...LAT_NAME.map((n, k) => ({ color: ["var(--ok)", "#a3e4b8", "var(--warn)", "var(--muted)"][k], label: n, value: pctText(latPct(d.lat[i], k)) })),
          { ico: "send", label: "Yos", value: num(tot(d.lat[i])) }] : [{ ico: "send", label: "Yos", value: "none" }] }) },
      { ico: "clock", label: "Queue", value: num(h.messages), title: { head: "Yos waiting", rows: [{ label: "Queue", value: num(h.messages) }] }, values: rows.map((r) => r?.[0] ?? null), scls: "cool",
        tip: (i) => ({ head: names[i], rows: [{ color: "#5dade2", label: "Yos waiting", value: rows[i] ? num(rows[i][0]) : "not kept" }] }) },
      { ico: "image", label: "Media queue", value: h.blobs ? bytes(h.blobs[1]) : "–", values: rows.map((r) => r?.[1] ?? null), scls: "cool",
        tip: (i) => ({ head: names[i], rows: [{ ico: "disk", label: "Media waiting", value: rows[i] ? bytes(rows[i][1]) : "not kept" }] }) },
    ]);
  };
  // Push pacing (spec 4.2): pushes sent, folded by the 1 s window, folded by the backlog pacing, devices paced now.
  const pacingCard = (h) => {
    const d = pushData, tot = (v) => v.reduce((a, x) => a + x, 0);
    if (!d) return null;
    const bars = (label, values, text) => ({ ico: "send", label, value: num(tot(values)), values, scls: "cool", tip: (i) => ({ head: d.names[i], rows: [{ ico: "send", label: text, value: num(values[i]) }] }) });
    return sparkCard("Push pacing", [
      bars("Pushes", d.sent, "Pushes sent"),
      bars("Folded, 1 s window", d.folded, "Folded by the window"),
      bars("Folded, backlog", d.paced, "Folded by the backlog pacing"),
      { ico: "clock", label: "In backlog pacing now", value: h.push_backlog_devices == null ? "–" : num(h.push_backlog_devices) },
    ]);
  };
  const queueCard = (h) => {
    const { names, rows } = queueSlots(h);
    const value = dnums(`${num(h.messages)} Yos`, h.blobs ? `${bytes(h.blobs[1])} · ${num(h.blobs[0])} photos and videos` : null, "muted");
    if (!rows.some(Boolean)) return dcard("Queue", value, note("Kept from now on."));
    const foot = cfoot([key("Yos waiting", null, "#5dade2"), key("Media size", "dim", "#5dade2")]);
    return dcard("Queue", value, liveChart({ line: rows.map((r) => r?.[0] ?? null), bars: rows.map((r) => r?.[1] || 0), ...axisOf(names) }, "cool", foot,
      (i) => `${names[i]} · ${rows[i] ? `${num(rows[i][0])} Yos · ${bytes(rows[i][1])}` : "–"}`), foot);
  };
  // Speed: the share of Yos on the friend's phone within 1 s, per slot as a line; the range's share in the title.
  const speedCard = () => {
    const d = speedData, tot = (b) => b.reduce((a, v) => a + v, 0);
    if (!d || !tot(d.all)) return null;
    const vals = d.lat.map((b) => (tot(b) ? latPct(b, 0) : null)), foot = cfoot();
    return dcard("Speed", dnums(`${pctText(latPct(d.all, 0))}`, "within 1 s", "muted"), liveChart({ line: vals, ...axisOf(d.names) }, "", foot,
      (i) => `${d.names[i]} · ${vals[i] == null ? "no Yos" : `${pctText(vals[i])} within 1 s · ${num(tot(d.lat[i]))} Yos`}`), foot);
  };
  // Yos per active user per day (the days admin.py kept the active count): 14 days, 30 for 30 days and Total.
  const perUserChart = (h) => {
    const kept = h.active_days || {}, yo = year(h.events?.["yo-in"]?.year), t = today0(), len = range === 30 || range === 0 ? 30 : 14;
    const ds = Array.from({ length: len }, (_, i) => t - len + 1 + i);
    const vals = ds.map((d) => { const a = d === t ? Math.max(kept[d] || 0, h.active_day || 0) : kept[d] || 0; return a ? (yo.get(d) || 0) / a : null; });
    if (vals.filter((v) => v != null).length < 2) return null;
    const foot = cfoot();
    return [liveChart({ line: vals, from: dayName(ds[0]), to: "today" }, "", foot, (i) => `${dayName(ds[i])} · ${vals[i] == null ? "–" : vals[i].toFixed(1)}`), foot];
  };
  const shareBar = (f, cls) => { const b = el("span", "hc-pbar dbar"), x = el("span", cls || "current"); x.style.width = `${Math.max(0, Math.min(1, f || 0)) * 100}%`; b.append(x); return b; };
  const spanWord = () => (range === H ? "last hour" : range === 1 ? "last 24 hours" : range ? `last ${range} days` : "since the start");
  // A count kept per day (and per hour for the last 24) over the range: an hour each (1), a day each (7, 30), up to 12
  // stretches (Total).
  const perSlot = (perDay, hours, minutes) => {
    if (range === 1) return { names: hourNames(), values: last24(hours).map((v) => v || 0) };
    const slots = rangeSlots(perDay);
    return { names: slots.map(([n]) => n), values: slots.map((s) => slotSum(s, perDay, hours, minutes)) };
  };
  // The last 24 hours of an event kind, rolling (not since UTC midnight): the "in 24 h" sub-lines.
  const last24sum = (k) => last24(hubNow?.events?.[k]?.hours).reduce((a, v) => a + (v || 0), 0);
  const evSlots = (k) => ({ ...(range === 7 && hubNow?.week ? { values: weekEvent(k), names: weekNames() } : perSlot(year(hubNow?.events?.[k]?.year), hubNow?.events?.[k]?.hours, hubNow?.events?.[k]?.minutes)), day24: last24sum(k) });
  const rangeCount = (key, slots = evSlots(key)) => range ? sumOf(slots) : hubNow?.events?.[key]?.total ?? sumOf(slots);
  const sumOf = (d) => d.values.reduce((a, v) => a + (v || 0), 0);
  // Users seen in the range: today (1), 7 days (7), 30 days (30, Total).
  // Users seen are counted per day at the finest: none for the last hour.
  const activeIn = () => (range === H ? null : (range === 1 ? hubNow?.active_day : range === 7 ? hubNow?.active_users : hubNow?.active_month) ?? 0);
  const activeWord = () => (range === H ? "in the last hour (not counted)" : range === 1 ? "today" : range === 7 ? "in 7 days" : "in 30 days");
  // Users seen per day over a 7 or 30 day range (kept by admin.py), today's at least the hub's own count.
  const activeDays = () => {
    if (range !== 7 && range !== 30) return null;
    const kept = hubNow.active_days || {}, ds = Array.from({ length: range }, (_, i) => today0() - range + 1 + i);
    return { days: ds, names: ds.map(dayName), values: ds.map((d) => (d === today0() ? Math.max(kept[d] || 0, hubNow.active_day || 0) : kept[d] || 0)) };
  };
  // Crash reports in the range, per slot: per hour for the last 24 hours (the hub's "crash" events), per UTC day
  // otherwise (diagnostic_days, 14 days kept; older days from the events). A hub that does not count crash events
  // yet: the last 7 days, today's count as the number.
  const crashSlots = (h) => {
    const ev = h.events?.crash, t0 = today0(), perDay = (d) => (h.diagnostic_days || []).filter((r) => r.kind === "crash" && r.day === d).reduce((a, r) => a + r.count, 0);
    if (range === H) {
      // The hub's crash events per minute; a hub without them: "–".
      const slots = fiveMin(), values = slots.map((s) => slotSum(s, null, null, ev?.minutes));
      const has = Array.isArray(ev?.minutes);
      return { values: values.map((v) => v || 0), names: slots.map(([n]) => n), total: has ? values.reduce((a, v) => a + (v || 0), 0) : null, what: "last hour" };
    }
    if (range === 1 && ev?.total > 0) {
      const h1 = Math.floor(Date.now() / 3600000), values = last24(ev.hours).map((v) => v || 0);
      return { values, names: values.map((_, i) => clock((h1 - 23 + i) * 3600000)), total: values.reduce((a, v) => a + v, 0), what: "last 24 hours" };
    }
    const evDays = year(ev?.year), kept = new Set((h.diagnostic_days || []).map((r) => r.day));
    const day = (d) => (kept.has(d) ? perDay(d) : evDays.get(d) || 0);
    const len = range === 1 ? 7 : range || 30, ds = Array.from({ length: len }, (_, i) => t0 - len + 1 + i), values = ds.map(day);
    const total = range === 1 ? perDay(t0) : range ? values.reduce((a, v) => a + v, 0)
      : Math.max((h.diagnostic_days || []).filter((r) => r.kind === "crash").reduce((a, r) => a + r.count, 0), ev?.total || 0);
    return { values, names: ds.map(dayName), total, what: range === 1 ? "today (UTC), per day: the hub counts hours after its next deploy" : range ? `${range} days` : "since the start" };
  };
  const problemTip = (p, i) => p.recorded[i] ? { head: p.names[i], rows: [
    { color: "#e67e22", label: "Problems without crashes", value: num(p.er[i]) },
    { color: "var(--bad)", label: "Crashes", value: num(p.cr[i]) },
  ] } : null;
  const problemSplit = (h) => {
    const hourly = range === 1 || range === H, weekly = range === 7 && h.week, size = hourly ? 3600000 : weekly ? 21600000 : 86400000, count = range === H ? 1 : hourly ? 24 : weekly ? 28 : range || Math.max(1, today0() - Math.floor((h.open_report_history?.[0]?.t ?? Date.now()) / size) + 1);
    const first = weekly ? h.week.start * 3600000 : (Math.floor(Date.now() / size) - count + 1) * size;
    const slots = Array(count).fill(null);
    for (const point of h.open_report_history || []) {
      const i = Math.floor((point.t - first) / size);
      if (i >= 0 && i < count) slots[i] = point;
    }
    return { names: weekly ? weekNames() : slots.map((_, i) => hourly ? clock(first + i * size) : dayName(first / size + i)),
      recorded: slots.map(Boolean), er: slots.map((p) => p?.errors_open), cr: slots.map((p) => p?.crashes_open) };
  };
  // Problems that came in over the range, by kind (errors per day only: today for the last 24 hours).
  const problemKinds = (h) => {
    // 1H: support is kept per hour and problems per day: "–"; reports by their time.
    const from = range === H ? Date.now() - 3600000 : range === 1 ? Date.now() - 86400000 : range ? (today0() - range + 1) * 86400000 : 0, d0 = range === 1 ? today0() : Math.floor(from / 86400000);
    const fb = range === H ? null : range === 1 ? last24(h.support_hours).reduce((a, v) => a + (v || 0), 0) : [...year(h.support_days)].filter(([d]) => d >= d0).reduce((a, [, v]) => a + (v || 0), 0);
    const diag = (kind) => (range === H ? null : (h.diagnostic_days || []).filter((r) => r.kind === kind && r.day >= d0).reduce((a, r) => a + r.count, 0));
    return [["Support", fb], ["Crashes", crashSlots(h).total], ["Problems without crashes", diag("error")], ["Reports", (h.reports || []).filter((r) => r.at >= from).length]];
  };
  const DETAIL = {
    yc: () => {
      const h = hubNow, yo = evSlots("yo-in"), md = evSlots("media-in"), n = sumOf(yo), act = activeIn(), ad = activeDays();
      const per = ad && { names: ad.names, values: ad.values.map((a, i) => (a ? yo.values[i] / a : 0)), tip: (i, v) => `${v.toFixed(1)} Yos per active user` };
      const perNote = note(`${num(n)} Yos, ${num(act)} users seen ${activeWord()}`);
      return [
        dcard("Retention", null, barRows(areaSub.yc || [])),
        per ? chartCard("Yos per active user", act ? (n / act).toFixed(1) : "–", per, "", perNote) : dcard("Yos per active user", act ? (n / act).toFixed(1) : "–", perNote),
      ];
    },
    uc: () => {
      const h = hubNow, hd = healthData || {}, a = areaData.uc, ad = activeDays(), mau = h.active_month || 0, f = (v) => (mau && v != null ? v / mau : null);
      const su = perSlot(new Map(h.signup_days || []), h.signups_hours), gone = evSlots("account-gone");
      const rows = barRows([["Today", num(h.active_day), f(h.active_day)], ["7 days", num(h.active_users), f(h.active_users)], ["30 days", num(mau), f(mau)]]);
      return [
        chartCard("Accounts", num(a?.values[a.values.length - 1]), a && { values: a.values, names: a.labels, tip: (i, v) => `${num(v)} accounts` }, "acc"),
        ad ? chartCard("Active", `${pctText(hd.stick)} DAU / MAU`, { ...ad, tip: (i, v) => `${num(v)} active` }, "cool", rows) : dcard("Active", `${pctText(hd.stick)} DAU / MAU`, rows, note("Users seen today, in 7 and in 30 days.")),
        chartCard("Sign-ups", num(sumOf(su)), { ...su, tip: (i, v) => `${num(v)} sign-ups` }, "acc"),
        chartCard("Deleted", num(sumOf(gone)), { ...gone, tip: (i, v) => `${num(v)} deleted` }, "bad"),
      ];
    },
    md: () => {
      const h = hubNow, by = evSlots("media-in-bytes"), n = evSlots("media-in"), out = evSlots("media-out"), b = h.blobs, nb = sumOf(by), nn = sumOf(n);
      return [
        comboCard("Media", n, { cls: "cool", lineVals: by.values, lineFmt: bytes, total: h.events?.["media-in-bytes"]?.total ?? nb }),
        comboCard("Fetched", out, { cls: "cool", total: h.events?.["media-out"]?.total }),
        dcard("Waiting", b ? num(b[0]) : "–", kvRows([["Photos and videos", b ? num(b[0]) : "–"], ["Size", b ? bytes(b[1]) : "–"]])),
      ];
    },
    gr: () => {
      const h = hubNow, g = evSlots("group-create");
      return [comboCard("Groups", g, { total: h.groups })];
    },
    sc: () => {
      const h = hubNow, all = h.total ? (100 * (h.secured || 0)) / h.total : null, wk = (h.secured_days || []).slice(-7).filter(Boolean);
      const made = wk.reduce((n, d) => n + d[0], 0), withKey = wk.reduce((n, d) => n + d[1], 0);
      return [
        dcard("Secured", pctText(all), barRows([["All", pctText(all), (all || 0) / 100], ["This week", made ? pctText((100 * withKey) / made) : "–", made ? withKey / made : 0]])),
        chartCard("Secured by sign-up day", null, sparkData.sc, ""),
      ];
    },
    pl: () => [dcard("Devices", num(platData?.devices), platCard())],
    vr: () => {
      const h = hubNow;
      const apps = [...(h.apps || [])].sort((a, b) => b[1] - a[1]).slice(0, 8);
      return [
        ...relCard(h),
        dcard("Builds", null, kvRows([["Hub's minimum", h.min_app || "none"], ...apps.map(([app, c]) => [`${appInfo(app)?.label || "?"} ${build(app)}`, num(c), belowMin(app) ? "bad" : VCLS[appState(app)] || ""])])),
      ];
    },
    dl: () => {
      const h = hubNow, d = speedData, tot = (b) => b.reduce((a, v) => a + v, 0), foot = cfoot(LAT_NAME.map((name, i) => key(`${name} ${d ? pctText(latPct(d.all, i)) : ""}`.trim(), `sp${i}`)));
      const waiting = dcard("Waiting for offline phones", num(h.messages), kvRows([["Yos", num(h.messages)], ["Oldest", h.messages && h.oldest_waiting ? rel(h.oldest_waiting) : "–"],
        ["Photos and videos", h.blobs ? num(h.blobs[0]) : "–"], ["Size", h.blobs ? bytes(h.blobs[1]) : "–"]]));
      if (!d || !tot(d.all)) return [dcard("Delivery", null, note(sparkData.dl?.empty || "No data yet.")), waiting];
      return [
        dcard("Delivery", `${pctText(latPct(d.all, 0))} within 1 s`, speedBars(foot), foot),
        ackCard(h),
        comboCard("Yos delivered", { names: d.names, values: d.lat.map(tot) }),
        waiting,
        ageCard(h),
      ];
    },
    ps: () => {
      const hd = healthData;
      if (!hd || !(hd.psAll[0] + hd.psAll[1] + (hd.psRejected || 0))) return [dcard("Push", null, note(sparkData.ps?.empty || "No data yet."))];
      const [ok, bad] = hd.psAll, all = ok + bad;
      return [
        dcard("Push taken", all ? pctText((100 * ok) / all) : "–", shareBar(all ? ok / all : 0), kvRows([["Taken", num(ok), "ok"], ["Failed", num(bad), bad ? "bad" : ""], ["Sent", num(all)],
          // Dead tokens the services named (gone, another app's): forgotten, out of the share; a wave of them stands out.
          ["Tokens forgotten", num(hd.psRejected || 0), hd.psRejected > Math.max(10, all / 100) ? "warn" : ""]])),
        comboCard("Pushes", { names: hd.names, values: hd.ps.map(([a, b]) => a + b) }, { cls: "cool" }),
      ];
    },
    upd: () => {
      const u = updData, at = (x) => (x ? new Date(x * 1000).toLocaleString() : null);
      if (!u) return [dcard("Updates", null, note("Collector data unavailable."))];
      return [
        dcard("Packages", u.summary, kvRows([["Packages / security", `${u.apt.packages ?? "?"} / ${u.apt.security ?? "?"}`], ["Security first seen", u.apt.security ? at(u.apt.security_since) : "none"],
          ["APT checked", at(u.apt.checked) || "never"], ["Last automatic upgrade", u.last_upgrade_trigger || "unknown"], ["Checked", at(u.at)]]), u.stale ? note("Older than 30 minutes: the collector may be stuck.") : null),
        dcard("Reboot", u.reboot ? "needed" : "not needed", kvRows([["Needed since", u.reboot ? at(u.reboot_since) : "–"], ["For", (u.reboot_packages || []).join(", ") || "–"],
          ["Running kernel", u.running_kernel || "?"], ["Installed kernel", u.installed_kernel || "?"], ["Next window (only if needed)", u.next_reboot || "unknown"]])),
        dcard("Release", null, kvRows([["Ubuntu", u.current_release || "?"], ["LTS release check", u.release?.error || u.release?.result || "unknown"],
          ["Errors", [...(u.errors || []), u.apt.error].filter(Boolean).join("\n") || "none"]])),
        dcard("Unattended upgrades", null, el("pre", "dlog", u.unattended || "Unknown")),
      ];
    },
    svc: () => [["hub", "Hub"], ...OTHER_HUBS, ["tunnel", "Tunnel"], ...(svcInfo.bots?.parts?.length ? [["bots", "Bots"]] : [])].map(([id, name]) => {
      const info = svcInfo[id], body = [], chip = $(`t-${id}`);
      if (info?.parts) for (const [n, p] of info.parts) body.push(el("div", `hc-sub ${p?.ok ? "ok" : "bad"}`, n), kvRows(p?.rows || [["State", "unknown"]]));
      else body.push(kvRows(info?.rows || [["State", "unknown"]]));
      const c = dcard(name, null, body);
      c.querySelector("h3").prepend(el("span", `dot ${chip?.classList.contains("ok") ? "ok" : chip?.classList.contains("bad") ? "bad" : ""}`));
      return c;
    }),
  };
  // Rows of a topic: CPU, Memory, Disk and LAN share the server's; the services one; the hidden Queue and Hub errors
  // rows belong to Speed and Problems.
  const TOPIC = (k) => (["cpu", "mem", "disk", "net"].includes(k) ? "server" : k.startsWith("svc:") ? "svc" : { q: "dl", he: "pr" }[k] || k);
  // What each tile opens, put together from the single topics above (old links to a topic still open it alone).
  // The operator's bots (YO_BOT_ACCOUNTS), counted apart by the hub and out of every number above: photos each sent
  // today, the Yos of the server's own services as a series of their own. Only in this detail, never on the card.
  // Bots: all bot traffic as bars stacked by kind (Bot Yos, then each bot's photos) in blue shades; the numbers per kind
  // and the note in the hover. Bots are not in Sent, Media or Accounts.
  const botCards = (h) => {
    const ev = h.events || {}, today = (k) => last24(ev[k]?.hours).reduce((n, v) => n + (v || 0), 0);
    const media = Object.keys(ev).filter((k) => k.startsWith("bot-media:")).sort();
    const sent = rangeCount("bot-yo"), traffic = sent + rangeCount("yo-in") + rangeCount("yo-in-bot");
    const kinds = [["bot-yo", "Bot Yos"], ...media.map((k) => [k, `${k.slice(10)} photos`])], shades = ["#5dade2", "#3d8fc4", "#2f6f9c", "#7fc0ea", "#1f4f75"];
    const series = kinds.map(([k, name], n) => ({ name, color: shades[n % shades.length], slots: evSlots(k), today: today(k) }));
    const len = series[0].slots.values.length, names = series[0].slots.names, totalAt = (i) => series.reduce((s, x) => s + (x.slots.values[i] || 0), 0);
    const top = Math.max(1, ...Array.from({ length: len }, (_, i) => totalAt(i))), sum24 = series.reduce((n, s) => n + s.today, 0);
    const pct = series.map((s) => Array.from({ length: len }, (_, i) => ((s.slots.values[i] || 0) / top) * 100)), colors = series.map((s) => s.color);
    const W = 240, H = 70, g = svg("svg", { class: "spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
    for (let i = 0; i < len; i++) { let y = H; series.forEach((s, k) => { const hh = (pct[k][i] / 100) * H; if (hh <= 0) return; y -= hh; g.append(svg("rect", { x: ((i + 0.15) * W) / len, width: (0.7 * W) / len, y, height: hh, fill: s.color })); }); }
    return [{ ico: "cli", label: "Bots", value: traffic ? pctText(100 * sent / traffic) : "–", stack: pct, stackColors: colors,
      tip: (i) => ({ head: names[i], rows: series.map((s) => ({ color: s.color, label: s.name, value: num(s.slots.values[i] || 0) })) }),
      title: { cap: 1, head: "Bots", note: "Not in the counts of Sent, Media or Accounts.", nodes: names.length < 3 ? [] : [plotWithAxis(g, names[0], names.at(-1))], rows: [{ label: "Yos sent by bots", value: num(sent) }, { label: "Yos acknowledged by bots", value: num(rangeCount("yo-out-bot")) }, { label: "All Yos in range", value: num(traffic) }, ...series.map((s) => ({ color: s.color, label: s.name, value: `${num(s.today)} in 24 h` })), { label: "All bots", value: `${num(sum24)} in 24 h` }] } }];
  };

  let drawUsageRows;
  {
    // Yo: beside the tile's Yos: delivered, delivery performance (speed, the queues), media sent, groups.
    DETAIL.yc = () => {
      const h = hubNow, d = speedData;
      return [
      ];
    };
    // Accounts: activity (who is active, how many stay, how much they send) and the accounts' properties (secured,
    // deleted), as the overview's rows: a label, its value, a sparkline where there is a history, a popup per slot.
    // The Accounts stats card: account metrics as the overview's rows (active, the secured and attested bars, and
    // Yos per user, which drawUsageRows puts at the top of the right card), each with its history in the hover.
    const statsRows = (h) => {
      const mau = h.active_month || 0, dau = h.active_today ?? 0, t = today0();
      const days = range > 0 ? range : 30, ds = Array.from({ length: days }, (_, i) => t - days + 1 + i), kept = h.active_days || {}, yo = year(h.events?.["yo-in"]?.year);
      const activeOn = d => d === t ? Math.max(kept[d] || 0, h.active_day || 0) : kept[d] || 0;
      const yoN = h.events ? rangeCount("yo-in") : null;
      const usersInRange = ({ 1: h.active_today, 7: h.active_users, 30: h.active_month })[range];
      // Rolling activity levels cannot give distinct users for hourly, six-hour or multi-day slots.
      const daily = range === 30 || (range === 7 && !h.week);
      const per = daily ? ds.map(d => activeOn(d) && yo.get(d) != null ? yo.get(d) / activeOn(d) : null) : [];
      const mean = (yos, users) => yos != null && users ? (yos / users).toFixed(1) : "–";
      const meanTip = (head, yos, users) => ({ head, note: "Accepted Yos per active account.",
        rows: [{ label: "Mean", value: mean(yos, users) }, { label: "Median", value: "Unavailable" },
          { color: "var(--ok)", label: "Accepted Yos", value: num(yos) }, { ico: "user", label: "Active accounts", value: num(users) }] });
      const ret = Object.fromEntries((areaSub.yc || []).map(([l, v]) => [String(l).replace(/^Retention /, ""), v]));
      const gone = evSlots("account-gone");
      // A share of all accounts (Secured: a backup; Attested: an attested device, spec 4.2) as one bar. Its hover: the
      // line of the share over the days (derived from each account's sign-up and the time it got there: `at`), from 30
      // days back or, `tracked`, from the first one recorded (by the hour in its first three days; `levels`, the hub's own
      // counts per hour, go before what is derived); the bars the share per sign-up day, the last
      // 14 (`days`: [made, of them with it now]); today's value and the last 7 days' new accounts.
      // `series`: the collector's counts over every account (users.py share_series): per UTC day (31) and hour (73)
      // [slot, accounts made by its end, of them with it by then], and the first time anyone had it.
      const shareRow = ({ ico, label, head, n, days, series = {}, tracked, levels = {}, more = [] }) => {
        const HOUR = 3600000, DAY = 86400000, wall = Date.now();
        const byDay = new Map((series.days || []).map(([d, m, w]) => [d, [m, w]])), byHour = new Map((series.hours || []).map(([x, m, w]) => [x, [m, w]]));
        const since = !tracked ? (t - 29) * DAY : [...(series.first ? [series.first] : []), ...Object.keys(levels).map((x) => x * HOUR)].reduce((a, b) => Math.min(a, b), wall);
        const step = wall - since < 3 * DAY ? HOUR : DAY, last = Math.floor(wall / step), end = (d) => (d + 1) * step;
        // At least three points, what a plot needs: nothing was attested before the first.
        const from = Math.max(last - (step === DAY ? 29 : 71), Math.min(last - 2, Math.floor(since / step)));
        const dd = Array.from({ length: last - from + 1 }, (_, i) => from + i);
        const name = (d) => step === DAY ? dayName(d) : `${dayName(Math.floor(d / 24))}, ${new Date(d * HOUR).toLocaleTimeString(undefined, { timeStyle: "short" })}`;
        const share = dd.map((d) => { const [made, withIt] = (step === DAY ? byDay : byHour).get(d) || [0, 0]; return made ? Math.min(100, (100 * (levels[end(d) / HOUR] ?? withIt)) / made) : null; });
        const now = h.total && n != null ? (100 * n) / h.total : null;
        const wk = (days || []).slice(-7).filter(Boolean), made = wk.reduce((s, d) => s + d[0], 0), withIt = wk.reduce((s, d) => s + d[1], 0);
        const bars = days ? historyPlot(days.map((d) => (d?.[0] ? Math.round((100 * d[1]) / d[0]) : null)), days14().map(dayName), "") : null;
        return { ico, label, value: pctText(now), bar: (now || 0) / 100,
          title: { cap: 1, head, nodes: [historyPlot(share, dd.map(name), "", true), bars], rows: [{ label: `${name(dd[0])} – today`, value: pctText(now) }, ...more, { section: "New accounts, the bars above" },
            { label: `${label}, last 7 days`, value: made ? pctText((100 * withIt) / made) : "–" }] } };
      };
      // Per platform: attested of its accounts, and the failed ones.
      const attestedBy = !h.attestation ? [] : [{ section: "Attested per platform" }, ...[["ios", "iOS"], ["android", "Android"]].map(([key, label]) => {
        const a = h.attestation[key] || {}, all = h.accounts_by_platform?.[key] ?? 0;
        return { ico: key, label, value: `${num(a.attested || 0)} of ${num(all)}${a.failed ? ` · ${num(a.failed)} failed` : ""}` };
      })];
      // Daily active: today's users (UTC day) and the change against yesterday, the last 14 days as bars.
      const da = dailyActive(kept, h.active_day, t), d14 = days14();
      const change = (c) => (c == null ? "" : ` ${c >= 0 ? "+" : "−"}${num(Math.abs(c))}`);
      const dailyRow = { ico: "user", label: "Daily active", keepValueColumn: true, value: `${num(da.today)}${change(da.change)}`, cls: da.change == null ? "" : da.change >= 0 ? "ok" : "warn",
        values: d14.map((d) => (d === t || kept[d] != null ? activeOn(d) : null)),
        tip: (i) => { const d = d14[i], prev = kept[d - 1]; return { head: dayName(d), rows: [{ color: "var(--ok)", label: "Active that day", value: num(activeOn(d)) },
          { label: "Against the day before", value: prev == null ? "–" : change(activeOn(d) - prev).trim() }] }; },
        title: { cap: 1, head: "Daily active", nodes: [historyPlot(d14.map((d) => (d === t || kept[d] != null ? activeOn(d) : null)), d14.map(dayName), "")],
          rows: [{ label: "Today (UTC day)", value: num(da.today) }, { label: "Yesterday", value: num(da.yesterday) }, { label: "Change", value: change(da.change).trim() || "–" }],
          note: "Accounts seen per UTC day; today's count grows through the day." } };
      return [
          { ico: "chart", label: "Active", value: pctText(mau ? (100 * dau) / mau : null), bar: mau ? dau / mau : 0,
            title: { cap: 1, head: "Active users", nodes: [historyPlot(days14().map(d => d === t || kept[d] != null ? activeOn(d) : null), days14().map(dayName), "")], note: "Bars: users seen per day, the last 14 days", rows: [{ label: "DAU (last 24 h)", value: num(dau) }, { label: "MAU (last 30 days)", value: num(mau) }, { label: "Stickiness DAU / MAU", value: pctText(mau ? (100 * dau) / mau : null) },
              { label: "Deleted in range", value: num(rangeCount("account-gone", gone)) }, { section: "Retention" }, ...["D1", "D7", "D30"].map((k) => ({ label: k, value: ret[k] ?? "–" }))] } },
          shareRow({ ico: "lock", label: "Secured", head: "Secured, all accounts", n: h.secured, days: h.secured_days, series: h.share_series?.secured }),
          shareRow({ ico: "shield", label: "Attested", head: "Attested, all accounts", n: h.attested, days: h.attested_days, series: h.share_series?.attested, tracked: true, more: attestedBy, levels: h.attested_levels }),
          { ico: "user", label: "Yos / user", keepValueColumn: true, value: mean(yoN, usersInRange), values: per.some(v => v != null) ? per : null,
            title: { ...meanTip(spanWord(), yoN, usersInRange), note: !range ? "The hub has no all-time count of distinct active accounts." :
              range === H ? "Active accounts are counted per day at the finest: none for the last hour." :
              daily ? "Accepted Yos divided by distinct active accounts in the range. Each bar uses that day’s counts." :
              "Accepted Yos divided by distinct active accounts in the range. Account activity is unavailable for individual slots." },
            tip: (i) => meanTip(dayName(ds[i]), yo.get(ds[i]), activeOn(ds[i]) || null) },
          dailyRow,
      ];
    };
    drawUsageRows = (h) => {
      const by = evSlots("media-in-bytes"), yo = evSlots("yo-in");
      const row = (ico, label, k, total, size) => {
        const s = evSlots(k), count = rangeCount(k, s), yos = rangeCount("yo-in", yo);
        return { ico, label, value: size ? (yos ? pctText(100 * count / yos) : "–") : `+${num(count)}`, values: s.values.map((v) => v || 0), scls: "cool",
          tip: (i) => ({ head: s.names[i], rows: [{ color: "#5dade2", label: label, value: num(s.values[i] || 0) }, ...(size ? [{ ico: "disk", label: "Size", value: bytes(by.values[i] || 0) },
            { ico: "send", label: "Share of Yos", value: yo.values[i] ? pctText((100 * (s.values[i] || 0)) / yo.values[i]) : "–" }] : []),
            { section: "In all" }, { color: "#5dade2", line: true, label: "Total", value: num(total - s.values.slice(i + 1).reduce((n, v) => n + (v || 0), 0)) }] }),
          title: { cap: 1, head: label, nodes: [historyPlot(s.values, s.names, "cool")], rows: [{ label: "In range", value: num(count) }, ...(size ? [{ label: "Yos in range", value: num(yos) }] : []), { label: "Total", value: num(total) }, { label: "In 24 h", value: num(s.day24) },
            ...(size ? [{ label: "Size, all media", value: h.events?.["media-in-bytes"]?.total == null ? "–" : bytes(h.events["media-in-bytes"].total) }] : [])] } };
      };
      const media = row("image", "Media", "media-in", h.events?.["media-in"]?.total ?? 0, true);
      const groups = row("user", "Groups", "group-create", h.groups ?? 0, false);
      const [active, secured, attested, yos, daily] = statsRows(h);
      const vault = vaultRow(h), sources = sourceRow(h);
      // By topic: Performance (ping, delivery, the queues, push), Users (activity), Accounts & security (the accounts'
      // devices and shares).
      $("delivery-rows").replaceChildren(cardCap("Performance"), sparkRows([...perfRows(h), ...(pushData ? [pushRow(h)] : [])]));
      $("uc-rows").replaceChildren(cardCap("Users"), sparkRows([daily, active, yos, groups, media, ...botCards(h)]));
      $("acc-rows").replaceChildren(cardCap("Accounts & security"), sparkRows([deviceRow(), ...(sources ? [sources] : []), secured, ...(vault ? [vault] : []), attested]));
    };
    // Vault (spec 2.6), under Secured: the share of accounts with a vault; the hover splits all accounts into vault,
    // old backup only and neither, and counts the vaults with one way back (or none). None where the hub has no vault
    // tables, or the vault is off and nobody has one (live before it is on); greyed while off.
    const vaultRow = (h) => {
      const v = h.vault;
      if (!v || (!v.enabled && !v.vault)) return null;
      const pct = (n) => (v.total ? pctText((100 * n) / v.total) : "–");
      // Migrations as devices reported them (counted, measured only): in the dry run the old path is still theirs.
      const ev = (k) => h.events?.[k]?.total || 0, mig = ev("vault-migrated"), fail = ev("vault-failed"), not = ev("vault-not-offered");
      const mode = !v.enabled ? null : v.enforce ? "old path off" : "dry run";
      const runs = v.enabled ? [{ section: `Migrations · ${mode}${v.offer === false ? " · paused" : ""}` },
        { label: "Migrated (reported)", value: num(mig) }, { label: "Failed (reported, reasons in Problems)", value: num(fail) },
        { label: "Not offered (build too old)", value: num(not) },
        ...(v.min_build?.length ? [{ label: "First build", value: v.min_build.join(", ") }] : [])] : [];
      return { ico: "key", label: v.enabled ? (v.enforce ? "Vault" : "Vault (dry run)") : "Vault (off)", value: pct(v.vault), bar: v.total ? v.vault / v.total : 0,
        cls: v.enabled ? null : "muted",
        title: { cap: 1, head: "Vault, all accounts", rows: [
          { label: "With a vault", value: `${num(v.vault)} · ${pct(v.vault)}` },
          { label: "Old backup only", value: `${num(v.backup_only)} · ${pct(v.backup_only)}` },
          { label: "Neither", value: `${num(v.neither)} · ${pct(v.neither)}` },
          { section: "Of the vaults" },
          { label: "One way back only", value: num(v.one_door) }, { label: "No way back (devices only)", value: num(v.no_door) },
          { label: "Changed in 24 h", value: num(v.updated_24h) }, ...runs],
          note: v.enabled ? "Ways back: recovery key, passkey, keychain. Counts only, nothing sealed." : "The vault is off on this hub ([apps.NAME] vault)." } };
    };
    // Secured: accounts with a backup, this week's new ones, and the share per sign-up day.
    const securedCard = () => {
      const h = hubNow, all = h.total ? (100 * (h.secured || 0)) / h.total : null, wk = (h.secured_days || []).slice(-7).filter(Boolean);
      const made = wk.reduce((n, d) => n + d[0], 0), withKey = wk.reduce((n, d) => n + d[1], 0), sc = sparkData.sc, sf = cfoot();
      return dcard("Secured", dnums(pctText(all), made ? `${pctText((100 * withKey) / made)} this week` : null),
        sc?.values?.length ? [liveChart({ bars: sc.values.map((v) => v || 0), max: sc.scale, ...axisOf(sc.names) }, "", sf, sayOf(sc)), sf] : null);
    };
    // Problems: what users sent and what crashed (feedback, reports, crashes, crash-free installs (est.); the way to
    // the chat), delivery and speed. The app's errors are in the Errors view.
  // The services (users.py service_health): how many of them are fine of those configured, green, yellow when one is
  // degraded, red when one answers nowhere; per hour of the last 24 the share of their triggers (Yos to them, their
  // timers, web calls: one claim each, the table tells them not apart) handled, on a fixed 0-100 % scale (an hour
  // without any dimmed). A click opens the Services view. Counts only.
  const serviceRow = (sh) => {
    const hours = Array.from({ length: 24 }, (_, i) => sh.services.reduce((a, s) => [a[0] + s.hours[i][0], a[1] + s.hours[i][1]], [0, 0]));
    const share = hours.map(([ok, miss]) => (ok + miss ? (100 * ok) / (ok + miss) : null));
    const h0 = Math.floor(Date.now() / 3600000) - 23, nodeState = (s) => s.nodes.map((n) => `${n.node} ${n.state}`).join(" · ");
    return { ico: "bot", label: "Services", value: `${sh.fine}/${sh.total}`, cls: sh.state === "ok" ? "ok" : sh.state,
      values: share.map((v) => v ?? 0), recorded: share.map((v) => v != null), fixedMax: 100,
      go: () => showTable("v-services"), goTitle: "Open the services",
      tip: (i) => ({ head: clock((h0 + i + 1) * 3600000), rows: [{ color: "var(--ok)", label: "Handled", value: num(hours[i][0]) }, { color: "var(--bad)", label: "Not handled", value: num(hours[i][1]) }] }),
      title: { cap: 1, head: "Services", rows: [...sh.services.flatMap((s) => [{ section: s.name },
        { label: "State", value: s.state === "ok" ? "fine" : s.state === "warn" ? "degraded" : "not answering", cls: s.state === "ok" ? "ok" : s.state },
        { label: "Instances", value: nodeState(s) || "–" }, { label: "Handled, 24 h", value: num(s.answered) },
        { label: "Not handled, 24 h", value: num(s.unanswered), cls: s.unanswered ? "warn" : "" }])],
        note: "Fine: an instance up on every node, and none of its triggers (Yos to it, its timers, web calls) left unhandled in the last hour. The bars: the share handled, per hour." } };
  };
  // The outages: how many go on now (red; as Problems, Support and Reports count what is open), the bars the unplanned ones
  // of the range, our own restarts apart; those of the last 24 hours not marked seen in the hover. A click opens them, in
  // the Problems view.
  const incidentRow = (names, slotOf, n, from) => {
    const v = incidentView(incidents, Date.now()), inRange = v.outages.filter((i) => i.start >= from), values = Array(n).fill(0);
    for (const i of inRange) { const k = slotOf(i.start); if (k >= 0 && k < n) values[k]++; }
    const newest = v.outages[0];
    return { ico: "clock", label: "Incidents", value: num(v.open.length), cls: v.open.length ? "bad" : "", values,
      scls: "warm", go: () => showTable("v-errors"), goTitle: "Open the incidents",
      tip: (k) => ({ head: names[k], rows: [{ color: "#e67e22", label: "Incidents", value: num(values[k]) }] }),
      title: { cap: 1, head: "Incidents", rows: [{ label: "Going on", value: num(v.open.length), cls: v.open.length ? "bad" : "" }, { label: "In 24 h, not seen", value: num(v.unseen.length), cls: v.unseen.length ? "warn" : "" },
        { label: "In the range", value: num(inRange.length) }, { label: "Planned restarts in the range", value: num(v.planned.filter((i) => i.start >= from).length) },
        ...(newest ? [{ section: "The last one" }, { label: date(newest.start), value: lasted(newest, Date.now()) }] : [])], note: newest?.cause || "None recorded." } };
  };
    DETAIL.pr = () => {
      const h = hubNow, kinds = Object.fromEntries(problemKinds(h));
      // Feedback: what users sent, as the overview's rows: feedback and reports per slot, crashes and crash-free (est.).
      // 1H: the running hour, the finest the hub keeps support and the error-free levels.
      const hourly = range === 1 || range === H, h1 = Math.floor(Date.now() / 3600000), t0 = today0(), span = range === H ? 1 : range === 1 ? 24 : range || 30;
      const slots = Array.from({ length: span }, (_, i) => (hourly ? h1 - span + 1 + i : t0 - span + 1 + i));
      const slotName = (x) => (hourly ? clock(x * 3600000) : dayName(x)), unitMs = hourly ? 3600000 : 86400000;
      const fbDays = year(h.support_days), fbHours = last24(h.support_hours);
      const weekly = range === 7 && h.week?.feedback;
      const names = weekly ? weekNames() : slots.map(slotName);
      const fb = weekly || slots.map((x, i) => (hourly ? fbHours[24 - span + i] || 0 : fbDays.get(x) || 0));
      const rp = weekly ? weekStarts().map(h0 => (h.reports || []).filter(r => r.at >= h0 * 3600000 && r.at < (h0 + 6) * 3600000).length) : slots.map((x) => (h.reports || []).filter((r) => Math.floor(r.at / unitMs) === x).length);
      const supportCount = openSupportCount(h);
      const openReports = openReportCount(h);
      const period = range === H ? "in 1 h" : range === 1 ? "in 24 h" : range ? `in ${range} d` : "in total";
      const summary = (head, open, incoming) => ({ head, rows: [{ label: "Open", value: num(open) }, { label: `Came in ${period}`, value: num(incoming) }] });
      const userRows = [
        (() => { const p = problemSplit(h), open = openProblemGroups(h), ops = opsProblems(h);
          const openCount = causeCount(open) + ops.length, reports = open.reduce((n, d) => n + (d.count || 0), 0);
          // The ring and its trend from what the number counts (problemRing): the open causes' reports per hour of the
          // last 24 and the ops problems; done ones still reported never colour it (9 Dec: red at 0 from the hub's
          // open-crashes level, which counts expected groups too).
          const ring = problemRing(open, ops, incidentView(incidents, Date.now()).unseen.length), levels = ring.hours;
          const names = Array.from({ length: 24 }, (_, i) => clock((Math.floor(Date.now() / 3600000) - 23 + i) * 3600000));
          const recorded = levels;
          state("problem-dial", ring.level);
          set("problem-n", openCount >= 1000 ? short(openCount) : num(openCount));
          const trend = historyPlot(levels, names, "warm");
          const peak = Math.max(1, ...recorded);
          let path = "";
          levels.forEach((v, i) => {
            if (v == null) return;
            const x = 1 + 26 * i / Math.max(1, levels.length - 1);
            path += `${levels[i - 1] == null ? "M" : "L"}${x} ${7 - 6 * v / peak}h0`;
          });
          $("problem-trend").replaceChildren(svg("path", { d: path }));
          const stillCount = causeCount(stillProblemGroups(h).filter(d => !open.some(o => diagCause(o) === diagCause(d))));
          problemCard = { head: "Problems", nodes: [trend], rows: [...ops.map((o) => ({ color: "var(--bad)", label: `${OPS_NAMES[o.check] || o.check} ${o.node}`, value: opsState(o) })), { label: "Open causes", value: num(openCount - ops.length) }, { label: "Incidents in 24 h, not seen", value: num(incidentView(incidents, Date.now()).unseen.length) }, { label: "Done, still reported in 24 h", value: num(stillCount) }],
            note: "Reports of the open problems per hour, the last 24 hours, crashes included." };
          return { ico: "warn", label: "Problems", title: { cap: 1, head: "Problems", rows: [{ label: "Open causes", value: num(openCount) }, { label: "Done, still reported in 24 h", value: num(stillCount) }, { label: "Occurrences", value: num(reports) }, { label: "Phones affected in range", value: problemTotals?.installs != null && problemTotals.seen ? pctText((100 * problemTotals.installs) / problemTotals.seen) : "–" }, ...(healthData?.heWhy?.length ? [{ section: "Server errors (5xx) in the range" }, ...healthData.heWhy.map(([why, n]) => ({ label: why, value: num(n) })), { section: "How problems are counted" }] : []), { label: "1  Occurrence", value: "from a phone" }, { label: "2  Fingerprint", value: "kind · code · line" }, { label: "3  Group", value: "same fingerprint, count goes up" }, { label: "4  Problem", value: "the cause: its groups together" }], note: "Ticked stays closed for the builds it was ticked in; a newer build reporting it opens it again." }, value: num(openCount), cls: openCount ? "warn" : "", values: p.er, top: p.cr, recorded: p.recorded, scls: "warm",
            tip: (i) => problemTip(p, i) }; })(),
        { ico: "chat", label: "Support", value: num(supportCount), cls: supportCount ? "warn" : "", title: summary("Support", supportCount, weekly ? fb.reduce((a, b) => a + b, 0) : kinds.Support), values: fb, go: () => showTable("v-support"), goTitle: "Open the support chat", tip: (i) => ({ head: names[i], rows: [{ color: "var(--ok)", label: "Support", value: num(fb[i]) }] }) },
        { ico: "flag", label: "Reports", value: num(openReports), cls: openReports ? "warn" : "", title: summary("Reports", openReports, weekly ? rp.reduce((a, b) => a + b, 0) : kinds.Reports), values: rp, scls: "warm",
          tip: (i) => ({ head: names[i], rows: [{ color: "#e67e22", label: "Reports", value: num(rp[i]) }] }) },
        ...(() => {
          const pt = problemTotals, pc = (n, d) => (d ? pctText((100 * n) / d) : "–");
          const explanation = "Share of the phones seen in the 24 hours before each point that sent no error or crash in those 24 hours (what is expected left out: no network, a busy server, a locked phone). The value is the latest point.";
          // Every point counts only the phones seen in the 24 hours before it, and of them those without a report in the same
          // 24 hours (the hub's hourly levels, per platform): as many bars as the other graphs, an empty one where there is no level.
          const efl = h.error_free_levels || {};
          const share = (l) => (l && l[0] ? 100 * Math.max(0, l[0] - l[1]) / l[0] : null);
          const upTo = (hi, lo, at) => { for (let hh = Math.min(hi, h1); hh > lo; hh--) if (efl[hh]?.[at] != null) return efl[hh].slice(at, at + 2); return null; };
          const mk = (seen, any, crash) => { const b = el("span", "hc-pbar error-free-split"); for (const [k, v] of [["current", Math.max(0, seen - any)], ["warm", Math.max(0, any - crash)], ["must", crash]]) if (v) { const x = el("span", k); x.style.flexGrow = v; b.append(x); } return b; };
          const three = (seen, any, crash) => [{ color: "var(--ok)", label: "Error-free", value: pc(Math.max(0, seen - any), seen) }, { color: "#e67e22", label: "With a problem, without a crash", value: pc(Math.max(0, any - crash), seen) }, { color: "var(--bad)", label: "With a crash", value: pc(crash, seen) }];
          // at: where the platform's pair starts in a level (2 iOS, 4 Android; 0 all phones).
          const row = (ico, label, at, plat) => {
            const values = weekly ? weekStarts().map((hs) => share(upTo(hs + 6, hs, at)))
              : slots.map((x) => share(hourly ? efl[x]?.[at] != null ? efl[x].slice(at, at + 2) : null : upTo(x * 24 + 24, x * 24, at)));
            const tip = (i) => ({ head: names[i], rows: [{ label: "Error-free, 24 h before", value: values[i] == null ? "–" : pctText(values[i]) }] });
            // A slot without data draws as an empty bar, so the graph keeps its full bar count.
            const node = sparkBars(values.map((v) => v ?? 0), "", tip, null, null, 100);
            const latest = values.findLast((v) => v != null), head = latest == null ? "–" : pctText(latest);
            const current = pt?.current?.[at / 2], [, hit, n, c] = plat || [];
            return { ico, label, node, value: head,
              title: { cap: 1, head: label, note: explanation, nodes: n ? [mk(n, hit, c)] : [],
                rows: [{ label: "Error-free, last 24 h", value: head },
                  { label: "On current builds, last 24 h", value: current?.[0] ? pc(Math.max(0, current[0] - current[1]), current[0]) : "–" },
                  ...(n ? [{ section: "In the range" }, ...three(n, hit, c)] : [])] } };
          };
          const [ios, android] = pt?.platforms?.length ? pt.platforms.map(([, hit, n, c]) => [null, hit, n, c]) : [null, null];
          return [row("apple", "Error-free", 2, ios), row("android", "Error-free", 4, android)];
        })(),
        ...(h.service_health ? [serviceRow(h.service_health)] : []),
        weekly ? incidentRow(names, (at) => weekStarts().findIndex((s) => at >= s * 3600000 && at < (s + 6) * 3600000), names.length, weekStarts()[0] * 3600000)
          : incidentRow(names, (at) => slots.indexOf(Math.floor(at / unitMs)), slots.length, range === 0 ? 0 : slots[0] * unitMs),
      ];
      return [sparkRows(userRows)];
    };

  }
  const TITLE = { yc: "Yos", uc: "Accounts", md: "Media", gr: "Groups", sc: "Secured", pl: "Platforms", vr: "App", pr: "Problems", dl: "Speed", ps: "Push", server: "Server", upd: "Updates", svc: "Services" };
  const SLUG = { yc: "yos", uc: "accounts", md: "media", gr: "groups", sc: "secured", pl: "platforms", vr: "app", pr: "problems", dl: "speed", ps: "push",
    cpu: "cpu", mem: "memory", disk: "disk", net: "lan", upd: "updates", "svc:hub": "hub", "svc:tunnel": "tunnel", "svc:bots": "bots" };
  const detailHosts = [$("grp-vr"), $("delivery-rows"), $("grp-pr"), $("uc-rows"), $("acc-rows")];
  let detailPending = false;
  const drawDetail = () => {
    if (!hubNow) return;
    $("grp-vr").replaceChildren(...relCard(hubNow));
    drawUsageRows(hubNow);
    $("grp-pr").replaceChildren(cardCap("Problems & operations"), DETAIL.pr()[0]);
  };
  // Redrawn with fresh data, unless the pointer is on a card (its captions) or a select is open; then once it leaves.
  function redrawDetail() {
    // A card drawn once already waits; an empty one is drawn at once (9 Dec: a pointer resting where a card comes after a
    // load kept them empty and the header's Problems ring, drawn with them, at "–" until it moved).
    if (matchMedia("(any-hover: hover)").matches && detailHosts.some((host) => host.matches(":hover") && host.childElementCount)) { detailPending = true; return; }
    drawDetail();
  }
  for (const host of detailHosts) host.addEventListener("pointerleave", () => {
    if (detailPending) { detailPending = false; drawDetail(); }
  });
  const closeDetail = () => {
    if (history.state?.from) history.back();
    else { history.replaceState(null, "", "/"); landing(); }
  };
  const openDetail = (key, fromPage = true) => {
    const path = "/detail/" + (SLUG[key] || key);
    if (fromPage && location.pathname === path) return closeDetail();
    if (fromPage) {
      if (location.pathname.startsWith("/detail/")) history.replaceState(history.state, "", path);
      else navigate(path, { from: location.pathname + location.search });
    }
    const target = { yc: "t-yc", uc: "t-yc", md: "t-yc", gr: "uc-rows", sc: "acc-rows", pl: "acc-rows", vr: "grp-vr",
      pr: "grp-pr", ps: "uc-rows", dl: "delivery-rows", server: "detail", svc: "detail", upd: "detail" }[TOPIC(key)];
    if (target) $(target).scrollIntoView({ behavior: "smooth", block: "start" });
  };
  serverHints();
  for (const n of document.querySelectorAll("[data-card]")) {
    if (n.tagName !== "BUTTON") { n.setAttribute("role", "button"); n.tabIndex = 0; }
    n.setAttribute("aria-controls", "detail");
    n.addEventListener("click", (e) => { if (!e.target.closest("select, #hub-word")) openDetail(n.dataset.card); });
    n.addEventListener("keydown", (e) => { if (e.target === n && n.tagName !== "BUTTON" && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDetail(n.dataset.card); } });
  }
  // Links, old ones too: #support/#feedback at the chat, #crashes/#diagnostics at diagnostics, #reserved, #users.
  const legacy = { book: "v-services", users: "people", inbox: "v-support", support: "v-support", feedback: "v-support",
    crashes: "v-errors", diagnostics: "v-errors", reports: "v-reports", reserved: "name_reserved" };
  const landing = () => {
    unpin(false);
    const hash = location.hash.slice(1);
    if (hash) {
      const path = /^detail-[a-z0-9-]+$/.test(hash) ? "/detail/" + hash.slice(7)
        : Object.hasOwn(legacy, hash) ? tablePath(legacy[hash]) : hash === "db" ? "/db" : "/";
      history.replaceState(null, "", path);
    }
    const path = location.pathname;
    if (path.startsWith("/detail/")) {
      const slug = path.slice(8);
      const dial = [...document.querySelectorAll("[data-detail]")].find(n => n.dataset.detail === slug);
      if (dial) dial.click();
      else openDetail(Object.keys(SLUG).find(k => SLUG[k] === slug) || slug, false);
    } else if (path === "/") {
      tableOpen = "people"; part(drawTables);
      if (window.scrollY) window.scrollTo(0, 0);
    } else {
      const key = Object.keys(viewPaths).find(k => viewPaths[k] === path) || new URLSearchParams(location.search).get("table") || "people";
      showTable(key, true, path + location.search);
    }
  };
  window.addEventListener("popstate", landing);
  const typing = (t) => t instanceof Element && (t.isContentEditable || t.closest("textarea, select, [contenteditable]")
    || (t.closest("input") && !["checkbox", "radio", "button", "submit"].includes(t.closest("input").type)));
  // Keys: 0 switches the hub; 1, 2, 3, 4, 5 the range (1 hour, 1 day, 7 days, 30 days, since the start).
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target)) return;
    if (e.key === "Escape" && location.pathname.startsWith("/detail/")) { closeDetail(); return; }
    const n = /^Digit[0-5]$/.test(e.code) ? Number(e.code.slice(5)) : /^[0-5]$/.test(e.key) ? Number(e.key) : null;
    if (n == null) return;
    e.preventDefault();
    if (n === 0) { switchHub(); return; }
    setRange(RANGES[n - 1]);
  });
  landing();
  drawRange();
  tick();
  refresh();
  let beat = 0;
  setInterval(() => {
    if (document.hidden) return;
    beat++;
    if (beat % 3 === 0) tick();
    if (beat % 10 === 0) refresh();
    if (beat % 5 === 0) liveWatchdog();
    // Yos/min is the last 60 seconds: it moves on between Yos too.
    if (beat % 5 === 0 && liveData) paintLive();
    if (beat % 15 === 0 && location.pathname === "/support" && tableOpen === "v-support") {
      supportRefresh();
      if (supportInstall && supportHub === which) supportOpen(supportInstall);
    }
  }, 1000);
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") { tick(); refresh(); } });
}
