// The admin page's action buttons in real browsers (WebKit and Chromium) on the demo (dev/demo.py): Reports' "Mark
// handled", Problems' "Mark done" and a support message's tick each send their request, the item moves, and it is
// still so after a reload. Used by test_browser.py. Prints JSON: per engine per action what happened.
//   node browser_actions.mjs URL ENGINES   (PLAYWRIGHT_MODULE, CHROMIUM_EXECUTABLE as browser_check.mjs)
const [url, engines = "webkit,chromium"] = process.argv.slice(2);
const pw = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const out = {};
const view = async (page, name) => {
  await page.locator(".tside button.view", { hasText: name }).first().click();
  await page.waitForTimeout(1500);
};
const counts = (page) => page.evaluate(() => ({
  open: document.querySelectorAll(".tpane > .diag-list:not(.ops-list) > article.diag-item").length,
  done: Number((document.querySelector(".tpane .diag-done:not(.diag-expected) > summary")?.textContent.match(/\((\d+)\)/) || [0, 0])[1]),
}));
for (const name of engines.split(",")) {
  let browser;
  try {
    browser = await pw[name].launch(name === "chromium" && process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {});
  } catch (e) { out[name] = { launch: String(e.message || e).split("\n").slice(0, 3).join(" ") }; continue; }
  const page = await (await browser.newContext({ viewport: { width: 1240, height: 900 } })).newPage(), errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const res = {};
  const load = async () => { await page.goto(url, { waitUntil: "load" }); await page.waitForTimeout(4000); };
  // Reports and Problems: the first open group's button, then the counts, and again after a reload.
  for (const [nav, label, path] of [["Reports", "Mark handled", "/feedback/done"], ["Problems", "Mark done", "/diagnostics/done"]]) {
    await load(); await view(page, nav);
    const before = await counts(page);
    // The list is drawn again with each refresh: a click on a button just replaced goes nowhere, so up to three tries.
    let status = null;
    const tries = [];
    for (let t = 0; t < 3 && status == null; t++) {
      const sent = page.waitForResponse((r) => r.url().endsWith(path) && r.request().method() === "POST", { timeout: 6000 }).then((r) => r.status()).catch(() => null);
      const button = page.locator(".tpane > .diag-list > article.diag-item button.pill", { hasText: label }).first();
      tries.push(await button.evaluate((b) => { const r = b.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2, top = document.elementFromPoint(x, y);
        return `${b.textContent} ${Math.round(x)},${Math.round(y)} disabled=${b.disabled} top=${top === b ? "self" : top?.tagName + "." + top?.className}`; }).catch((e) => "eval " + e.message.slice(0, 120)));
      await button.click({ timeout: 5000 }).catch((e) => tries.push("click " + e.message.split("\n")[0].slice(0, 200)));
      status = await sent;
    }
    await page.waitForTimeout(2500);
    const after = await counts(page);
    await load(); await view(page, nav);
    res[nav] = { tries, before, status, after, reloaded: await counts(page) };
  }
  // Support: a thread, its first open message's tick.
  await load(); await view(page, "Support");
  await page.locator("#people button.thread").first().click().catch(() => {});
  await page.waitForTimeout(2000);
  const ticks = () => page.evaluate(() => [...document.querySelectorAll('button.tick[aria-label="Message handled"]')].filter((b) => b.classList.contains("on")).length);
  const was = await ticks();
  const sent = page.waitForResponse((r) => r.url().endsWith("/support/done") && r.request().method() === "POST", { timeout: 8000 }).then((r) => r.status()).catch(() => null);
  await page.locator('button.tick[aria-label="Message handled"]:not(.on)').first().click().catch(() => {});
  res.Support = { status: await sent };
  await page.waitForTimeout(2500);
  res.Support.before = was; res.Support.after = await ticks();
  // Incidents: the list in the Problems view, its row's count; one going on colours the ring; "Mark seen" goes and stays.
  const incidents = () => page.evaluate(() => ({ rows: [...document.querySelectorAll(".tpane > .incidents > article")].map((a) => a.innerText.replace(/\s+/g, " ")),
    buttons: document.querySelectorAll(".tpane .incidents button.pill").length, planned: document.querySelector(".tpane .incidents .planned > summary")?.textContent || "",
    wide: (() => { const l = document.querySelector(".tpane > .incidents"); return l ? l.scrollWidth - l.clientWidth : 0; })(),
    row: [...document.querySelectorAll("#grp-pr .srow")].find((r) => /Incidents/.test(r.innerText))?.innerText.replace(/\s+/g, " ") || "",
    ring: [...document.getElementById("problem-dial").classList], dial: document.getElementById("problem-n").textContent.trim() }));
  await load(); await view(page, "Problems");
  res.Incidents = { before: await incidents() };
  const went = page.waitForResponse((r) => r.url().endsWith("/incidents/seen"), { timeout: 8000 }).then((r) => r.status()).catch(() => null);
  await page.locator(".tpane .incidents button.pill", { hasText: "Mark seen" }).first().click().catch(() => {});
  res.Incidents.status = await went;
  await page.waitForTimeout(1500);
  res.Incidents.after = await incidents();
  await page.setViewportSize({ width: 390, height: 844 });
  await load(); await view(page, "Problems");
  res.Incidents.reloaded = await incidents();
  res.Incidents.narrow = await page.evaluate(() => Math.min(...[...document.querySelectorAll(".tpane .incidents > article .diag-title")].map((e) => e.getBoundingClientRect().width / e.parentElement.getBoundingClientRect().width)));
  await page.setViewportSize({ width: 1240, height: 900 });
  // Problems all done: the ring's number 0 and its colour green, though done ones are still reported (9 Dec: red at 0).
  await load(); await view(page, "Problems");
  for (let i = 0; i < 30; i++) {
    const b = page.locator(".tpane > .diag-list > article.diag-item button.pill", { hasText: "Mark done" }).first();
    if (!(await b.count())) break;
    await b.click().catch(() => {});
    await page.waitForTimeout(1200);
  }
  await load();
  const ring = async () => { await page.waitForFunction(() => /\d/.test(document.getElementById("problem-n")?.textContent || ""), null, { timeout: 15000 }).catch(() => {}); return page.evaluate(() => ({ n: document.getElementById("problem-n")?.textContent.trim(), cls: [...document.getElementById("problem-dial").classList] })); };
  // The demo's two ops failures (the off-site copy, a backup never reported) left: red, the number theirs.
  res.RingOps = await ring();
  // Without them, the done ones still reported this hour: 0 and green.
  await page.route("**/users.json*", async (r) => {
    const resp = await r.fetch(), body = await resp.text();
    let j; try { j = JSON.parse(body); } catch { return r.fulfill({ response: resp }); }
    for (const v of Object.values(j)) if (v && typeof v === "object" && "ops_problems" in v) {
      v.ops_problems = [];
      for (const d of v.diagnostics || []) if (d.done) d.hours_24h = [...Array(23).fill(0), 3];
      // and the hub's open-crashes level above 0 (it counts expected groups too): what turned it red at 0.
      for (const q of v.open_report_history || []) q.crashes_open = 4;
    }
    await r.fulfill({ response: resp, body: JSON.stringify(j) });
  });
  // One outage going on: red and counted. One of the last day not marked seen: yellow, not counted.
  for (const [kind, end] of [["going", null], ["unseen", Date.now() - 60000]]) {
    await page.route("**/incidents.json*", (r) => r.fulfill({ json: [{ id: 9, kind: "mesh", start: Date.now() - 120000, end, nodes: ["hub-1"], cause: "x", planned: false, seen: false }] }));
    await load();
    res.Incidents[kind] = await ring();
    await page.unroute("**/incidents.json*");
  }
  await load();
  res.Ring = await ring();
  res.RingStill = await page.evaluate(() => (document.getElementById("problem-dial").click(), [...document.querySelectorAll(".ctip")].find((t) => !t.hidden)?.innerText || ""));
  await page.keyboard.press("Escape").catch(() => {});
  await page.unroute("**/users.json*");
  await load();
  // The Status with every node's updates younger than a day: not coloured by them (it was yellow for any security one).
  await page.route("**/stats.json*", async (r) => {
    const resp = await r.fetch(), j = await resp.json().catch(() => null);
    if (!j) return r.fulfill({ response: resp });
    for (const n of j.nodes || []) if (n.updates) n.updates = { ...n.updates, security: 2, oldest_s: 3 * 3600 };
    await r.fulfill({ response: resp, body: JSON.stringify(j) });
  });
  await load();
  res.StatusFresh = await page.evaluate(() => [...document.getElementById("c-svc").classList]);
  await page.unroute("**/stats.json*");
  await load();
  // The Status: updates pending past a day on one node yellow, the age of this node's oldest in its row.
  await page.locator("#c-svc").click().catch(() => {});
  await page.waitForTimeout(600);
  res.Status = await page.evaluate(() => ({ cls: [...document.getElementById("c-svc").classList], tip: [...document.querySelectorAll(".ctip")].find((t) => !t.hidden)?.innerText || "" }));
  // A reboot needed, with a long list of packages: each label of the card on one line, no value past the card.
  await page.route("**/users.json*", async (r) => {
    const resp = await r.fetch(), j = await resp.json().catch(() => null);
    if (j?.updates) j.updates = { ...j.updates, reboot: true, reboot_packages: ["libc6", "linux-base", "linux-image-6.8.0-163-generic"] };
    await r.fulfill(j ? { response: resp, body: JSON.stringify(j) } : { response: resp });
  });
  await load();
  await page.locator("#c-svc").click().catch(() => {});
  await page.waitForTimeout(600);
  res.StatusReboot = await page.evaluate(() => {
    const tip = [...document.querySelectorAll(".ctip")].find((t) => !t.hidden), rows = [...(tip?.querySelectorAll(":scope > .tr") || [])];
    return { rows: rows.map((r) => [r.querySelector(".tl").textContent, Math.round(r.querySelector(".tl").getBoundingClientRect().height)]), wide: tip ? tip.scrollWidth - tip.clientWidth : null };
  });
  if (process.env.SHOT) await page.locator(".ctip:visible").first().screenshot({ path: `${process.env.SHOT}-${name}.png` });
  await page.unroute("**/users.json*");
  // The users not collected yet: a 503 is asked again only with the next publish, not at once (9 Dec: 141 in 17 s);
  // "pending" shows "Loading…" in the table.
  for (const [kind, reply] of [["503", { status: 503, body: "Not collected yet" }],
    ["pending", { status: 200, contentType: "application/json", body: JSON.stringify({ pending: true, total: 0, offset: 0, page: 100, users: [], at: 0 }) }]]) {
    let asked = 0;
    await page.route("**/people.json*", (r) => { asked++; return r.fulfill(reply); });
    await load();
    await page.waitForTimeout(4000);
    res["People" + kind] = { asked, text: await page.evaluate(() => document.getElementById("all-users-body")?.innerText.trim()) };
    await page.unroute("**/people.json*");
    // Collected now: with the collector's next publish (the demo's every 30 s) the users come, without a reload.
    res["People" + kind].recovered = await page.waitForFunction(() => document.querySelectorAll("#all-users-body tr td:not(.empty)").length > 0,
      null, { timeout: 45000 }).then(() => true, () => false);
  }
  out[name] = { errors: errors.filter((e) => !/status of 503/.test(e)), res };
  await browser.close();
  // Yos/min at a minute's start: 120 Yos the minute before, none yet in this one (the stream held back): not 0.
  {
    const b2 = await pw[name].launch(name === "chromium" && process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {});
    const ctx = await b2.newContext({ viewport: { width: 1240, height: 900 } }), pg = await ctx.newPage();
    const t0 = (Math.floor(Date.now() / 60000) + 1) * 60000 + 2000, minute = Math.floor(t0 / 60000);
    await pg.clock.install({ time: t0 });
    await pg.route("**/live?*", (r) => r.abort());
    await pg.route("**/users.json*", async (r) => {
      const resp = await r.fetch(), body = await resp.text();
      let j; try { j = JSON.parse(body); } catch { return r.fulfill({ response: resp }); }
      for (const v of Object.values(j)) if (v && typeof v === "object" && v.live) v.live = { minute, minutes: [...Array(58).fill(0), 120, 0], bots: Array(60).fill(0) };
      await r.fulfill({ response: resp, body: JSON.stringify(j) });
    });
    await pg.goto(url, { waitUntil: "load" });
    await pg.waitForFunction(() => /\d/.test(document.getElementById("live-n")?.textContent || ""), null, { timeout: 15000 }).catch(() => {});
    await pg.waitForTimeout(1500);
    out[name].res.Live = { n: await pg.evaluate(() => document.getElementById("live-n")?.textContent.trim()) };
    await b2.close();
  }
}
console.log(JSON.stringify(out));
