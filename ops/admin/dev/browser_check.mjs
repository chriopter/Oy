// The admin page in real browsers (WebKit, Safari's engine, and Chromium), as a fresh visitor at every range and in
// every environment: no page error, no console error, the header's numbers and the cards filled. Used by
// test_browser.py against the demo (dev/demo.py). Prints JSON: per engine its runs, or why it could not start.
//   node browser_check.mjs URL ENGINES   (ENGINES: "webkit,chromium"; PLAYWRIGHT_MODULE: where playwright is, if not
//   beside this file; CHROMIUM_EXECUTABLE: a Chromium of its own)
const [url, engines = "webkit,chromium"] = process.argv.slice(2);
const pw = await import(process.env.PLAYWRIGHT_MODULE || "playwright");
const RANGES = ["-1", "1", "7", "30", "0"], ENVS = ["live", "dev"];
const out = {};
for (const name of engines.split(",")) {
  let browser;
  try {
    browser = await pw[name].launch(name === "chromium" && process.env.CHROMIUM_EXECUTABLE ? { executablePath: process.env.CHROMIUM_EXECUTABLE } : {});
  } catch (e) {
    out[name] = { launch: String(e.message || e).split("\n").slice(0, 3).join(" ") };
    continue;
  }
  const runs = {};
  // Every environment and range on an iPhone's screen; a few on a laptop's (1,280 px), one between (1,000 px).
  const RUNS = [...ENVS.flatMap((env) => RANGES.map((range) => [env, range, 390])), ["live", "7", 1280], ["live", "0", 1280], ["live", "1", 1280], ["live", "7", 1000]];
  for (const [env, range, width] of RUNS) {
    // The range and environment kept as a visitor's from before.
    const ctx = await browser.newContext(width === 390 ? { viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, hasTouch: name === "webkit" } : { viewport: { width, height: 900 } });
    await ctx.addInitScript(([r, e]) => { try { localStorage.setItem("range", r); localStorage.setItem("env", e); } catch {} }, [range, env]);
    const page = await ctx.newPage(), errors = [];
    page.on("pageerror", (e) => errors.push(`pageerror: ${e.message} ${(e.stack || "").split("\n").slice(0, 2).join(" ")}`));
    page.on("console", (m) => {
      // The demo answers the users' list 503 while its collector starts: not the page's fault.
      if (m.type() === "error" && !/status of 503/.test(m.text())) errors.push(`console: ${m.text().slice(0, 300)}`);
    });
    await page.goto(url, { waitUntil: "load" });
    await page.waitForFunction(() => {
      const t = (id) => document.getElementById(id)?.textContent?.trim();
      return t("cpu-n") && t("cpu-n") !== "–" && t("yc-t") && t("yc-t") !== "–" && t("mesh-n") && t("mesh-n") !== "–";
    }, null, { timeout: 15000 }).catch(() => errors.push("timeout: the header's numbers stayed empty"));
    // The cards follow in answers of their own: until every one has its rows and nothing moved for half a second. What is
    // still missing after that, the test names.
    await page.waitForFunction(() => {
      const rows = (id) => [...document.querySelectorAll(`#${id} .srow .sl`)].map((e) => e.textContent), has = (id, ...all) => all.every((r) => rows(id).includes(r));
      const cards = ["t-mesh", "grp-vr", "grp-pr", "delivery-rows", "uc-rows", "acc-rows"];
      const full = has("grp-pr", "Problems", "Support", "Reports", "Services", "Incidents") && has("delivery-rows", "Ping p90", "Delivered < 1 s", "Queue", "Media queue")
        && has("uc-rows", "Daily active", "Bots") && has("acc-rows", "Devices", "Secured", "Attested")
        && document.querySelector("#mesh-globe .hc") && document.querySelector("#delivery-rows .srow .spark .b[class*=lat-]") && document.querySelector("#yc-svg .cb.yos");
      const at = JSON.stringify(cards.map((id) => { const r = document.getElementById(id)?.getBoundingClientRect(); return r && [r.left, r.top, r.right, r.bottom].map(Math.round); }));
      const still = window.__still?.at === at ? window.__still : (window.__still = { at, since: performance.now() });
      return full && performance.now() - still.since > 500;
    }, null, { timeout: 15000, polling: 100 }).catch(() => {});
    const seen = await page.evaluate(() => ({
      env: document.querySelector("[role=tab][aria-selected=true]")?.textContent?.trim(),
      cpu: document.getElementById("cpu-n")?.textContent?.trim(), yos: document.getElementById("yc-t")?.textContent?.trim(),
      accounts: document.getElementById("uc-t")?.textContent?.trim(), mesh: document.getElementById("mesh-n")?.textContent?.trim(),
      bars: document.querySelectorAll("#yc-svg .cb.yos").length, accBars: document.querySelectorAll("#uc-svg .cb.acc").length,
      accFill: (() => { const b = [...document.querySelectorAll("#uc-svg .cb.acc:not(.zero)")][0]; return b ? getComputedStyle(b).fill : null; })(),
      lines: document.querySelectorAll("#yc-svg path.line, #uc-svg path.line").length, area: document.querySelectorAll("#uc-svg polygon").length,
      services: document.querySelector("#grp-pr")?.textContent.includes("Services") || false,
      hubs: document.querySelectorAll("#mesh-globe .hc").length, rows: document.querySelectorAll("#uc-rows .srow").length,
      order: [...document.querySelectorAll("#detail > :not(.ovcol), #detail > .ovcol > *")].filter((x) => x.offsetParent).map((x) => x.id),
      // One visible summary row; the latency figures live in details.
      meshHead: (() => {
        const sum = document.querySelector("#mesh-globe .mg-sum"), card = document.getElementById("t-mesh");
        if (!sum) return null;
        const box = card.getBoundingClientRect(), out = [...sum.querySelectorAll("*")].filter((e) => { const r = e.getBoundingClientRect(); return r.width && (r.right > box.right - 1 || r.left < box.left + 1 - 0.5); }).map((e) => e.textContent.slice(0, 40));
        const globeTop = document.querySelector("#mesh-globe .mg-hubs")?.getBoundingClientRect().top ?? 1e9;
        const g = document.getElementById("mesh-globe"), sumBottom = sum.getBoundingClientRect().bottom - g.getBoundingClientRect().top;
        return { height: sum.offsetHeight, text: sum.innerText, details: sum.querySelector(".mg-detail[hidden]")?.textContent,
          out, cut: sum.scrollWidth > sum.clientWidth + 1, below: sum.getBoundingClientRect().bottom < globeTop,
          clear: sumBottom <= Number(g.dataset.zoneTop) + 0.5, sumBottom: Math.round(sumBottom), zoneTop: Number(g.dataset.zoneTop) };
      })(),
      nodeLine: document.querySelector("#mesh-globe .mg-hubs")?.innerText || "",
      cards: ["grp-pr", "delivery-rows", "uc-rows", "acc-rows"].map((id) => ({ id, cap: document.querySelector(`#${id} .card-cap`)?.textContent || null,
        rows: [...document.querySelectorAll(`#${id} .srow .sl`)].map((e) => e.textContent) })),
      place: Object.fromEntries(["t-mesh", "grp-vr", "grp-pr", "delivery-rows", "uc-rows", "acc-rows"].map((id) => { const r = document.getElementById(id)?.getBoundingClientRect(); return [id, r ? [r.left, r.top, r.right, r.bottom].map(Math.round) : null]; })),
      pingBars: document.querySelectorAll("#delivery-rows .srow .spark .b[class*=lat-]").length,
    }));
    runs[`${env} ${range}${width === 390 ? "" : " " + width}`] = { errors: [...new Set(errors)], seen };
    await ctx.close();
  }
  out[name] = { runs };
  await browser.close();
}
console.log(JSON.stringify(out));
