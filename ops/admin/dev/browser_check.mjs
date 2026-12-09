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
  for (const env of ENVS) for (const range of RANGES) {
    // An iPhone's screen, and the range and environment kept as a visitor's from before.
    const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 3, hasTouch: name === "webkit" });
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
    await page.waitForTimeout(1500);
    const seen = await page.evaluate(() => ({
      env: document.querySelector("[role=tab][aria-selected=true]")?.textContent?.trim(),
      cpu: document.getElementById("cpu-n")?.textContent?.trim(), yos: document.getElementById("yc-t")?.textContent?.trim(),
      accounts: document.getElementById("uc-t")?.textContent?.trim(), mesh: document.getElementById("mesh-n")?.textContent?.trim(),
      bars: document.querySelectorAll("#yc-svg .cb.yos").length, accBars: document.querySelectorAll("#uc-svg .cb.acc").length,
      accFill: (() => { const b = [...document.querySelectorAll("#uc-svg .cb.acc:not(.zero)")][0]; return b ? getComputedStyle(b).fill : null; })(),
      lines: document.querySelectorAll("#yc-svg path.line, #uc-svg path.line").length, area: document.querySelectorAll("#uc-svg polygon").length,
      services: document.querySelector("#grp-pr")?.textContent.includes("Services") || false,
      hubs: document.querySelectorAll("#mesh-globe .hc").length, rows: document.querySelectorAll("#uc-rows .srow").length,
      order: [...document.getElementById("detail").children].filter((x) => x.offsetParent).map((x) => x.id),
    }));
    runs[`${env} ${range}`] = { errors: [...new Set(errors)], seen };
    await ctx.close();
  }
  out[name] = { runs };
  await browser.close();
}
console.log(JSON.stringify(out));
