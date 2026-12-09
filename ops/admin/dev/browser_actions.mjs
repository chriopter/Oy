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
  open: document.querySelectorAll(".tpane > .diag-list > article.diag-item").length,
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
    const sent = page.waitForResponse((r) => r.url().endsWith(path) && r.request().method() === "POST", { timeout: 8000 }).then((r) => r.status()).catch(() => null);
    await page.locator(".tpane > .diag-list > article.diag-item button.pill", { hasText: label }).first().click().catch(() => {});
    const status = await sent;
    await page.waitForTimeout(2500);
    const after = await counts(page);
    await load(); await view(page, nav);
    res[nav] = { before, status, after, reloaded: await counts(page) };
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
  out[name] = { errors, res };
  await browser.close();
}
console.log(JSON.stringify(out));
