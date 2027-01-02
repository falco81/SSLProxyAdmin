// Opens every page and every tab in a browser and fails when one of them cannot be shown. Run it before a release on a test server:
//   SPA_URL=https://proxy.example.com SPA_PASSWORD=... node tests/pages.js        (needs Playwright; SPA_LOCALE=cs-CZ for the Czech texts)
// SPA_IP=127.0.0.1 sends the name to another address, SPA_PART=1/3 opens only a third of the pages, SPA_VERBOSE=1 lists them, SPA_WIDTH=1000 makes the window narrower.
const { chromium } = require("playwright");
let at = "sign-in";
(async () => {
  const { SPA_URL: B, SPA_PASSWORD: pw, SPA_USER: user = "admin", SPA_IP: ip, SPA_LOCALE: locale = "en-US", SPA_PART: part = "1/1", SPA_WIDTH: width = 1300 } = process.env, host = new URL(B).hostname, [n, of] = part.split("/").map(Number);
  const b = await chromium.launch({ args: ip ? [`--host-resolver-rules=MAP ${host} ${ip}`] : [], proxy: process.env.HTTPS_PROXY ? { server: process.env.HTTPS_PROXY, bypass: host } : undefined });
  const p = await (await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: +width, height: 850 }, locale })).newPage(); p.setDefaultTimeout(8000);
  let views = 0, bad = 0; const fail = m => { bad++; console.log(`FAILED  ${at}: ${m}`); };
  p.on("pageerror", e => fail(e.message)); p.on("console", m => m.type() === "error" && !/status of (401|4\d\d)/.test(m.text()) && fail(m.text())); p.on("response", r => r.status() >= 400 && r.status() !== 401 && fail(`${r.status()} ${r.url()}`));
  await p.goto(B); await p.fill("input[type=password]", pw); await p.fill("input[autocomplete=username]", user); await p.keyboard.press("Enter"); await p.waitForSelector("aside nav a", { state: "attached" }); await p.waitForTimeout(600);
  // Every search field suggests: fields after Ctrl+Space, values after a name of a field.
  const hints = async () => { const f = p.locator("main .find.rich input").first(); if (!await f.count()) return; await f.focus(); await p.keyboard.press("Control+Space"); const n = await p.locator(".hints [role=option]").count(); if (!n) return fail("no suggestions"); await p.keyboard.press("ArrowDown"); await p.keyboard.press("Enter"); await p.waitForTimeout(250); if (!/^\w+:$/.test(await f.inputValue())) fail("a suggestion was not used: " + await f.inputValue()); await p.keyboard.press("Escape"); const shown = () => p.locator(".hints").count(); if (await shown()) fail("Escape leaves the suggestions open"); await p.keyboard.press("Control+Space"); await p.keyboard.press("Control+Space"); if (await shown()) fail("Ctrl+Space does not close the suggestions"); await p.locator("main .find .fi button").first().click(); await p.waitForTimeout(400); };
  // No text may lie over another one. Pinned parts and charts are left out, hidden ends of long texts do not count.
  const overlaps = async () => { const e = await p.evaluate(() => {
    const out = [], box = [], w = document.createTreeWalker(document.querySelector("[data-layer]") || document.querySelector("main"), NodeFilter.SHOW_TEXT); let n;
    while ((n = w.nextNode())) {
      if (!n.data.trim()) continue; const el = n.parentElement; if (el.closest("svg, option, textarea, .toasts, .hints") || !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
      let clip = [-1e6, -1e6, 1e6, 1e6], skip = false;
      for (let x = el; x && x !== document.body; x = x.parentElement) { const s = getComputedStyle(x); if (s.position === "sticky" || s.position === "fixed" && !x.matches("[data-layer], [data-layer] *")) { skip = true; break; } if (s.overflowX !== "visible" || s.overflowY !== "visible") { const b = x.getBoundingClientRect(); clip = [Math.max(clip[0], b.left), Math.max(clip[1], b.top), Math.min(clip[2], b.right), Math.min(clip[3], b.bottom)]; } }
      if (skip) continue; const r = document.createRange(); r.selectNodeContents(n);
      for (const b of r.getClientRects()) { const q = [Math.max(b.left, clip[0]), Math.max(b.top, clip[1]), Math.min(b.right, clip[2]), Math.min(b.bottom, clip[3])]; if (q[2] - q[0] > 2 && q[3] - q[1] > 2) box.push([...q, el, n.data.trim().slice(0, 50)]); }
    }
    box.sort((a, b) => a[1] - b[1]);
    for (let i = 0; i < box.length && out.length < 3; i++) for (let j = i + 1; j < box.length && box[j][1] < box[i][3]; j++) { const a = box[i], b = box[j]; if (a[4] !== b[4] && Math.min(a[2], b[2]) - Math.max(a[0], b[0]) > 3 && Math.min(a[3], b[3]) - b[1] > 6) { out.push(`"${a[5]}" and "${b[5]}"`); break; } }
    return out; }); for (const x of e) fail("texts lie over each other: " + x); };
  // A table stays a table: a class with the same name somewhere else could change it into a grid.
  const tables = async () => { const e = await p.evaluate(() => [...document.querySelectorAll("table")].filter(x => x.checkVisibility() && getComputedStyle(x).display !== "table").map(x => x.className)); if (e.length) fail("a table is not shown as a table: " + e); };
  // Nothing is moved left and right: neither the page nor a form.
  const wide = async () => { const e = await p.evaluate(() => [document.documentElement, ...document.querySelectorAll("[data-layer] .ob")].filter(x => x.scrollWidth > x.clientWidth + 1).map(x => `${x.className || "the page"} is ${x.scrollWidth - x.clientWidth} px wider than its place`)); for (const x of e) fail(x); };
  const look = async () => { await overlaps(); await wide(); await tables(); views++; if (process.env.SPA_VERBOSE) console.log(at); const e = await p.locator("main .empty h1").allTextContents(); if (e.length) fail(e.join()); if (!(await p.locator("main").innerText()).trim()) fail("the page is empty"); await hints(); };
  // Pinned parts have to touch each other: nothing may show through between the title and the tabs while the page scrolls.
  const pinned = async () => { const e = await p.evaluate(async () => {
    const h = document.querySelector(".page>.head"), t = document.querySelector(".page>.head+.tabs"); if (!h || !t || getComputedStyle(h).position !== "sticky") return ""; let r = "", t0;
    for (let y = 0; y < 200 && !r; y += 7) { scrollTo(0, y); await new Promise(requestAnimationFrame); const a = h.getBoundingClientRect(), b = t.getBoundingClientRect(); t0 ??= b.top; if (a.bottom < b.top + 2) r = `a gap of ${(b.top - a.bottom).toFixed(1)} px under the title at ${y}`; else if (Math.abs(b.top - t0) > 1) r = `the tabs moved by ${(b.top - t0).toFixed(1)} px`; }
    scrollTo(0, 0); return r; }); if (e) fail(e); };
  const links = [...new Set(await p.$$eval("aside a[href^='/']", l => l.map(a => a.getAttribute("href"))))].filter((_, i) => i % of === n - 1);
  const seen = new Set(links.concat(await p.$$eval("aside a[href^='/']", l => l.map(a => a.getAttribute("href")))));
  for (const u of links) {                                       // the list grows: pages of sites and other details are opened too
    at = u; await p.goto(B + u); await p.waitForTimeout(450); await look(); for (const x of await p.$$eval("main a[href^='/']", l => l.map(a => a.getAttribute("href")))) if (!x.includes("?") && !seen.has(x)) { seen.add(x); links.push(x); }
    const tabs = p.locator(".tabs button, .tabs a"), k = await tabs.count();
    for (let i = 0; i < k; i++) { at = `${u} > ${await tabs.nth(i).textContent()}`; await tabs.nth(i).click(); await p.waitForTimeout(350); await look(); await pinned(); }
    if (u === "/blocked") for (const v of ["", "&view=what"]) { at = `${u}?tab=mikrotik${v}`; await p.goto(B + at); await p.waitForTimeout(450); await look(); }
    if (u === "/logs") { at = u + " > sign-ins"; await p.goto(B + "/logs?kind=sign"); await p.waitForTimeout(700); await look(); }
    if (u === "/signin" && await p.locator("main > * button .ico").count()) {      // forms of both kinds of connectors with everything unfolded, nothing is saved
      await p.goto(B + u); await p.waitForTimeout(500); const D = "[data-layer] ", N = p.getByRole("button", { name: /^(New directory|New server of codes|Connect a|Nový adresář|Nový server kódů|Připojit )/ });
      for (let k = 0; k < await N.count(); k++) { at = `${u} > new ${k + 1}`; await N.nth(k).click(); await p.waitForTimeout(250); await p.locator(D + ".fold").click(); const c = p.locator(D + ".choice button"); for (let i = 0; i < await c.count(); i++) { await c.nth(i).click(); await p.waitForTimeout(60); await look(); } await look(); await p.locator(D + ".oh button").first().click(); await p.waitForTimeout(150); }
    }
    if (u.startsWith("/tls")) {                                  // the check of revoked certificates of every authority, nothing is saved
      const D = "[data-layer] "; await p.addInitScript(u => { const f = window.fetch; window.fetch = async (...a) => { const r = await f(...a); if (a[0] !== "/api/certs" || a[1]?.method) return r; const d = await r.json(); for (const c of d.cas || []) for (const l of c.crl?.lists || []) l.suggest = [u, ...l.suggest]; return new Response(JSON.stringify(d), { status: r.status, headers: r.headers }); }; }, "ldap:///CN=Example%20Company%20Infrastructure%20CA,CN=PKI01,CN=CDP,CN=Public%20Key%20Services,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com?certificateRevocationList?base?objectClass=cRLDistributionPoint");      // long addresses of Active Directory
      await p.goto(B + "/tls?tab=ca"); await p.waitForTimeout(700); const c = p.locator(".crl button");
      for (let k = 0; k < await c.count(); k++) { at = `/tls > revoked certificates ${k + 1}`; await c.nth(k).click(); await p.waitForTimeout(300); await look(); await p.locator(D + ".oh button").first().click(); await p.waitForTimeout(150); }
    }
    if (u === "/blocked") for (const v of ["", "?tab=mikrotik"]) { at = u + v + " details"; await p.goto(B + u + v); await p.waitForTimeout(450); const b = p.locator(".peek-b"); if (await b.count()) { await b.hover(); await p.waitForTimeout(600); if (!await p.locator(".peek-o.on .wire").isVisible()) fail("the details did not open"); else if (await p.evaluate(() => innerWidth > 760 && getComputedStyle(document.querySelector(".peek .wire")).display !== "flex")) fail("the picture is not in one row"); await wide(); views++; await p.mouse.move(2, 2); await p.waitForTimeout(700); if (await p.locator(".peek-o").count()) fail("the details did not close"); } }
    if (u === "/blocked") for (const v of ["what", "log"]) { at = `${u}?view=${v}`; await p.goto(B + at); await p.waitForTimeout(450); await look(); }
    if (u === "/vips" && await p.locator("main .head button").count()) {      // both forms of a new address and the one of an existing address, nothing is saved
      const D = "[data-layer] "; for (let k = 0; k < 2; k++) { await p.locator("main .head button").nth(k).click(); await p.waitForTimeout(250); const c = p.locator(D + ".choice button, " + D + ".seg button"); for (let i = 0; i < await c.count(); i++) { at = `${u} > new ${k + 1}, choice ${i + 1}`; await c.nth(i).click(); await p.waitForTimeout(60); await look(); } await p.locator(D + ".oh button").first().click(); await p.waitForTimeout(150); }
      if (await p.locator("main .vcard .ph button").count()) { at = u + " > edit"; await p.locator("main .vcard .ph button").first().click(); await p.waitForTimeout(250); await look(); await p.locator(D + ".oh button").first().click(); }
    }
    if (u === "/balance") {                                      // the form of a new group: every tab with every choice, nothing is saved
      await p.locator(".head button").first().click(); const D = "[data-layer] ", T = p.locator(D + "[role=tab]");
      for (let i = 0; i < await T.count(); i++) { await T.nth(i).click(); const c = p.locator(D + ".choice button, " + D + "label.sw input"); for (let k = 0; k < Math.min(await c.count(), 24); k++) { at = `${u} > new group, ${i + 1}, choice ${k + 1}`; views++; await c.nth(k).click({ force: true }); await p.waitForTimeout(40); if (!await T.count()) return fail("the form disappeared"); } }
    }
    if (u.startsWith("/sites/") && await p.locator(".sgb, .crt-o, :text('Open the list'), :text('Otevřít seznam')").count()) {       // client certificates of a site, nothing is saved
      at = u + " > certificates"; const c = p.locator(".choice button, .choice label").filter({ hasText: /Only allowed certificates|Jen povolené certifikáty/ }); if (await c.count()) { await c.first().click(); await p.waitForTimeout(300); await p.locator(".sgb input").first().click(); await p.waitForTimeout(500); await wide(); await p.keyboard.press("Escape"); }
      await p.locator("button").filter({ hasText: /^(Open the list|Otevřít seznam)$/ }).click(); await p.waitForTimeout(600); await look(); if (!await p.locator(".crt-full .pager").count()) fail("the list of certificates did not open"); await p.locator("[data-layer] .oh button").first().click();
    }
    if (u === "/blocked") for (const v of ["", "?tab=mikrotik"]) {        // why an address is blocked
      at = u + v + " why"; await p.goto(B + u + v); await p.waitForTimeout(500); const b = p.locator(".whyb"); if (await b.count()) { await b.first().click(); await p.waitForTimeout(900); views++; await wide(); await overlaps(); if (!await p.locator("[data-layer].whyl .evs, [data-layer].whyl .empty").count()) fail("no records and no explanation"); await p.locator("[data-layer] .oh button").first().click(); }
    }
    if (/^\/sites\/[^/]+$/.test(u) && await p.getByRole("button", { name: /^(Ready-made filters|Hotové filtry)$/ }).count()) {       // the gallery of filters, nothing is saved
      at = u + " > filters"; await p.getByRole("button", { name: /^(Ready-made filters|Hotové filtry)$/ }).click(); await p.waitForTimeout(300); await look(); const n0 = await p.locator(".flt input").count(), c = p.locator(".flt").filter({ hasText: "/Dockerfile" }).locator("input"), on = await c.isChecked(), rows = await p.locator(".fltr").count();
      if (n0 < 20) fail("filters are missing"); await c.click({ force: true }); await p.locator(".flt-try input").fill("/Dockerfile"); await p.waitForTimeout(100); if (!on && !await p.locator(".flt-try p.bad").count()) fail("the tried address was not refused");
      await p.locator("[data-layer] .of button").last().click(); await p.waitForTimeout(150); if (await p.locator(".fltr").count() !== rows + (on ? -1 : 1)) fail("the filter is not in the list of paths"); await look();
    }
    if (u === "/waf") {                                          // the example from the guide for developers is imported, nothing is saved
      at = u + " > API"; await p.goto(B + "/waf?tab=api"); await p.waitForTimeout(600); await look(); const guide = await p.evaluate(() => fetch("/static/data/api-guide.md").then(r => r.text()));
      const [c] = await Promise.all([p.waitForEvent("filechooser"), p.locator("main button:has-text('OpenAPI'), main .btn.primary").first().click()]); await c.setFiles({ name: "openapi.json", mimeType: "application/json", buffer: Buffer.from(guide.match(/```json\n([\s\S]*?)```/)[1]) }); await p.waitForTimeout(700); await look(); if (await p.locator("[data-layer] .eps li").count() !== 5) fail("paths of the example were not read"); await p.locator("[data-layer] .oh button").first().click();
    }
    if (u === "/waf") {                                          // drawers of an application and of a rule of every source, nothing is saved
      const D = "[data-layer] "; await p.goto(B + u); await p.waitForTimeout(900); if (await p.locator(".webrun button").count()) { at = u + " > application"; await p.locator(".webrun button").first().click(); await p.waitForTimeout(300); await overlaps(); views++; await p.locator(D + ".oh button").first().click(); }
      for (const x of ["crs", "own", "et", "aaa"]) { at = `${u} > rules ${x}`; await p.goto(`${B}/waf?tab=rules&src=${x}`); await p.waitForTimeout(900); await look(); const r = p.locator("main tbody tr td.mono"); if (await r.count()) { await r.first().click(); await p.waitForTimeout(300); await overlaps(); views++; await p.locator(D + ".oh button").first().click(); } }
    }
    if (u === "/sites" || u === "/ports") {                      // monitors of one server, every kind of check, nothing is saved
      const D = "[data-layer] "; await p.locator(".head button").first().click(); await p.waitForTimeout(400); const m = p.locator(D + "label.sw", { hasText: /Active monitor|Aktivní monitor/ }); await m.first().waitFor({ timeout: 5000 }).catch(() => 0); if (!await m.count()) fail("there is no active monitor");
      else { await m.first().click(); await p.waitForTimeout(200); const c = p.locator(D + ".monf .choice button"); for (let k = 0; k < await c.count(); k++) { at = `${u} > new, monitor ${k + 1}`; await c.nth(k).click(); await p.waitForTimeout(80); await look(); } } await p.locator(D + ".oh button").first().click(); await p.waitForTimeout(200);
    }
    if (u === "/sites" || u === "/ports") {                      // the advanced form of a new site and a new port, with everything unfolded
      await p.locator(".head button").first().click(); await p.waitForTimeout(400); const D = "[data-layer] ", add = p.locator(D + "details.outt .btn.s:has(svg)");
      const open = () => p.evaluate(() => document.querySelectorAll("[data-layer] details").forEach(x => { x.open = true; })); await open();
      if (u === "/ports") { await p.locator(D + ".choice button").nth(1).click(); await open(); }
      for (let k = 0; k < Math.min(await add.count(), 3); k++) { at = `${u} > new, button ${k + 1}`; views++; await add.nth(k).click(); await p.waitForTimeout(60); await p.keyboard.press("Escape"); if (!await p.locator(D + "details.outt").count()) { await p.locator(".head button").first().click(); await p.waitForTimeout(300); await open(); } }
      const c = p.locator(D + "details.outt .choice button, " + D + "details.outt label.sw input, " + D + ".spd input"), n = Math.min(await c.count(), 30); for (let k = 0; k < n; k++) { at = `${u} > new, choice ${k + 1}`; views++; if (k < await c.count() && await c.nth(k).isEnabled()) await c.nth(k).click({ force: true }); await p.waitForTimeout(30); if (!await p.locator(D + "details.outt").count()) return fail("the form disappeared"); }
    }
  }
  console.log(`${views} views, ${bad} problems`); await b.close(); process.exit(bad ? 1 : 0);
})().catch(e => { console.log(at, e.message); process.exit(1); });
