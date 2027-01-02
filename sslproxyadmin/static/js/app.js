import { logs, wafs } from "./filter.js";
import { html, render, useState, useEffect, useMemo, useRef, useErrorBoundary, Ico, Btn, Layer, Toasts, Dialogs, askPassword, toast, fail, Load, Empty, A, Field, In, Lay } from "./ui.js";
import { S, set, subscribe, api, loc, go, can, setTheme, onSudo, refresh } from "./state.js";
import { t, lang, setLang, nf, setClock } from "./i18n.js";
import { World } from "./map.js";
import { RunningJob, JobWindow } from "./pages/job.js";
import { Overview, problems } from "./pages/overview.js";
import { Sites, Site } from "./pages/sites.js";
import { Waf } from "./pages/waf.js";
import { GeoIP, Blocked } from "./pages/geoip.js";
import { Limits, Firewall, Logs, Files, History } from "./pages/server.js";
import { Tls } from "./pages/certs.js";
import { System } from "./pages/system.js";
import { Settings, Account, prefs } from "./pages/settings.js";
import { Balance, Ports } from "./pages/balance.js";
import { Secure, Bots } from "./pages/shield.js";
import { Nginx } from "./pages/nginx.js";
import { SignPage } from "./pages/signin.js";
import { Vips } from "./pages/vips.js";
onSudo(askPassword);
const NAV = () => [[null, [["/", "house", t("Overview")], ["/sites", "waypoints", t("Websites"), 7], ["/ports", "plug-zap", t("TCP/UDP ports"), 4], ["/balance", "route", t("Load balancing")], ["/vips", "map-pin", t("Virtual addresses")], ["/logs", "scroll-text", t("Logs")]]],
  [t("Protection"), [["/secure", "shield-check", t("Security of sites")], ["/waf", "shield-alert", t("WAF and IPS")], ["/bots", "fingerprint", t("Robots and AI")], ["/signin", "key-round", t("Sign-in of visitors")], ["/geoip", "globe", t("Countries")], ["/blocked", "ban", t("Blocked addresses")], ["/limits", "gauge", t("Limits")], can("operator") && ["/firewall", "brick-wall", t("Firewall")]]],
  [t("Server"), [["/tls", "badge-check", t("Certificates")], can("operator") && ["/nginx", "server-cog", "nginx"], ["/system", "server", t("Server")], can("operator") && ["/history", "history", t("History")], can("admin") && ["/settings", "settings", t("Settings")]]]];
const PAGES = { sites: Sites, waf: Waf, geoip: GeoIP, blocked: Blocked, limits: Limits, tls: Tls, firewall: Firewall, logs: Logs, files: Files, history: History, system: System, settings: Settings, account: Account, balance: Balance, ports: Ports, vips: Vips, secure: Secure, bots: Bots, nginx: Nginx, signin: SignPage };
function Page() {
  const { p, q } = loc(); if (!p.length) return html`<${Overview}/>`; if (p[0] === "sites" && p[1]) return html`<${Site} key=${p[1]} id=${p[1]}/>`; const X = PAGES[p[0]];
  return X ? html`<${X} q=${q}/>` : html`<${Empty}><h1>${t("This page does not exist")}</h1><${A} href="/">${t("Overview")}</${A}></${Empty}>`;
}
/** An error of one page is shown in its place, the menu keeps working and another page or tab opens normally. */
function Safe() {
  const [e, reset] = useErrorBoundary(x => console.error(x)), at = location.pathname + location.search; useEffect(() => { e && reset(); }, [at]);
  return e ? html`<${Empty}><h1>${t("This page could not be shown")}</h1><p class="mono small any">${String(e.message || e)}</p><${Btn} onClick=${reset}>${t("Try again")}</${Btn}></${Empty}>` : html`<${Page}/>`;
}
function Side() {
  const { p } = loc(), at = "/" + (p[0] || ""), o = S.over, n = { "/blocked": o?.blocked, [can("admin") ? "/settings" : "/system"]: (o?.updates?.packages?.filter(x => x.security).length || 0) + Object.values(o?.updates?.stack || {}).filter(x => x.new && x.new !== x.have).length };
  return html`<aside class=${"side" + (S.side ? " open" : "")}><a class="brand" href="/"><img src="/static/icon.svg" alt=""/><div><b>SSLProxyAdmin</b><span>${o?.host || ""}</span></div></a>
  <nav class="nav" aria-label=${t("Main menu")}>${NAV().map(([h, l]) => html`${h && html`<h4>${h}</h4>`}${l.filter(Boolean).map(([u, i, x, lay]) => html`<a href=${u} class=${at === u ? "on" : ""} aria-current=${at === u ? "page" : null}><${Ico} n=${i}/>${x}${lay && html`<${Lay} n=${lay}/>`}${u === "/blocked" ? (n[u] > 0 || o?.routed > 0) && html`<span class="n two" title=${o.routed == null ? t("On this proxy") + ": " + nf(n[u] || 0) : `${t("On this proxy")}: ${nf(n[u] || 0)}, ${t("On the MikroTik router")}: ${nf(o.routed)}`}><i>${nf(n[u] || 0)}</i>${o.routed != null && html`<i><${Ico} n="router"/>${nf(o.routed)}</i>`}</span>` : n[u] > 0 && html`<span class=${"n" + (u === "/system" || u === "/settings" ? " hot" : "")}>${nf(n[u])}</span>`}${u === "/settings" && S.me.update && html`<span class="tag good" style=${n[u] > 0 ? "" : "margin-left:auto"} title=${t("Version {v} is available.", { v: S.me.update })}>${t("new")}</span>`}${u === "/settings" && S.me.backup && html`<span class="tag bad" style=${S.me.update || n[u] > 0 ? "" : "margin-left:auto"} title=${t("The last backup or its test failed")}>!</span>`}</a>`)}`)}</nav>
  <footer><${RunningJob}/><${Btn} icon="search" onClick=${() => set({ palette: true })}>${t("Find")} <span class="faint small">Ctrl K</span></${Btn}><div class="me"><a class="row grow" href="/account" style="color:inherit;text-decoration:none"><${Ico} n="user"/><span class="cut b">${S.me.name}</span></a><a class="btn quiet sq s" href="/account" title=${t("My account")} aria-label=${t("My account")}><${Ico} n="settings"/></a><${Btn} kind="quiet" cls="sq s" icon="log-out" label=${t("Sign out")} onClick=${async () => { try { await api("/logout", {}); } catch { } set({ me: null }); }}/></div></footer></aside>`;
}
/** The firewall waits for a confirmation: shown on every page with the remaining time. */
function Pending() {
  const [, tick] = useState(0), [b, sb] = useState(false); useEffect(() => { const i = setInterval(() => { tick(x => x + 1); if (S.pending && S.pending.until < Date.now() / 1000) refresh(); }, 1000); return () => clearInterval(i); }, []);
  if (!S.pending) return null; const n = Math.max(0, Math.round(S.pending.until - Date.now() / 1000)), act = (u, m) => async () => { sb(true); try { await api("/firewall/" + u, {}); toast(m); } catch (e) { fail(e); } sb(false); await refresh(); dispatchEvent(new Event("spa-reload")); };
  return html`<div class="bell" role="alert"><${Ico} n="timer"/><span class="grow">${t("The new rules of the firewall are on trial. In {n} s the previous ones come back.", { n })}</span>${can("admin") && html`<${Btn} cls="s" disabled=${b} onClick=${act("cancel", t("The previous rules are back"))}>${t("Return the previous")}</${Btn}><${Btn} kind="primary" cls="s" disabled=${b} onClick=${act("confirm", t("The rules stay"))}>${t("Keep the new rules")}</${Btn}>`}</div>`;
}
function Palette() {
  const [q, sq] = useState(""), [i, si] = useState(0), [st, ss] = useState([]), close = () => set({ palette: false }); useEffect(() => { api("/sites").then(d => ss(d.sites)).catch(() => { }); }, []);
  const all = useMemo(() => [...NAV().flatMap(([, l]) => l.filter(Boolean).map(([u, n, x]) => [x, n, () => go(u)])), ...st.filter(s => !s.admin).map(s => [s.names[0], "waypoints", () => go("/sites/" + s.id), s.names.join(" ")]), [t("New site"), "plus", () => go("/sites/new")], [t("Test a request"), "play", () => go("/waf?tab=try")], ...(can("admin") ? [["MikroTik", "router", () => go("/blocked?tab=mikrotik")]] : []), [t("Services"), "activity", () => go("/system?tab=services")], [t("Updates"), "download", () => go(can("admin") ? "/settings?tab=updates" : "/system?tab=updates")], [t("Network"), "network", () => go("/system?tab=network")], ...(can("admin") ? [["SSH", "key-round", () => go("/system?tab=ssh")], [t("Accounts"), "users", () => go("/settings?tab=users")], [t("Backups"), "archive", () => go("/settings?tab=backup")], [t("Export and import"), "package", () => go("/settings?tab=transfer")], [t("Access to this administration"), "lock", () => go("/settings?tab=access")]] : []), [document.documentElement.dataset.theme === "dark" ? t("Light colors") : t("Dark colors"), "sun", () => prefs({ theme: document.documentElement.dataset.theme === "dark" ? "light" : "dark" })]], [st]);
  const num = /^[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}$/i.test(q.trim()); const k = s => s.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""), ip = /^[\da-f.:]{4,}$/i.test(q.trim()) && /[.:]/.test(q), l = [...(num ? [[t("Refused request {n}", { n: q.trim() }), "shield-alert", () => go("/waf?tab=log&q=" + q.trim())], [t("Request {n} in the log", { n: q.trim() }), "scroll-text", () => go("/logs?q=" + q.trim())]] : []), ...(ip ? [[t("Requests from {n}", { n: q.trim() }), "scroll-text", () => go(logs({ hours: 168 }, "address:" + q.trim()))], [t("Attacks from {n}", { n: q.trim() }), "shield-alert", () => go(wafs({ hours: 720 }, "address:" + q.trim()))]] : []), ...all.filter(x => k(x[0] + " " + (x[3] || "")).includes(k(q.trim())))].slice(0, 12);
  useEffect(() => si(0), [q]); const run = x => { close(); x?.[2](); };
  return html`<${Layer} close=${close} width=${620} cls="palette"><div class="row"><input class="in grow" placeholder=${t("Page, site, IP address or number of a request")} aria-label=${t("Find")} value=${q} onInput=${e => sq(e.target.value)} onKeyDown=${e => { if (e.key === "ArrowDown") { e.preventDefault(); si((i + 1) % l.length); } if (e.key === "ArrowUp") { e.preventDefault(); si((i + l.length - 1) % l.length); } if (e.key === "Enter") run(l[i]); }}/><${Btn} kind="quiet" cls="sq" icon="x" label=${t("Close")} onClick=${close}/></div><ul>${l.map((x, n) => html`<li><a role="button" class=${n === i ? "on" : ""} onMouseMove=${() => si(n)} onClick=${() => run(x)}><${Ico} n=${x[1]} cls="faint"/>${x[0]}</a></li>`)}${!l.length && html`<${Empty}>${t("Nothing found.")}</${Empty}>`}</ul></${Layer}>`;
}
function Login() {
  const [f, sf] = useState({ name: "", password: "", code: "" }), [two, st] = useState(false), [e, se] = useState(""), [b, sb] = useState(false), up = o => sf({ ...f, ...o });
  const ok = async ev => { ev.preventDefault(); sb(true); se(""); try { start(await api("/login", f)); } catch (x) { if (x.code === "totp") { const first = !two; st(true); if (!first) se(x.message); } else se(x.message); } sb(false); };
  return html`<main class="login"><${World} state=${() => ""} tip=${false}/><div class="lang"><${Btn} kind="quiet" cls="s" icon="languages" onClick=${() => { setLang(lang() === "cs" ? "en" : "cs"); try { localStorage.lang = lang(); } catch { } set({}); }}>${lang() === "cs" ? "English" : "Čeština"}</${Btn}></div><form onSubmit=${ok}><img src="/static/icon.svg" alt="" width="52" height="52"/><div><h1>SSLProxyAdmin</h1></div>${two ? html`<${Field} label=${t("Code from the authenticator")}><input class="in" key="c" autofocus inputmode="numeric" autocomplete="one-time-code" value=${f.code} onInput=${x => up({ code: x.target.value })}/></${Field}>` : html`<${Field} label=${t("Name")}><input class="in" autofocus autocomplete="username" autocapitalize="off" spellcheck="false" value=${f.name} onInput=${x => up({ name: x.target.value })}/></${Field}><${Field} label=${t("Password")}><input class="in" type="password" autocomplete="current-password" value=${f.password} onInput=${x => up({ password: x.target.value })}/></${Field}>`}${e && html`<p class="bad" role="alert">${e}</p>`}<${Btn} type="submit" kind="primary" busy=${b} disabled=${!f.name || !f.password || two && !f.code}>${t("Sign in")}</${Btn}></form></main>`;
}
function start(me) { if (me.clock) setClock(me.clock); if (me.prefs.lang && me.prefs.lang !== lang()) setLang(me.prefs.lang); if (me.prefs.theme) setTheme(me.prefs.theme); set({ me }); refresh(); }
function App() {
  const [, tick] = useState(0); useEffect(() => subscribe(() => tick(x => x + 1)), []);
  useEffect(() => { api("/me").then(start, e => set({ me: e.status === 401 ? null : undefined, err: e.message })); const i = setInterval(() => !document.hidden && refresh(), 30000), k = e => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && S.me) { e.preventDefault(); set({ palette: !S.palette }); } }; addEventListener("keydown", k); return () => { clearInterval(i); removeEventListener("keydown", k); }; }, []);
  useEffect(() => { const h = document.querySelector("h1")?.firstChild?.textContent?.trim(); document.title = (h && h !== "SSLProxyAdmin" ? h + " – " : "") + "SSLProxyAdmin"; });
  if (S.me === false) return html`<${Load}/>`; if (S.me === undefined) return html`<div class="empty"><p>${S.err}</p><${Btn} onClick=${() => location.reload()}>${t("Try again")}</${Btn}></div>`;
  if (!S.me) return html`<${Login}/><${Toasts}/>`;
  return html`<div class="shell"><${Side}/><div class="main"><${Pending}/><div class="mobile"><${Btn} cls="sq" icon="menu" label=${t("Main menu")} onClick=${() => set({ side: true })}/><img src="/static/icon.svg" alt="" width="28" height="28"/><b class="grow cut">${S.over?.host || "SSLProxyAdmin"}</b><${Btn} cls="sq" kind="quiet" icon="search" label=${t("Find")} onClick=${() => set({ palette: true })}/></div><main class="page" key=${loc().p[0] || "home"}><${Safe}/></main></div></div><${JobWindow}/>${S.side && html`<div class="veil" style="z-index:18" onClick=${() => set({ side: false })}></div>`}${S.palette && html`<${Palette}/>`}<${Dialogs}/><${Toasts}/>`;
}
render(html`<${App}/>`, document.getElementById("app"));
