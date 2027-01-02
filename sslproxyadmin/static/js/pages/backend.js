// The test of a backend: the way of one request from the proxy to the page, step by step, with an explanation and a repair.
import { html, useState, useEffect, useRef, Ico, Btn, In, Ptr, bareIp } from "../ui.js";
import { t, nf, dt } from "../i18n.js";
import { api } from "../state.js";
import { stepText, MONSAY, what, MON } from "./monitor.js";
const STEP = () => ({ dns: ["search", t("Name")], connect: ["plug-zap", t("Connection")], tls: ["lock", t("Encryption")], cert: ["badge-check", t("Certificate")], page: ["file-text", t("Page")], ping: ["server", t("Server")], monitor: ["activity", t("Active monitor")] });
export const MARK = { ok: "check", warn: "triangle-alert", bad: "x", off: "minus", skip: "minus" };
/** What is wrong, in one sentence, and what it means. */
export const SAY = {
  monitor: a => MONSAY(a),
  need_cert: a => a.have ? [t("The server does not accept this client certificate"), t("Another authority may have issued it, or it has expired. Choose another one under Encryption with the server.")] : [t("The server asks for a client certificate"), t("Choose one under Encryption with the server. The server must trust the authority that issued it.")],
  dns: a => [t("The proxy cannot find the name {h}", a), t("The DNS server that this proxy uses does not know it. Add the name there or enter an IP address.")],
  dns_slow: a => [t("The name was found only after {n} ms", { n: nf(a.n) }), t("nginx asks for it when it starts, so a slow DNS server can delay or stop its start. An IP address does not need DNS.")],
  group_empty: () => [t("The group has no server that can be used"), t("Every server of the group is switched off or its name is not known.")],
  some_dead: a => [t("Some addresses do not answer: {l}", a), t("The name leads to more addresses and nginx takes turns. Visitors wait every time it is the turn of a dead one. It is often an IPv6 address that the proxy cannot reach.")],
  timeout: () => [t("No answer to the connection"), t("The server is off, has another address, or a firewall drops connections from this proxy.")],
  refused: a => [t("Nothing listens on port {port}", a), t("The server is on, but the service does not run or uses another port.")],
  unreachable: () => [t("There is no way to this address"), t("The proxy has no route to it. Check the address and the network of the proxy.")],
  plain: () => [t("This port does not speak https"), t("The backend answers without encryption. Use http in the address, or the port for https.")],
  tls: a => [t("Encryption could not be agreed"), t("The backend may offer only versions older than TLS 1.2. It said: {e}", a)],
  cert_name: a => [t("The certificate is not for the name {name}", a), t("nginx checks the certificate for the name of this site, not for the name in the address of the backend. The certificate is for: {names}. Visitors get error 502.", a)],
  cert_self: () => [t("The certificate is not from a trusted authority"), t("The backend made it for itself, or it does not send the whole chain. With verification on, visitors get error 502.")],
  cert_expired: () => [t("The certificate has expired"), t("Renew it on the backend. With verification on, visitors get error 502.")],
  cert_other: a => [t("The certificate was refused"), t("The check said: {e}", a)],
  could_verify: () => [t("The certificate is valid, it can be verified"), t("Then nobody in the network between can pretend to be the backend.")],
  silent: a => [t("Connected, but no answer came in {n} s", a), t("The application on the backend is stuck or overloaded.")],
  closed: () => [t("The backend closed the connection without an answer"), t("Look in the log of the backend. It may refuse this proxy or the name of the site.")],
  not_http: () => [t("The answer is not a web page"), t("Another service listens on this port.")],
  big: a => [t("The headers of the answer are too large: {n} kB", { n: nf(a.n) }), t("nginx accepts {m} kB and answers with error 502. Raise proxy_buffer_size in snippets/proxy.conf.", a)],
  twice: a => [t("The backend sends a header wrong: {h}", a), t("nginx refuses such an answer with error 502. It has to be repaired on the backend.")],
  need_https: () => [t("This port wants https"), t("The backend refused a request without encryption.")],
  own_5xx: a => [t("The backend itself answers with error {c}", a), t("The connection is fine. The cause is in the application, look in its log.")],
  behind: a => [t("The backend itself answers with error {c}", a), t("The way from this proxy is fine. The web server on the backend cannot reach the application behind it: it does not run, is overloaded or listens elsewhere. Look at its services and logs.")],
  forbidden: a => [t("The backend refuses the page {u} with code 403", a), t("It can be right for a path that is not opened directly. Ask for the main page too, and if that is refused, look at the rights on the backend.")],
  method: () => [t("This path only accepts sent data"), t("The test only reads, so the backend answered 405. That is fine for a sign-in path.")],
  misdirected: a => [t("The backend refuses the name {name} for {host}", a), t("The name in encryption and the name of the site differ, and this server does not allow it.")],
  missing: a => [t("The backend does not know the page {u}", a), t("Check the path. A path in the address of the backend replaces the path of this site.")],
  refuses: a => [t("The backend refused the request"), t("It may not know the name {host}. Add it to its settings, for example to trusted names.", a)],
  elsewhere: a => [t("The backend redirects to {h}", a), t("Visitors leave this site. Set the public address of the site in the application.")],
  loop: () => [t("The backend redirects to the same page again and again"), t("It probably does not know that visitors use https. Let it trust the header X-Forwarded-Proto from this proxy.")],
  slow: a => [t("The page took {n} ms", { n: nf(a.n) }), t("The connection is fine, the application is slow.")],
};
const FIX = { ssl_name: f => f.v ? t("Check for {n}", { n: f.v }) : t("Use the name of the site"), verify: f => f.v ? t("Turn verification on") : t("Turn verification off"), scheme: f => t("Change to {n}", { n: f.v }), target: f => t("Use {n}", { n: f.v }) };
const RANK = { bad: 0, warn: 1, tip: 2 };
const host = s => (s.names.split(/[\s,]+/).find(Boolean) || "").replace(/^\*/, "www");

export function BackendTest({ go, saved, l, set, site, up, close }) {
  const first = ["~", "~*"].includes(l.mod) ? "/" : l.path || "/", [path, sp] = useState(first), [r, sr] = useState(null), [err, se] = useState(""), [busy, sb] = useState(false), [fixed, sf] = useState(false), [old, so] = useState(false), n = useRef(0), box = useRef(), again = useRef(false), done = useRef(saved);
  const now = useRef(path); now.current = path;
  const run = async (path = now.current) => {
    const my = ++n.current; sb(true); se(""); so(false);
    try { const x = await api("/backend/test", { url: l.target, host: host(site), path, loc: l.path, mod: l.mod, name: l.ssl_name || "", verify: !!site.verify, out: l.out || {}, monitor: l.monitor || null, source: { vips: site.vips, src: site.source } }); if (my === n.current) sr(x); }
    catch (e) { if (my === n.current) { sr(null); se(e.message); } }
    if (my === n.current) sb(false);
  };
  useEffect(() => { run(); return () => { n.current++; }; }, [go]);
  const asked = [l.mod, l.path, l.target, l.ssl_name || "", !!site.verify, JSON.stringify(l.monitor || null)].join("\n"), was = useRef(asked);
  useEffect(() => { if (was.current === asked) return;                                  // changed by hand: the old result would only confuse
    const before = was.current.split("\n")[1]; was.current = asked;
    if (path === (before || "/") || !path.startsWith(l.path)) sp(first);
    if (!again.current) { n.current++; sb(false); sr(null); se(""); sf(false); so(true); } });
  useEffect(() => { if (saved && saved !== done.current) { done.current = saved; sf(false); run(); } });       // after the site is saved
  useEffect(() => { if (again.current) { again.current = false; run(); } });                 // after a repair the form is new here
  const fix = f => { again.current = true; sf(true); f.do === "verify" ? up({ verify: f.v }) : f.do === "scheme" ? set({ target: l.target.replace(/^https?:/i, f.v + ":") }) : set({ [f.do]: f.v }); };
  const seen = new Set(), all = r ? [...r.problems, ...r.targets.flatMap(x => x.problems)].filter(p => { const k = p.code + JSON.stringify(p.args); return !seen.has(k) && seen.add(k); }).sort((a, b) => RANK[a.level] - RANK[b.level]) : [];
  const page = r?.targets.map(x => x.steps.find(s => s.k === "page" && s.code)).find(Boolean), wall = all.find(p => p.level === "bad" && !["own_5xx", "behind", "loop", "misdirected", "need_https", "monitor"].includes(p.code)), level = old ? "idle" : err ? "bad" : busy && !r ? "run" : r?.level;
  const gate = wall && (["silent", "timeout"].includes(wall.code) ? 504 : 502);
  return html`<section class=${"bt " + level + (busy ? " busy" : "")} ref=${box} aria-label=${t("Test of the backend")} aria-busy=${busy}>
    <header><div class="bt-v" role="status"><span class="bt-i"><${Ico} n=${level === "run" || old ? "refresh-cw" : level === "ok" ? "circle-check" : level === "warn" ? "triangle-alert" : "circle-alert"}/></span><div><b>${old ? t("The settings have changed") : level === "run" ? t("Asking the backend…") : err ? t("The test could not run") : level === "ok" ? t("Everything works") : level === "warn" ? all.every(p => p.level !== "warn" || ["forbidden", "missing", "refuses"].includes(p.code)) ? t("The backend answers, but not with the page") : t("It works, with a problem") : all.some(p => p.code === "monitor") && all.every(p => p.code === "monitor" || p.level !== "bad") ? t("The server is down by the active monitor") : t("Visitors would not see the site")}</b>
      <span>${old ? t("The test runs again after the site is saved.") : err || (level === "run" ? l.target : gate ? t("The proxy would answer with error {c}.", { c: gate }) : page ? `${page.code}${page.title ? " · " + page.title : ""}` : "")}</span></div></div>
      <form class="bt-p" onSubmit=${e => { e.preventDefault(); e.stopPropagation(); run(); }}><${In} mono aria-label=${t("Page to ask for")} v=${path} set=${sp}/><${Btn} cls="s" icon="refresh-cw" busy=${busy} type="submit">${old ? t("Test") : t("Again")}</${Btn}><${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Close")} onClick=${close}/></form></header>
    ${(r ? r.targets.length ? r.targets : [{ addr: r.host, level: "bad", steps: [] }] : err || old ? [] : [{ addr: "", level: "run", steps: [] }]).map(x => html`<${Way} key=${x.addr} x=${x} r=${r}/>`)}
    ${all.length > 0 && html`<ul class="bt-l">${all.map(p => { const [a, b] = (SAY[p.code] || (() => [p.code, ""]))(p.args); return html`<li class=${p.level === "tip" ? "" : p.level} key=${p.code}><${Ico} n=${p.level === "bad" ? "circle-alert" : p.level === "warn" ? "triangle-alert" : "info"}/><div><b>${a}</b><p>${b}</p></div>${p.fixes.length > 0 && html`<div class="bt-f">${p.fixes.map((f, i) => html`<${Btn} cls="s" kind=${i === 0 && p.level !== "tip" ? "primary" : ""} key=${f.do} disabled=${busy} onClick=${() => fix(f)}>${FIX[f.do](f)}</${Btn}>`)}</div>`}</li>`; })}</ul>`}
    ${fixed && !busy && r && html`<p class="bt-s"><${Ico} n="save"/>${t("The test used the changed settings. Save the site to make them work for visitors.")}</p>`}
  </section>`;
}
function Way({ x, r }) {
  const S = STEP(), eyes = x.steps.filter(s => s.must), keys = [...(!r || r.dns ? ["dns"] : []), "connect", ...(!r || r.https ? ["tls", "cert"] : []), "page"], by = Object.fromEntries(x.steps.filter(s => !s.must).map(s => [s.k, s])); if (r?.dns) by.dns = r.dns;
  const text = (k, s) => !s ? "" : k === "connect" ? x.addr : k === "tls" ? s.proto ? s.proto.replace("v", " ") : s.error : k === "cert" ? !s.checked ? t("not verified") : s.trust === "ok" && s.match ? t("valid until {d}", { d: dt(s.to, { dateStyle: "medium" }) }) : s.match ? t("not trusted") : (s.names[0] || "?") : k === "page" ? s.code ? `${s.code} · ${s.server || s.type || ""}`.replace(/ · $/, "") : s.error : s.error || r.host;
  return html`<ol class="bt-w" aria-label=${x.addr}>${[...(r?.dns ? [["dns", by.dns]] : []), ...eyes.filter(s => s.k === "ping").map(s => [s.k, s]), ...keys.filter(k => !r || k !== "dns").map(k => [k, by[k]]), ...eyes.filter(s => s.k !== "ping").map(s => [s.k, s])].map(([k, s], i) => { const st = !r ? "wait" : s ? s.state : "skip", w = s?.must ? stepText(s) : text(k, s); return html`<li class=${st} key=${i} style=${`--i:${i}`}><span class="bt-d"><${Ico} n=${!r ? S[k][0] : MARK[st]}/></span><b>${S[k][1]}</b><span class=${"bt-t" + (bareIp(w) ? " all" : "")} title=${s?.must ? what(MON(s.m)) : s?.error || w}>${r && !s ? t("not reached") : html`${w}<${Ptr} ip=${w}/>`}</span><span class="bt-m num">${s && st !== "skip" && !(k === "cert") ? `${nf(s.ms)} ms` : ""}</span></li>`; })}</ol>`;
}
