// The search field with suggestions and the choice of a time window, the same on every page.
import { html, useState, useEffect, useRef, useMemo, Ico, Btn, Sel, Field, Layer, CC, Time, Ip, Names } from "./ui.js";
import { t, nf, dt, land, wall, unwall } from "./i18n.js";
import { api, qs } from "./state.js";
import { tokens, counts, quote, get, put, raw } from "./query.js";

const WHY = () => ({ ok: t("fine"), redirect: t("redirect"), client: t("refused or not found"), server: t("error of the site"), waf: t("refused by the WAF"), geo: t("refused by country or block"), bots: t("refused robot or trap"), limited: t("refused by limits"), other: t("unknown name") });
const LEVELS = ["emergency", "alert", "critical", "error", "warning", "notice", "information", "debug"];
const ip = (d = t("address or network of the visitor")) => ({ d, eg: "192.0.2.7, 10.1.*, 10.1.0.0/16" }), cc = { get d() { return t("country of the address"); }, eg: "CZ, SK, -- ", label: x => land(x) }, site = () => ({ d: t("name of the site"), eg: "shop.example.com, *.example.com" });
/** Fields of every log: what they hold and examples. Names are the same in every language, so a link works for everybody. */
export const FIELDS = {
  access: () => ({ address: ip(), country: cc, site: site(), path: { d: t("path without parameters"), eg: "/login, /api/*" }, query: { d: t("parameters of the address"), eg: "id=*" }, status: { d: t("code of the answer"), eg: "404, 5xx, 400-499" }, result: { d: t("how it ended"), eg: "waf, geo, server", label: x => WHY()[x] }, method: { d: t("method"), eg: "GET, POST" }, program: { d: t("browser or program"), eg: "firefox, curl*" }, time: { d: t("whole time in milliseconds"), eg: ">1000, 200-500" }, wait: { d: t("time of the backend in milliseconds"), eg: ">500" }, size: { d: t("size of the answer in bytes"), eg: ">1000000" }, backend: { d: t("server that answered"), eg: "192.0.2.10*" }, from: { d: t("page with the link"), eg: "*google*" }, user: { d: t("signed-in user"), eg: "novak" }, tls: { d: t("version of TLS"), eg: "TLSv1.2" }, number: { d: t("number of the request"), eg: "ab12-cd34-ef56" } }),
  error: () => ({ level: { d: t("importance"), eg: "emerg, alert, crit, error, warn" }, text: { d: t("text of the message"), eg: "upstream, *timed out*" } }),
  stream: () => ({ address: ip(), country: cc, port: { d: t("published port"), eg: "10000, 5000-5100" }, protocol: { d: t("protocol"), eg: "TCP, UDP" }, server: { d: t("server that answered"), eg: "192.0.2.10*" }, result: { d: t("how it ended"), eg: "refused, error", label: x => ({ refused: t("refused"), passed: t("passed"), error: t("error") })[x] }, time: { d: t("length in milliseconds"), eg: ">60000" }, size: { d: t("transferred bytes"), eg: ">1000000" } }),
  journal: () => ({ unit: { d: t("service"), eg: "nginx, sshd" }, program: { d: t("program that wrote it"), eg: "kernel, sudo" }, level: { d: t("importance, 0 is the worst"), eg: "<=4, 3", label: x => ({ emergency: t("emergency"), alert: t("alert"), critical: t("critical"), error: t("error"), warning: t("warning"), notice: t("notice"), information: t("information"), debug: t("debug") })[LEVELS[x]] }, text: { d: t("text of the message"), eg: "failed, *denied*" } }),
  waf: () => ({ address: ip(), country: cc, site: site(), path: { d: t("path with parameters"), eg: "/login, *.php" }, rule: { d: t("number of the rule"), eg: "942100, 942*" }, message: { d: t("what the rule found"), eg: "*injection*" }, result: { d: t("how it ended"), eg: "blocked, recorded", label: x => ({ blocked: t("blocked"), recorded: t("recorded") })[x] }, score: { d: t("points"), eg: ">=10" }, status: { d: t("code of the answer"), eg: "403" }, method: { d: t("method"), eg: "GET, POST" }, program: { d: t("browser or program"), eg: "firefox, curl*" }, number: { d: t("number of the request"), eg: "ab12-cd34-ef56" } }),
  bots: (K, A) => ({ address: ip(), country: cc, site: site(), path: { d: t("path without parameters"), eg: "/wp-login.php, *.env" }, program: { d: t("name of the program"), eg: "GPTBot, *bot" }, kind: { d: t("kind of the robot"), eg: "ai, search", label: x => K?.[x] }, result: { d: t("how it ended"), eg: "stop, block, trap", label: x => x === "stop" ? t("everything except let through") : A?.[x]?.[0] } }),
  blocks: () => ({ address: ip(t("blocked address or network")), country: cc, action: { d: t("what was done"), eg: "add, remove, end", label: x => ({ add: t("blocked"), remove: t("unblocked"), end: t("time ended") })[x] }, why: { d: t("reason or note"), eg: "*login*" }, person: { d: t("who did it"), eg: "admin, auto", label: x => x === "auto" ? t("automatically") : "" } }),
  monitor: () => ({ service: { d: t("group, website or port"), eg: "blue, shop*" }, kind: { d: t("kind of the service"), eg: "group, web, port", label: x => ({ group: t("group of servers"), web: t("website"), port: t("TCP/UDP port") })[x] }, server: { d: t("address and port of the server"), eg: "192.0.2.10*" }, result: { d: t("what was found"), eg: "down, up, fail", label: x => ({ down: t("stopped working"), up: t("works again"), fail: t("one failed check"), ready: t("waits for your return"), start: t("watched since then") })[x] }, why: { d: t("why it did not pass"), eg: "timeout, refused, silent" }, answer: { d: t("details"), eg: "*nginx*" }, status: { d: t("code of the answer"), eg: "502, 5xx" }, length: { d: t("how long the state before lasted, in seconds"), eg: ">600" } }),
  sign: (Y = {}, H = {}) => ({ person: { d: t("name of the person"), eg: "novak" }, site: site(), address: ip(), country: cc, result: { d: t("how it ended"), eg: "in, fail", label: x => ({ in: t("signed in"), code: t("code is right"), fail: t("refused"), error: t("error"), out: t("signed out"), end: t("session ended") })[x] }, why: { d: t("reason"), eg: "password, groups", label: x => Y[x] }, how: { d: t("way of signing in"), eg: "password, code*", label: x => H[x] }, connector: { d: t("directory"), eg: "company-ad" }, program: { d: t("browser or program"), eg: "firefox" }, length: { d: t("how long the person was signed in, in seconds"), eg: ">3600" } }),
  mikrotik: M => ({ address: ip(t("address or network in the list")), country: cc, site: site(), module: { d: t("what found it"), eg: "waf", label: x => M?.[x]?.[0] || M?.[x] }, why: { d: t("reason"), eg: "*login*" }, person: { d: t("who added it"), eg: "admin" }, times: { d: t("how many times"), eg: ">1" }, sent: { d: t("is it on the router"), eg: "yes, no", label: x => x === "yes" ? t("yes") : t("no") } }),
  audit: A => ({ person: { d: t("user of the application"), eg: "admin" }, action: { d: t("what was done"), eg: "login.failed, user.*", label: x => A?.[x] }, address: ip(t("address of the person")), detail: { d: t("details"), eg: "*example.com*" } })
};
/** Values of a field from the server for the chosen time. */
export const fromLog = (kind, when = {}, path = "/suggest") => (field, part, q) => api(path + qs({ ...(path === "/suggest" ? { kind } : {}), ...when, field, part, q })).then(r => r.values);
/** Values of a field from a list that is already in the browser. */
export const fromList = (l, F) => (field, part) => counts(l, F, field).filter(x => (x.k + " " + (F[field].label?.(x.k) || "")).toLowerCase().includes(part.toLowerCase())).slice(0, 40);

/** What is being written at the cursor: a name of a field or a value of one. */
function spot(s, at, F) {
  const a = tokens(s, F).find(x => x.k === "field" && x.a < at && at <= x.b);
  if (a) { const from = a.a + s.slice(a.a).indexOf(":") + 1, v = s.slice(from, at); let i = 0, q = false; [...v].forEach((c, k) => { if (c === '"') q = !q; else if (c === "," && !q) i = k + 1; }); const end = s.slice(at).search(/[\s,)]/); return { field: a.n, part: v.slice(i).replace(/"/g, "").trim(), from: from + i, to: end < 0 ? s.length : at + end, rest: (s.slice(0, a.a).replace(/-$/, "") + s.slice(a.b)).trim() }; }
  const m = /[^\s()]*$/.exec(s.slice(0, at))[0], n = m.replace(/^-/, ""); return { part: n.startsWith('"') ? "" : n, from: at - n.length, to: at, free: n.startsWith('"') };
}
/** fields: {name: {d: description, eg: examples, label(value)}}, values(field, part, rest) gives [{k, n, cc, sub}]. */
export function Find({ v, set, ph, fields, values }) {
  const inp = useRef(), box = useRef(), [open, so] = useState(false), [at, sat] = useState((v || "").length), [cur, sc] = useState(-1), [l, sl] = useState(null), F = fields || {}, names = Object.keys(F), s = v || "";
  const p = useMemo(() => spot(s, Math.min(at, s.length), F), [s, at, names.join()]), key = open && p.field ? p.field + "|" + p.part + "|" + p.rest : "";
  useEffect(() => {
    if (!key) { sl(null); return; } let on = true;
    const i = setTimeout(() => Promise.resolve(values?.(p.field, p.part.replace(/\*/g, ""), p.rest) || []).then(x => { if (on) { sl(x); sc(x.length && p.part ? 0 : -1); } }, () => on && sl([])), values && fields ? 120 : 0);
    return () => { on = false; clearTimeout(i); };
  }, [key]);
  const left = open && inp.current && inp.current.getBoundingClientRect().left + 620 > innerWidth - 12 && inp.current.getBoundingClientRect().right > 620, part = p.part.toLowerCase(), pick = p.field ? (l || []).map(x => ({ ...x, v: x.k })) : p.free ? [] : names.filter(n => !part || n.startsWith(part) || part.length > 1 && F[n].d.toLowerCase().includes(part)).map(n => ({ name: n }));
  useEffect(() => { if (!p.field) sc(part && pick[0]?.name.startsWith(part) ? 0 : -1); }, [part, p.field]);
  useEffect(() => { box.current?.querySelector("[aria-selected=true]")?.scrollIntoView({ block: "nearest" }); }, [cur]);
  const caret = () => sat(inp.current.selectionStart ?? s.length), write = (r, c) => { set(r); sat(c); const e = inp.current; e.focus(); requestAnimationFrame(() => e.value === r && e.setSelectionRange(c, c)); };
  const take = x => { const w = x.name ? x.name + ":" : quote(x.v), tail = s.slice(p.to), r = s.slice(0, p.from) + w + (x.name ? tail : tail || " "); write(r, p.from + w.length + (x.name || tail && !/^\s/.test(tail) ? 0 : 1)); so(!!x.name); };
  const key1 = e => {
    if (e.key === " " && e.ctrlKey) { e.preventDefault(); if (!e.repeat) { caret(); so(!open && names.length > 0); } return; } if (!open) return;
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); so(false); inp.current.focus(); } else if (e.target !== inp.current) return; else if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); const n = pick.length; if (n) sc((cur + (e.key === "ArrowDown" ? 1 : cur < 0 ? 0 : -1) + n) % n); }
    else if ((e.key === "Enter" || e.key === "Tab" && !e.shiftKey) && pick[cur]) { e.preventDefault(); take(pick[cur]); } else if (e.key === "Enter") so(false);
  };
  return html`<div class=${"find" + (names.length ? " rich" : "")} onKeyDown=${key1} onFocusOut=${e => !e.currentTarget.contains(e.relatedTarget) && so(false)}><${Ico} n="search"/>
    <input ref=${inp} class="in" type="text" value=${s} placeholder=${ph} aria-label=${ph} role="combobox" aria-expanded=${String(open)} aria-autocomplete="list" spellcheck="false" autocomplete="off" autocapitalize="off" enterkeyhint="search" data-1p-ignore data-lpignore="true" maxlength="600"
      onInput=${e => { set(e.target.value); caret(); names.length && so(true); }} onKeyUp=${e => /^(Arrow(Left|Right)|Home|End)$/.test(e.key) && caret()} onClick=${caret}/>
    <span class="fi">${s && html`<button type="button" title=${t("Clear the filter")} aria-label=${t("Clear the filter")} onClick=${() => write("", 0)}><${Ico} n="x"/></button>`}${names.length > 0 && html`<button type="button" class=${open ? "on" : ""} title=${t("Suggestions, Ctrl+Space")} aria-label=${t("Suggestions, Ctrl+Space")} aria-pressed=${String(open)} onClick=${() => { const o = !open; write(s, at); so(o); }}><${Ico} n="filter"/></button>`}</span>
    ${open && names.length > 0 && html`<div class=${"hints" + (left ? " left" : "")} ref=${box} onMouseDown=${e => e.preventDefault()}><div class="hh">${p.field ? html`<b class="mono">${p.field}</b> ${t("most frequent first")}` : t("Choose a field, or just type any text")}</div>
      <div class="hl" role="listbox">${pick.map((x, i) => x.name ? html`<button type="button" role="option" tabindex="-1" aria-selected=${String(i === cur)} key=${x.name} onClick=${() => take(x)}><b class="mono">${x.name}:</b><span>${F[x.name].d}</span><small class="mono">${F[x.name].eg}</small></button>`
        : html`<button type="button" role="option" tabindex="-1" class="val" aria-selected=${String(i === cur)} key=${x.k} onClick=${() => take(x)}><span class=${p.field === "address" ? "" : "cut"}>${p.field === "address" ? html`<${Ip} a=${x.k} c=${x.cc}/>` : p.field === "country" ? html`<${CC} c=${x.k}/> ` : ""}${p.field !== "address" && html`<b class="mono">${x.k}</b>`}${(x.sub || F[p.field].label?.(x.k)) && html` <span class="dim">${x.sub || F[p.field].label(x.k)}</span>`}</span><span class="num">${nf(x.n)}</span></button>`)}
        ${!pick.length && html`<p class="dim">${p.field ? l ? t("Nothing like this is here. Examples: {eg}", { eg: F[p.field].eg }) : t("Loading") : t("This text will be searched everywhere.")}</p>`}</div>
      <div class="hf"><span><kbd>${"field:a,b"}</kbd>${t("any of them")}</span><span><kbd>${"-field:a"}</kbd>${t("not")}</span><span><kbd>*</kbd>${t("anything")}</span><span><kbd>${"a b"}</kbd>${t("both")}</span><span><kbd>${"(a OR b)"}</kbd>${t("either")}</span><span><kbd>↑↓</kbd><kbd>Tab</kbd>${t("choose")}</span><span><kbd>Esc</kbd>${t("close")}</span></div></div>`}</div>`;
}

const RANGE = () => [["0.25", t("Last 15 minutes")], ["1", t("Last hour")], ["6", t("Last 6 hours")], ["24", t("Last 24 hours")], ["168", t("Last 7 days")], ["720", t("Last 30 days")], ["0", t("Everything stored")]];
const near = (s, other) => dt(s, { day: "numeric", month: "numeric", hour: "2-digit", minute: "2-digit", ...(new Date(s * 1000).getFullYear() !== new Date().getFullYear() ? { year: "numeric" } : {}) });
/** The time window of a page from its address: {hours} or {from, to}. */
export const when = (q, hours = 24) => q.from || q.to ? { from: q.from, to: q.to } : { hours: q.hours || String(hours) };
/** v: {hours} or {from, to}; set gets all three, so that they can be put into the address. */
export function When({ v, set }) {
  const [o, so] = useState(null), own = v.from || v.to, R = RANGE(), name = own && (v.from && v.to ? `${near(+v.from)} – ${near(+v.to)}` : v.from ? t("since {a}", { a: near(+v.from) }) : t("until {a}", { a: near(+v.to) })), known = R.some(x => x[0] === v.hours);
  const start = () => { const now = Math.floor(Date.now() / 1000); so({ a: wall(+v.from || (own ? now - 86400 : now - (+v.hours || 24) * 3600)), b: wall(+v.to || now) }); }, a = o && unwall(o.a), b = o && unwall(o.b), day = n => { const d = wall(Date.now() / 1000 - n * 86400).slice(0, 10); return d; };
  const Q = o && [[t("Today"), day(0) + "T00:00", wall(Date.now() / 1000)], [t("Yesterday"), day(1) + "T00:00", day(0) + "T00:00"], [t("The day before"), day(2) + "T00:00", day(1) + "T00:00"], [t("Last night"), day(1) + "T22:00", day(0) + "T06:00"]];
  return html`<span class="when"><${Ico} n="clock"/><${Sel} cls="w" aria-label=${t("Time window")} v=${own ? "now" : v.hours} set=${x => x === "own" ? start() : x !== "now" && set({ hours: x, from: "", to: "" })} opts=${[...(own ? [["now", name]] : known ? [] : [[v.hours, t("Last {n} hours", { n: nf(+v.hours) })]]), ...R, ["own", t("From – to…")]]}/>${own && html`<${Btn} cls="s sq" kind="quiet" icon="pencil" label=${t("Change the time")} onClick=${start}/>`}</span>
  ${o && html`<${Layer} title=${t("Time window")} width=${720} close=${() => so(null)} foot=${html`<span class="grow"></span><${Btn} onClick=${() => so(null)}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${!a || !b || a >= b} onClick=${() => { set({ hours: "", from: a, to: b }); so(null); }}>${t("Show")}</${Btn}>`}><div class="row wrap">${Q.map(([l, x, y]) => html`<${Btn} cls="s" onClick=${() => so({ a: x, b: y })}>${l}</${Btn}>`)}</div><div class="grid2"><${Field} label=${t("From")}><div class="row dtime"><input class="in" type="date" value=${o.a.slice(0, 10)} onInput=${e => so({ ...o, a: e.target.value + o.a.slice(-6) })}/><${Time} v=${o.a.slice(-5)} set=${v => so({ ...o, a: o.a.slice(0, -5) + v })}/></div></${Field}><${Field} label=${t("To")} hint=${a && b && a >= b ? html`<span class="bad">${t("The end must be later than the beginning.")}</span>` : null}><div class="row dtime"><input class="in" type="date" value=${o.b.slice(0, 10)} onInput=${e => so({ ...o, b: e.target.value + o.b.slice(-6) })}/><${Time} v=${o.b.slice(-5)} set=${v => so({ ...o, b: o.b.slice(0, -5) + v })}/></div></${Field}></div></${Layer}>`}`;
}
/** Text of a filter and its delayed copy in the address of the page. */
export function useText(q, save) {
  const [x, sx] = useState(q), last = useRef(q); useEffect(() => { if (q !== last.current) { last.current = q; sx(q); } }, [q]);
  useEffect(() => { if (x === last.current) return; const i = setTimeout(() => { last.current = x; save(x); }, 350); return () => clearTimeout(i); }, [x]); return [x, sx];
}
/** Is the day worth showing next to the time? */
export const days = w => !w.hours || +w.hours === 0 || +w.hours > 24;
/** Older links had every condition in its own parameter. */
export function older(q, map, F) { let s = q.q || ""; for (const [k, f] of Object.entries(map)) if (q[k]) { const x = f(q[k]); if (x) s = raw(s, F, x[0], x[1]); } return s; }
/** A link to a log with the filter already filled in. */
export const logs = (w, q, more) => "/logs" + qs({ ...more, ...w, q });
export const wafs = (w, q) => "/waf" + qs({ tab: "log", ...w, q });
export const botlog = (w, q) => "/bots" + qs({ tab: "log", ...w, q });
export { get, put, raw, quote };
