import { logs, wafs, botlog } from "../filter.js";
import { whose } from "./monitor.js";
import { html, useState, useEffect, useRef, useLayoutEffect, Ico, Btn, Note, Head, Panel, Seg, Empty, Meter, State, useApi, Chart, Bars, Ip, Names } from "../ui.js";
import { World } from "../map.js";
import { ADV } from "./system.js";
import { t, tn, nf, short, ago, dur, size, land, dt } from "../i18n.js";
import { S, api, qs, can, go } from "../state.js";
import { Flow, known, useEase } from "../flow.js";
import { History, Facts, useTraffic, speed, level } from "../traffic.js";

const GATE = { other: "--other", geo: "--geo-f", bots: "--info", limited: "--limit", waf: "--waf" };
const token = k => getComputedStyle(document.documentElement).getPropertyValue(k).trim();
/** How the servers of a site are: {ok: how many answer, all}. Those in maintenance are not counted. */
export function health(site, bal) {
  const seen = new Map();
  for (const l of site.locations.filter(x => x.kind === "proxy")) {
    const [base, h] = l.target.match(/^https?:\/\/([^/]+)/i) || []; if (!h) continue; const g = bal?.pools.find(x => x.name === h.replace(/:\d+$/, ""));
    if (g) g.servers.filter(x => !x.down).forEach(x => seen.set(x.addr, !(x.out || known(x.addr)?.ok === false))); else seen.set(h, S.over?.backends?.[base]?.ok !== false);
  }
  return { ok: [...seen.values()].filter(Boolean).length, all: seen.size };
}
/** Requests from the left to the sites; every layer of protection turns a part of them away. A site whose servers do not answer is red. */
/** The window with facts about a service next to its name: [shown, events for the name, what to draw]. */
const useTip = () => {
  const [tip, sp] = useState(null), hide = () => sp(null), box = useRef();
  const show = k => e => { const b = e.currentTarget.closest(".passage").getBoundingClientRect(), q = e.currentTarget.getBoundingClientRect(); sp({ k, right: b.right - q.left + 46, y: q.top - b.top + q.height / 2 }); };
  useLayoutEffect(() => { const e = box.current; if (!e) return; const h = e.offsetHeight / 2 + 8, H = e.parentElement.clientHeight; e.style.top = Math.max(h, Math.min(H - h, tip.y)) + "px"; });
  return [tip, k => ({ onMouseEnter: show(k), onFocus: show(k), onMouseLeave: hide, onBlur: hide }), (x, T) => tip && x && html`<div class="ntip" ref=${box} role="status" style=${`right:${tip.right}px`}><${Facts} x=${x} T=${T}/></div>`, hide];
};
const GATES = (d, WIN) => [["other", t("Unknown name"), logs(WIN, "result:other")], ["geo", t("Countries and blocks"), logs(WIN, "result:geo")], ["bots", t("Robots and traps"), botlog(WIN, "result:stop")], ["limited", t("Limits"), logs(WIN, "result:limited")], ["waf", t("WAF"), wafs(WIN, "result:blocked")]].map(([k, l, u]) => ({ k, l, u, n: d?.total[k] || 0, col: token(GATE[k]) }));
export function Passage({ d, hours, h: H24 = 24, sites: conf, bal, kind }) {
  const LT = useTraffic(!kind), [tip, over, Tip, hide] = useTip();
  const T = d.total, all = T.total, pass = Math.max(0, all - T.other - T.geo - T.bots - T.limited - T.waf), WIN = { hours: H24 }, W = 1200, H = 344, F = 118, TOP = 112, X0 = 168, X1 = 900, X2 = 1000;
  const gates = GATES(d, WIN).map((g, i) => ({ ...g, x: 222 + i * 138 }));
  const px = n => n > 0 ? Math.max(3, F * n / Math.max(1, all)) : 0, main = Math.max(pass ? 8 : 0, F - gates.reduce((a, g) => a + px(g.n), 0));
  const count = Object.fromEntries(d.sites.filter(s => s.site).map(s => [s.site, Math.max(0, s.total - s.other - s.geo - s.bots - s.limited - s.waf)])), off = S.over?.nginx && S.over.nginx !== "active";
  for (const s of conf || []) { const h = s.enabled && health(s, bal); s.hp = h && h.all ? h : null; if ((!s.enabled || s.hp && !s.hp.ok) && !s.names.some(n => n in count)) count[s.names[0]] = 0; }
  const list = Object.entries(count).map(([name, n]) => { const c = conf?.find(s => s.names.includes(name)), hp = c?.hp, out = !!c && !c.enabled; return { name, n, hp, out, k: c && "site:" + c.id, lay: 7, w: out ? 0 : n, bad: !out && (off || !!hp && !hp.ok) }; }).sort((a, b) => a.out - b.out || b.n - a.n), sites = [...list.slice(0, 6)]; list.slice(6).filter(s => s.bad).slice(0, 2).forEach((s, i) => { sites[5 - i] = s; }); sites.sort((a, b) => a.out - b.out || b.n - a.n);
  const sum = sites.reduce((a, s) => a + s.w, 0) || 1, hs = sites.map(s => s.w ? Math.max(3, main * s.w / sum) : 0), k = Math.min(1, main / (hs.reduce((a, b) => a + b, 0) || 1)), rows = hs.map(h => Math.max(50, h * k + 14)), need = rows.reduce((a, b) => a + b, 0), sq = Math.min(1, (H - 16) / (need || 1));
  let y = TOP, ry = Math.max(8, TOP + F / 2 - need * sq / 2); const R = sites.map((s, i) => { const h = hs[i] * k, c = ry + rows[i] * sq / 2, a = y; y += h; ry += rows[i] * sq; return { i, x0: X0, x1: X1, x2: X2, a, b: y, c: c - h / 2, d: c + h / 2, n: 1940 * h / F, st: s.bad ? "bad" : s.w ? "ok" : "spare", dim: s.out, part: s.hp && s.hp.ok < s.hp.all, s, y: c }; });
  if (!sites.length) { R.push({ i: 0, x0: X0, x1: X1, x2: X2, a: TOP, b: TOP + main, c: TOP, d: TOP + main, n: 1940 * main / F, st: pass ? "ok" : "spare", lone: true, bare: true }); y = TOP + main; }
  gates.map((g, i) => ({ g, i })).reverse().forEach(({ g, i }) => { const h = px(g.n); if (h) R.push({ i: 10 + i, x0: X0, x1: g.x, x2: g.x + 66, a: y, b: y + h, c: 282, d: 282, n: 1940 * h / F, col: g.col, st: "ok", drop: true }); y += h; });
  return html`<section class="passage"><div class="ph"><h2>${t("How requests pass through the proxy")}</h2>${hours}</div><div class="sc" onScroll=${hide}><div class="fl" style=${`aspect-ratio:${W}/${H}`}><${Flow} scene=${{ W, H, R, G: gates, mid: TOP + F / 2, tall: F }} kind=${kind} bg="--ground-p"/><svg viewBox=${`0 0 ${W} ${H}`} role="img" aria-label=${t("{all} requests came, {pass} passed to the sites", { all: nf(all), pass: nf(pass) })}>
    <a href=${logs(WIN)}><text class="big num" x="0" y=${TOP + F / 2 - 2}>${short(all)}</text><text class="lb" x="0" y=${TOP + F / 2 + 24}>${t("requests came")}</text></a>
    ${R.filter(r => r.s).map(r => html`<a href=${logs(WIN, "site:" + r.s.name)} ...${kind ? {} : over(r.s.name)}><text class=${"mid num" + (r.st === "bad" ? " bad" : r.s.out ? " out" : "")} x=${X2 + 32} y=${r.y - 1}>${short(r.s.n)}${r.st === "bad" ? html`<tspan class="st" dx="9">${t("does not answer")}</tspan>` : r.s.out ? html`<tspan class="st out" dx="9">${t("switched off")}</tspan>` : r.part && html`<tspan class="st part" dx="9">${t("{n} of {m} work", { n: r.s.hp.ok, m: r.s.hp.all })}</tspan>`}</text><text class="lb" x=${X2 + 32} y=${r.y + 17} style=${r.s.name.length > 22 && `font-size:${Math.max(9, 322 / r.s.name.length).toFixed(1)}px`}>${r.s.name}</text></a>`)}
    ${gates.map(g => html`<a href=${g.u}><text class="lb" x=${g.x + 62} y="36" text-anchor="middle">${g.l}</text><text class="mid num" x=${g.x + 62} y="314" text-anchor="middle" style=${g.n ? `fill:${g.col}` : "fill:var(--ink3)"}>${short(g.n)}</text><text class="lb" x=${g.x + 62} y="333" text-anchor="middle">${t("refused")}</text></a>`)}
  </svg></div></div>${Tip(tip && sites.find(s => s.name === tip.k && s.k), LT)}</section>`;
}
const narrow = window.matchMedia("(max-width:760px)");
const useSlim = () => { const [v, sv] = useState(narrow.matches); useEffect(() => { const f = () => sv(narrow.matches); narrow.addEventListener("change", f); return () => narrow.removeEventListener("change", f); }, []); return v; };
/** Bytes that run right now, in the same picture: the stream is always full and something always runs in it, its ways follow the traffic of websites and ports. */
function Now({ d, sites, bal, hours }) {
  const T = useTraffic(), [open, so] = useState(null), [tip, over, Tip, hide] = useTip(), dead = S.over?.nginx && S.over.nginx !== "active", groups = bal?.pools || [], slim = useSlim(), WIN = { hours: 24 };
  const up = p => { const l = [p, ...(p.routes || [])].flatMap(r => r.group ? groups.find(g => g.name === r.group)?.servers || [] : r.servers || []).filter(s => s.addr && !s.down); return !l.length || l.some(s => !s.out && known(s.addr)?.ok !== false); };
  const day = names => d?.sites.filter(s => names.includes(s.site)).reduce((a, s) => a + s.total, 0) || 0;
  const all = [...(sites || []).map(s => { const h = health(s, bal); return { k: "site:" + s.id, lay: 7, name: s.names[0], day: day(s.names), out: !s.enabled, hp: h.all ? h : null, bad: s.enabled && (dead || h.all > 0 && !h.ok) }; }), ...(bal?.ports || []).map(p => ({ k: "port:" + p.id, lay: 4, name: p.name, more: `${p.proto.toUpperCase()} ${p.listen}`, out: !p.enabled, bad: p.enabled && (dead || !up(p)) }))].map(x => ({ ...x, r: T.rate(x.k) })).sort((a, b) => a.out - b.out);
  const l = all.length > 10 ? all.map((x, i) => ({ ...x, i })).sort((a, b) => b.bad - a.bad || a.out - b.out || b.r.all - a.r.all).slice(0, 10).sort((a, b) => a.i - b.i) : all, on = l.filter(x => !x.out).length || 1, sum = l.reduce((a, x) => a + x.r.all, 0), down = all.reduce((a, x) => a + x.r.down, 0), upl = all.reduce((a, x) => a + x.r.up, 0), vips = Object.keys(T.opened).filter(k => k.startsWith("vip:"));
  const W = slim ? 560 : 1200, ROW = slim ? 92 : 68, H = slim ? Math.max(120, l.length * ROW + 20) : Math.max(344, l.length * ROW + 16), F = 118, mid = slim ? H / 2 : 171, X = slim ? 205 : 1032, all24 = d?.total.total || 0, busy = .6 + .4 * level(sum);
  const gates = slim ? [] : GATES(d, WIN).map((g, i) => ({ ...g, x: 222 + i * 138 })), cut = gates.map(g => g.n ? Math.max(3, Math.min(26, F * g.n / Math.max(1, all24))) : 0), main = F - cut.reduce((p, q) => p + q, 0), share = l.map(x => x.out ? 0 : main * (sum > 60 ? .3 / on + .7 * x.r.all / sum : 1 / on));
  const hs = share.map(h => Math.max(ROW - 2, h + 14)), need = hs.reduce((a, b) => a + b, 0), sq = Math.min(1, (H - 16) / (need || 1)); let a = mid - F / 2, ry = Math.max(8, Math.min(H - 8 - need * sq, mid - need * sq / 2));
  const R = l.map((x, i) => { const h = share[i], c = ry + hs[i] * sq / 2, from = a; a += h; ry += hs[i] * sq; return { i: x.k, x0: slim ? 0 : 168, x1: slim ? 60 : 900, x2: slim ? X - 40 : 1000, a: from, b: from + h, c: c - h / 2, d: c + h / 2, n: 1940 * h / F * busy, st: x.bad ? "bad" : x.out ? "spare" : "ok", dim: x.out, part: x.hp && x.hp.ok < x.hp.all, y: c }; });
  gates.map((g, i) => ({ g, i })).reverse().forEach(({ g, i }) => { const h = cut[i]; if (h) R.push({ i: "g" + i, x0: 168, x1: g.x, x2: g.x + 66, a, b: a + h, c: 282, d: 282, n: 1940 * h / F * busy, col: g.col, st: "ok", drop: true }); a += h; });
  const scene = useEase({ W, H, R, G: gates, mid, tall: F }), shown = tip && l.find(x => x.k === tip.k);
  return html`<section class="passage"><div class="ph"><h2>${t("Traffic right now")}</h2>${hours}</div>${slim && html`<div class="nowsum"><b class="num">${T.ready ? speed(down + upl) : "…"}</b><span class="num">${`↓ ${speed(down)}   ↑ ${speed(upl)}`}</span>${T.ok && html`<span>${tn(T.open(vips), "connection")}</span>`}</div>`}<div class="sc" onScroll=${hide}><div class=${"fl" + (slim ? " slim" : "")} style=${`aspect-ratio:${W}/${H}`}><${Flow} scene=${scene} bg="--ground-p"/><svg viewBox=${`0 0 ${W} ${H}`} role="group" aria-label=${t("Traffic right now")}>
    ${!slim && html`<text class="big num" x="0" y=${mid - 2} style=${speed(down + upl).length > 8 && "font-size:28px"}>${T.ready ? speed(down + upl) : "…"}</text><text class="lb num" x="0" y=${mid + 24}>${`↓ ${speed(down)}`}</text><text class="lb num" x="0" y=${mid + 43}>${`↑ ${speed(upl)}`}</text>${T.ok && html`<text class="lb num" x="0" y=${mid + 67}>${tn(T.open(vips), "connection")}</text>`}`}
    ${gates.map(g => html`<a href=${g.u}><text class="lb" x=${g.x + 62} y="36" text-anchor="middle">${g.l}</text><text class="mid num" x=${g.x + 62} y="314" text-anchor="middle" style=${g.n ? `fill:${g.col}` : "fill:var(--ink3)"}>${short(g.n)}</text><text class="lb" x=${g.x + 62} y="333" text-anchor="middle">${t("refused a day")}</text></a>`)}
    ${l.map((x, i) => { const y = R[i].y, full = x.name + (x.more ? "  " + x.more : ""), max = slim ? 30 : 22, conn = T.ready && T.ok && !x.out && !T.log(x.k), dy = conn ? slim ? 13 : 10 : 1; return html`<g key=${x.k} class="nowr" role="button" tabindex="0" aria-label=${t("Traffic of {n}", { n: x.name })} ...${slim ? {} : over(x.k)} onClick=${() => { hide(); so(x); }} onKeyDown=${e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); hide(); so(x); } else if (e.key === "Escape") hide(); }}><rect x=${X - 12} y=${y - (slim ? 40 : 30)} width=${W - X + 12} height=${slim ? 82 : 62} rx="10"/>
      <text x=${X} y=${y - dy} class=${"mid num" + (x.bad ? " bad" : x.out ? " out" : "")}>${x.bad ? t("does not answer") : x.out ? t("switched off") : T.ready ? speed(x.r.all) : "…"}</text><text class="lb" x=${X} y=${y + (slim ? 23 : 18) - dy} style=${full.length > max && `font-size:${Math.max(9, (slim ? 20 : 14.5) * max / full.length).toFixed(1)}px`}>${full}</text>${conn && html`<text class="cn num" x=${X} y=${y + (slim ? 46 : 35) - dy}>${tn(T.open(x.k), "connection")}</text>`}</g>`; })}
    ${!l.length && sites && html`<text class="lb" x=${X - 12} y=${mid}>${t("Nothing is published yet.")}</text>`}</svg></div></div>${Tip(shown, T)}${T.ready && !T.ok && html`<p class="small dim">${t("The kernel of this server does not count traffic.")} ${t("Only websites are shown, from the log when a request ends.")}</p>`}${open && html`<${History} k=${open.k} name=${open.name} close=${() => so(null)}/>`}</section>`;
}
export const Event = ({ e, open }) => html`<button class="ev" onClick=${open}><span class="num dim" title=${dt(e.t)}>${ago(e.t)}</span><span class="cut mono what"><b>${e.method}</b> ${e.site}${e.uri}</span><span class=${"tag " + (e.blocked ? "bad" : "warn")}>${e.blocked ? t("blocked") : t("recorded")}</span><span class="why cut">${[...new Set(e.rules.filter(r => ![949110, 959100, 980170].includes(r.id)).map(r => r.msg))].slice(0, 3).join(", ")}</span><span class="from"><${Ip} a=${e.ip} c=${e.cc}/></span></button>`;

export function problems(o) {
  const l = [], c = o.cert?.[0]; if (o.nginx !== "active") l.push(["bad", t("nginx is not running, all sites are down."), "/system?tab=services"]);
  if (c) { const d = Math.floor((c.to - Date.now() / 1000) / 86400); if (d < 21) l.push([d < 7 ? "bad" : "warn", c.site ? d < 0 ? t("The certificate of {s} has expired.", { s: c.site }) : t("The certificate of {s} is valid only for {n}.", { s: c.site, n: tn(d, "day") }) : d < 0 ? t("The certificate of the sites has expired.") : t("The certificate of the sites is valid only for {n}.", { n: tn(d, "day") }), "/tls"]); }
  if (o.monitors?.length) l.push(["bad", t("Servers that fail their checks: {l}", { l: o.monitors.map(x => `${x.addr} (${whose(x.group)})`).join(", ") }), (k => k.size > 1 ? "/logs?kind=monitor" : { web: "/sites", port: "/ports" }[[...k][0]] || "/balance")(new Set(o.monitors.map(x => /^(web|port):/.exec(x.group)?.[1])))]);
  if (o.failed?.length) l.push(["bad", t("Failed services: {l}", { l: o.failed.join(", ") }), "/system?tab=services"]);
  if (o.reboot) l.push(["warn", t("A restart of the server is needed to use the new kernel."), "/system?tab=updates"]);
  if (o.selinux === "Permissive" || o.selinux === "Disabled") l.push(["warn", t("SELinux does not protect this server now."), "/system?tab=selinux"]);
  const sec = o.updates?.packages?.filter(p => p.security).length; if (sec) l.push(["warn", t("Security updates are waiting: {n}", { n: tn(sec, "package") }), "/system?tab=updates"]);
  for (const x of o.advice || []) l.push(["warn", ADV(x).join(". "), "/system?tab=advice"]);
  const st = Object.values(o.updates?.stack || {}).filter(x => x.new && x.new !== x.have).length; if (st) l.push(["", t("A new version of nginx, ModSecurity or the WAF rules is available."), "/system?tab=updates"]);
  return l;
}
const LAST = "spa-overview", first = () => { try { const v = Number(localStorage.getItem(LAST) ?? 0); return [0, 1, 24, 168, 720].includes(v) ? v : 0; } catch { return 0; } };
export function Overview() {
  const [view, sv] = useState(first), h = view || 24, sh = v => { sv(v); try { localStorage.setItem(LAST, v); } catch { /* only not remembered */ } }, o = useApi(() => api("/overview"), [], 5000), s = useApi(() => api("/stats" + qs({ hours: h })), [h], 20000), e = useApi(() => api("/waf/events?hours=168&limit=7"), [], 20000), c = useApi(() => api("/sites"), [], 60000), b = useApi(() => api("/balance"), [], 10000);
  const seg = html`<${Seg} label=${t("Period")} v=${view} set=${sh} opts=${[[0, t("Now")], [1, t("Hour")], [24, t("Day")], [168, t("Week")], [720, t("Month")]]}/>`;
  return html`<${Head} title=${o.data?.host || t("Overview")} sub=${o.data && `${o.data.os}, ${t("running for {d}", { d: dur(o.data.uptime) })}`}/>
  ${o.error && html`<${Note} kind="bad"><p>${o.error.message}</p></${Note}>`}
  ${o.data && problems(o.data).map(([k, x, u]) => html`<${Note} kind=${k}><div class="row wrap"><span class="grow">${x}<${Names} s=${x}/></span><a href=${u}>${t("Show")}</a></div></${Note}>`)}
  <${State} s=${s}>${d => html`${view ? html`<${Passage} d=${d} hours=${seg} h=${h} sites=${c.data?.sites} bal=${b.data}/>` : html`<${Now} d=${d} sites=${c.data?.sites} bal=${b.data} hours=${seg}/>`}
  <div class="cols"><div class="stack" style="gap:1.6rem">
    <${Panel} title=${t("Requests over time")}><${Chart} d=${d} zoom=${(a, b) => go(logs({ from: a, to: b }))}/></${Panel}>
    <${Panel} flush title=${t("Latest attacks")} acts=${html`<a href=${wafs({ hours: 168 })}>${t("All events")}</a>`}>${e.data?.events.length ? e.data.events.map(x => html`<${Event} key=${x.id} e=${x} open=${() => go(wafs({ hours: 168 }) + "&event=" + x.id)}/>`) : html`<${Empty}>${e.loading ? t("Loading") : t("No attacks in the last seven days.")}</${Empty}>`}<div style="height:.5rem"></div></${Panel}>
  </div><div class="stack" style="gap:1.6rem">
    ${o.data && html`<${Panel} title=${t("Server")} acts=${html`<a href="/system">${t("Details")}</a>`}><${Vitals} o=${o.data}/></${Panel}>
    <${Panel} flush title=${t("Backends")}>${Object.entries(o.data.backends).map(([u, b]) => html`<div class="svc"><span class=${"dot " + (b.ok ? "good" : "bad")}></span><span class="grow mono any small">${u}</span><span class=${"small " + (b.ok ? "dim" : "bad")}>${b.ok ? nf(b.ms) + " ms" : t("does not answer")}</span></div>`)}${!Object.keys(o.data.backends).length && html`<${Empty}>${t("The first check is running.")}</${Empty}>`}</${Panel}>`}
    <${Panel} flush title=${t("Where requests come from")} acts=${html`<a href="/geoip">${t("Map and rules")}</a>`}><div style="padding:0 1rem"><${World} pick=${c => go(logs({ hours: h }, "country:" + c))} state=${c => { const x = d.countries.find(y => y.k === c); return x ? (x.bad > x.n / 2 ? "no" : "ok") : ""; }} tip=${c => { const x = d.countries.find(y => y.k === c); return x ? t("{n}, refused {b}", { n: tn(x.n, "request"), b: nf(x.bad) }) : t("No requests"); }}/></div><${Bars} pick=${x => go(logs({ hours: h }, "country:" + x.k))} l=${d.countries.slice(0, 6)} name=${x => x.k === "--" ? t("Own network and unknown") : land(x.k)}/></${Panel}>
  </div></div>`}</${State}>`;
}
export const Vitals = ({ o }) => { const mem = 100 * (1 - o.mem.free / o.mem.total), disk = 100 * o.disk.used / (o.disk.used + o.disk.free); return html`<div class="vitals">
  <div class="vital"><span>${t("Processor")}</span><b class="num">${nf(o.live.cpu, { maximumFractionDigits: 0 })} %</b><${Meter} p=${o.live.cpu}/><small>${t("load {l}", { l: o.load.map(x => nf(x, { maximumFractionDigits: 2 })).join("  ") })}</small></div>
  <div class="vital"><span>${t("Memory")}</span><b class="num">${nf(mem, { maximumFractionDigits: 0 })} %</b><${Meter} p=${mem}/><small>${t("{a} free of {b}", { a: size(o.mem.free), b: size(o.mem.total) })}</small></div>
  <div class="vital"><span>${t("Disk")}</span><b class="num">${nf(disk, { maximumFractionDigits: 0 })} %</b><${Meter} p=${disk}/><small>${t("{a} free of {b}", { a: size(o.disk.free), b: size(o.disk.total) })}</small></div>
  <div class="vital"><span>${t("Network")}</span><b class="num">${size(o.live.rx + o.live.tx)}/s</b><small>${t("in {a}/s, out {b}/s", { a: size(o.live.rx), b: size(o.live.tx) })}</small><br/><small>${o.stub.active != null && t("{n} open connections", { n: nf(o.stub.active) })}</small></div></div>`; };
