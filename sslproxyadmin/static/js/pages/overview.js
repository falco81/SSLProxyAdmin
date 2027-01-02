import { logs, wafs, botlog } from "../filter.js";
import { html, Ptr, useState, Ico, Btn, Note, Head, Panel, CC, Seg, Empty, Meter, State, useApi, Chart, Bars } from "../ui.js";
import { World } from "../map.js";
import { ADV } from "./system.js";
import { t, tn, nf, short, ago, dur, size, land, dt } from "../i18n.js";
import { api, qs, can, go } from "../state.js";

/** One stream of requests; every layer of protection turns a part of it away. */
export function Passage({ d, hours, h: H24 = 24 }) {
  const T = d.total, all = T.total, pass = all - T.other - T.geo - T.bots - T.limited - T.waf;
  const WIN = { hours: H24 }, E = 74, gates = [["other", t("Unknown name"), logs(WIN, "result:other")], ["geo", t("Countries and blocks"), logs(WIN, "result:geo")], ["bots", t("Robots and traps"), botlog(WIN, "result:stop")], ["limited", t("Limits"), logs(WIN, "result:limited")], ["waf", t("WAF"), wafs(WIN, "result:blocked")]], FULL = 150, TOP = 74, X0 = 168, GX = 143, X1 = X0 + 5 * GX + 20, W = 1180, H = 336;
  const px = n => n ? Math.max(2.5, FULL * n / Math.max(1, all)) : 0, sum = gates.reduce((a, g) => a + px(T[g[0]]), 0), main = Math.max(all ? 8 : 3, FULL - sum); let y = TOP + main + sum;
  const sites = d.sites.filter(s => s.site).map(s => ({ name: s.site, n: s.total - s.other - s.geo - s.bots - s.limited - s.waf })).sort((a, b) => b.n - a.n).slice(0, 6), sn = sites.reduce((a, s) => a + s.n, 0) || 1;
  const gap = 12, used = sites.reduce((a, s) => a + Math.max(3, main * s.n / sn), 0), sh = Math.min(1, main / (used || 1)); let sy = TOP, ty = Math.max(20, TOP + main / 2 - (sites.length * 44) / 2);
  const cut = gates.map(([k, l, u], i) => { const h = px(T[k]), x = X0 + i * GX + 36, top = y - h; y = top; const d1 = h ? `M${x} ${top}C${x + 46} ${top} ${x + E - 4} ${top + 20} ${x + E} ${H - 62}L${x + E - Math.max(6, h * .7)} ${H - 62}C${x + E - 16 - h * .5} ${top + h + 26} ${x + 26} ${top + h} ${x} ${top + h}Z` : ""; return { k, l, u, x, h, top, d1, n: T[k] }; });
  let edge = TOP + main + sum; const low = cut.map(c => { const s = `L${c.x} ${edge}`; edge = c.top; return s + `C${c.x + 14} ${edge + c.h * .45} ${c.x + 20} ${edge} ${c.x + 44} ${edge}`; }).join("");
  return html`<section class="passage"><div class="ph"><h2>${t("How requests pass through the proxy")}</h2>${hours}</div><div class="sc"><svg viewBox=${`0 0 ${W} ${H}`} role="img" aria-label=${t("{all} requests came, {pass} passed to the sites", { all: nf(all), pass: nf(pass) })}>
    <defs>${["geo", "other", "limit", "waf"].map(k => html`<linearGradient id=${"fd-" + k} x1="0" x2="0" y1="0" y2="1"><stop offset=".35" stop-color="#fff"/><stop offset="1" stop-color="#000"/></linearGradient>`)}<mask id="fade" maskUnits="userSpaceOnUse" x="0" y="0" width=${W} height=${H}><rect width=${W} height=${H} fill="#fff"/><rect y=${H - 100} width=${W} height="40" fill="url(#fd-geo)"/><rect y=${H - 62} width=${W} height="62" fill="#000"/></mask></defs>
    <a href=${logs(WIN)}><text class="big num" x="0" y=${TOP + (main + sum) / 2 - 2}>${short(all)}</text><text class="lb" x="0" y=${TOP + (main + sum) / 2 + 24}>${t("requests came")}</text></a>
    ${cut.map(c => c.h > 0 && html`<path class=${"fl-" + (c.k === "limited" ? "limit" : c.k)} d=${c.d1} mask="url(#fade)"/>`)}
    <path class="flow" d=${`M${X0 - 34} ${TOP}L${X0 - 34} ${TOP + main + sum}${low}L${X1} ${TOP + main}L${X1} ${TOP}Z`}/>
    ${sites.map(s => { const h = Math.max(1.5, Math.max(3, main * s.n / sn) * sh), a = sy, b = ty + 8; sy += h; ty += 44; return html`<path class="flow" d=${`M${X1 - 1} ${a}C${X1 + 55} ${a} ${X1 + 50} ${b} ${X1 + 106} ${b}L${X1 + 106} ${b + h}C${X1 + 50} ${b + h} ${X1 + 55} ${a + h} ${X1 - 1} ${a + h}Z`}/><a href=${logs(WIN, "site:" + s.name)}><text class="mid num" x=${X1 + 118} y=${b + 9}>${short(s.n)}</text><text class="lb" x=${X1 + 118} y=${b + 27}>${s.name.length > 30 ? s.name.slice(0, 29) + "…" : s.name}</text></a>`; })}
    ${all > 0 && [.22, .5, .78].map((k, i) => html`<path class="drift" style=${`animation-delay:-${i * 1.7}s`} d=${`M${X0 - 30} ${TOP + main * k}L${X1} ${TOP + main * k}`}/>`)}
    ${cut.map((c, i) => html`<line class="gate" x1=${c.x} x2=${c.x} y1=${TOP - 12} y2=${TOP + main + sum + 12}/><a href=${c.u}><text class="lb" x=${c.x + 71} y=${TOP - 24} text-anchor="middle">${c.l}</text><text class="mid num" x=${c.x + 71} y=${H - 34} text-anchor="middle">${short(c.n)}</text><text class="lb" x=${c.x + 71} y=${H - 13} text-anchor="middle">${t("refused")}</text></a>`)}
  </svg></div></section>`;
}
export const Event = ({ e, open }) => html`<button class="ev" onClick=${open}><span class="num dim" title=${dt(e.t)}>${ago(e.t)}</span><span class="row"><${CC} c=${e.cc} ip=${e.ip}/><span class="who"><span class="mono cut">${e.ip}</span><${Ptr} ip=${e.ip} cls="own"/></span></span><span class="cut mono what"><b>${e.method}</b> ${e.site}${e.uri}</span><span class=${"tag " + (e.blocked ? "bad" : "warn")}>${e.blocked ? t("blocked") : t("recorded")}</span><span class="why cut">${[...new Set(e.rules.filter(r => ![949110, 959100, 980170].includes(r.id)).map(r => r.msg))].slice(0, 3).join(", ")}</span></button>`;

export function problems(o) {
  const l = [], c = o.cert?.[0]; if (o.nginx !== "active") l.push(["bad", t("nginx is not running, all sites are down."), "/system?tab=services"]);
  if (c) { const d = Math.floor((c.to - Date.now() / 1000) / 86400); if (d < 21) l.push([d < 7 ? "bad" : "warn", c.site ? d < 0 ? t("The certificate of {s} has expired.", { s: c.site }) : t("The certificate of {s} is valid only for {n}.", { s: c.site, n: tn(d, "day") }) : d < 0 ? t("The certificate of the sites has expired.") : t("The certificate of the sites is valid only for {n}.", { n: tn(d, "day") }), "/tls"]); }
  if (o.monitors?.length) l.push(["bad", t("Servers that fail their checks: {l}", { l: o.monitors.map(x => `${x.addr} (${x.group})`).join(", ") }), "/balance"]);
  if (o.failed?.length) l.push(["bad", t("Failed services: {l}", { l: o.failed.join(", ") }), "/system?tab=services"]);
  if (o.reboot) l.push(["warn", t("A restart of the server is needed to use the new kernel."), "/system?tab=updates"]);
  if (o.selinux === "Permissive" || o.selinux === "Disabled") l.push(["warn", t("SELinux does not protect this server now."), "/system?tab=selinux"]);
  const sec = o.updates?.packages?.filter(p => p.security).length; if (sec) l.push(["warn", t("Security updates are waiting: {n}", { n: tn(sec, "package") }), "/system?tab=updates"]);
  for (const x of o.advice || []) l.push(["warn", ADV(x).join(". "), "/system?tab=advice"]);
  const st = Object.values(o.updates?.stack || {}).filter(x => x.new && x.new !== x.have).length; if (st) l.push(["", t("A new version of nginx, ModSecurity or the WAF rules is available."), "/system?tab=updates"]);
  return l;
}
export function Overview() {
  const [h, sh] = useState(24), o = useApi(() => api("/overview"), [], 5000), s = useApi(() => api("/stats" + qs({ hours: h })), [h], 20000), e = useApi(() => api("/waf/events?hours=168&limit=7"), [], 20000);
  const seg = html`<${Seg} label=${t("Period")} v=${h} set=${sh} opts=${[[1, t("Hour")], [24, t("Day")], [168, t("Week")], [720, t("Month")]]}/>`;
  return html`<${Head} title=${o.data?.host || t("Overview")} sub=${o.data && `${o.data.os}, ${t("running for {d}", { d: dur(o.data.uptime) })}`}/>
  ${o.error && html`<${Note} kind="bad"><p>${o.error.message}</p></${Note}>`}
  ${o.data && problems(o.data).map(([k, x, u]) => html`<${Note} kind=${k}><div class="row wrap"><span class="grow">${x}</span><a href=${u}>${t("Show")}</a></div></${Note}>`)}
  <${State} s=${s}>${d => html`<${Passage} d=${d} hours=${seg} h=${h}/>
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
