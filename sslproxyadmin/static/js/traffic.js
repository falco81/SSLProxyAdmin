// Traffic of services right now: one question to the server for everything on the page, numbers, small graphs and a window with the history.
import { html, useState, useEffect, useRef, Ico, Seg, Layer, Load, useApi, Lay } from "./ui.js";
import { t, tn, nf, size, dt, ago } from "./i18n.js";
import { S, api, qs } from "./state.js";

const WINDOW = 180, subs = new Set(), D = { l: [], open: {}, peaks: {}, logs: [], ok: true, now: 0, ready: false }; let last = 0, timer = 0, busy = false;
async function pull() {
  clearTimeout(timer); timer = 0; if (busy) return; busy = true;
  if (!document.hidden) try { const r = await api("/traffic" + qs({ since: last || Date.now() / 1000 - 600 })); if (D.now && r.now < D.now - 5) D.l = []; D.l = [...D.l, ...r.l].filter(x => x.t > r.now - WINDOW - 15); last = D.l.length ? D.l[D.l.length - 1].t : r.now - WINDOW; Object.assign(D, { open: r.open, peaks: r.peaks, logs: r.logs, ok: r.ok, now: r.now, ready: true }); subs.forEach(f => f()); } catch { /* the server may be starting */ }
  busy = false; if (subs.size && !timer) timer = setTimeout(pull, 2000);
}
const add = (l, ks) => l.reduce((a, x) => { for (const k of ks) { const v = x.d[k]; if (v) { a[0] += v[0]; a[1] += v[1]; } } return a; }, [0, 0]);
/** Keeps the numbers of this page fresh. rate(k): {down, up} in bytes a second, open(k): connections now, most(k): [how many, when]. */
export function useTraffic(on = true) {
  const [, tick] = useState(0); useEffect(() => { if (!on || !S.me) return; const f = () => tick(x => x + 1); subs.add(f); timer || busy || pull(); return () => { subs.delete(f); }; }, [on]);
  const fresh = D.l.filter(x => x.t > D.now - 7), sec = fresh.reduce((a, x) => a + x.dt, 0) || 1, arr = k => Array.isArray(k) ? k : [k];
  return { ready: D.ready, ok: D.ok, rate: k => { const [a, b] = add(fresh, arr(k)); return { down: a / sec, up: b / sec, all: (a + b) / sec }; }, open: k => arr(k).reduce((a, x) => a + (D.open[x] || 0), 0), most: k => D.peaks[k] || null, log: k => D.logs.includes(k), line: k => D.l.map(x => { const [a, b] = add([x], arr(k)); return { t: x.t, down: a / x.dt, up: b / x.dt }; }), now: D.now, opened: D.open };
}
/** Key of a server as the kernel sees it: name and port. */
export const serverKey = a => { const m = a.match(/^(?:(https?):\/\/)?(\[[^\]]+\]|[^/:]+)(?::(\d+))?/i); if (!m) return ""; const p = m[3] || (m[1] ? m[1].toLowerCase() === "https" ? 443 : 80 : ""); return p ? `server:${m[2].toLowerCase()}:${p}` : ""; };
export const speed = n => size(n < 1 ? 0 : n) + "/s";
/** How much runs, from 0 to 1: one kilobyte a second is nearly nothing, 50 megabytes a second fill the picture. */
export const level = n => n < 100 ? 0 : Math.max(.06, Math.min(1, Math.log10(n / 500) / 5));
const conns = n => tn(n, "connection");

/** Two areas from the middle line: to visitors up, from visitors down. */
function Spark({ l, now, from }) {
  const W = 300, H = 46, M = 27, max = Math.max(2000, ...l.map(p => p.down)), low = Math.max(2000, ...l.map(p => p.up)), x = s => W * (s - from) / (now - from), top = k => Math.sqrt(k);
  const area = (k, m, h) => { if (!l.length) return ""; const p = l.map(q => `${x(q.t).toFixed(1)},${(M - h * top(q[k] / m)).toFixed(1)}`); return `M${x(l[0].t).toFixed(1)},${M}L${p.join("L")}L${W},${p[p.length - 1].split(",")[1]}L${W},${M}Z`; };
  return html`<svg class="spark" viewBox=${`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true"><path class="sd" d=${area("down", max, M - 2)}/><path class="su" d=${area("up", low, M - H + 2)}/><line x1="0" x2=${W} y1=${M} y2=${M}/></svg>`;
}
const Arrow = ({ up, n }) => html`<span class=${"ra " + (up ? "up" : "dn")}><${Ico} n=${up ? "arrow-up" : "arrow-down"}/><b class="num">${speed(n)}</b></span>`;
/** What is shown over the picture in the overview when the mouse is at a service. */
export function Facts({ x, T }) {
  const r = T.rate(x.k), n = T.open(x.k), most = T.most(x.k), log = T.log(x.k);
  return html`<div class="nh"><${Lay} n=${x.lay}/><b>${x.name}</b>${x.more && html`<span class="dim">${x.more}</span>`}</div>${x.bad ? html`<p class="bad">${t("does not answer")}</p>` : x.out ? html`<p class="dim">${t("switched off")}</p>` : x.hp && x.hp.ok < x.hp.all && html`<p class="warn">${t("{n} of {m} work", { n: x.hp.ok, m: x.hp.all })}</p>`}
    <${Spark} l=${T.line(x.k)} now=${T.now} from=${T.now - WINDOW}/><div class="nx faint"><span>${t("3 minutes ago")}</span><span>${t("now")}</span></div>
    <dl><dt><i class="key dn"></i>${t("Download")}</dt><dd>${speed(r.down)}</dd><dt><i class="key up"></i>${t("Upload")}</dt><dd>${speed(r.up)}</dd>${!log && T.ok && html`<dt>${t("Connections now")}</dt><dd>${nf(n)}</dd><dt>${t("The most at once")}</dt><dd>${nf(Math.max(most?.[0] || 0, n))}${most && html` <small class="faint">${ago(most[1])}</small>`}</dd>`}${x.day !== undefined && html`<dt>${t("Requests a day")}</dt><dd>${nf(x.day)}</dd>`}</dl>${x.day !== undefined || x.lay === 4 ? html`<p class="small faint">${t("A click shows the history.")}</p>` : ""}`;
}
/** Traffic of one service: download, upload, connections and the last three minutes. A click opens the history. */
export function Live({ k, name, off }) {
  const T = useTraffic(!off), [open, so] = useState(false); if (off) return null;
  const r = T.rate(k), most = T.most(k), n = T.open(k), log = T.log(k);
  return html`<button type="button" class="live" onClick=${() => so(true)} title=${t("Show the history of traffic")} aria-label=${t("Traffic of {n}", { n: name })}><${Spark} l=${T.line(k)} now=${T.now} from=${T.now - WINDOW}/><span class="lr">${T.ready ? T.ok || log ? html`<${Arrow} n=${r.down}/><${Arrow} up n=${r.up}/>${!log && html`<span class="dim">${conns(n)}${most && html`<span class="faint">, ${t("most {n}", { n: nf(Math.max(most[0], n)) })}</span>`}</span>`}` : html`<span class="dim">${t("The kernel of this server does not count traffic.")}</span>` : html`<span class="dim">${t("Measuring")}</span>`}</span></button>${open && html`<${History} k=${k} name=${name} close=${() => so(false)}/>`}`;
}

const nice = m => { let u = 1; while (u * 1024 <= m) u *= 1024; const r = m / u; return u * ([1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 1024].find(x => x >= r) || 1024); };
/** One graph with time from left to right. rows: [{t, ...}], lines: [[key, class, name]]. */
function Graph({ rows, lines, from, now, step, top, text, H = 200, label }) {
  const ref = useRef(), [w, sw] = useState(800), [at, sa] = useState(null); useEffect(() => { const o = new ResizeObserver(() => ref.current && sw(ref.current.clientWidth)); o.observe(ref.current); return () => o.disconnect(); }, []);
  const L = 78, B = 22, max = top(Math.max(0, ...rows.flatMap(r => lines.map(([k]) => r[k])))), x = s => L + (w - L - 4) * Math.max(0, Math.min(1, (s - from) / (now - from))), y = v => 6 + (H - B - 6) * (1 - v / max), n = Math.max(2, Math.floor((w - L) / 120)), long = now - from > 90000;
  const mark = s => dt(s, long ? now - from > 8 * 86400 ? { day: "numeric", month: "numeric" } : { weekday: "short", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit", ...(now - from < 600 ? { second: "2-digit" } : {}) });
  const path = (k, fill) => { const p = rows.map(r => `${x(r.t + step / 2).toFixed(1)},${y(r[k]).toFixed(1)}`); return p.length ? fill ? `M${x(rows[0].t + step / 2).toFixed(1)},${y(0)}L${p.join("L")}L${x(rows[rows.length - 1].t + step / 2).toFixed(1)},${y(0)}Z` : `M${p.join("L")}` : ""; };
  const near = e => { const q = ref.current.getBoundingClientRect(), s = from + (e.clientX - q.left - L) / (w - L - 4) * (now - from); let b = null; rows.forEach((r, i) => { const d = Math.abs(r.t + step / 2 - s); if (b === null || d < b[1]) b = [i, d]; }); sa(b && e.clientX - q.left > L ? b[0] : null); }, p = at !== null && rows[at];
  return html`<div class="chart tg" ref=${ref} onMouseLeave=${() => sa(null)}><svg height=${H} viewBox=${`0 0 ${w} ${H}`} role="img" aria-label=${label} onMouseMove=${near}>${[0, .5, 1].map(q => html`<line class="gl" x1=${L} x2=${w} y1=${y(max * q)} y2=${y(max * q)}/><text x=${L - 8} y=${y(max * q) + 4} text-anchor="end">${q === .5 && max < 2 ? "" : text(max * q)}</text>`)}
    ${Array.from({ length: n }, (_, i) => html`<text x=${L + (w - L - 4) * i / (n - 1)} y=${H - 4} text-anchor=${i ? i === n - 1 ? "end" : "middle" : "start"}>${mark(from + (now - from) * i / (n - 1))}</text>`)}
    ${lines.map(([k, c]) => html`<path class=${"f " + c} d=${path(k, true)}/><path class=${"l " + c} d=${path(k)}/>`)}${p && html`<line class="hv" x1=${x(p.t + step / 2)} x2=${x(p.t + step / 2)} y1="0" y2=${H - B}/>${lines.map(([k, c]) => html`<circle class=${c} cx=${x(p.t + step / 2)} cy=${y(p[k])} r="4"/>`)}`}</svg>
    ${p && html`<div class="tip" style=${`top:0;${x(p.t) > w / 2 ? `right:${w - x(p.t + step / 2) + 10}px` : `left:${x(p.t + step / 2) + 10}px`}`}><div class="faint">${dt(p.t)}</div>${lines.map(([k, c, name]) => html`<div><i class=${"key " + c}></i> ${name} <b class="num">${text(p[k])}</b></div>`)}</div>`}</div>`;
}
/** Window with the traffic of one service now and in the past. */
export function History({ k, name, close }) {
  const [h, sh] = useState(0), T = useTraffic(), s = useApi(() => h ? api("/traffic/log" + qs({ k, hours: h })) : Promise.resolve(null), [h], h ? 30000 : 0), r = T.rate(k), log = T.log(k), most = T.most(k), d = h ? s.data : null;
  const full = d && (() => { const by = Object.fromEntries(d.l.map(x => [x.t, x])), out = []; for (let i = d.since; i <= d.now; i += d.step) { const x = by[i], sec = Math.max(30, Math.min(d.step, d.now - i)); out.push({ t: i, down: (x?.down || 0) / sec, up: (x?.up || 0) / sec, most: x?.most || 0 }); } return out; })();
  const rows = h ? full : T.line(k), from = h ? d?.since : T.now - WINDOW, now = h ? d?.now : T.now, step = h ? d?.step : 0;
  return html`<${Layer} title=${name} width=${900} close=${close}><div class="stack"><${Seg} label=${t("Period")} v=${h} set=${sh} opts=${[[0, t("Now")], [1, t("Hour")], [24, t("Day")], [168, t("Week")], [720, t("Month")]]}/>
    <div class="tnums"><div><span><i class="key dn"></i>${h ? t("Downloaded") : t("Download")}</span><b class="num">${h ? d ? size(d.down) : "…" : speed(r.down)}</b></div><div><span><i class="key up"></i>${h ? t("Uploaded") : t("Upload")}</span><b class="num">${h ? d ? size(d.up) : "…" : speed(r.up)}</b></div>${!log && html`<div><span><i class="key cn"></i>${t("Connections now")}</span><b class="num">${nf(T.open(k))}</b></div><div><span>${t("The most at once")}</span><b class="num">${nf(h ? d?.most || 0 : Math.max(most?.[0] || 0, T.open(k)))}</b>${!h && most && html`<small class="dim" title=${dt(most[1])}>${ago(most[1])}</small>`}</div>`}</div>
    ${!T.ready || h && !d ? html`<${Load}/>` : html`<${Graph} rows=${rows} from=${from} now=${now} step=${step} top=${m => nice(Math.max(1024, m))} text=${speed} label=${t("Traffic over time")} lines=${[["down", "dn", t("Download")], ["up", "up", t("Upload")]]}/>${h > 0 && !log && html`<${Graph} H=${120} rows=${rows} from=${from} now=${now} step=${step} top=${m => Math.max(1, Math.ceil(m))} text=${v => nf(v, { maximumFractionDigits: 0 })} label=${t("Connections over time")} lines=${[["most", "cn", t("The most at once")]]}/>`}`}
    <p class="small dim">${log ? t("This website shares its servers with another service or answers from the memory, so its traffic is counted from the log when a request ends.") : k.startsWith("site:") ? t("Measured between the proxy and the servers of the website. Connections are those to its servers, one of them can serve more visitors.") : t("Download is what goes to visitors, upload what comes from them.")}</p></div></${Layer}>`;
}
