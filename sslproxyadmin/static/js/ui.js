import { html, render, useState, useEffect, useLayoutEffect, useRef, useMemo, useErrorBoundary } from "../vendor/preact-htm.js";
import { ICONS } from "./icons.js";
import { marks } from "./query.js";
import { t, te, tn, nf, dt, land, clock } from "./i18n.js";
import { api, set, S } from "./state.js";
import { Ptr, Names, bareIp, usePtrs, lines } from "./names.js";
export { Ptr, Names, bareIp, usePtrs, lines };
export { html, render, useState, useEffect, useLayoutEffect, useRef, useMemo, useErrorBoundary };
export const Ico = ({ n, cls = "" }) => html`<svg class=${"ico " + cls} viewBox="0 0 24 24" aria-hidden="true" dangerouslySetInnerHTML=${{ __html: ICONS[n] || "" }}></svg>`;
export const Btn = ({ kind = "", icon, children, label, cls = "", type = "button", busy, ...p }) => html`<button type=${type} class=${`btn ${kind} ${cls} ${busy ? "spin" : ""}`} title=${label} aria-label=${label} disabled=${busy || p.disabled} ...${p}>${(icon || busy) && html`<${Ico} n=${busy ? "refresh-cw" : icon}/>`}${children}</button>`;
export const A = ({ href, kind = "", icon, children, cls = "", ...p }) => html`<a href=${href} class=${`btn ${kind} ${cls}`} ...${p}>${icon && html`<${Ico} n=${icon}/>`}${children}</a>`;
export const Note = ({ kind = "", icon, children }) => html`<div class=${"note " + kind}><${Ico} n=${icon || (kind === "good" ? "circle-check" : kind === "bad" ? "circle-alert" : kind === "warn" ? "triangle-alert" : "info")}/><div class="grow stack-s">${children}</div></div>`;
export const Empty = ({ children }) => html`<div class="empty">${children}</div>`;
export const Load = () => html`<div class="load" role="status">${t("Loading")}</div>`;
/** The flag of a layer: 7 sites, 4 published ports. */
export const Lay = ({ n }) => html`<span class=${"lay l" + n} title=${n === 7 ? t("Layer 7: understands http, so it knows names, pages and attacks") : t("Layer 4: passes TCP and UDP connections on, without looking inside")}>L${n}</span>`;
export const Head = ({ title, back, children, sub, lay }) => html`<header class="head"><div class="ht">${back && html`<a class="crumb" href=${back[0]}><${Ico} n="chevron-left"/>${back[1]}</a>`}<h1>${title}${lay && html` <${Lay} n=${lay}/>`}</h1>${sub && html`<p title=${sub}>${sub}</p>`}</div>${children}</header>`;
export const Panel = ({ title, acts, children, flush, cls = "" }) => html`<section class=${"panel " + cls}>${title && html`<div class="ph"><h2>${title}</h2>${acts}</div>`}${flush ? children : html`<div class="pb">${children}</div>`}</section>`;
const PRIV = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1|f[cd]|fe[89ab])/i, known = new Map(); let asked = null;
/** Countries of addresses that come without them. Everything that one page needs goes in one question. */
function lookup(ip) {
  if (known.has(ip)) return Promise.resolve(known.get(ip));
  asked ||= { l: new Set(), p: new Promise(ok => setTimeout(async () => { const l = [...asked.l]; asked = null; for (let i = 0; i < l.length; i += 100) try { Object.entries((await api("/cc?ips=" + l.slice(i, i + 100).join(","))).cc).forEach(([a, c]) => known.set(a, c)); } catch { } ok(); }, 40)) };
  asked.l.add(ip); return asked.p.then(() => known.get(ip));
}
/** The flag and code of a country: given, or found by the address. */
export function CC({ c, ip, state = "" }) {
  const a = String(ip || "").split("/")[0], own = PRIV.test(a), [f, sf] = useState(known.get(a)); useEffect(() => { let on = true; if (!c && /[.:]/.test(a) && !own) lookup(a).then(x => on && sf(x)); return () => { on = false; }; }, [a, c]);
  const k = c || f, ok = /^[A-Z]{2}$/.test(k || "");
  return own && !ok ? html`<span class=${"cc none " + state} title=${t("Own network")}><${Ico} n="house"/></span>` : html`<span class=${"cc " + (ok ? "" : "none ") + state} title=${land(k)}>${ok ? html`<img src=${`/static/flags/${k}.svg`} alt="" width="21" height="14" loading="lazy" onError=${e => e.target.remove()}/>${k}` : html`<${Ico} n="globe"/>`}</span>`;
}
/** An address: the flag, the address and under it its whole name. Children follow the address on the first line. */
export const Ip = ({ a, c, q, flag = true, children }) => html`<span class=${"ipx" + (flag ? "" : " nf")}>${flag && html`<${CC} c=${c} ip=${bareIp(a) || a}/>`}<span class="ipt"><span class=${"mono ipa" + (String(a).length > 34 ? " long" : "")}>${q ? html`<${Mark} s=${a} q=${q}/>` : a}</span>${children}</span><${Ptr} ip=${a}/></span>`;
let uid = 0;
export function Field({ label, hint, children }) {
  const [id] = useState(() => "f" + ++uid), ch = [children].flat().filter(Boolean)[0]; if (ch?.props) { ch.props.id ??= id; if (hint) ch.props["aria-describedby"] = id + "h"; }
  return html`<div class="field"><label for=${id}>${label}</label>${children}${ch?.props && (ch.props.mono || /\bmono\b/.test(ch.props.class)) && html`<${Names} s=${ch.props.v ?? ch.props.value}/>`}${hint && html`<div class="hint" id=${id + "h"}>${hint}</div>`}</div>`;
}
export const In = ({ v, set, mono, ...p }) => html`<input class=${"in" + (mono ? " mono" : "")} value=${v ?? ""} onInput=${e => set(e.target.value)} spellcheck="false" autocomplete="off" autocapitalize="off" data-1p-ignore data-lpignore="true" ...${p}/>`;
export const Num = ({ v, set, ...p }) => html`<input class="in" type="number" value=${v ?? ""} onInput=${e => set(e.target.value === "" ? "" : +e.target.value)} ...${p}/>`;
export const Area = ({ v, set, mono, ...p }) => html`<textarea class=${"in" + (mono ? " mono" : "")} value=${v ?? ""} onInput=${e => set(e.target.value)} spellcheck="false" ...${p}></textarea>`;
export const Sel = ({ v, set, opts, cls = "", ...p }) => html`<select class=${"in " + cls} value=${String(v ?? "")} onChange=${e => set(e.target.value)} ...${p}>${opts.map(o => { const [k, l] = Array.isArray(o) ? o : [o, o]; return html`<option value=${String(k)} selected=${String(k) === String(v ?? "")}>${l}</option>`; })}</select>`;
/** Time of day as HH:MM. The field of the browser would show it in the format of the computer, not in the chosen one. */
export function Time({ v, set, id, ...p }) {
  const [h, m] = (v || "00:00").split(":"), two = n => String(n).padStart(2, "0"), hour = x => clock().h12 ? `${x % 12 || 12} ${x < 12 ? "AM" : "PM"}` : two(x);
  return html`<div class="time" role="group"><${Sel} id=${id} aria-label=${t("Hour")} v=${h} set=${x => set(`${x}:${m}`)} opts=${[...Array(24)].map((_, i) => [two(i), hour(i)])} ...${p}/><b>:</b><${Sel} aria-label=${t("Minute")} v=${m} set=${x => set(`${h}:${x}`)} opts=${[...Array(60)].map((_, i) => two(i))}/></div>`;
}
const UNIT = () => ({ s: t("seconds"), m: t("minutes"), h: t("hours"), d: t("days") });
const unit = v => String(v || "").match(/^(\d+)(ms|[smhd])?$/);
/** 30m in words. */
export const span = v => { const m = unit(v); return !m ? v || "" : m[2] === "ms" ? `${nf(m[1])} ms` : tn(+m[1], { m: "minute", h: "hour", d: "day" }[m[2]] || "second"); };
/** A length of time: a number and its unit. empty: what an empty field means. */
export function Dur({ v, set, empty, id, label }) {
  const m = unit(v), [u, su] = useState(m?.[2] || "s"), U = UNIT(), x = m ? m[2] || "s" : u;
  return html`<div class="dur"><input class="in" id=${id} type="number" min="1" aria-label=${label} value=${m ? m[1] : ""} placeholder=${empty || ""} onInput=${e => set(e.target.value && +e.target.value > 0 ? `${Math.floor(+e.target.value)}${x}` : "")}/><select class="in" aria-label=${t("Unit")} value=${x} onChange=${e => { su(e.target.value); m && set(m[1] + e.target.value); }}>${Object.entries(x === "ms" ? { ms: "ms", ...U } : U).map(([k, l]) => html`<option value=${k} selected=${k === x}>${l}</option>`)}</select></div>`;
}
export const Switch = ({ v, set, label, hint, ...p }) => html`<label class="sw"><input type="checkbox" role="switch" checked=${!!v} onChange=${e => { const x = e.target.checked; e.target.checked = !!v; set(x); }} ...${p}/><span>${label && html`<b>${label}</b>`}${hint && html`<span class="hint">${hint}</span>`}</span></label>`;
export const Seg = ({ v, set, opts, label, ...p }) => html`<div class="seg" role="group" aria-label=${label}>${opts.map(([k, l, c]) => html`<button type="button" class=${c || ""} aria-pressed=${String(v === k)} onClick=${() => set(k)} ...${p}>${l}</button>`)}</div>`;
export const Tabs = ({ v, set, tabs }) => html`<div class="tabs" role="tablist">${tabs.filter(Boolean).map(([k, l]) => html`<button type="button" role="tab" aria-selected=${String(v === k)} onClick=${() => set(k)}>${l}</button>`)}</div>`;
/** The log of a page: everywhere the last tab with the same name and icon. */
export const logTab = () => ["log", html`<${Ico} n="scroll-text"/>${t("Log")}`];
export const Choice = ({ v, set, opts }) => html`<div class="choice" role="group">${opts.map(([k, l, h]) => html`<button type="button" aria-pressed=${String(v === k)} onClick=${() => set(k)}><b>${l}</b><span>${h}</span></button>`)}</div>`;
/** A list: the filters above and the pages below stay in place, only the rows scroll. */
export const List = ({ bar, foot, split, rail, children }) => html`<section class=${"list" + (split ? " duo" : rail ? " railed" : "")}>${bar && html`<div class="filters">${bar}</div>`}<div class="lb">${children}</div>${foot}</section>`;
/** One line with the state, the details slide out over the page under it: on hover with a mouse, on click by touch or keyboard. */
export function Peek({ tone = "", label, line, children }) {
  const [o, so] = useState(""), tm = useRef(0), mouse = useRef(false), set = (v, ms) => { clearTimeout(tm.current); tm.current = setTimeout(() => { so(v); v === "bye" && (tm.current = setTimeout(() => so(""), 170)); }, ms); };
  useEffect(() => () => clearTimeout(tm.current), []);
  return html`<section class="peek" onPointerEnter=${e => { if (e.pointerType === "mouse") { mouse.current = true; set("on", o ? 0 : 160); } }} onPointerLeave=${e => { if (e.pointerType === "mouse") { mouse.current = false; o === "on" ? set("bye", 260) : o || clearTimeout(tm.current); } }} onKeyDown=${e => e.key === "Escape" && o === "on" && set("bye", 0)} onFocusOut=${e => { if (o === "on" && !mouse.current && !e.currentTarget.contains(e.relatedTarget)) set("bye", 0); }}>
  <button type="button" class="peek-b" aria-expanded=${o === "on"} aria-label=${label} onClick=${() => set(o === "on" && !mouse.current ? "bye" : "on", 0)}><i class=${"peek-d " + tone}></i><span class="peek-l">${line}</span><${Ico} n="chevron-down"/></button>
  ${o && html`<div class=${"peek-o " + o}><div class="peek-i">${children}</div></div>`}</section>`;
}
export const Bit = ({ l, v }) => html`<span class="bit">${l} <b class="num">${v}</b></span>`;
const SIZES = [25, 50, 100, 200];
/** State of pages. It returns to the first one when the key (the filters) changes. */
export function usePages(key) {
  const [o, so] = useState({ key, p: 0 }), [n, sn] = useState(() => { try { return SIZES.find(x => x === +localStorage.rows) || 50; } catch { return 50; } }), p = o.key === key ? o.p : 0, ref = useRef(0);
  useEffect(() => { if (ref.current !== p) { ref.current = p; document.querySelector(".list .lb")?.scrollTo(0, 0); document.querySelector(".list.duo .lb>*")?.scrollTo(0, 0); } }, [p, key]);
  return { p, n, set: x => so({ key, p: x }), size: x => { try { localStorage.rows = x; } catch { } sn(+x); so({ key, p: 0 }); }, cut: l => { const q = Math.min(p, Math.max(0, Math.ceil(l.length / n) - 1)); return l.slice(q * n, q * n + n); } };
}
/** total: number of all rows. Without it (logs) more says whether an older page exists. */
export function Pager({ s, total, more, rows = 0, sizes = SIZES }) {
  const last = total == null ? null : Math.max(0, Math.ceil(total / s.n) - 1), p = last == null ? s.p : Math.min(s.p, last), B = (i, icon, label, off) => html`<${Btn} kind="quiet" cls="s sq" icon=${icon} label=${label} disabled=${off} onClick=${() => s.set(i)}/>`;
  const near = last == null ? [p] : [...new Set([0, p - 1, p, p + 1, last])].filter(i => i >= 0 && i <= last), from = p * s.n + 1, to = last == null ? p * s.n + rows : Math.min(total, from + s.n - 1);
  return html`<nav class="pager" aria-label=${t("Pages")}><span class="dim small num grow">${total === 0 || last == null && !rows ? "" : last == null ? t("{a} to {b}", { a: nf(from), b: nf(to) }) : t("{a} to {b} of {n}", { a: nf(from), b: nf(to), n: nf(total) })}</span><label class="row small dim hide-s">${t("Rows on a page")}<${Sel} cls="w s" v=${s.n} set=${s.size} opts=${sizes}/></label>
  <div class="row pg">${B(p - 1, "chevron-left", t("Previous page"), p === 0)}${near.map((i, k) => html`${k > 0 && i - near[k - 1] > 1 && html`<span class="faint">…</span>`}<button type="button" class="num" aria-current=${i === p ? "page" : null} onClick=${() => s.set(i)}>${nf(i + 1)}</button>`)}${B(p + 1, "chevron-right", t("Next page"), last == null ? !more : p >= last)}</div></nav>`;
}
/** Text with the searched words marked. */
export function Mark({ s, q }) {
  const w = marks(q).map(x => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")); s = String(s ?? ""); if (!w.length) return s;
  return s.split(new RegExp(`(${w.join("|")})`, "gi")).map((x, i) => i % 2 ? html`<mark>${x}</mark>` : x);
}
export const Status = ({ s }) => html`<span class=${"st s" + (s === 444 ? "x" : String(s)[0])}>${s}</span>`;
export const Meter = ({ p }) => html`<div class="meter" role="meter" aria-valuenow=${Math.round(p)} aria-valuemin="0" aria-valuemax="100"><i class=${p > 90 ? "bad" : p > 75 ? "warn" : ""} style=${`width:${Math.max(1, Math.min(100, p))}%`}></i></div>`;

function useTrap(close) {
  const ref = useRef();
  useLayoutEffect(() => {
    const prev = document.activeElement, el = ref.current, f = () => [...el.querySelectorAll('button,input,select,textarea,a[href],[tabindex="0"]')].filter(x => !x.disabled && x.offsetParent);
    (el.querySelector("[data-focus]") || f().find(x => x.matches("input,select,textarea")) || f()[0])?.focus();
    const k = e => {
      if (el !== [...document.querySelectorAll("[data-layer]")].pop()) return;
      if (e.key === "Escape") { e.stopPropagation(); close(); }
      if (e.key === "Tab") { const l = f(); if (!l.length) return; if (e.shiftKey && document.activeElement === l[0]) { e.preventDefault(); l[l.length - 1].focus(); } else if (!e.shiftKey && document.activeElement === l[l.length - 1]) { e.preventDefault(); l[0].focus(); } }
    };
    document.addEventListener("keydown", k); return () => { document.removeEventListener("keydown", k); prev?.focus?.(); };
  }, []); return ref;
}
/** A click next to the window never closes it, work in it would be lost. The cross, the buttons and Escape do. */
export function Layer({ kind = "modal", lay, title, close, children, foot, width, cls = "" }) {
  const ref = useTrap(close);
  return html`<div class="veil"><div ref=${ref} data-layer class=${kind + " " + cls} role="dialog" aria-modal="true" aria-label=${title} style=${width ? `--w:${width}px` : ""}>${title && html`<div class="oh"><h2>${title}${lay && html` <${Lay} n=${lay}/>`}</h2><${Btn} kind="quiet" cls="sq" icon="x" label=${t("Close")} onClick=${close}/></div>`}${title ? html`<div class="ob">${children}</div>` : children}${foot && html`<div class="of">${foot}</div>`}</div></div>`;
}
let push = () => { }, ask = () => { };
export const toast = (text, act) => push({ text, act, id: ++uid });
export const fail = e => { if (!e?.quiet) push({ text: (e?.message || String(e)) + (e?.detail ? "\n" + e.detail : ""), bad: true, id: ++uid }); };
/** The coloured line at the bottom shows how long it stays; the time stops under the mouse and while something inside has the focus. */
function Toast({ x, off }) {
  const ms = x.bad ? 20000 : x.act ? 11000 : 4500, left = useRef(ms), [hold, sh] = useState(false);
  useEffect(() => { if (hold) return; const at = Date.now(), i = setTimeout(off, left.current); return () => { clearTimeout(i); left.current = Math.max(800, left.current - (Date.now() - at)); }; }, [hold]);
  return html`<div class=${"toast " + (x.bad ? "bad" : "") + (hold ? " hold" : "")} onMouseEnter=${() => sh(true)} onMouseLeave=${() => sh(false)} onFocusIn=${() => sh(true)} onFocusOut=${() => sh(false)}><${Ico} n=${x.bad ? "circle-alert" : "circle-check"}/><div class="grow">${x.text}</div>${x.act && html`<${Btn} cls="s" icon=${x.act.icon || "undo-2"} onClick=${() => { off(); x.act.run(); }}>${x.act.label}</${Btn}>`}<${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Close")} onClick=${off}/><i class="tl" style=${`animation-duration:${ms}ms`}></i></div>`;
}
export function Toasts() {
  const [l, sl] = useState([]); push = x => sl(o => [...o.slice(-3), x]);
  return html`<div class="toasts" role="status" aria-live="polite">${l.map(x => html`<${Toast} key=${x.id} x=${x} off=${() => sl(o => o.filter(y => y.id !== x.id))}/>`)}</div>`;
}
const dialog = o => new Promise(r => ask({ ...o, r }));
/** confirm({title, text, yes, danger}) resolves to true or false. */
export const confirm = o => dialog({ kind: "ask", ...o });
export const askPassword = () => dialog({ kind: "pw" });
/** Shows what will change in the files. Resolves to true when it should be done. */
/** A card that can be clicked anywhere, not only on its button. What has its own action inside keeps it. */
export const hit = fn => fn ? { "data-hit": "", onClick: e => { if (!e.defaultPrevented && !e.target.closest("a,button,input,select,textarea,summary,label,.bt,.veil") && !String(getSelection())) fn(); } } : {};
export const review = (res, o = {}) => dialog({ kind: "diff", res, ...o });
/** Runs long work in a window with its steps. It can be closed, the work goes on. steps: {key: text}; look: where the server is; run: the work; say(result): text of the end. */
export const working = o => dialog({ kind: "work", ...o });
function Work({ o, close }) {
  const [x, sx] = useState({ pct: 0, step: Object.keys(o.steps)[0] }), [end, se] = useState(null), on = useRef(true), keys = Object.keys(o.steps), at = end?.ok ? keys.length : keys.indexOf(x.step);
  useEffect(() => { let go = true; const top = { pct: 0 }; (async () => { while (go) { await new Promise(r => setTimeout(r, 700)); try { const r = await o.look(); if (go && r.step && on.current) { top.pct = Math.max(top.pct, r.pct || 0); sx({ step: r.step, pct: top.pct }); } } catch { /* the next question may pass */ } } })();
    o.work().then(r => { go = false; on.current && se({ ok: true, text: o.say?.(r) }); o.r(r); }, e => { go = false; on.current ? se({ text: e.message }) : fail(e); o.r(null); });
    return () => { on.current = false; }; }, []);
  return html`<${Layer} title=${o.title} width=${560} close=${close} foot=${html`<span class="grow small dim">${!end && t("You can close this window, the work continues.")}</span><${Btn} kind=${end ? "primary" : ""} onClick=${close}>${t("Close")}</${Btn}>`}>
    <div class="prog"><div class="row"><span class="grow">${end ? end.ok ? t("Done") : t("It was not changed") : o.steps[x.step]}</span><b class="num">${end?.ok ? 100 : x.pct} %</b></div><div class=${"track" + (end && !end.ok ? " bad" : "")} role="progressbar" aria-label=${o.title} aria-valuemin="0" aria-valuemax="100" aria-valuenow=${end?.ok ? 100 : x.pct}><i style=${`width:${end?.ok ? 100 : x.pct}%`}></i></div></div>
    <ol class="wsteps">${keys.map((k, i) => { const c = i < at ? "ok" : i > at ? "" : end ? "bad" : "now"; return html`<li key=${k} class=${c} aria-current=${c === "now" ? "step" : null}><${Ico} n=${c === "ok" ? "circle-check" : c === "bad" ? "circle-alert" : c === "now" ? "refresh-cw" : "minus"}/>${o.steps[k]}</li>`; })}</ol>
    ${end && (end.text || end.ok) && html`<${Note} kind=${end.ok ? "good" : "bad"}>${end.text || t("Done")}</${Note}>`}</${Layer}>`;
}
function Password({ done }) {
  const [p, sp] = useState(""), [e, se] = useState(""), [b, sb] = useState(false), ok = async ev => { ev.preventDefault(); sb(true); try { await api("/sudo", { password: p }, true); done(true); } catch (x) { se(x.message); sb(false); } };
  return html`<${Layer} title=${t("Enter your password again")} width=${440} close=${() => done(false)}><form class="stack" onSubmit=${ok}><p class="dim">${t("This change could open the server to others or lock you out. The password is then remembered for 15 minutes.")}</p><${Field} label=${t("Password")} hint=${e && html`<span class="bad">${e}</span>`}><input class="in" type="password" autocomplete="current-password" value=${p} onInput=${x => sp(x.target.value)}/></${Field}><div class="row end"><${Btn} onClick=${() => done(false)}>${t("Cancel")}</${Btn}><${Btn} type="submit" kind="primary" busy=${b} disabled=${!p}>${t("Continue")}</${Btn}></div></form></${Layer}>`;
}
export function Dialogs() {
  const [l, sl] = useState([]); ask = o => sl(x => [...x, { ...o, id: ++uid }]); const o = l[l.length - 1]; if (!o) return null;
  const done = v => { sl(x => x.filter(y => y !== o)); o.r(v); };
  if (o.kind === "work") return html`<${Work} key=${o.id} o=${o} close=${() => sl(x => x.filter(y => y !== o))}/>`;
  if (o.kind === "pw") return html`<${Password} key=${o.id} done=${done}/>`;
  const foot = html`<span class="grow"></span><${Btn} onClick=${() => done(false)}>${o.no || t("Cancel")}</${Btn}><${Btn} kind=${o.danger ? "danger" : "primary"} data-focus onClick=${() => done(true)}>${o.yes || t("Apply")}</${Btn}>`;
  if (o.kind === "diff") return html`<${Layer} key=${o.id} title=${o.title || t("Check the change")} width=${980} close=${() => done(false)} foot=${foot}><p class="dim">${o.text || t("nginx has already tried this on a copy and accepts it. The sites keep running while it is loaded.")}</p>${o.extra}<${Changes} l=${o.res.changed}/></${Layer}>`;
  return html`<${Layer} key=${o.id} title=${o.title} width=${480} close=${() => done(false)} foot=${foot}><div class="dim any stack-s" style="white-space:pre-line">${o.text}</div></${Layer}>`;
}
export const Diff = ({ text }) => html`<div class="diff" tabindex="0">${(text || "").split("\n").slice(2).map(l => html`<div class=${l[0] === "+" ? "a" : l[0] === "-" ? "d" : l[0] === "@" ? "h" : ""} style=${`--n:${/^[+ -]( *)/.exec(l)?.[1].length || 0}`}><i>${"+-".includes(l[0]) ? l[0] : ""}</i><span>${(l[0] === "@" ? l : l.slice(1).trimStart()) || " "}</span></div>`)}</div>`;
export const Changes = ({ l }) => l.map(x => html`<div class="stack-s" key=${x.path}><div class="row"><b class="mono any">${x.path}</b>${x.state !== "changed" && html`<span class=${"tag " + (x.state === "new" ? "good" : "bad")}>${x.state === "new" ? t("new file") : t("deleted file")}</span>`}</div><${Diff} text=${x.diff}/></div>`);
/** Saves a change of nginx: tries it, shows the differences, applies it and offers to take it back. Resolves to the result or null. */
export async function save(path, body, { quick, done, title, danger, yes, text, extra } = {}) {
  if (!quick) { const r = await api(path, { ...body, dry: true }); if (!r.changed.length) { toast(t("Nothing has changed")); return r; } if (!await review(r, { title, danger, yes, text, extra: extra?.(r) })) return null; }
  const r = await api(path, body), id = r.id;
  toast(done || t("Saved and running"), id && S.me?.role === "admin" ? { label: t("Undo"), run: async () => { try { await api("/history/back", { id, mode: "undo" }); toast(t("The change was taken back")); dispatchEvent(new Event("spa-reload")); } catch (e) { fail(e); } } } : null);
  return r;
}
export function useApi(fn, deps = [], every) {
  const [s, ss] = useState({ data: null, error: null, loading: true }), run = useRef(0);
  const load = quiet => { const k = ++run.current; quiet !== true && ss(o => ({ ...o, loading: true })); return Promise.resolve().then(fn).then(data => k === run.current && ss({ data, error: null, loading: false }), error => k === run.current && ss(o => ({ data: quiet === true ? o.data : null, error, loading: false }))); };
  useEffect(() => { load(); const f = () => load(true); addEventListener("spa-reload", f); const i = every && setInterval(() => !document.hidden && load(true), every); return () => { removeEventListener("spa-reload", f); clearInterval(i); run.current++; }; }, deps);
  return { ...s, reload: load };
}
export const State = ({ s, children }) => s.data ? children(s.data) : s.error ? html`<${Note} kind="bad"><p>${s.error.message}</p><div><${Btn} cls="s" icon="refresh-cw" onClick=${s.reload}>${t("Try again")}</${Btn}></div></${Note}>` : html`<${Load}/>`;
export function Code({ v, set, readonly, label }) {
  const n = (v || "").split("\n").length;
  return html`<div class="code"><pre aria-hidden="true">${Array.from({ length: n }, (_, i) => i + 1).join("\n")}</pre><textarea aria-label=${label || t("Text of the file")} rows=${n} readonly=${readonly} spellcheck="false" autocapitalize="off" value=${v} onInput=${e => set(e.target.value)} onKeyDown=${e => { if (e.key === "Tab" && !e.shiftKey && !e.altKey && !readonly) { e.preventDefault(); const a = e.target; a.setRangeText("    ", a.selectionStart, a.selectionEnd, "end"); set(a.value); } }}></textarea></div>`;
}
export const copy = async s => { try { await navigator.clipboard.writeText(s); toast(t("Copied")); } catch { fail(new Error(t("The browser did not allow copying"))); } };
export function saveFile(name, data, type = "application/octet-stream") { const a = document.createElement("a"), u = URL.createObjectURL(new Blob([data], { type })); a.href = u; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(u), 5000); }
/** More files at once, as Base64. */
export const pickFiles = accept => new Promise(r => { const i = document.createElement("input"); i.type = "file"; i.multiple = true; i.accept = accept; i.onchange = () => r(Promise.all([...i.files].map(f => new Promise((ok, no) => { const x = new FileReader(); x.onload = () => ok({ name: f.name, data: String(x.result).split(",")[1] || "" }); x.onerror = no; x.readAsDataURL(f); })))); i.click(); });
export const pickFile = accept => new Promise(r => { const i = document.createElement("input"); i.type = "file"; i.accept = accept; i.onchange = () => r(i.files[0]); i.click(); });
/** Runs an action once at a time and shows its error. */
export function useBusy() { const [b, sb] = useState(""); return [b, (k, f) => async () => { if (b) return; sb(k || "x"); try { await f(); } catch (e) { fail(e); } sb(""); }]; }

/** Requests over time: passed below, refused above. */
export function Chart({ d, height = 190, zoom }) {
  const ref = useRef(), [w, sw] = useState(900), [at, sa] = useState(null);
  useLayoutEffect(() => { const o = new ResizeObserver(() => ref.current && sw(ref.current.clientWidth)); o.observe(ref.current); return () => o.disconnect(); }, []);
  const n = Math.max(2, Math.floor((d.now - d.since) / d.step) + 1), by = Object.fromEntries(d.series.map(x => [x.t, x])), pts = Array.from({ length: n }, (_, i) => { const x = by[d.since + i * d.step], stop = x ? x.geo + x.limited + x.waf + x.bots + x.other : 0; return { t: d.since + i * d.step, stop, pass: x ? x.total - stop : 0 }; });
  const max = Math.max(4, ...pts.map(p => p.pass + p.stop)), L = 46, B = 24, H = height, pw = w - L, bw = pw / n, y = v => (H - B) * (1 - v / max), ticks = [0, .5, 1].map(k => Math.round(max * k));
  const lab = s => d.step >= 86400 ? dt(s, { day: "numeric", month: "numeric" }) : d.now - d.since > 90000 ? dt(s, { weekday: "short", hour: "2-digit", minute: "2-digit" }) : dt(s, { hour: "2-digit", minute: "2-digit" }), every = Math.ceil(n / Math.max(2, Math.floor(pw / 110)));
  return html`<div class=${"chart" + (zoom ? " zoom" : "")} ref=${ref} onMouseLeave=${() => sa(null)} onClick=${() => zoom && at !== null && zoom(pts[at].t, pts[at].t + d.step)}><svg height=${H} viewBox=${`0 0 ${w} ${H}`} role="img" aria-label=${t("Requests over time")} onMouseMove=${e => { const r = ref.current.getBoundingClientRect(), i = Math.floor((e.clientX - r.left - L) / bw); sa(i >= 0 && i < n ? i : null); }}>
    ${ticks.map(v => html`<line class="gl" x1=${L} x2=${w} y1=${y(v)} y2=${y(v)}/><text x=${L - 8} y=${y(v) + 4} text-anchor="end">${nf(v, { notation: "compact" })}</text>`)}
    ${pts.map((p, i) => html`${p.pass > 0 && html`<rect class="a-pass" x=${L + i * bw + bw * .12} width=${Math.max(1, bw * .76)} y=${y(p.pass)} height=${Math.max(1, y(0) - y(p.pass))} rx=${Math.min(3, bw * .2)}/>`}${p.stop > 0 && html`<rect class="a-stop" x=${L + i * bw + bw * .12} width=${Math.max(1, bw * .76)} y=${y(p.pass + p.stop) - (p.pass ? 2 : 0)} height=${Math.max(1.5, y(p.pass) - y(p.pass + p.stop))} rx=${Math.min(3, bw * .2)}/>`}${i % every === 0 && html`<text x=${L + i * bw + bw / 2} y=${H - 5} text-anchor=${i ? "middle" : "start"}>${lab(p.t)}</text>`}`)}
    ${at !== null && html`<line class="hv" x1=${L + at * bw + bw / 2} x2=${L + at * bw + bw / 2} y1="0" y2=${H - B}/>`}</svg>
    ${at !== null && html`<div class="tip" style=${`top:0;${at > n / 2 ? `right:${w - L - at * bw + 8}px` : `left:${L + (at + 1) * bw + 8}px`}`}><div class="faint">${dt(pts[at].t)}</div><div><span class="dot good"></span> ${t("passed")} <b class="num">${nf(pts[at].pass)}</b></div><div><span class="dot bad"></span> ${t("refused")} <b class="num">${nf(pts[at].stop)}</b></div></div>`}</div>`;
}
export const Bars = ({ l, pick, name, max }) => { const m = max || Math.max(1, ...l.map(x => x.n)); return l.length ? html`<div class="bars">${l.map(x => { const Tg = pick ? "button" : "div"; return html`<${Tg} class="bar" key=${x.k} onClick=${pick && (() => pick(x))} style=${`--w:${100 * (x.n - (x.bad || 0)) / m}%;--b:${100 * (x.bad || 0) / m}%`}><span class="cut">${name ? name(x) : x.k}</span><span class="num b">${nf(x.n)}</span><i></i></${Tg}>`; })}</div>` : html`<${Empty}>${t("No data yet.")}</${Empty}>`; };
