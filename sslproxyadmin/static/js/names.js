// Names of addresses from DNS. Known ones come with the data, the rest appears a moment later; nothing waits for them.
import { html, useState, useEffect } from "../vendor/preact-htm.js";
import { parse } from "./net.js";
import { t as tr } from "./i18n.js";
const N = new Map(), subs = new Map(), tries = new Map(); let timer = null, want = new Set();
const V4 = String.raw`(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?![\w-]|\.\d|\/(?!32\b|\/))`, V6 = String.raw`(?<![\w:.-])(?:[\da-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[\da-f]{0,4})(?![\w:]|\/(?!128\b))`, ADDR = new RegExp(V4 + "|" + V6, "gi");
const LOOP = /^(127\.|0\.0\.0\.0$|::1?$)/;
/** The address alone, as the server writes it: without a port, brackets, scheme and path. Nothing for networks, names and this machine. */
export function bareIp(s) {
  s = String(s || "").trim().replace(/^\w+:\/\//, "").replace(/^\[([^\]]*)\].*$/, "$1").replace(/^([\d.]+)(:\d+)?(\/(?!\d).*|\/32)?$/, "$1").replace(/\/128$/, ""); const a = parse(s);
  return !a || LOOP.test(s) ? "" : a[0] === 4 ? s : new URL(`http://[${s}]/`).hostname.slice(1, -1);
}
/** All addresses in a text, each once. */
export const ipsIn = s => [...new Set((String(s || "").slice(0, 20000).match(ADDR) || []).map(bareIp).filter(Boolean))];
/** Names that came with an answer of the server. */
export function learn(o) { for (const [ip, n] of Object.entries(o)) if (n !== null) { tries.delete(ip); if (N.get(ip) !== n) { N.set(ip, n); subs.get(ip)?.forEach(f => f(n)); } } }
async function look() {
  timer = null; const l = [...want].filter(x => !N.has(x) && subs.has(x)).slice(0, 200); want = new Set([...want].filter(x => !l.includes(x) && !N.has(x) && subs.has(x))); if (!l.length) return;
  try { const r = await fetch("/api/names?ips=" + encodeURIComponent(l.join(","))); if (!r.ok) return; learn((await r.json()).ptr); } catch { return; }
  let t = 0; l.forEach(x => { if (N.has(x)) return; const n = (tries.get(x) || 0) + 1; tries.set(x, n); if (n < 7) { want.add(x); t = Math.max(t, n); } else subs.get(x)?.forEach(f => f()); });
  if (want.size && !timer) timer = setTimeout(look, 250 * 2 ** Math.max(0, t - 1));
}
/** The registered domain is the part that says whose the machine is. */
export function parts(n) { const p = n.split("."), k = p.length > 2 && p[p.length - 1].length === 2 && /^(com?|net|org|gov|edu|ac|or|ne)$/.test(p[p.length - 2]) ? 3 : 2; return p.length > k ? [p.slice(0, -k).join(".") + ".", p.slice(-k).join(".")] : ["", n]; }
/** A function that gives names of these addresses. The component is drawn again when one appears. */
export function usePtrs(l) {
  const k = l.join(" "), [, sf] = useState(0);
  useEffect(() => {
    const f = () => sf(x => x + 1), all = k.split(" ").filter(Boolean);
    for (const a of all) { const s = subs.get(a) || new Set(); s.add(f); subs.set(a, s); if (!N.has(a) && (tries.get(a) || 0) < 7) { want.add(a); timer ||= setTimeout(look, 60); } }
    return () => all.forEach(a => { const s = subs.get(a); s?.delete(f); if (s && !s.size) subs.delete(a); });
  }, [k]);
  return a => N.get(a);
}
/** The name is never shortened. When it does not fit, it continues on the next line after a dot. */
const whole = n => { const [a, b] = parts(n), w = x => x.split(/(?<=\.)/).flatMap((y, i) => i ? [html`<wbr/>`, y] : [y]); return html`${a && html`<i>${w(a)}</i><wbr/>`}<b>${w(b)}</b>`; };
/** The line under an address: its name, or why there is none. It is always there, so rows have the same height. */
const line = (a, n) => n ? whole(n) : html`<i class="no">${n === "" || (tries.get(a) || 0) >= 7 ? tr("no name in DNS") : "\u00a0"}</i>`;
/** Name of an address on its own line. Nothing for a name of a server, it has one already. */
export function Ptr({ ip }) {
  const a = bareIp(ip), n = usePtrs([a])(a), s = String(ip || "").trim().replace(/^\w+:\/\//, "").replace(/^\[([^\]]*)\].*$/, "$1");
  return a ? html`<span class="ptr">${line(a, n)}</span>` : /^[\da-f:.]+\/\d+$/i.test(s) ? html`<span class="ptr"><i class="no">${tr("whole network")}</i></span>` : LOOP.test(s.replace(/^([\d.]+):\d+$/, "$1")) ? html`<span class="ptr"><i class="no">${tr("this server")}</i></span>` : null;
}
/** Names of all addresses in a text or a field. One address alone is not repeated. */
export function Names({ s }) {
  const l = ipsIn(s), g = usePtrs(l), one = l.length === 1 && bareIp(s) === l[0];
  return l.length ? html`<span class=${"ptrs" + (one ? "" : " many")}>${l.map(a => html`<span class="ptr" key=${a}>${!one && html`<span class="mono">${a}</span>`}${line(a, g(a))}</span>`)}</span>` : null;
}
/** The name divided into lines for a drawing, where text does not wrap. */
export function lines(n, max = 34) { const out = [""]; for (const x of (n || "").split(/(?<=[.-])/)) for (const y of x.match(new RegExp(`.{1,${max}}`, "g")) || []) out[out.length - 1].length + y.length > max ? out.push(y) : out[out.length - 1] += y; return out.filter(Boolean); }
