// Names of addresses from DNS. Known ones come with the data, the rest appears a moment later; nothing waits for them.
import { html, useState, useEffect } from "../vendor/preact-htm.js";
const N = new Map(), subs = new Map(), tries = new Map(); let timer = null, want = new Set();
export const bareIp = s => String(s || "").replace(/^(.*:.*)\/128$|^([^:]*)\/32$/, "$1$2");
/** Names that came with an answer of the server. */
export function learn(o) { for (const [ip, n] of Object.entries(o)) if (n !== null) { tries.delete(ip); if (N.get(ip) !== n) { N.set(ip, n); subs.get(ip)?.forEach(f => f(n)); } } }
async function look() {
  timer = null; const l = [...want].filter(x => !N.has(x) && subs.has(x)).slice(0, 200); want = new Set([...want].filter(x => !l.includes(x) && !N.has(x) && subs.has(x))); if (!l.length) return;
  try { const r = await fetch("/api/names?ips=" + encodeURIComponent(l.join(","))); if (!r.ok) return; learn((await r.json()).ptr); } catch { return; }
  let t = 0; l.forEach(x => { if (N.has(x)) return; const n = (tries.get(x) || 0) + 1; tries.set(x, n); if (n < 7) { want.add(x); t = Math.max(t, n); } });
  if (want.size && !timer) timer = setTimeout(look, 250 * 2 ** Math.max(0, t - 1));
}
/** The registered domain is the part that says whose the machine is. */
export function parts(n) { const p = n.split("."), k = p.length > 2 && p[p.length - 1].length === 2 && /^(com?|net|org|gov|edu|ac|or|ne)$/.test(p[p.length - 2]) ? 3 : 2; return p.length > k ? [p.slice(0, -k).join(".") + ".", p.slice(-k).join(".")] : ["", n]; }
export function usePtr(ip) {
  const a = bareIp(ip), [, sf] = useState("");
  useEffect(() => {
    if (!/[.:]/.test(a) || a.includes("/") || N.get(a) === "" && !subs.size) return; const f = n => sf(n || " "), s = subs.get(a) || new Set(); s.add(f); subs.set(a, s);
    if (!N.has(a) && (tries.get(a) || 0) < 7) { want.add(a); timer ||= setTimeout(look, 60); }
    return () => { s.delete(f); if (!s.size) subs.delete(a); };
  }, [a]);
  return N.get(a) || "";
}
/** Name of an address, nothing when it has none. The beginning gives way when there is no room, the domain stays. */
export function Ptr({ ip, cls = "", none = "" }) {
  const n = usePtr(ip); if (!n) return none && N.get(bareIp(ip)) === "" ? html`<span class=${"ptr " + cls}><i>${none}</i></span>` : null; const [a, b] = parts(n);
  return html`<span class=${"ptr " + cls} title=${n}>${a && html`<i>${a}</i>`}<b>${b}</b></span>`;
}
