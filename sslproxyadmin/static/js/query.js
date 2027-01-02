// The language of the search fields, the same as in query.py: words, "phrases", field:a,b, -not, NOT, AND, OR, ( ) and * for anything.
const TOKEN = /\s+|([()])|(-)(?=[^\s)])|("[^"]*"?)|([^\s()"]+)/y, VALUE = /"([^"]*)"?|([^\s(),"]+)|(,)/y;
/** Parts of a query with their places in the text. */
export function tokens(s, F) {
  const out = []; let i = 0; s = s || "";
  while (i < s.length) {
    TOKEN.lastIndex = i; const m = TOKEN.exec(s), a = i; i = TOKEN.lastIndex;
    if (m[1]) out.push({ k: m[1], a, b: i }); else if (m[2]) out.push({ k: "not", a, b: i, dash: true });
    else if (m[3]) { const v = m[3].replace(/^"|"$/g, ""); if (v) out.push({ k: "word", v, q: true, a, b: i }); }
    else if (m[4]) {
      const w = m[4], f = /^([A-Za-z_]+):/.exec(w);
      if (f && F && Object.hasOwn(F, f[1].toLowerCase())) {
        const vals = []; i = a + f[0].length; for (;;) { VALUE.lastIndex = i; const v = VALUE.exec(s); if (!v) break; i = VALUE.lastIndex; if (!v[3] && (v[1] || v[2])) vals.push({ v: v[1] || v[2], q: v[1] != null }); if (!v[3] && s[i] !== ",") break; }
        out.push({ k: "field", n: f[1].toLowerCase(), vals, a, b: i });
      } else out.push(w === "AND" || w === "&&" ? { k: "and", a, b: i } : w === "OR" || w === "||" ? { k: "or", a, b: i } : w === "NOT" || w === "!" ? { k: "not", a, b: i } : { k: "word", v: w, q: false, a, b: i });
    }
  } return out;
}
function tree(s, F) {
  const l = tokens(s, F).filter(x => x.k !== "field" || x.vals.length); let p = 0;
  const many = d => { const alts = []; let cur = []; while (p < l.length) { const k = l[p].k; if (k === ")") { if (d) break; p++; } else if (k === "or") { p++; alts.push(cur); cur = []; } else if (k === "and") p++; else { const x = one(d); if (x) cur.push(x); } } const r = [...alts, cur].filter(a => a.length).map(a => a.length > 1 ? { k: "and", l: a } : a[0]); return r.length > 1 ? { k: "or", l: r } : r[0]; };
  const one = d => { const x = l[p++]; if (x.k === "not") { let n = 1; while (l[p]?.k === "not") { p++; n++; } const y = ["(", "word", "field"].includes(l[p]?.k) ? one(d) : null; return y && n % 2 ? { k: "not", x: y } : y; } if (x.k === "(") { if (d > 8) return null; const y = many(d + 1); p++; return y; } return x; };
  return many(0);
}
const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), glob = (v, whole) => new RegExp(whole ? "^" + v.split("*").map(esc).join("[\\s\\S]*") + "$" : v.split("*").map(esc).join("[\\s\\S]*"), "i");
const num = v => { let m; if ((m = /^([1-9])xx$/i.exec(v))) return [m[1] * 100, m[1] * 100 + 99]; if ((m = /^(\d+(?:\.\d+)?)-(\d+(?:\.\d+)?)$/.exec(v))) return [+m[1], +m[2]]; if ((m = /^(>=?|<=?|=)?(\d+(?:\.\d+)?)$/.exec(v))) { const x = +m[2], e = 1e-9; return { ">": [x + e, Infinity], ">=": [x, Infinity], "<": [-Infinity, x - e], "<=": [-Infinity, x] }[m[1]] || [x, x]; } return null; };
/** An address as [version, number, length of the network]. */
export function addr(s) {
  const [h, n] = String(s || "").trim().split("/"); let v = 0n, big = 32;
  if (/^\d+(\.\d+){3}$/.test(h)) for (const x of h.split(".")) { if (+x > 255) return null; v = v << 8n | BigInt(x); }
  else if (h.includes(":") && /^[0-9a-f:.]+$/i.test(h)) { big = 128; const [a, b] = h.split("::"), g = x => x ? x.split(":") : [], A = g(a), B = g(b), all = b === undefined ? A : [...A, ...Array(Math.max(0, 8 - A.length - B.length)).fill("0"), ...B]; if (all.length !== 8) return null; for (const x of all) { if (!/^[0-9a-f]{1,4}$/i.test(x)) return null; v = v << 16n | BigInt("0x" + x); } }
  else return null; const len = n === undefined ? big : +n; return len >= 0 && len <= big ? [big, v, len] : null;
}
const inside = (x, n) => { x = addr(x); return !!x && x[0] === n[0] && x[2] >= n[2] && x[1] >> BigInt(x[0] - n[2]) === n[1] >> BigInt(x[0] - n[2]); };
function test(type, { v, q }) {
  const n = type === "ip" && v.includes("/") && addr(v); if (n) return x => inside(x, n);
  if (type === "num") { const r = num(v); return x => !!r && typeof x === "number" && r[0] <= x && x <= r[1]; }
  if (v.includes("*") && !q) { const g = glob(v, true); return x => g.test(String(x ?? "")); }
  const w = v.toLowerCase(); return type === "text" ? x => String(x ?? "").toLowerCase().includes(w) : x => String(x ?? "").replace(/\/(32|128)$/, "").toLowerCase() === w;
}
const val = (F, n, x) => { const v = F[n].get(x); return Array.isArray(v) ? v : [v]; };
/** A function that says whether an item of a list fits the query. */
export function matcher(s, F) {
  const make = x => {
    if (!x) return () => true; if (x.k === "and" || x.k === "or") { const l = x.l.map(make); return x.k === "and" ? i => l.every(f => f(i)) : i => l.some(f => f(i)); } if (x.k === "not") { const f = make(x.x); return i => !f(i); }
    if (x.k === "field") { const l = x.vals.map(v => test(F[x.n].type, v)); return i => val(F, x.n, i).some(v => l.some(f => f(v))); }
    const g = x.v.includes("*") && !x.q ? glob(x.v) : new RegExp(esc(x.v), "i"); return i => g.test(Object.keys(F).map(n => val(F, n, i).join(" ")).join(" "));
  }; return make(tree(s, F));
}
/** Most frequent values of a field in a list. */
export function counts(l, F, n) { const c = new Map(); for (const i of l) for (const v of val(F, n, i)) if (v !== "" && v != null) c.set(v, (c.get(v) || 0) + 1); return [...c].map(([k, n]) => ({ k: String(k), n })).sort((a, b) => b.n - a.n); }
export const quote = v => /[\s(),"*]/.test(v = String(v)) ? `"${v.replace(/"/g, "")}"` : v;
const top = (s, F) => { let d = 0, or = false; const l = tokens(s, F), out = []; l.forEach((x, i) => { if (x.k === "(") d++; else if (x.k === ")") d = Math.max(0, d - 1); else if (!d) { if (x.k === "or") or = true; else if (x.k === "field") out.push({ ...x, neg: l[i - 1]?.k === "not" ? l[i - 1] : null }); } }); return { or, l: out }; };
/** The only value of a field that every result must have; with "-" before it when it must not have it. */
export function get(s, F, n) { const { or, l } = top(s, F), x = l.filter(y => y.n === n); return !or && x.length === 1 && x[0].vals.length ? (x[0].neg ? "-" : "") + x[0].vals.map(v => v.v).join(",") : ""; }
/** The query with another value of one field. An empty value removes it, "-value" excludes it. */
export function put(s, F, n, v) {
  const { or, l } = top(s, F); let r = s || "";
  if (or) r = `(${r.trim()})`; else for (const x of l.filter(y => y.n === n).reverse()) r = r.slice(0, x.neg ? x.neg.a : x.a) + r.slice(x.b);
  v = String(v ?? ""); const no = v[0] === "-" && v.length > 1; return [r.replace(/\s+/g, " ").trim(), v && `${no ? "-" : ""}${n}:${quote(no ? v.slice(1) : v)}`].filter(Boolean).join(" ");
}
/** put for values that are already a part of a query, for example 4,5 or >1000. */
export const raw = (s, F, n, v) => [put(s, F, n, ""), v && `${v[0] === "-" ? "-" + n + ":" + v.slice(1) : n + ":" + v}`].filter(Boolean).join(" ");
/** Words to mark in results. */
export function marks(s) {
  return tokens(s).filter((x, i, l) => x.k === "word" && l[i - 1]?.k !== "not").flatMap(x => x.q ? [x.v] : /^[a-z_]+:./i.test(x.v) ? x.v.replace(/^[a-z_]+:/i, "").split(",") : [x.v]).flatMap(x => x.split("*")).filter(x => x.length > 1 && !/^[<>=]/.test(x));
}
