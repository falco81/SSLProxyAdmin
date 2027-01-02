// English source texts are the keys. Messages of the server are translated the same way; {} in a key stands for any text.
import { CS, CS_N } from "./cs.js";
let L = document.documentElement.lang === "cs" ? "cs" : "en";
export const lang = () => L;
export const setLang = v => { L = v === "cs" ? "cs" : "en"; document.documentElement.lang = L; };
const fill = (s, o) => o ? s.replace(/\{(\w+)\}/g, (m, k) => k in o ? o[k] : m) : s;
export const t = (s, o) => fill(L === "cs" ? CS[s] ?? s : s, o);
const cap = s => s && !s.startsWith("nginx") ? s[0].toUpperCase() + s.slice(1) : s;
let pats;
/** A message of the server. */
export function te(s) {
  s = String(s ?? ""); if (L !== "cs") return cap(s);
  const hit = CS[s]; let r = hit;
  if (!hit) {
    pats ??= Object.keys(CS).filter(k => k.includes("{}")).map(k => [new RegExp("^" + k.split("{}").map(x => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("([\\s\\S]*?)") + "$"), CS[k]]);
    for (const [re, v] of pats) { const m = re.exec(s); if (m) { let i = 1; r = v.replace(/\{\}/g, () => m[i++]); break; } }
  }
  r = r || s; return cap(r);
}
const EN_N = { request: ["request", "requests"], site: ["site", "sites"], country: ["country", "countries"], second: ["second", "seconds"], minute: ["minute", "minutes"], hour: ["hour", "hours"], day: ["day", "days"], file: ["file", "files"], package: ["package", "packages"], rule: ["rule", "rules"], event: ["event", "events"], exception: ["exception", "exceptions"], attack: ["attack", "attacks"], version: ["version", "versions"], connection: ["connection", "connections"], signature: ["signature", "signatures"], list: ["list", "lists"] };
export const nf = (n, o) => new Intl.NumberFormat(L, o).format(n);
export const short = n => n < 10000 ? nf(n) : nf(n, { notation: "compact", maximumFractionDigits: 1 });
/** Number with the right form of the word. */
export const tn = (n, w) => `${nf(n)} ${L === "cs" ? CS_N[w][n === 1 ? 0 : n > 1 && n < 5 ? 1 : 2] : EN_N[w][n === 1 ? 0 : 1]}`;
// The clock of the application: one zone and format for everybody, set in Settings. The browser knows summer and winter time of the zone.
let C = { zone: "Europe/Prague", h12: false };
export const clock = () => C;
export const setClock = c => { try { new Intl.DateTimeFormat("en", { timeZone: c.zone }); C = c; } catch { C = { ...C, h12: !!c?.h12 }; } };
export const dt = (s, o) => new Date(s * 1000).toLocaleString(L, { timeZone: C.zone, hourCycle: C.h12 ? "h12" : "h23", ...(o || { day: "numeric", month: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit" }) });
/** Time in the zone of the application for a field of a form, 2027-01-31T18:30, and back to seconds. */
export const wall = s => { const p = Object.fromEntries(new Intl.DateTimeFormat("en-CA", { timeZone: C.zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).formatToParts(s * 1000).map(x => [x.type, x.value])); return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`; };
export const unwall = w => { const u = Date.parse(w + "Z") / 1000; if (!Number.isFinite(u)) return 0; let s = u; for (let i = 0; i < 2; i++) s += u - Date.parse(wall(s) + "Z") / 1000; return s; };
export const hm = s => dt(s, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
/** "21:05" of the server in the chosen format. */
export const hhmm = s => /^\d\d:\d\d$/.test(s || "") ? dt(Date.UTC(2024, 0, 1, +s.slice(0, 2), +s.slice(3)) / 1000, { hour: "2-digit", minute: "2-digit", timeZone: "UTC" }) : s;
const unit = d => d < 90 ? [Math.round(d), "second"] : d < 5400 ? [Math.round(d / 60), "minute"] : d < 129600 ? [Math.round(d / 3600), "hour"] : [Math.round(d / 86400), "day"];
export const ago = s => { const d = Date.now() / 1000 - s, [n, u] = unit(Math.abs(d)); return new Intl.RelativeTimeFormat(L, { numeric: "auto" }).format(d < 0 ? n : -n, u); };
export const dur = d => { const [n, u] = unit(d); return new Intl.NumberFormat(L, { style: "unit", unit: u, unitDisplay: "long" }).format(n); };
export const size = n => { const u = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"]; let i = 0; while (n >= 1000 && i < 4) { n /= 1024; i++; } return new Intl.NumberFormat(L, { style: "unit", unit: u[i], maximumFractionDigits: n < 10 && i ? 1 : 0 }).format(n); };
export const land = c => { if (!/^[A-Z]{2}$/.test(c || "")) return t("Unknown country"); try { return new Intl.DisplayNames([L], { type: "region" }).of(c); } catch { return c; } };
