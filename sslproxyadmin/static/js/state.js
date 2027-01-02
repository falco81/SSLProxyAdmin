// Shared state, the API and navigation.
import { te } from "./i18n.js";
import { learn } from "./names.js";
export const S = { me: false, over: null, pending: null, palette: false, menu: false, side: false };
const subs = new Set();
export const subscribe = f => { subs.add(f); return () => subs.delete(f); };
export const set = o => { Object.assign(S, o); subs.forEach(f => f()); };
const R = { viewer: 0, operator: 1, admin: 2 };
export const can = r => S.me && R[S.me.role] >= R[r];
let askPassword = null; export const onSudo = f => { askPassword = f; };
/** Calls the API. When the server wants the password again, asks for it and repeats the request. */
export async function api(path, body, again) {
  let r;
  try { r = await fetch("/api" + path, body === undefined ? {} : { method: "POST", headers: { "X-SPA": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
  catch { throw Object.assign(new Error(te("the server does not answer, check the connection")), { offline: true }); }
  let d; try { d = await r.json(); } catch { d = { error: "the server is starting, try again in a few seconds" }; }
  if (r.ok) { if (d.ptr) learn(d.ptr); return d; }
  if (d.code === "login" && S.me) set({ me: null });
  if (d.code === "sudo" && !again && askPassword) { if (await askPassword()) return api(path, body, true); throw Object.assign(new Error(te("the password was not entered")), { quiet: true }); }
  throw Object.assign(new Error(te(d.error || "unknown error")), d, { status: r.status });
}
export const qs = o => { const p = new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v != null)); return p.size ? "?" + p : ""; };
export const loc = () => ({ p: location.pathname.split("/").filter(Boolean).map(decodeURIComponent), q: Object.fromEntries(new URLSearchParams(location.search)) });
export let leave = { ask: null };
export async function go(u, replace) {
  if (!replace && leave.ask && !await leave.ask()) return; if (!replace) leave.ask = null;
  history[replace ? "replaceState" : "pushState"](null, "", u); if (!replace) scrollTo(0, 0); set({ side: false });
}
addEventListener("popstate", () => { leave.ask = null; set({}); });
document.addEventListener("click", e => { const a = e.target.closest("a[href^='/']"); if (a && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0 && !a.target && !a.hasAttribute("download")) { e.preventDefault(); go(a.getAttribute("href")); } });
/** Numbers in the menu and the state shown on every page. */
export async function refresh() { if (!S.me) return; try { const over = await api("/overview"); set({ over, pending: over.fw?.until ? over.fw : null }); } catch { /* shown by the page itself */ } }
/** Colors: dark (default), light or auto, which follows the system. boot.js reads the saved value before the first paint. */
export const setTheme = v => { document.documentElement.dataset.theme = v === "light" || v === "auto" && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"; try { localStorage.theme = v; } catch { } };
