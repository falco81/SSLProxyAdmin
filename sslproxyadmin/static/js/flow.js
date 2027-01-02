// The moving picture of requests: in the overview, at ports and groups of servers and at blocked addresses. Six looks, one for the whole application.
// Only the movement is drawn here, on a canvas. Texts and links lie over it as ordinary elements.
import { html, useRef, useEffect } from "../vendor/preact-htm.js";
import { t } from "./i18n.js";
import { S } from "./state.js";

export const LOOKS = () => [["stream", t("Stream"), t("The width shows the amount. In front of a server that is down it stops and turns red.")], ["particles", t("Particles"), t("Dots are requests. They bounce red off a server that is down.")], ["metro", t("Metro"), t("Lines and trains, the calmest one. The way to a server that is down is closed.")], ["fibres", t("Optical fibres"), t("Light runs in fibres. They tear and spark at a server that is down.")], ["conveyor", t("Conveyor"), t("Packages ride to the servers and pile up at one that is down.")], ["pulse", t("Pulse"), t("Every way has its heartbeat. A server that is down is a flat red line.")]];
const DEFAULT = "particles";

const SHADES = {
  dark: { shine: "236,255,249", beltLow: "#07282a", belt: "#2b6660", beltBad: "#57302d", beltSpare: "#21464a", box: "#d8fff3", srv: "#3f8a7f", srvBad: "#8c4038", srvSpare: "#33575a", train: "#06302a", spark: "#ffcb61", core: "#ffffff", glow: "lighter" },
  light: { shine: "255,255,255", beltLow: "#7fa9a0", belt: "#a5cdc4", beltBad: "#e5b3a8", beltSpare: "#c2d5d1", box: "#0b7a61", srv: "#2f9c85", srvBad: "#cf5540", srvSpare: "#93aeaa", train: "#ffffff", spark: "#b56a00", core: "#00503e", glow: "source-over" } };
const TOKENS = { pass: "--pass", dot: "--pass-ink", bad: "--stop", ink: "--ink", ink3: "--ink3", line: "--line2", geo: "--geo-f", other: "--other", limit: "--limit", bots: "--info", waf: "--waf" };
let C = {}, theme = "";
const colors = () => { const now = document.documentElement.dataset.theme || "dark"; if (now === theme) return; theme = now; const s = getComputedStyle(document.documentElement); C = { ...SHADES[now === "light" ? "light" : "dark"] }; for (const k in TOKENS) C[k] = s.getPropertyValue(TOKENS[k]).trim(); };

const rnd = i => { const x = Math.sin(i * 127.1 + 11.7) * 43758.5453; return x - Math.floor(x); }, ease = v => v * v * (3 - 2 * v), mix = (a, b, k) => a + (b - a) * k, lim = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v)), TAU = Math.PI * 2;
const rgba = (h, a) => { const n = parseInt(h.length === 4 ? [...h.slice(1)].map(x => x + x).join("") : h.slice(1, 7), 16); return `rgba(${n >> 16},${n >> 8 & 255},${n & 255},${a})`; };
/* A scene is {W, H, R: ways, G: gates, mid, tall: height of the common part, bg}. A way runs in the common part between a and b from x0, leaves it at x1
   and ends at x2 between c and d. st: ok, bad, spare (nothing runs there now), off. n: how much runs there. drop: refused, it falls down. */
const turn = r => (r.x2 - r.x1) * (r.drop ? 1.9 : 1.08), U1 = r => (r.x1 - r.x0) / (r.x1 - r.x0 + turn(r)), stop = r => mix(U1(r), 1, .55), len = r => r.x2 - r.x0, end = r => (r.c + r.d) / 2;
/** A point of a way: u from 0 to 1 along it, k from 0 to 1 across it. */
const at = (r, u, k = .5) => { const A = r.x1 - r.x0, B = turn(r), x = u * (A + B), y = mix(r.a, r.b, k); if (x <= A) return [r.x0 + x, y]; const v = (x - A) / B, e = mix(r.c, r.d, k); return r.drop ? [r.x1 + (r.x2 - r.x1 - (k - .5) * 14) * Math.sin(v * Math.PI / 2), y + (e - y) * (1 - Math.cos(v * Math.PI / 2))] : [mix(r.x1, r.x2, v), mix(y, e, ease(v))]; };
const steps = (u0, u1) => Math.max(8, Math.ceil(80 * (u1 - u0)));
const trace = (c, r, k, u0 = 0, u1 = 1, f) => { const n = steps(u0, u1); c.beginPath(); for (let i = 0; i <= n; i++) { const u = mix(u0, u1, i / n), p = at(r, u, k), q = f ? f(p[0], p[1], u) : p; i ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1]); } };
const ribbon = (c, r, u0 = 0, u1 = 1, join) => { const n = steps(u0, u1); join || c.beginPath(); for (let i = 0; i <= n; i++) { const p = at(r, mix(u0, u1, i / n), 0); i ? c.lineTo(p[0], p[1]) : c.moveTo(p[0], p[1]); } for (let i = n; i >= 0; i--) { const p = at(r, mix(u0, u1, i / n), 1); c.lineTo(p[0], p[1]); } c.closePath(); };
const stroke = (c, col, w, dash) => { c.strokeStyle = col; c.lineWidth = w; dash && c.setLineDash(dash); c.stroke(); dash && c.setLineDash([]); };
const ball = (c, x, y, r, col) => { c.beginPath(); c.arc(x, y, r, 0, TAU); c.fillStyle = col; c.fill(); };
const ring = (c, x, y, T, col, r = 5) => { const p = T * .8 % 1; c.beginPath(); c.arc(x, y, r + p * 12, 0, TAU); stroke(c, rgba(col, .8 * (1 - p)), 2); ball(c, x, y, r, col); };
/** The light of a server at the end of its way, gray when its state is not known. */
const lamp = (c, r, T) => { if (r.bare) return; const x = r.x2 + 9, y = end(r); r.st === "bad" ? ring(c, x, y, T, C.bad) : ball(c, x, y, 5, r.part ? C.geo : r.st === "ok" && !r.dim ? C.pass : C.ink3); };
const lamps = (c, s, T) => { for (const r of s.R) if (!r.drop) lamp(c, r, T); };
const runs = r => r.n > 0 && (r.st === "ok" || r.st === "bad");

const DRAW = {
  stream(c, s, T) {
    const ok = s.R.filter(r => runs(r) && r.st === "ok" && !r.drop), bad = s.R.filter(r => runs(r) && r.st === "bad"), drop = s.R.filter(r => r.drop);
    for (const r of s.R) if (!runs(r) && r.st !== "off") { trace(c, r, .5, r.lone ? 0 : U1(r) + .03); stroke(c, r.st === "bad" ? C.bad : C.ink3, 2, [4, 7]); }
    for (const r of drop) { const x = c.createLinearGradient(r.x1 - 20, 0, r.x1 + 34, 0), y = c.createLinearGradient(0, r.b, 0, r.c); x.addColorStop(0, C.pass); x.addColorStop(1, r.col); ribbon(c, r, U1(r)); c.fillStyle = x; c.fill(); y.addColorStop(.45, rgba(s.bg, 0)); y.addColorStop(1, s.bg); c.fillStyle = y; c.fill(); stroke(c, y, 1); }
    c.beginPath(); for (const r of ok) ribbon(c, r, 0, 1, true); for (const r of drop) ribbon(c, r, 0, U1(r), true); for (const r of bad) ribbon(c, r, 0, U1(r), true);
    c.fillStyle = C.pass; c.fill(); stroke(c, C.pass, .9);
    for (const r of bad) { const g = c.createLinearGradient(r.x1 - 2, 0, at(r, stop(r))[0], 0); g.addColorStop(0, C.pass); g.addColorStop(1, C.bad); ribbon(c, r, U1(r) - .01, stop(r)); c.fillStyle = g; c.fill(); }
    const x0 = Math.min(...s.R.map(r => r.x0)), g = c.createLinearGradient(x0, 0, x0 + s.W, 0); for (let i = 0; i <= 40; i++) g.addColorStop(i / 40, `rgba(${C.shine},${(Math.pow(.5 + .5 * Math.sin((i / 40 * s.W / 150 - T * .55) * TAU), 3) * .42).toFixed(3)})`);
    c.beginPath(); for (const r of ok) ribbon(c, r, 0, 1, true); for (const r of [...drop, ...bad]) ribbon(c, r, 0, U1(r), true); c.fillStyle = g; c.fill();
    for (const r of bad) { ribbon(c, r, stop(r) + .02, 1); stroke(c, rgba(C.bad, .6 + .3 * Math.sin(T * 4)), 1.5, [5, 6]); }
    for (const g of s.G) { const a = c.createLinearGradient(g.x - 7, 0, g.x + 7, 0); a.addColorStop(0, rgba(s.bg, .15)); a.addColorStop(.5, rgba(s.bg, .75)); a.addColorStop(1, `rgba(${C.shine},.35)`); c.fillStyle = a; c.beginPath(); c.roundRect(g.x - 6, s.mid - s.tall / 2 - 13, 12, s.tall + 26, 6); c.fill(); }
    lamps(c, s, T);
  },
  particles(c, s, T) {
    for (const r of s.R) { if (r.st === "off") continue; if (!runs(r)) { trace(c, r, .5, r.lone ? 0 : U1(r)); stroke(c, rgba(r.st === "bad" ? C.bad : C.ink3, .8), 2, [2, 8]); } else if (!r.drop) { const u = r.st === "bad" ? U1(r) : 1; ribbon(c, r, 0, u); c.fillStyle = rgba(C.pass, .09); c.fill(); if (u < 1) { ribbon(c, r, u); c.fillStyle = rgba(C.bad, .12); c.fill(); } } }
    s.R.forEach((r, j) => { if (!runs(r)) return; const N = Math.round(lim(r.n / 4, 4, 240)), u1 = U1(r), br = stop(r), A = len(r);
      for (let i = 0; i < N; i++) { const q = j * 997 + i; let u = (rnd(q + .3) + T * (95 + rnd(q) * 70) / Math.max(A, 260)) % 1, dx = 0, dy = 0, col = u > u1 && r.drop ? r.col : C.dot, al = lim(u * 12) * lim((1 - u) * (r.drop ? 4 : 14)); const k = rnd(q + .7), z = 1.3 + rnd(q + 2) * 1.5;
        if (r.st === "bad" && u > br) { const v = (u - br) / (1 - br); u = br; dx = -v * 46 * (.4 + rnd(q + .9)); dy = ((rnd(q + 1.3) - .5) * 60 * v + v * v * 26) * lim(s.H / 90, .2, 1); col = C.bad; al = 1 - v; }
        const [x, y] = at(r, u, k); if (!dx) { const b = at(r, Math.max(0, u - .012), k); c.globalAlpha = al * .35; c.beginPath(); c.moveTo(b[0], b[1]); c.lineTo(x, y); stroke(c, col, z); } c.globalAlpha = al; ball(c, x + dx, y + dy, z, col); } });
    c.globalAlpha = 1; for (const g of s.G) { const y = s.mid - s.tall / 2 - 13, h = s.tall + 26; c.fillStyle = rgba(g.col, g.n ? .17 + .15 * Math.sin(T * 3 + g.x) : .1); c.fillRect(g.x - 5, y, 10, h); c.fillStyle = g.n ? g.col : C.line; c.fillRect(g.x - 1, y, 2, h); }
    lamps(c, s, T);
  },
  metro(c, s, T) {
    const l = s.R.filter(r => r.st !== "off"), gap = Math.min(s.G.length ? 13 : 12, s.H / (l.length + 1)), w = Math.min(7, gap * .56), R = l.map((r, i) => { const y = s.mid + (i - (l.length - 1) / 2) * gap; return { ...r, a: y, b: y, c: end(r), d: end(r) }; }); c.lineJoin = "round";
    for (const r of R) { const u = U1(r);
      if (r.drop) { trace(c, r, .5, 0, u); stroke(c, C.pass, w); trace(c, r, .5, u, .96); stroke(c, r.col, w); const [x, y] = at(r, .96); c.fillStyle = r.col; c.fillRect(x - 10, y - 2, 20, 5); }
      else if (!runs(r) && r.st !== "bad") { trace(c, r, .5); stroke(c, rgba(C.ink3, .45), w); }
      else { trace(c, r, .5, 0, r.st === "bad" ? u + .02 : 1); stroke(c, C.pass, w); if (r.st === "bad") { trace(c, r, .5, u + .02, 1); stroke(c, C.bad, w, [9, 8]); } } }
    R.forEach((r, j) => { if (!runs(r)) return; const n = r.drop ? 1 : Math.round(lim(Math.log2(r.n + 1) / 2.6, 1, 4)), ln = 24 / len(r), u1 = U1(r);
      for (let i = 0; i < n; i++) { let u = ((i + rnd(j)) / n + T * .085 * (r.drop ? .8 : 1) * (1000 / len(r)) ** .45) % 1, col = C.train; if (r.st === "bad") { const m = u1 - .01 - ln * i * 1.3; if (u > m) { u = m; if (Math.sin(T * 5) > 0) col = C.bad; } } trace(c, r, .5, lim(u - ln), lim(u, 0, r.drop ? .95 : 1)); c.lineCap = "round"; stroke(c, col, w * .5); c.lineCap = "butt"; } });
    for (const g of s.G) { const y = R.filter(r => r.x1 >= g.x).map(r => r.a), lo = Math.min(...y, s.mid), h = Math.max(...y, s.mid) - lo; c.beginPath(); c.roundRect(g.x - 8, lo - 9, 16, h + 18, 8); c.fillStyle = s.bg; c.fill(); stroke(c, g.n ? g.col : C.ink3, 3); }
    for (const r of R) if (!r.drop && !r.bare) { const x = r.x2 + 3, y = r.c, b = r.st === "bad"; if (b) ring(c, x, y, T, C.bad, 8); ball(c, x, y, 8, b ? C.bad : s.bg); stroke(c, b ? C.bad : r.part ? C.geo : r.st === "ok" ? C.ink : C.ink3, 3); if (b) { c.lineCap = "round"; c.beginPath(); c.moveTo(x - 3.3, y - 3.3); c.lineTo(x + 3.3, y + 3.3); c.moveTo(x + 3.3, y - 3.3); c.lineTo(x - 3.3, y + 3.3); stroke(c, s.bg, 2.6); c.lineCap = "butt"; } }
  },
  fibres(c, s, T) {
    c.globalCompositeOperation = C.glow;
    s.R.forEach((r, j) => { if (r.st === "off") return; const live = runs(r), bad = r.st === "bad", M = live ? Math.round(lim(r.n / 26, 2, s.G.length ? 34 : 20)) : 2, br = stop(r), u1 = U1(r), wide = lim(s.H / 90, .25, 1);
      for (let i = 0; i < M; i++) { const k = (i + .5) / M, q = j * 77 + i, e = bad ? mix(br, 1, .25 + rnd(q + 5) * .35) : r.drop ? .97 : 1;
        const f = (x, y, u) => { const v = bad && u > br ? (u - br) / (1 - br) : 0; return [x, y + ((k - .5) * (r.drop ? 6 : r.n > 500 ? 6 : 13) + Math.sin(x * .012 + k * 9 + T * .5) * 2.4 + (rnd(q) - .5) * 70 * v * v) * wide]; };
        const dim = live ? C.dot : C.ink3; trace(c, r, k, r.lone || live ? 0 : u1, bad ? br : r.drop ? u1 : e, f); stroke(c, rgba(dim, .32), 1.1); if (r.drop) { trace(c, r, k, u1, e, f); stroke(c, rgba(r.col, .55), 1.1); } if (bad) { trace(c, r, k, br, e, f); stroke(c, rgba(C.bad, .75), 1.2); }
        if (live) for (let z = 0; z < 2; z++) { const u = (rnd(q + z * .5) + T * (.13 + rnd(q + 2) * .12) * (760 / Math.max(len(r), 200)) ** .5) % 1; if (u > (bad ? br : e)) continue; const col = r.drop && u > u1 ? r.col : C.dot, p = at(r, u, k), h = f(p[0], p[1], u); trace(c, r, k, lim(u - .035), u, f); stroke(c, rgba(col, .9), 1.9); ball(c, h[0], h[1], 5, rgba(col, .22)); ball(c, h[0], h[1], 1.4, C.core); }
        const tick = Math.floor(T * 7); if (bad && rnd(tick + q) > .72) { const p = at(r, e, k), h = f(p[0], p[1], e); c.beginPath(); for (let z = 0; z < 4; z++) { const a = rnd(q + z + tick) * TAU; c.moveTo(h[0], h[1]); c.lineTo(h[0] + Math.cos(a) * 9 * wide, h[1] + Math.sin(a) * 9 * wide); } stroke(c, C.spark, 1.2); } } });
    c.globalCompositeOperation = "source-over"; for (const g of s.G) { c.beginPath(); c.ellipse(g.x, s.mid, 9, s.tall / 2 + 15, 0, 0, TAU); stroke(c, g.n ? g.col : C.line, 3); }
    lamps(c, s, T);
  },
  conveyor(c, s, T) {
    const all = s.G.length > 0, tw = Math.min(all ? 74 : 40, s.H - 14), m = s.mid, edge = Math.min(...s.R.filter(r => !r.drop).map(r => r.x1)), lean = (x, y) => [x + (all && x < edge + 2 ? (m - y) * .16 : 0), y];
    const box = (x, y, w, h, d, col, a = 1) => { const side = (k, ...p) => { c.beginPath(); p.forEach((q, i) => i ? c.lineTo(q[0], q[1]) : c.moveTo(q[0], q[1])); c.closePath(); c.fillStyle = col; c.fill(); c.fillStyle = k; c.fill(); }, l = x - w / 2, e = x + w / 2, u = d * .7; c.globalAlpha = a; c.fillStyle = col; c.fillRect(l, y - h, w, h); side("rgba(0,0,0,.35)", [e, y], [e + d, y - u], [e + d, y - h - u], [e, y - h]); side("rgba(255,255,255,.3)", [l, y - h], [l + d, y - h - u], [e + d, y - h - u], [e, y - h]); c.globalAlpha = 1; };
    const belt = (r, u0, u1, w, col, dy = 0, dash) => { trace(c, r, .5, u0, u1, (x, y) => [x, y + dy]); stroke(c, col, w, dash); };
    const outs = s.R.filter(r => !r.drop && r.st !== "off"), flat = (r, y) => ({ ...r, a: y, b: y, c: end(r), d: end(r) }), T0 = { x0: Math.min(...s.R.map(r => r.x0)), x1: edge, x2: edge + 1, a: m, b: m, c: m, d: m };
    for (const r of outs) { const w = Math.min(all ? lim(r.n / 22, 7, 40) : 13, s.H / 2), o = flat(r, m), u = Math.max(0, U1(o) - .01); belt(o, u, 1, w, C.beltLow, 4); belt(o, u, 1, w, r.st === "bad" ? C.beltBad : runs(r) ? C.belt : C.beltSpare); }
    for (const r of s.R) if (r.drop) belt(flat(r, m + tw / 2 - 2), U1(r), .97, 14, rgba(r.col, .35));
    if (s.R.length) { belt(T0, 0, 1, tw, C.beltLow, 6); belt(T0, 0, 1, tw, C.belt); c.lineDashOffset = -T * 70; belt(T0, 0, 1, tw, rgba(s.bg, .35), 0, [2, 24]); c.lineDashOffset = 0; }
    const B = []; s.R.forEach((r, q) => { if (!runs(r)) return; const N = Math.round(all ? lim(r.n / 32, r.drop ? 2 : 1, 44) : lim(r.n / 32, 4, 18)), u1 = U1(r); let pile = 0;
      for (let i = 0; i < N; i++) { const k = rnd(q * 31 + i + .2), o = flat(r, r.drop ? m + tw * .25 + k * tw * .22 : m + (k - .5) * tw * .7); o.c = o.d = end(r) + (r.drop ? 0 : (k - .5) * (r.n > 500 && all ? 26 : 4)); let u = ((i + rnd(q * 9 + i) * .6) / N + T * 70 / Math.max(len(r), 260)) % 1, col = r.drop && u > u1 - .03 ? r.col : C.box, hop = 0;
        if (r.st === "bad" && u > mix(u1, 1, .5)) { u = lim(mix(u1, 1, .84 - .13 * pile), u1, 1); col = C.bad; hop = Math.abs(Math.sin(T * 6 + i)) * 2; if (++pile > 6) continue; }
        const p = at(o, u), [x, y] = lean(p[0], p[1]); B.push({ x, y: y - hop, col, a: r.drop ? lim((1 - u) * 9) : lim((1 - u) * 25) * lim(u * 25) }); } });
    const gate = (g, front) => { const h = tw / 2 + 4, [x1, y1] = lean(g.x, m - h), [x2, y2] = lean(g.x, m + h), col = g.n ? g.col : C.ink3; if (!front) return box(x1, y1, 7, 38, 4, col); box(x2, y2, 7, 38, 4, col); c.fillStyle = rgba(col, .14 + .1 * Math.sin(T * 3 + g.x)); c.beginPath(); c.moveTo(x1, y1 - 38); c.lineTo(x2, y2 - 38); c.lineTo(x2, y2); c.lineTo(x1, y1); c.fill(); c.beginPath(); c.moveTo(x1 + 2, y1 - 39); c.lineTo(x2 + 2, y2 - 39); stroke(c, col, 5); };
    for (const g of s.G) gate(g); B.sort((a, b) => a.y - b.y); for (const b of B) box(b.x, b.y + 3, 7, 7, 3.5, b.col, b.a); for (const g of s.G) gate(g, true);
    for (const r of s.R) if (!r.drop && !r.bare) { const x = r.x2 + 6, y = end(r), bad = r.st === "bad", ok = r.st === "ok"; box(x, y + 15, 22, 28, 6, bad ? C.srvBad : ok ? C.srv : C.srvSpare); for (let i = 0; i < 3; i++) { c.fillStyle = "rgba(6,24,27,.75)"; c.fillRect(x - 8, y - 10 + i * 8.5, 16, 6); c.fillStyle = bad ? Math.sin(T * 6) > 0 ? "#ff8570" : "#4a1e18" : !ok ? "#7fa5a1" : r.part && !i ? "#ffcb61" : rnd(Math.floor(T * 6) + i + Math.round(r.x0) + r.i) > .35 ? "#5fe3c0" : "#1f5a50"; c.fillRect(x + 3.5, y - 8.5 + i * 8.5, 3, 3); } if (bad) ring(c, x - 11, y - 15, T, C.bad, 4); }
  },
  pulse(c, s, T) {
    const beat = d => { const a = (m, w, h) => h * Math.exp(-(((d - m) / w) ** 2)); return a(-26, 6, .14) + a(-9, 2.6, -.2) + a(0, 3.2, 1) + a(9, 3, -.34) + a(30, 8, .24); }, all = s.G.length > 0, m = s.mid, top = Math.min(24, s.H * .36);
    const draw = (r, amp, col, per, w = 2.4, u0 = 0) => { const h = T * 150 % per; trace(c, r, .5, u0, 1, (x, y) => { const X = x - r.x0, z = Math.floor((X - h) / per); return [x, y - (beat(X - h - z * per) + beat(X - h - (z + 1) * per)) * amp]; }); c.lineJoin = "round"; stroke(c, rgba(col, .16), 9); stroke(c, col, w); };
    c.beginPath(); for (let x = 20; x < s.W; x += 20) { c.moveTo(x, 0); c.lineTo(x, s.H); } for (let y = m % 20; y < s.H; y += 20) { c.moveTo(0, y); c.lineTo(s.W, y); } stroke(c, rgba(C.pass, .08), 1);
    const outs = s.R.filter(r => !r.drop), flat = r => ({ ...r, a: m, b: m, c: end(r), d: end(r) }), edge = Math.min(...outs.map(r => r.x1));
    for (const r of s.R) { const o = flat(r), u = U1(o); if (r.st === "off") continue;
      if (r.drop) { trace(c, o, .5, u, .97); stroke(c, r.col, lim(r.n / 30, 1.6, 5)); const v = (T * .5 + r.x1 * .01) % 1, p = at(o, mix(u, .97, v)); ball(c, p[0], p[1], 4.5, rgba(r.col, 1 - v * .6)); }
      else if (r.st === "bad") { trace(c, o, .5, u); stroke(c, rgba(C.bad, .22 + .13 * Math.sin(T * 5)), Math.min(12, s.H / 2)); stroke(c, C.bad, 3); }
      else if (!runs(r)) { trace(c, o, .5, r.lone ? 0 : u); stroke(c, C.ink3, 2, [3, 6]); }
      else draw(o, lim(Math.log2(r.n + 1) * 2.2, 3, top), C.dot, all ? 150 : 130, 2.4, u); }
    if (s.R.some(runs) || outs.some(r => r.st === "bad")) draw({ x0: s.R[0].x0, x1: edge, x2: edge + 1, a: m, b: m, c: m, d: m }, all ? 44 : top * .92, outs.every(r => r.st === "bad") ? C.ink3 : C.dot, all ? 190 : 110, 3);
    for (const g of s.G) { ball(c, g.x, m, 8, s.bg); stroke(c, g.n ? g.col : C.line, 3); }
    lamps(c, s, T);
  } };

/* One clock for all pictures on the page. A picture that is not on the screen costs nothing, and nothing moves for those who turned movement off in their system. */
const live = new Set(), calm = matchMedia("(prefers-reduced-motion:reduce)"); let clock = 0;
function paint(v, T) {
  const w0 = v.el.clientWidth, h0 = v.el.clientHeight, d = Math.min(2, devicePixelRatio || 1), w = Math.round(w0 * d), h = Math.round(h0 * d); if (!w || !h) return;
  const s = typeof v.scene === "function" ? v.scene(w0, h0) : v.scene, key = [w, h, theme, v.look, v.seen === v.scene].join(); if (calm.matches && v.key === key) return; v.key = key; v.seen = v.scene;
  if (v.el.width !== w || v.el.height !== h) { v.el.width = w; v.el.height = h; }
  const c = v.el.getContext("2d"); c.setTransform(1, 0, 0, 1, 0, 0); c.clearRect(0, 0, w, h); c.scale(w / s.W, h / s.H); if (!s.R.length) return;
  (DRAW[v.look] || DRAW[DEFAULT])(c, { G: [], mid: s.H / 2, tall: 50, ...s, bg: C[v.bg] ||= getComputedStyle(v.el).getPropertyValue(v.bg).trim() }, T);
}
function frame(ms) { colors(); for (const v of live) if (v.on) paint(v, calm.matches ? 3.2 : ms / 1000 + 5); clock = live.size ? requestAnimationFrame(frame) : 0; }
export const look = () => S.me?.flow || DEFAULT;
/** The picture itself. scene: see above, or a function of the width and height. kind: another look than the chosen one. bg: color under it. */
export function Flow({ scene, kind, bg = "--panel" }) {
  const el = useRef(), v = useRef({}).current; Object.assign(v, { scene, look: kind || look(), bg });
  useEffect(() => { v.el = el.current; const io = new IntersectionObserver(l => { v.on = l[l.length - 1].isIntersecting; }, { rootMargin: "60px" }); io.observe(v.el); live.add(v); clock ||= requestAnimationFrame(frame); return () => { io.disconnect(); live.delete(v); }; }, []);
  return html`<canvas ref=${el} class="flowc" aria-hidden="true"></canvas>`;
}
/** The same picture with other widths: it gets there smoothly, as the traffic changes. */
export function useEase(scene) {
  const v = useRef({ now: new Map() }).current; v.to = scene; v.f ||= () => { const s = v.to, keep = new Map(), R = s.R.map(r => { const o = v.now.get(r.i), x = { ...r }; if (o) for (const k of ["a", "b", "c", "d", "n"]) { const d = r[k] - o[k]; x[k] = Math.abs(d) < .05 ? r[k] : o[k] + d * .06; } keep.set(r.i, x); return x; }); v.now = keep; return { ...s, R }; };
  return calm.matches ? scene : v.f;
}
/** A line between two things that are connected, or are not. */
export const Wire = ({ on, label }) => html`<div class=${"wl" + (on ? " on" : on === false ? " cut" : "")} role=${label && "img"} aria-label=${label} aria-hidden=${label ? undefined : "true"}><${Flow} scene=${(W, H) => ({ W, H, R: [{ i: 0, x0: 0, x1: W / 2, x2: W, a: H / 2 - 5, b: H / 2 + 5, c: H / 2 - 5, d: H / 2 + 5, n: 260, st: on ? "ok" : on === false ? "bad" : "spare", lone: true, bare: true }] })}/><i></i></div>`;
/** What is known about a server from the regular checks: null, or {ok}. */
export const known = a => { const o = S.over; if (!o) return null; if (o.monitors?.some(x => x.addr === a)) return { ok: false }; const b = o.backends || {}; return b["tcp://" + a] || b["https://" + a] || b["http://" + a] || null; };
