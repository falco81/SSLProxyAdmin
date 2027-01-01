// The dotted map of the world. state(code) returns a class: ok, no, seen or nothing.
import { html, useMemo, useState } from "./ui.js";
import { W, H, DOTS } from "./world.js";
import { land } from "./i18n.js";
const path = s => { let n = 0, d = ""; for (const x of s.split(" ")) { n += +x; const r = Math.floor(n / W), c = n % W + .5 + (r % 2 ? .5 : 0); d += `M${c - .36} ${r + .5}a.36.36 0 1 0 .72 0a.36.36 0 1 0-.72 0`; } return d; };
export function World({ state, pick, tip, europe }) {
  const P = useMemo(() => Object.entries(DOTS).map(([c, s]) => [c, path(s)]), []), [at, sa] = useState(null), box = {};
  return html`<div class="chart" onMouseLeave=${() => sa(null)}><svg class=${"world" + (pick ? "" : " ro")} viewBox=${europe ? "67 4.5 38 16.6" : `0 2 ${W + 1} ${H - 6}`} aria-hidden="true" onMouseMove=${e => { const g = e.target.closest?.("g[data-c]"), r = e.currentTarget.getBoundingClientRect(); sa(g ? { c: g.dataset.c, x: e.clientX - r.left, y: e.clientY - r.top, w: r.width } : null); }}>
    ${P.map(([c, d]) => html`<g key=${c} data-c=${c} class=${(state(c) || "") + (at?.c === c ? " at" : "")} onClick=${pick && (() => pick(c))}><path class="d" d=${d}/><path d=${d} stroke="transparent" stroke-width=".6" fill="transparent"/></g>`)}</svg>
    ${at && tip !== false && html`<div class="tip" style=${`top:${at.y + 16}px;${at.x > at.w / 2 ? `right:${at.w - at.x + 12}px` : `left:${at.x + 12}px`}`}><b>${land(at.c)}</b>${tip && html`<div class="dim">${tip(at.c)}</div>`}</div>`}</div>`;
}
