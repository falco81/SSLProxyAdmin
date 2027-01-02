// Virtual addresses: more addresses of this server, what listens on them and from where the proxy asks servers.
import { html, useState, Ico, Btn, Note, Head, Field, In, Sel, Seg, Layer, State, Ip, useApi, save, review, toast, fail, useBusy } from "../ui.js";
import { Live, useTraffic, level } from "../traffic.js";
import { New, Wizard, Found } from "./wizard.js";
import { openPort, Moving } from "./balance.js";
import { t, nf } from "../i18n.js";
import { api, can } from "../state.js";

export const MAIN = "default";
export const useVips = () => useApi(() => api("/vips"));
export const vipName = x => x.id === MAIN ? t("Default address") : x.name;
const both = x => [x.v4, x.v6].filter(Boolean);
/** Which addresses and versions of IP a port takes, for finding two services in one place. */
export const places = (p, l) => { const out = new Set(); for (const i of p.vips?.length ? p.vips : [MAIN]) { const v = l?.find(x => x.id === i); for (const k of ["4", "6"]) if ((i === MAIN || v?.["v" + k]) && (!p.family || p.family === k)) out.add(i + k); } return out; };
export const meets = (a, b, l) => { const x = places(a, l); return [...places(b, l)].some(k => x.has(k)); };

/** Addresses of a service as plates, more of them can be on. */
export function PickVip({ v, set, l, reload, label }) {
  const [mk, sm] = useState(false), on = v?.length ? v : [MAIN]; if (!l) return null;
  const flip = i => { const n = on.includes(i) ? on.filter(x => x !== i) : [...on, i]; n.length && set(n); };
  return html`<div class="stack-s"><span class="lab">${label || t("Listens on")}</span><div class="vpick" role="group" aria-label=${label || t("Listens on")}>${l.map(x => html`<button type="button" key=${x.id} aria-pressed=${String(on.includes(x.id))} onClick=${() => flip(x.id)}><${Ico} n=${on.includes(x.id) ? "circle-check" : "map-pin"}/><span><b>${vipName(x)}</b>${both(x).map(a => html`<span class=${"mono" + (a.length > 27 ? " lng" : "")}>${a}</span>`)}</span></button>`)}${can("admin") && html`<button type="button" class="add" onClick=${() => sm(true)}><${Ico} n="plus"/><span><b>${t("New address")}</b></span></button>`}</div>
  ${l.length > 1 && on.includes(MAIN) && html`<p class="small dim">${t("The default address takes everything that no other address has.")}</p>`}
  ${mk && html`<${VipWizard} l=${l} made=${i => { reload?.(true); set(on.length === 1 && on[0] === MAIN ? [i] : [...on, i]); }} close=${() => sm(false)}/>`}</div>`;
}
/** From which address the proxy asks servers. */
export function Leaves({ v, set, l, ids, label, auto, hint }) {
  if (!l) return null; const group = ids === "group", own = (!group && ids?.[0]) || MAIN, first = l.find(x => x.id === own), name = x => `${vipName(x)}: ${both(x).join(", ") || t("no address")}`;
  return html`<${Field} label=${label || t("The proxy asks servers from")} hint=${html`${hint || t("Servers and firewalls inside your network see this address.")}${l.length < 2 && html` ${t("More addresses are added in")} <a href="/vips">${t("Virtual addresses")}</a>.`}`}><${Sel} v=${v || ""} set=${set} opts=${[["", auto ? auto + (ids && !group && first ? ` (${name(first)})` : "") : t("The address it listens on: {n}", { n: first ? name(first) : t("Default address") })], ...l.filter(x => x.id !== MAIN && (group || x.id !== own)).map(x => [x.id, name(x)]), ["system", t("The address chosen by the system")]]}/></${Field}>`;
}
export const VipTags = ({ ids, l }) => (ids || []).filter(i => i !== MAIN || ids.length > 1).map(i => { const x = l?.find(x => x.id === i); return x && html`<span class="tag info" key=${i} title=${both(x).join(", ")}><${Ico} n="map-pin"/>${vipName(x)}</span>`; });

// ------------------------------------------------------------------ the page
const LIGHT = () => ({ up: ["good", t("works")], system: ["good", t("works, set in the system")], wait: ["warn", t("being added")], used: ["bad", t("another device has it")], error: ["bad", t("cannot be added")] });
/** What an address leads to. */
function Reach({ x }) {
  const T = useTraffic(), l = x.used.slice(0, 8), rest = x.used.length - l.length, st = Object.values(x.state), dead = st.length > 0 && st.every(s => ["used", "error"].includes(s.state)); if (!l.length) return html`<div class="vnone"><${Ico} n="plug-zap"/><span>${t("Nothing uses it yet. Choose it in a website or a port.")}</span></div>`;
  const H = Math.max(70, 30 * l.length + 16), top = (H - 30 * l.length) / 2, live = l.filter(u => u.on).length || 1, rate = l.map(u => u.on ? T.rate(`${u.kind}:${u.id}`).all : 0), sum = rate.reduce((a, b) => a + b, 0), F = Math.min(50, H - 20), busy = T.ready && T.ok ? .5 + .5 * level(sum) : 1, mid = H / 2; let a = mid - F / 2;
  const R = l.map((u, i) => { const h = u.on ? F * (sum > 500 ? .25 / live + .75 * rate[i] / sum : 1 / live) : 0, c = top + 15 + 30 * i, from = h ? a : mid; a += h; const w = Math.min(h, 16); return { i, x0: 0, x1: 100, x2: 236, a: from, b: from + h, c: c - w / 2, d: c + w / 2, n: 500 * h / F * busy, dim: true, lone: !u.on, st: dead ? "bad" : u.on ? "ok" : "off" }; });
  return html`<div class="fl split vreach" style=${`aspect-ratio:560/${H}`}><${Moving} live scene=${{ W: 560, H, R, mid, tall: F }}/><svg viewBox=${`0 0 560 ${H}`} role="img" aria-label=${t("Services on this address")}>${l.map((u, i) => html`<text x="262" y=${top + 20 + 30 * i} class=${u.kind === "site" ? "vl7" : "vl4"}>${{ site: "L7", group: "LB" }[u.kind] || "L4"}</text><text x="292" y=${top + 20 + 30 * i} class=${u.on ? "" : "dimt"}>${u.name.length > 33 ? u.name.slice(0, 32) + "…" : u.name}</text>${(!u.on || u.out) && html`<text x="556" y=${top + 20 + 30 * i} text-anchor="end" class="dimt faint">${!u.on ? t("switched off") : t("only asks")}</text>`}`)}</svg>${rest > 0 && html`<p class="small dim">${t("and {n} more", { n: nf(rest) })}</p>`}</div>`;
}
function Plate({ v, a, s }) {
  const [k, text] = a ? LIGHT()[s?.state || "wait"] : ["off", t("not used")];
  return html`<div class=${"vplate " + k}><span class="vv">IPv${v}</span><div class="grow">${a ? html`<${Ip} a=${a} flag=${false}/>` : html`<span class="dim">–</span>`}</div><span class="vs"><i></i>${text}${s?.dev && html` <span class="mono">${s.dev}</span>`}</span></div>`;
}
function Card({ x, edit }) {
  const main = x.id === MAIN, bad = Object.entries(x.state).filter(([, s]) => ["used", "error"].includes(s.state));
  return html`<section class=${"panel vcard" + (main ? " main" : "")}><div class="ph"><h2><${Ico} n=${main ? "house" : "map-pin"}/>${vipName(x)}</h2>${main && html`<span class="tag good">${t("always here")}</span>`}<span class="tag">${x.v4 && x.v6 ? "IPv4 + IPv6" : x.v4 ? "IPv4" : "IPv6"}</span>${edit && !main && html`<${Btn} cls="s" icon="pencil" onClick=${edit}>${t("Edit")}</${Btn}>`}</div><div class="pb stack"><div class="vplates"><${Plate} v="4" a=${x.v4} s=${x.state[x.v4]}/><${Plate} v="6" a=${x.v6} s=${x.state[x.v6]}/></div>
    ${bad.map(([a, s]) => html`<${Note} kind="bad">${s.state === "used" ? t("{a} is already used by another device in the network{m}. It is added as soon as it is free.", { a, m: s.by ? ` (${s.by})` : "" }) : s.by}</${Note}>`)}
    <p class="small dim">${main ? t("The address of the server itself. It is changed in Server, Network.") : x.note}</p><${Reach} x=${x}/><${Live} k=${"vip:" + x.id} name=${vipName(x)}/></div></section>`;
}
export function Vips() {
  const s = useApi(() => api("/vips"), [], 8000), [e, se] = useState(null), [easy, sy] = useState(false), done = r => { se(null); sy(false); r && s.reload(true); };
  return html`<${Head} title=${t("Virtual addresses")} sub=${t("More IP addresses of this server for websites and ports.")}>${can("admin") && html`<${New} easy=${() => sy(true)} adv=${() => se({})}/>`}</${Head}>${easy && s.data && html`<${VipWizard} l=${s.data.l} close=${done}/>`}
  <${State} s=${s}>${d => html`<div class="two vgrid">${d.l.map(x => html`<${Card} key=${x.id} x=${x} edit=${can("admin") && (() => se(x))}/>`)}</div>`}</${State}>
  ${e && s.data && html`<${VipForm} p=${e} d=${s.data} close=${done}/>`}`;
}

// ------------------------------------------------------------- forms
/** The network of this server changes under the question, so one lost answer is asked for again. */
const attempt = async q => { try { return await api("/vips/try", q); } catch (e) { if (e.status) throw e; await new Promise(r => setTimeout(r, 1500)); return api("/vips/try", q); } };
/** Saving is done on the server even when its answer is lost on the way. */
const keep = async (q, o) => { try { return await save("/vips", q, { quick: true, ...o }); } catch (e) { if (e.status) throw e; await new Promise(r => setTimeout(r, 1500)); const x = (await api("/vips")).l.find(x => x.name === q.vip.name && both(x).join() === both(q.vip).join().toLowerCase()); return x && !q.old ? { id: x.id, walls: [] } : save("/vips", q, { quick: true, ...o }); } };
const KINDS = () => [["46", "IPv4 + IPv6"], ["4", t("Only IPv4")], ["6", t("Only IPv6")]];
const V4 = /^(\d{1,3}\.){3}\d{1,3}$/, V6 = /^[0-9a-f]*:[0-9a-f:.]+$/i;
const fits = (k, f) => (!k.includes("4") || V4.test(f.v4.trim())) && (!k.includes("6") || V6.test(f.v6.trim()));
const taken = (l, f, old) => l.find(x => x.id !== old && both(x).some(a => a === f.v4.trim() || a === f.v6.trim().toLowerCase()));
const body = (k, f) => ({ name: f.name.trim(), note: f.note, dev: f.dev, v4: k.includes("4") ? f.v4.trim() : "", v6: k.includes("6") ? f.v6.trim() : "" });
const Fields = ({ k, f, up, l }) => { const m = l.find(x => x.id === MAIN); return html`<div class="grid2">${k.includes("4") && html`<${Field} label=${t("IPv4 address")} hint=${m?.v4 && t("This server has {a}.", { a: m.v4 })}><${In} mono v=${f.v4} set=${v => up({ v4: v })} placeholder="192.0.2.20"/></${Field}>`}${k.includes("6") && html`<${Field} label=${t("IPv6 address")} hint=${m?.v6 && t("This server has {a}.", { a: m.v6 })}><${In} mono v=${f.v6} set=${v => up({ v6: v })} placeholder="2001:db8::20"/></${Field}>`}</div>`; };
const Cards = ({ d, v, set }) => html`<${Field} label=${t("Network card")} hint=${t("Found by the network of the address when you do not choose.")}><${Sel} v=${v} set=${set} opts=${[["", t("Automatically")], ...(d?.cards || []).map(c => [c.name, `${c.name}${c.addrs.length ? ": " + c.addrs.join(", ") : ""}`]), ...(v && !d?.cards.some(c => c.name === v) ? [[v, v]] : [])]}/></${Field}>`;
function VipForm({ p, d, close }) {
  const [f, sf] = useState({ name: "", note: "", v4: "", v6: "", dev: "", ...p }), [k, sk] = useState(p.id ? (p.v4 ? "4" : "") + (p.v6 ? "6" : "") : "46"), [b, run] = useBusy(), up = o => sf({ ...f, ...o }), old = p.id, dup = taken(d.l, body(k, f), old);
  const store = run("s", async () => {
    const q = { old, vip: body(k, f) }; if (old) { const r = await api("/vips", { ...q, dry: true }); if (!r.changed.length) { toast(t("Nothing has changed")); return close(); } if (!await review(r, { title: t("Change the address {n}", { n: p.name }) })) return; }
    await attempt( q); const r = await keep(q); if (r.walls?.length) try { await openPort(r.walls); } catch (x) { fail(x); } close(r);
  });
  return html`<${Layer} kind="drawer" title=${old ? p.name : t("New virtual address")} close=${() => close()} foot=${html`${old && html`<${Btn} kind="danger" icon="trash-2" busy=${b === "d"} disabled=${p.used.length > 0} onClick=${run("d", async () => { const r = await save("/vips", { delete: old }, { danger: true, title: t("Delete {n}?", { n: p.name }), yes: t("Delete") }); if (r) { if (r.walls?.length) try { await openPort(r.walls, true); } catch (x) { fail(x); } close(r); } })}>${t("Delete")}</${Btn}>`}<span class="grow"></span><${Btn} onClick=${() => close()}>${t("Cancel")}</${Btn}><${Btn} kind="primary" icon="save" busy=${b === "s"} disabled=${!f.name.trim() || !fits(k, f) || !!dup} onClick=${store}>${t("Save")}</${Btn}>`}>
    <${Field} label=${t("Name")}><${In} v=${f.name} set=${v => up({ name: v })} placeholder=${t("Mail")}/></${Field}><div class="stack-s"><span class="lab">${t("Version of IP")}</span><div><${Seg} label=${t("Version of IP")} v=${k} set=${sk} opts=${KINDS()}/></div></div><${Fields} k=${k} f=${f} up=${up} l=${d.l}/>${dup && html`<${Note} kind="warn">${t("This address already belongs to {n}.", { n: vipName(dup) })}</${Note}>`}
    <${Cards} d=${d} v=${f.dev} set=${v => up({ dev: v })}/><${Field} label=${t("Note")}><${In} v=${f.note} set=${v => up({ note: v })}/></${Field}>
    ${old && p.used.length > 0 && html`<${Note}>${t("Services on it follow the change: {l}. To delete it, move them to another address first.", { l: p.used.map(u => u.name).join(", ") })}</${Note}>`}<${Safety}/></${Layer}>`;
}
const Safety = () => html`<${Note}>${t("First it is checked that nobody else has the address. Then it is added on trial: if this page lost the server, it would disappear by itself. The address must be free and outside the range of DHCP.")}</${Note}>`;
export function VipWizard({ l, close, made }) {
  const [f, sf] = useState({ name: "", v4: "", v6: "", dev: "", note: "" }), m = l.find(x => x.id === MAIN), [k, sk] = useState(m?.v6 ? "46" : "4"), up = o => sf(v => ({ ...v, ...o })), q = body(k, f), dup = taken(l, q), same = l.some(x => x.name && x.name.toLowerCase() === f.name.trim().toLowerCase());
  const steps = [
    { q: t("Which versions of IP should it have?"), hint: t("Services on it then listen only on these."), ok: true, sum: [t("Version of IP"), KINDS().find(x => x[0] === k)[1]], body: html`<div class="choice" role="group">${[["46", "IPv4 + IPv6", t("One service for everybody.")], ["4", t("Only IPv4"), t("For example behind a router that forwards ports.")], ["6", t("Only IPv6"), t("Reachable directly, without a router in between.")]].map(([i, a, b]) => html`<button type="button" aria-pressed=${String(k === i)} onClick=${() => sk(i)}><b>${a}</b><span>${b}</span></button>`)}</div>` },
    { q: t("Which address is free for it?"), hint: t("It must belong to your network and be outside the range of DHCP."), ok: fits(k, f) && !dup, sum: [t("Address"), both(q).join(", ")], body: html`<${Fields} k=${k} f=${f} up=${up} l=${l}/>${dup && html`<${Found} kind="bad" title=${t("This address already belongs to {n}.", { n: vipName(dup) })}/>`}` },
    { q: t("What will you call it?"), hint: t("You will see this name when you choose an address for a service."), ok: !!f.name.trim() && !same, sum: [t("Name"), f.name.trim()], body: html`<${In} v=${f.name} set=${v => up({ name: v })} placeholder=${t("Mail")} aria-label=${t("Name")}/>${same && html`<${Found} kind="bad" title=${t("This name is already used")}/>`}` }];
  const tasks = () => [[t("Check that nobody has it and add it on trial"), async () => { const r = await attempt( { vip: q }); return Object.values(r.addresses).some(x => x.state === "system") ? t("The address is already set in the system and stays managed there.") : Object.entries(r.addresses).map(([a, x]) => `${a} → ${x.dev}`).join(", "); }],
    [t("This page still reaches the server, save it"), async () => { const r = await keep({ vip: q }, { done: t("The address was added") }); made?.(r.id); return ""; }]];
  return html`<${Wizard} title=${t("New virtual address")} yes=${t("Add the address")} steps=${steps} tasks=${tasks} close=${close} end=${() => html`<p class="dim">${t("Now choose it in a website or a port. The firewall opens it together with the service.")}</p>${k.includes("4") && html`<p class="dim">${t("For visitors from the internet, your router must forward ports to the new IPv4 address.")}</p>`}`}/>`;
}
