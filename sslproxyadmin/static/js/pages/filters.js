// A gallery of ready-made paths: what a website refuses without a visit to its server.
import { html, useState, Ico, Btn, In, Seg, Switch, Layer, Empty, Mark, Sel } from "../ui.js";
import { FILTERS, same, made, winner, fits } from "../filters.js";
import { t, nf } from "../i18n.js";

const CATS = () => [["mine", t("For this application")], ["files", t("Files that nobody should see")], ["tools", t("Tools of administrators and developers")], ["scripts", t("Running of programs")], ["apps", t("Other applications")]];
const CODES = () => [["404", t("404 not found")], ["403", t("403 forbidden")], ["444", t("No answer")]];
const words = site => [...String(site.names || "").split(/[\s,]+/), ...(site.locations || []).map(l => l.target || "")].filter(Boolean);
export const known = l => FILTERS(t).find(f => same(l, f));
/** What a new website refuses unless somebody says otherwise. Hidden files are added by the kind of the site. */
export const basic = () => FILTERS(t).filter(f => f.best && f.id !== "hidden").map(f => made(f, "404"));

/** l: paths of the site, set: gets the changed list. */
export function Filters({ l, set, site, close }) {
  const all = FILTERS(t), on = f => l.find(x => same(x, f)), active = all.filter(on), [code, sc] = useState(active.map(on).find(x => x.kind === "return")?.code || "404"), [q, sq] = useState(""), [u, su] = useState("");
  const w = words(site), cloud = w.some(x => /cloud|file|drive|dav|share|\/\/oc\.|^oc\./i.test(x)), find = q.trim().toLowerCase().split(/\s+/).filter(Boolean), cat = f => fits(f, w) ? "mine" : f.cat;
  const seen = all.filter(f => find.every(x => [f.title, f.text, f.name, f.path, ...f.yes].join(" ").toLowerCase().includes(x)));
  const flip = f => set(on(f) ? l.filter(x => !same(x, f)) : [made(f, code), ...l]), answer = c => { sc(c); set(l.map(x => x.kind === "return" && known(x) ? { ...x, code: c } : x)); };
  const url = u.trim().replace(/^https?:\/\/[^/]+/i, ""), to = url && winner(l, url[0] === "/" ? url : "/" + url), by = to && known(to);
  return html`<${Layer} lay=${7} title=${t("Ready-made filters")} width=${1120} cls="crt-full" close=${close} foot=${html`<span class="grow small dim">${t("Chosen: {n}. They apply after the website is saved.", { n: nf(active.length) })}</span><${Btn} kind="primary" icon="check" onClick=${close}>${t("Done")}</${Btn}>`}>
    <div class="flt-h"><${In} v=${q} set=${sq} placeholder=${t("Find a filter, an application or a file")} aria-label=${t("Find a filter, an application or a file")}/><div class="row wrap"><span class="lab">${t("Answer")}</span><${Seg} label=${t("Answer")} v=${code} set=${answer} opts=${CODES()}/></div></div>
    <div class="flt-b">${CATS().map(([k, title]) => { const c = seen.filter(f => cat(f) === k); return c.length > 0 && html`<section key=${k}><h3>${title}</h3><div class="flts">${c.map(f => html`<div key=${f.id} class=${"flt" + (on(f) ? " on" : "")}><span class="flt-i"><${Ico} n=${f.icon}/></span><div class="flt-t"><${Switch} v=${!!on(f)} set=${() => flip(f)} label=${html`<${Mark} s=${f.title} q=${q}/>${f.best && html` <span class="tag good">${t("recommended")}</span>`}`} hint=${f.text}/>
      <p class="flt-e">${f.yes.slice(0, 3).map(x => html`<code>${x}</code>`)}</p>${f.warn && html`<p class="small warn">${f.warn}</p>`}${f.files && cloud && html`<p class="small warn">${t("It would also refuse such files that people store in this cloud.")}</p>`}</div></div>`)}</div></section>`; })}${!seen.length && html`<${Empty}>${t("No filter like this. Add a path by hand.")}</${Empty}>`}</div>
    <div class="flt-try"><${Ico} n="search"/><${In} mono v=${u} set=${su} placeholder="/setup.php" aria-label=${t("Try an address")}/><p class=${"grow " + (!url ? "dim" : to?.kind === "return" ? "bad" : "good")} role="status">${!url ? t("Try an address: you see whether it would pass.") : !to ? t("No path of this website fits.") : to.kind === "return" ? t("Refused by: {n}", { n: by?.title || to.path }) : to.kind === "redirect" ? t("Redirected to {u}", { u: to.target }) : t("Passes to the application")}</p></div></${Layer}>`;
}
/** A path made from a filter: its name in place of the pattern. */
export function FilterRow({ f, l, set, del, open }) {
  return html`<div class="path fltr"><span class="flt-i"><${Ico} n=${f.icon}/></span><div class="grow"><b>${f.title}</b><p class="flt-e">${f.yes.slice(0, 3).map(x => html`<code>${x}</code>`)}</p></div>
    <div class="row wrap">${l.kind === "return" ? html`<${Sel} cls="w" aria-label=${t("Code")} v=${l.code} set=${code => set({ code })} opts=${[...CODES(), ...(CODES().some(c => c[0] === l.code) ? [] : [[l.code, l.code]])]}/>` : html`<span class="mono small any">${l.target}</span>`}<${Btn} cls="s" kind="quiet" onClick=${open}>${t("Pattern")}</${Btn}>${del && html`<${Btn} kind="quiet" cls="sq" icon="trash-2" label=${t("Remove the path")} onClick=${del}/>`}</div></div>`;
}
/** For a website that is being made: how many are chosen, and the gallery. v: list of paths. */
export function FilterPick({ v, set, names, target }) {
  const [open, so] = useState(false), root = { mod: "", path: "/", kind: "proxy", target: target || "" }, l = [...v, root];
  return html`<div class="outc"><${Ico} n="filter"/><div class="grow"><b>${t("Ready-made filters")}</b><span class="small dim">${v.length ? v.map(x => known(x)?.title).filter(Boolean).join(" · ") : t("Nothing is chosen")}</span></div><${Btn} cls="s" onClick=${() => so(true)}>${t("Choose")}</${Btn}></div>${open && html`<${Filters} l=${l} site=${{ names, locations: l }} set=${x => set(x.filter(y => y !== root && y.path !== "/"))} close=${() => so(false)}/>`}`;
}
