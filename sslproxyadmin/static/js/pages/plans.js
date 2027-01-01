// When updates run: all schedules in one table, and a short line for the pages where the data are used.
import { html, useState, useEffect, Btn, Note, Panel, Field, Sel, Layer, State, useApi, useBusy, toast, fail } from "../ui.js";
import { t, te, nf, dt, ago, lang } from "../i18n.js";
import { S, api, can, go, set } from "../state.js";
import { JobView } from "./job.js";

const DAY = i => new Date(Date.UTC(2024, 0, 1 + i)).toLocaleDateString(lang(), { weekday: "long", timeZone: "UTC" });
const EVERY = () => ({ "1h": t("Every hour"), "6h": t("Every 6 hours"), "12h": t("Every 12 hours"), day: t("Every day"), twice: t("Twice a week"), week: t("Every week"), month: t("Every month, on the 3rd"), off: t("Never by itself") });
const timed = e => ["day", "twice", "week", "month"].includes(e), dayed = e => e === "week" || e === "twice";
const words = x => x.own ? t("Own schedule on the server") : EVERY()[x.plan.every] + (timed(x.plan.every) ? `, ${dayed(x.plan.every) ? DAY(x.plan.day) + (x.plan.every === "twice" ? " + " + DAY((x.plan.day + 3) % 7) : "") + " " : ""}${x.plan.time}` : "");
/** What is updated. by: how it ends, now: what the button does, at: where it is used. */
const WHAT = () => ({
  app: ["SSLProxyAdmin", t("Looks for a new version and announces it. You install it yourself. Signatures of this application come with it."), "/settings?tab=update"],
  et: [t("IPS signatures Emerging Threats"), t("Downloaded, tried in nginx and used."), "/waf?tab=ips"],
  lists: [t("Lists of attackers"), t("Downloaded and used."), "/bots?tab=lists"],
  geo: [t("Database of countries"), t("Downloaded and used."), "/geoip?tab=db"],
  check: [t("Looking for updates of the system, nginx and the WAF"), t("Only looks and shows what is waiting."), "/system?tab=updates"],
  dnf: [t("Packages of the system"), t("Installed by themselves. Whether only security fixes or everything is chosen on the page Server."), "/system?tab=updates"] });
const Trouble = ({ x }) => x.error ? html`<div class="small bad any">${te(x.error)}</div>` : null;

/** One line for a page where the data are used: last time, next time and the way to the schedule. */
export function PlanLine({ kind, rev = 0 }) {
  const s = useApi(() => api("/plan/" + kind), [kind, rev]), x = s.data?.plans[kind]; if (!x) return null;
  return html`<div class="small dim stack-s"><div><b>${words(x)}</b>${x.used ? html` · ${x.last ? t("last {a}", { a: ago(x.last) }) : t("not yet")}${x.next ? html` · <span title=${dt(x.next)}>${t("next {a}", { a: ago(x.next) })}</span>` : ""}` : html` · ${t("starts after it is switched on")}`}</div>${can("admin") && html`<div><a href="/settings?tab=plans">${t("Schedules of all updates")}</a></div>`}</div>`;
}

function Edit({ x, close }) {
  const [f, sf] = useState({ ...x.plan }), [b, run] = useBusy(), E = EVERY(), up = o => sf({ ...f, ...o }), [name, about] = WHAT()[x.kind];
  return html`<${Layer} title=${name} width=${520} close=${() => close()} foot=${html`<span class="grow"></span><${Btn} onClick=${() => close()}>${t("Cancel")}</${Btn}><${Btn} kind="primary" icon="save" busy=${b} disabled=${timed(f.every) && !f.time} onClick=${run("s", async () => { await api("/plans", { kind: x.kind, ...f, day: Number(f.day) }); toast(t("Saved")); close(true); })}>${t("Save")}</${Btn}>`}>
    <p class="dim">${about}</p>${x.own && html`<${Note}>${t("The timer on the server has its own schedule ({n}). Saving replaces it.", { n: x.own })}</${Note}>`}
    <${Field} label=${t("How often")}><${Sel} v=${f.every} set=${v => up({ every: v })} opts=${x.options.map(k => [k, E[k]])}/></${Field}>
    ${timed(f.every) && html`<div class="grid2">${dayed(f.every) && html`<${Field} label=${t("Day")} hint=${f.every === "twice" ? t("And again three days later.") : ""}><${Sel} v=${f.day} set=${v => up({ day: Number(v) })} opts=${[0, 1, 2, 3, 4, 5, 6].map(i => [i, DAY(i)])}/></${Field}>`}<${Field} label=${t("Time")} hint=${t("Time of the server.")}><input class="in" type="time" required value=${f.time} onInput=${e => up({ time: e.target.value })}/></${Field}></div>`}
    ${f.every === "off" && html`<${Note} kind="warn">${x.kind === "dnf" ? t("Security fixes will wait until somebody installs them.") : x.kind === "app" || x.kind === "check" ? t("Nobody will hear about new versions until they look.") : t("The data will get old. They change only when you download them.")}</${Note}>`}</${Layer}>`;
}

export function Plans() {
  const s = useApi(() => api("/plans"), [], 30000), [e, se] = useState(null), [b, run] = useBusy(), [job, sj] = useState(""), W = WHAT();
  const now = k => run(k, async () => { if (k === "geo") { sj((await api("/jobs", { kind: "geoip" })).id); return; } const r = await api("/plans/run", { kind: k }); s.reload(true); if (r.error) fail(new Error(te(r.error))); else toast(k === "app" ? r.new ? t("Version {v} is available.", { v: r.new }) : t("This is the newest version.") : t("Done")); if (k === "app") set({ me: { ...S.me, update: r.new } }); });
  return html`<p class="dim" style="max-width:80ch">${t("Everything that this server downloads by itself. A failed download keeps the previous data and is tried again after an hour.")}</p>
  <${State} s=${s}>${d => html`<${Panel} flush title=${t("Schedules")} acts=${html`<span class="small dim">${t("Time of the server: {a} ({b})", { a: d.now, b: d.zone })}</span>`}><div class="tw"><table class="runs"><thead><tr><th>${t("What")}</th><th>${t("When")}</th><th>${t("Last")}</th><th>${t("Next")}</th><th></th></tr></thead><tbody>
    ${Object.keys(W).map(k => { const x = d.plans[k], [name, about, to] = W[k]; return html`<tr key=${k}><td style="min-width:15rem"><a class="b" href=${to}>${name}</a>${x.n > 0 && x.used ? html` <span class="tag">${k === "check" ? t("{n} waiting", { n: nf(x.n) }) : nf(x.n)}</span>` : ""}${x.new && html` <span class="tag good">${t("new {v}", { v: x.new })}</span>`}<div class="small dim">${about}</div><${Trouble} x=${x}/></td>
      <td>${words(x)}</td>${x.used ? html`<td data-l=${t("Last")} class=${"nowrap " + (x.error ? "bad" : "dim")} title=${x.last ? dt(x.last) : ""}>${x.last ? ago(x.last) : t("never")}</td><td data-l=${t("Next")} class="dim nowrap" title=${x.next ? dt(x.next) : ""}>${x.next ? dt(x.next) : "–"}</td>` : html`<td colspan="2" class="dim">${k === "dnf" ? t("The package dnf-automatic is not installed.") : html`${t("switched off")}, <a href=${to}>${t("switch on")}</a>`}</td>`}
      <td class="acts">${k !== "dnf" && html`<${Btn} cls="s" icon="refresh-cw" busy=${b === k} disabled=${!x.used || !!b} onClick=${now(k)}>${t("Run now")}</${Btn}>`}<${Btn} cls="s" icon="pencil" disabled=${k === "dnf" && !x.used} onClick=${() => se(x)}>${t("Change")}</${Btn}></td></tr>`; })}
    <tr><td><a class="b" href="/system?tab=updates">${t("nginx, ModSecurity and OWASP rules")}</a><div class="small dim">${t("Modules are built on this server and nginx restarts, so it is started only by hand.")}</div></td><td>${t("By hand")}</td><td></td><td></td><td class="acts"><${Btn} cls="s" icon="arrow-right" onClick=${() => go("/system?tab=updates")}>${t("Open")}</${Btn}></td></tr>
    </tbody></table></div></${Panel}>`}</${State}>
  ${e && html`<${Edit} x=${e} close=${ok => { se(null); ok && s.reload(true); }}/>`}${job && html`<${JobView} id=${job} close=${() => { sj(""); s.reload(true); }}/>`}`;
}
