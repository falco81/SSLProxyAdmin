// Export of the whole configuration to a locked package, and a wizard that takes chosen things from one.
import { html, useState, useEffect, useRef, Ico, Btn, Field, Panel, Seg, Switch, Layer, Note, Changes, Load, toast, fail, copy, pickFile } from "../ui.js";
import { t, te, tn, nf, dt, size } from "../i18n.js";
import { api, refresh, go } from "../state.js";
import { Progress as Running } from "./backup.js";

const rb = (act, d = {}) => api("/rbackup/" + act, d), WRONG = "the password does not open this backup, or the file is damaged";
/** Follows a task on the server to its end and returns its result. */
async function task(act, d, show) {
  let j = await rb(act, d), lost = 0;
  while (j.running) { show(j); await new Promise(r => setTimeout(r, 600)); try { j = await rb("job"); lost = 0; } catch (e) { if (e.status === 401 || ++lost > 20) throw e; } }
  show(null); if (j.error) throw Object.assign(new Error(te(j.error)), { raw: j.error }); return j.result;
}
async function send(f, show) {
  let id = ""; const part = 4 << 20;
  for (let pos = 0; pos < f.size || !id; pos += part) {
    show({ running: true, step: "upload", n: f.size ? pos / f.size : 0, of: 1 });
    const data = await new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(r.result.split(",")[1] || ""); r.onerror = no; r.readAsDataURL(f.slice(pos, pos + part)); });
    id = (await rb("upload", { id, pos, name: f.name, data })).id;
  }
  show(null); return id;
}
const random = () => { const A = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", b = crypto.getRandomValues(new Uint32Array(20)); return [...b].map((x, i) => (i && i % 5 === 0 ? "-" : "") + A[x % A.length]).join(""); };

export function Transfer() {
  const [w, sw] = useState(null);
  return html`<div class="two"><${Export}/><${Panel} title=${t("Import")}><div class="stack"><p class="dim">${t("Choose a package. You will see what is in it and what differs from this server, and take only what you want: everything, or just one site.")}</p><p class="dim">${t("nginx tries the changes before they are used, and the current state is saved first.")}</p><div><${Btn} kind="primary" icon="upload" onClick=${() => pickFile(".enc,.gz").then(f => f && sw(f))}>${t("Choose a package…")}</${Btn}></div></div></${Panel}></div>${w && html`<${Import} file=${w} close=${() => sw(null)}/>`}`;
}

function Export() {
  const [f, sf] = useState({ logs: "0", safe: false, password: "" }), [j, sj] = useState(null), [b, sb] = useState(false), [last, sl] = useState(null), up = o => sf({ ...f, ...o });
  const run = async () => { sb(true); try { const r = await task("export", f, sj); sl(r); const a = document.createElement("a"); a.href = "/api/rbackup/file?id=" + r.id; a.download = ""; a.click(); } catch (e) { sj(null); fail(e); } sb(false); };
  return html`<${Panel} title=${t("Export")}><div class="stack"><p class="dim">${t("One locked file with everything: sites, ports, WAF, countries, certificates, accounts, settings, history and logs.")}</p>
    <div class="stack-s"><span class="lab">${t("Logs")}</span><${Seg} label=${t("Logs")} v=${f.logs} set=${v => up({ logs: v })} opts=${[["0", t("All")], ["7", t("Last 7 days")], ["", t("None")]]}/><span class="hint">${t("All files from /var/log with the rotated ones, and the journal. They are only for reading.")}</span></div>
    <${Switch} v=${f.safe} set=${v => up({ safe: v })} label=${t("For sending to somebody else")} hint=${t("Without private keys, passwords, accounts' passwords and places of backups. An import leaves yours as they are. Names, addresses and logs stay in it.")}/>
    <${Field} label=${t("Password of the package")} hint=${t("At least 10 characters. It is not stored anywhere, without it nobody opens the package.")}><input class="in mono" type="text" autocomplete="off" spellcheck="false" data-1p-ignore value=${f.password} onInput=${e => up({ password: e.target.value })}/></${Field}>
    <div class="row wrap"><${Btn} cls="s" icon="refresh-cw" onClick=${() => up({ password: random() })}>${t("Make a password")}</${Btn}>${f.password && html`<${Btn} cls="s" icon="copy" onClick=${() => copy(f.password)}>${t("Copy")}</${Btn}>`}</div>
    ${j ? html`<${Running} j=${j}/>` : html`<div><${Btn} kind="primary" icon="download" busy=${b} disabled=${f.password.length < 10} onClick=${run}>${t("Export")}</${Btn}></div>`}
    ${last && !j && html`<${Note} kind="good"><p class="any"><b>${last.name}</b>, ${size(last.size)}</p><p>${t("Keep the password apart from the file.")}</p></${Note}>`}</div></${Panel}>`;
}

const WHAT = () => ({ ports: ["plug-zap", t("Published ports and groups of servers")], countries: ["globe", t("Countries and networks")], limits: ["gauge", t("Limits and blocked addresses")], robots: ["fingerprint", t("Robots, traps and reputation")], waf: ["shield-check", t("Rules of the WAF and IPS")], nginx: ["server-cog", t("Basic settings of nginx and TLS")], certs: ["badge-check", t("Certificates and keys")],
  users: ["users", t("Accounts")], settings: ["settings", t("Settings of the application")], plans: ["download", t("Schedules of updates")], ban: ["ban", t("Automatic blocking")], mikrotik: ["network", "MikroTik"], login: ["key-round", t("Connectors for sign-in of visitors")], places: ["archive", t("Backups: places, schedule and password")], history: ["history", t("History of changes and who did what")], stats: ["activity", t("Statistics and events of the WAF")] });
const ORDER = ["ports", "countries", "limits", "robots", "waf", "nginx", "certs", "users", "settings", "plans", "ban", "mikrotik", "login", "places", "history", "stats"];

function Import({ file, close }) {
  const [step, ss] = useState("load"), [j, sj] = useState(null), [pw, sp] = useState(""), [err, se] = useState(""), [i, si] = useState(null), [d, sd] = useState(null), [l, sl] = useState([]), [exact, sx] = useState(false), [pv, spv] = useState(null), id = useRef(""), [r, sr] = useState(null), W = WHAT();
  const open = async () => {
    ss("load"); se("");
    try { id.current ||= await send(file, sj); const x = await task("inspect", { upload: id.current, password: pw }, sj), c = await rb("contents", { staged: id.current }); si(x); sd(c); sl(c.edited ? c.items.filter(k => k.edited && !k.same).map(k => k.id) : []); ss("pick"); }
    catch (e) { sj(null); if (e.raw === WRONG) { se(pw ? e.message : ""); ss("password"); } else { fail(e); close(); } }
  };
  useEffect(() => { open(); }, []);
  const look = async () => { ss("load"); try { spv(await rb("preview", { staged: id.current, items: l, exact })); ss("check"); } catch (e) { fail(e); ss("pick"); } };
  const use = async () => { ss("load"); try { sr(await task("import", { staged: id.current, items: l, exact }, sj)); ss("done"); } catch (e) { sj(null); fail(e); ss("check"); } };
  const sites = d?.items.filter(x => x.id.startsWith("site:")).sort((a, b) => a.name.localeCompare(b.name)) || [], rest = ORDER.map(k => d?.items.find(x => x.id === k)).filter(Boolean), all = [...sites, ...rest], on = k => l.includes(k), flip = k => sl(on(k) ? l.filter(x => x !== k) : [...l, k]);
  const NG = all.filter(x => !["certs", "stats", "history", "users", "settings", "plans", "ban", "mikrotik", "login", "places"].includes(x.id)), whole = NG.every(x => on(x.id)), out = () => { if (step === "load") return; close(); if (r) { if (r.want.some(x => ["users", "settings"].includes(x))) location.reload(); else refresh(); } };
  const row = x => html`<label class=${"pick" + (on(x.id) ? " on" : "")} key=${x.id}><input type="checkbox" checked=${on(x.id)} onChange=${() => flip(x.id)}/><${Ico} n=${x.name ? "waypoints" : W[x.id][0]}/><span class="grow stack-0"><b class="any">${x.name || W[x.id][1]}</b><span class="small dim any">${x.name ? x.targets.join(", ") : x.users ? x.users.map(u => u.name).join(", ") : x.files.length ? t("{n} files differ", { n: nf(x.files.length) }) : ""}</span>${x.moved && html`<span class="small warn">${t("Changed on this server after the export. The import would overwrite it.")}</span>`}</span>${x.edited && html`<span class="tag good">${t("edited")}</span>`}<span class=${"tag " + (x.same ? "" : x.new ? "good" : "warn")}>${x.same ? t("the same") : x.new ? t("not here") : x.files.length ? t("differs") : t("in the package")}</span></label>`;
  const foot = step === "password" ? html`<span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${!pw} onClick=${open}>${t("Open")}</${Btn}>`
    : step === "pick" ? html`<span class="grow small dim">${t("{n} chosen", { n: nf(l.length) })}</span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" disabled=${!l.length || i.newer} onClick=${look}>${t("Continue")}</${Btn}>`
    : step === "check" ? html`<${Btn} icon="chevron-left" onClick=${() => ss("pick")}>${t("Back")}</${Btn}><span class="grow"></span><${Btn} onClick=${close}>${t("Cancel")}</${Btn}><${Btn} kind="primary" icon="check" disabled=${!pv.changed.length && !pv.app.length} onClick=${use}>${t("Import")}</${Btn}>`
    : step === "done" ? html`<${Btn} onClick=${() => { out(); go("/history"); }}>${t("History")}</${Btn}><span class="grow"></span><${Btn} kind="primary" onClick=${out}>${t("Close")}</${Btn}>` : null;
  return html`<${Layer} title=${t("Import of a package")} width=${820} close=${out} foot=${foot}>
    ${step === "load" ? j ? html`<${Running} j=${j}/>` : html`<${Load}/>`
    : step === "password" ? html`<form class="stack" onSubmit=${e => { e.preventDefault(); pw && open(); }}><p class="mono any">${file.name}</p><${Field} label=${t("Password of the package")} hint=${err && html`<span class="bad">${err}</span>`}><input class="in" type="password" autocomplete="off" value=${pw} onInput=${e => sp(e.target.value)}/></${Field}></form>`
    : step === "pick" ? html`<dl class="facts2">${[[t("Made"), `${dt(new Date(i.created) / 1000)} · ${i.host}`], [t("Version"), "SSLProxyAdmin " + i.version], ...(d.edited ? [[t("Edited"), dt(new Date(d.edited) / 1000)]] : [])].map(([k, v]) => html`<div><dt>${k}</dt><dd>${v}</dd></div>`)}</dl>
      ${i.newer && html`<${Note} kind="bad"><p>${te("the package was made by a newer version, update this application first")}</p></${Note}>`}
      ${d.safe && html`<${Note}><p>${t("The package has no private keys and passwords. Yours stay as they are.")}</p></${Note}>`}
      ${d.notes && html`<section class="stack-s"><h3>${t("Notes of the person who edited it")}</h3><pre class="notes">${d.notes}</pre></section>`}
      <div class="row wrap"><h3 class="grow">${t("What to import")}</h3><${Btn} cls="s" onClick=${() => sl(all.map(x => x.id))}>${t("Everything")}</${Btn}><${Btn} cls="s" onClick=${() => sl(all.filter(x => x.files.length && !x.same && x.id !== "stats").map(x => x.id))}>${t("What differs")}</${Btn}><${Btn} cls="s" onClick=${() => sl([])}>${t("Nothing")}</${Btn}></div>
      ${sites.length > 0 && html`<div class="stack-s"><span class="lab">${t("Sites")}</span>${sites.map(row)}</div>`}<div class="stack-s"><span class="lab">${t("Common settings")}</span>${rest.map(row)}</div>
      ${whole && d.missing.length > 0 && html`<${Switch} v=${exact} set=${sx} label=${t("Remove what the package does not have")} hint=${t("These sites would be deleted here: {l}", { l: d.missing.join(", ") })}/>`}
      ${on("users") && html`<${Note} kind="warn"><p>${t("All accounts are replaced by those from the package: {l}. Others are signed out.", { l: d.items.find(x => x.id === "users").users.map(u => `${u.name} (${u.role})`).join(", ") })}</p></${Note}>`}
      ${d.system > 0 && html`<p class="small dim">${t("The network, firewall and SSH of the server are in the package only for reading. An import never changes them.")}</p>`}`
    : step === "check" ? html`<${Note} kind="good"><p>${pv.changed.length ? t("nginx accepts the changes. Nothing has been changed yet.") : t("No files of nginx change.")}</p></${Note}>${pv.app.length > 0 && html`<p>${t("In the application: {l}", { l: pv.app.map(k => W[k][1]).join(", ") })}</p>`}${pv.more.length > 0 && html`<${Note}><p>${t("Added, because the chosen things need it: {l}", { l: pv.more.join(", ") })}</p></${Note}>`}<div class="stack"><b>${tn(pv.changed.length, "file")}</b>${pv.changed.map(x => x.diff ? html`<details key=${x.path}><summary class="mono any">${x.path}${x.state !== "changed" && html` <span class=${"tag " + (x.state === "new" ? "good" : "bad")}>${x.state === "new" ? t("new file") : t("deleted file")}</span>`}</summary><${Changes} l=${[x]}/></details>` : html`<div class="mono any dim" key=${x.path}>${x.path}</div>`)}</div>`
    : html`<${Note} kind="good"><p>${t("The package was imported, {n} files were replaced.", { n: nf(r.changed.length) })}</p></${Note}><p class="dim any">${t("The state before it is saved in {p}. Changes of nginx can also be taken back in History.", { p: r.before })}</p>`}</${Layer}>`;
}
