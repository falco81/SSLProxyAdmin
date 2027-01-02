// Lists of revoked client certificates of one authority: a short state on its card and the settings.
import { html, useState, useEffect, Ico, Btn, Note, Field, In, Sel, Switch, Choice, Layer, useApi, useBusy, toast, pickFile } from "../ui.js";
import { t, te, tn, nf, dt, ago } from "../i18n.js";
import { api } from "../state.js";

const cn = s => /CN=([^,]+)/.exec(s)?.[1] || s, now = () => Date.now() / 1000;
const said = h => `${h.n ? t("{n} revoked", { n: nf(h.n) }) : t("nobody is revoked")}, ${h.to > now() ? t("valid until {d}", { d: dt(h.to) }) : t("outdated since {d}", { d: dt(h.to) })}`;
const b64 = f => new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(String(r.result).split(",")[1] || ""); r.onerror = no; r.readAsDataURL(f); });

/** State of the check on the card of an authority. */
export function Crl({ x, ad, reload }) {
  const [open, so] = useState(false), c = x.crl, L = c?.lists || []; if (!L.length) return null;
  const old = c.on && L.some(l => !l.have || l.have.to <= now()), bad = L.filter(l => c.on && l.error), n = L.reduce((a, l) => a + (l.have?.n || 0), 0), to = Math.min(...L.map(l => l.have?.to || 0)), at = Math.max(...L.map(l => l.at));
  return html`<div class="stack-s crl"><span class="lab">${t("Revoked certificates")}</span><div class="row wrap"><span class=${"tag " + (!c.on ? "" : old ? "bad" : bad.length ? "warn" : "good")}>${!c.on ? t("not checked") : old ? t("outdated list") : t("checked")}</span>${ad && html`<${Btn} cls="s" icon=${c.on ? "pencil" : "shield-check"} onClick=${() => so(true)}>${c.on ? t("Settings") : t("Turn on the check")}</${Btn}>`}</div>
    <p class=${"small " + (old ? "bad" : "dim")}>${!c.on ? t("A revoked certificate still gets in until it expires.") : old ? c.active ? t("Everybody with a certificate of this authority is refused until a new list comes.") : t("Revoked certificates get in until a new list comes.") : `${n ? t("{n} revoked", { n: nf(n) }) : t("nobody is revoked")}, ${t("valid until {d}", { d: dt(to) })}${at ? ", " + t("downloaded {a}", { a: ago(at) }) : ""}`}</p>
    ${bad.map(l => html`<p class="small warn any" key=${l.sha}>${cn(l.subject)}: ${te(l.error)}</p>`)}
    ${open && html`<${Form} x=${x} close=${ok => { so(false); ok && reload(); }}/>`}</div>`;
}

function Form({ x, close }) {
  const c = x.crl, L = c.lists, w = useApi(() => api("/login-ways")), dirs = w.data?.dirs || [], [b, run] = useBusy(), [on, sn] = useState(true), [stale, ss] = useState(c.stale), [files, sf] = useState({}), [got, sg] = useState({}), [who, sw] = useState(null);
  const [src, sc] = useState(() => Object.fromEntries(L.map(l => [l.sha, { url: l.url || (c.on ? "" : l.suggest.find(u => u.startsWith("http")) || ""), via: l.via }]))), [more, sm] = useState({});
  const put = (k, o) => { sc(s => ({ ...s, [k]: { ...s[k], ...o } })); sg(g => ({ ...g, [k]: null })); }, ldap = k => src[k].url.startsWith("ldap:");
  useEffect(() => { if (dirs.length === 1) L.forEach(l => ldap(l.sha) && !src[l.sha].via && put(l.sha, { via: dirs[0].id })); }, [w.data, src]);
  const body = test => ({ id: x.id, on, stale, test, src: Object.fromEntries(Object.entries(src).filter(([, s]) => s.url.trim())), files: Object.fromEntries(Object.entries(files).filter(([, f]) => f).map(([k, f]) => [k, f.data])) });
  const test = run("t", async () => { const r = await api("/certs/crl", body(true)); sg(r.lists); if (!r.ok) throw new Error(t("Some lists are not usable")); toast(t("All lists are fine")); });
  const yes = run("s", async () => { const r = await api("/certs/crl", body(false)); if (!r.ok) { sg(r.lists); throw new Error(t("The check was not turned on, every authority needs a valid list.")); } toast(on ? t("Revoked certificates are checked") : t("The check is off")); close(true); });
  const file = k => run("f" + k, async () => { const f = await pickFile(".crl,.pem,.der"); if (!f) return; const data = await b64(f); sf(s => ({ ...s, [k]: { name: f.name, data } })); sg(g => ({ ...g, [k]: null })); });
  const look = run("l", async () => { const f = await pickFile(".pem,.crt,.cer,.der"); if (!f) return; const r = await api("/certs/crl/look", { id: x.id, file: await b64(f) }); sw(r); sm(r.urls); for (const [k, l] of Object.entries(r.urls)) { const u = l.find(y => y.startsWith("http")) || l[0]; u && !src[k].url.trim() && put(k, { url: u }); } });
  const SAY = { good: ["good", t("is valid")], revoked: ["bad", t("is revoked")], foreign: ["warn", t("was not issued by this authority")], expired: ["warn", t("has expired")], unknown: ["warn", t("cannot be verified with the stored lists")], nolist: ["", t("was read, no list is stored yet")] };
  return html`<${Layer} kind="drawer" title=${t("Revoked certificates of {n}", { n: x.title || x.id })} close=${() => close()} foot=${html`<${Btn} icon="activity" busy=${b === "t"} disabled=${!!b || !on} onClick=${test}>${t("Try")}</${Btn}><span class="grow"></span><${Btn} onClick=${() => close()}>${t("Cancel")}</${Btn}><${Btn} kind="primary" icon="save" busy=${b === "s"} disabled=${!!b} onClick=${yes}>${t("Save")}</${Btn}>`}><div class="stack">
    <${Switch} v=${on} set=${sn} label=${t("Refuse revoked certificates")} hint=${t("The proxy downloads the list of the authority (CRL) and nginx refuses everybody who is in it, on websites and on ports.")}/>
    ${on && html`<div class="stack-s"><h3>${t("Where the lists come from")}</h3><p class="small dim">${t("Every certificate of the authority needs its own list. The list is used only when it is signed by it.")}</p>
      <div class="row wrap"><${Btn} cls="s" icon="search" busy=${b === "l"} disabled=${!!b} onClick=${look}>${t("Read the address from a certificate of a person")}</${Btn}></div>
      ${who && html`<p class=${"small any " + SAY[who.state][0]} role="status"><b>${cn(who.subject)}</b> ${SAY[who.state][1]}.</p>`}</div>
    ${L.map(l => { const s = src[l.sha], f = files[l.sha], g = got[l.sha], h = g ? g.have : l.have, tips = [...new Set([...l.suggest, ...(more[l.sha] || [])])].filter(u => u !== s.url.trim()); return html`<div class="hit stack-s" key=${l.sha}><div class="row"><${Ico} n="shield-check"/><b class="grow any">${cn(l.subject)}</b></div>
      <${Field} label=${t("Address of the list")} hint=${ldap(l.sha) ? "" : !s.url.trim() && !l.suggest.length && !tips.length ? t("This certificate does not say it. The address is written in the certificates that it issued: choose the certificate of any person above. Leave it empty for a list that you upload yourself.") : t("Empty for a list that you upload yourself.")}><${In} mono v=${s.url} set=${v => put(l.sha, { url: v })} placeholder="http://ca.example.com/ca.crl"/></${Field}>
      ${tips.length > 0 && html`<div class="stack-s"><span class="small dim">${t("Written in certificates:")}</span>${tips.map(u => html`<button type="button" class="lk mono small any crlu" key=${u} onClick=${() => put(l.sha, { url: u })}>${u}</button>`)}</div>`}
      ${ldap(l.sha) && (dirs.length ? html`<${Field} label=${t("Read through the connector")} hint=${t("The list is stored in Active Directory.")}><${Sel} v=${s.via || ""} set=${v => put(l.sha, { via: v })} opts=${[...(s.via ? [] : [["", t("Choose")]]), ...dirs.map(d => [d.id, d.name])]}/></${Field}>` : html`<${Note} kind="warn">${t("This address needs a connected directory.")} <a href="/signin">${t("Connect")}</a></${Note}>`)}
      <div class="row wrap"><${Btn} cls="s" icon="upload" busy=${b === "f" + l.sha} disabled=${!!b} onClick=${file(l.sha)}>${t("Choose a file")}</${Btn}>${f && html`<span class="chip"><${Ico} n="file-code"/>${f.name}<button type="button" class="lk" aria-label=${t("Remove {n}", { n: f.name })} onClick=${() => sf(y => ({ ...y, [l.sha]: null }))}><${Ico} n="x"/></button></span>`}</div>
      ${g?.error ? html`<p class="small bad any" role="alert">${te(g.error)}</p>` : h ? html`<p class=${"small " + (h.to <= now() ? "bad" : g ? "good" : "dim")}>${said(h)}</p>` : ""}
      ${h?.fresh && html`<p class="small dim">${t("The authority also issues small lists between the full ones. nginx cannot read them, so a revocation applies from the next full list. Issue it more often if that is too late.")}</p>`}
      ${!s.url.trim() && h && html`<p class="small warn">${t("Upload a new one before this one ends.")}</p>`}</div>`; })}
    <div class="stack-s"><h3>${t("When a list is outdated and no new one comes")}</h3><${Choice} v=${stale} set=${ss} opts=${[["refuse", t("Refuse everybody"), t("Safer. A server of lists that is down for long closes the websites for everybody with a certificate.")], ["skip", t("Stop checking"), t("The websites keep working, but revoked certificates get in until a new list comes.")]]}/><p class="small dim">${t("A warning appears in Server, Advice before that happens.")}</p></div>
    <p class="small dim">${t("Lists are downloaded every few hours.")} <a href="/settings?tab=updates">${t("Schedules of all updates")}</a></p>`}</div></${Layer}>`;
}
