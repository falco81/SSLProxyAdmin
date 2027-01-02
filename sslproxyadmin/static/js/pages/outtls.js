// How the proxy speaks TLS with a server: its own certificate, versions and ciphers.
import { html, useState, Ico, Field, Sel, Switch, Note, useApi } from "../ui.js";
import { t, dt } from "../i18n.js";
import { api } from "../state.js";
import { Ciphers, RECOMMENDED } from "./ciphers.js";
import { parts } from "./clientcert.js";
const PROTO = () => [["", t("TLS 1.2 and 1.3")], ["TLSv1.3", t("Only TLS 1.3")], ["TLSv1.2", t("Only TLS 1.2")]];
export const proto = v => PROTO().find(x => x[0] === v)?.[1] || v;

/** A certificate from the list of this server. v: path of its file. */
export function PickCert({ v, set, hint }) {
  const s = useApi(() => api("/certs")), l = (s.data?.list || []).filter(c => c.path.startsWith("/etc/nginx/cert/")), x = l.find(c => c.path === v), c = x?.chain[0], soon = c && c.to * 1000 - Date.now() < 20 * 864e5;
  return html`<div class="stack-s"><${Field} label=${t("Certificate of the proxy")} hint=${hint || t("Only when the server asks the proxy for a client certificate. Visitors do not see it, theirs is in Certificate and encryption.")}><${Sel} v=${v || ""} set=${set} opts=${[["", t("None")], ...l.map(c => [c.path, c.id + (c.chain[0]?.to ? ` (${t("valid until {d}", { d: dt(c.chain[0].to, { dateStyle: "medium" }) })})` : "")]), ...(v && s.data && !x ? [[v, v]] : [])]}/></${Field}>
    ${c && html`<div class=${"outc" + (soon ? " bad" : "")}><${Ico} n="badge-check"/><div><b class="any">${parts(c.subject).find(k => k[0] === "CN")?.[1] || c.names?.[0] || x.id}</b><span class="small dim">${t("valid until {d}", { d: dt(c.to, { dateStyle: "medium" }) })}${x.linked ? " · " + t("managed by another program") : ""}</span></div></div>`}
    ${v && s.data && !x && html`<p class="small bad">${t("This file is not in the list of certificates.")}</p>`}<p class="small dim"><a href="/tls">${t("Add a certificate")}</a> · ${t("It stays a file in /etc/nginx/cert, so acme-agent can renew it.")}</p></div>`;
}

/** v: {cert, protocols, ciphers}. */
export function OutTls({ v, set }) {
  const o = v || {}, up = x => set({ ...o, ...x }), own = [o.cert, o.protocols, o.ciphers].some(Boolean);
  return html`<details class="outt"><summary><${Ico} n="shield-check"/><b>${t("Encryption with the server")}</b><span class="dim small grow">${own ? [o.cert && t("own certificate"), o.protocols && proto(o.protocols), o.ciphers && t("own ciphers")].filter(Boolean).join(" · ") : t("usual")}</span></summary>
    <div class="stack"><div class="grid2"><${PickCert} v=${o.cert} set=${c => up({ cert: c, key: "" })}/><${Field} label=${t("Versions of TLS")}><${Sel} v=${o.protocols || ""} set=${x => up({ protocols: x })} opts=${[...PROTO(), ...(o.protocols && !PROTO().some(x => x[0] === o.protocols) ? [[o.protocols, o.protocols]] : [])]}/></${Field}></div>
    <${Switch} v=${!!o.ciphers} set=${x => up({ ciphers: x ? RECOMMENDED : "" })} label=${t("Choose ciphers")} hint=${t("For TLS 1.2. Version 1.3 has only strong ones.")}/>${o.ciphers && html`<${Ciphers} v=${o.ciphers} set=${x => up({ ciphers: x })} label=${t("Ciphers for the server")}/>`}</div></details>`;
}
