// Ciphers are chosen from a list that says what each of them is good for.
import { html, useState, Ico, Btn, Field, In } from "../ui.js";
import { t } from "../i18n.js";
// name, key of the certificate, strength: 3 recommended, 2 for old programs, 1 weak
const ALL = [["ECDHE-ECDSA-AES256-GCM-SHA384", "EC", 3], ["ECDHE-RSA-AES256-GCM-SHA384", "RSA", 3], ["ECDHE-ECDSA-CHACHA20-POLY1305", "EC", 3], ["ECDHE-RSA-CHACHA20-POLY1305", "RSA", 3], ["ECDHE-ECDSA-AES128-GCM-SHA256", "EC", 3], ["ECDHE-RSA-AES128-GCM-SHA256", "RSA", 3],
  ["DHE-RSA-AES256-GCM-SHA384", "RSA", 2], ["DHE-RSA-CHACHA20-POLY1305", "RSA", 2], ["DHE-RSA-AES128-GCM-SHA256", "RSA", 2],
  ["ECDHE-ECDSA-AES256-SHA384", "EC", 1], ["ECDHE-RSA-AES256-SHA384", "RSA", 1], ["ECDHE-ECDSA-AES128-SHA256", "EC", 1], ["ECDHE-RSA-AES128-SHA256", "RSA", 1], ["AES256-GCM-SHA384", "RSA", 1], ["AES128-GCM-SHA256", "RSA", 1]];
const NEW = () => [["TLS_AES_256_GCM_SHA384", t("AES 256 bit")], ["TLS_CHACHA20_POLY1305_SHA256", t("ChaCha20, fast on phones")], ["TLS_AES_128_GCM_SHA256", t("AES 128 bit, the fastest")]];
const say = n => {
  const k = NEW().find(y => y[0] === n); if (k) return `TLS 1.3, ${k[1]}`;
  const x = ALL.find(y => y[0] === n); if (!x) return t("Written by hand, this application does not know it.");
  const enc = /CHACHA/.test(n) ? t("ChaCha20, fast on phones") : /256/.test(n.split("-").find(p => /^AES/.test(p))) ? t("AES 256 bit") : t("AES 128 bit, the fastest");
  return [enc, x[2] === 2 ? t("for old programs, needs Diffie-Hellman parameters") : /^AES/.test(n) ? t("weak: recorded traffic can be read later with a stolen key") : x[2] === 1 ? t("weak: an older way of encryption (CBC)") : "", x[1] === "EC" ? t("for a certificate with an EC key") : t("for a certificate with an RSA key")].filter(Boolean).join(", ");
};
export const RECOMMENDED13 = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
export const RECOMMENDED = ALL.filter(x => x[2] === 3).map(x => x[0]).join(":");
/** v: names divided by colons, the first is preferred. */
export function Ciphers({ v, set, label, tls13 }) {
  const [q, sq] = useState(""), on = v.trim().split(":").filter(Boolean), put = l => set(l.join(":")), at = (i, d) => { const l = [...on]; [l[i], l[i + d]] = [l[i + d], l[i]]; put(l); };
  const rest = [...(tls13 ? NEW().map(x => [x[0], "", 3]) : []), ...ALL].filter(x => !on.includes(x[0])), hit = n => (n + " " + say(n)).toLowerCase().includes(q.trim().toLowerCase()), G = [[3, t("Recommended")], [2, t("For old programs")], [1, t("Weak, only when nothing else works")]];
  const row = (n, i) => html`<li key=${n} class=${i >= 0 ? "on" : ""}><label><input type="checkbox" checked=${i >= 0} onChange=${() => put(i >= 0 ? on.filter(x => x !== n) : [...on, n])}/><span><b class="mono">${n}</b><small>${say(n)}</small></span></label>${i >= 0 && !q && !tls13 && html`<span class="row"><${Btn} kind="quiet" cls="sq s" icon="chevron-up" label=${t("Prefer more")} disabled=${!i} onClick=${() => at(i, -1)}/><${Btn} kind="quiet" cls="sq s" icon="chevron-down" label=${t("Prefer less")} disabled=${i === on.length - 1} onClick=${() => at(i, 1)}/></span>`}</li>`;
  return html`<div class="ciph" role="group" aria-label=${label}><div class="row wrap"><div class="grow"><${In} v=${q} set=${sq} placeholder=${t("Find, for example AES 256 or phones")} aria-label=${t("Find a cipher")}/></div><${Btn} cls="s" icon="check" onClick=${() => set(tls13 ? RECOMMENDED13 + ":" + RECOMMENDED : RECOMMENDED)}>${t("Use the recommended ones")}</${Btn}></div>
    <div class="ciph-l">${on.some(hit) && html`<h4>${tls13 ? t("Allowed") : t("In use, the first is preferred")}</h4><ul>${on.map((n, i) => hit(n) && row(n, i))}</ul>`}${G.map(([k, h]) => { const l = rest.filter(x => x[2] === k && hit(x[0])); return l.length > 0 && html`<h4>${h}</h4><ul>${l.map(x => row(x[0], -1))}</ul>`; })}${!on.some(hit) && !rest.some(x => hit(x[0])) && html`<p class="dim small">${t("Nothing like this is in the list.")}</p>`}</div>${!on.length && html`<p class="bad small">${t("Choose at least one.")}</p>`}</div>`;
}
