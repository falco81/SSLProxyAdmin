// The test of servers behind a published port: the way from the proxy to each server, step by step.
import { html, useState, useEffect, useRef, Ico, Btn, Ptr, bareIp } from "../ui.js";
import { t, nf, dt } from "../i18n.js";
import { api } from "../state.js";
import { SAY, MARK } from "./backend.js";
import { stepText, MONSAY, what, MON } from "./monitor.js";
const STEP = () => ({ dns: ["search", t("Name")], ping: ["server", t("Server")], connect: ["plug-zap", t("Connection")], tls: ["lock", t("Encryption")], answer: ["activity", t("Service")], monitor: ["activity", t("Active monitor")] });
const MORE = {
  monitor: a => MONSAY(a),
  port_plain: () => [t("This port does not speak TLS"), t("The server answers without encryption. Turn off the encryption of the connection to the server.")],
  port_closes: () => [t("The service closed the connection at once"), t("It may refuse connections from this proxy, or wait for the PROXY protocol. Look in its log.")],
  udp_closed: a => [t("Nothing listens on UDP port {port}", a), t("The server is on and says that the port is closed. The service does not run or uses another port.")],
  udp_silent: a => [t("No reply is normal for UDP"), t("Many services answer only to their own clients. If port {port} were closed, the server would usually say so, unless a firewall drops it.", a)],
  udp_unknown: a => [t("No reply is normal for UDP"), t("Many services answer only to their own clients. Without ping the test cannot tell it from a server that is off or from a firewall that drops packets.")],
};
const RANK = { bad: 0, warn: 1, tip: 2 };

/** watch: active monitors that decide too, {servers, monitor} or {group}. servers: addresses; port is added where it is missing. fix(f): applies a repair to the form, the test then runs again. */
export function PortTest({ go, servers, proto, port = "", tls = false, out, pp = false, name = "", source, watch, fix, close }) {
  const [r, sr] = useState(null), [err, se] = useState(""), [busy, sb] = useState(false), [fixed, sf] = useState(false), n = useRef(0), q = { servers, proto, port, tls: !!tls, ...(tls && out ? { out } : {}), pp: !!pp, name: name || "", source, watch: (watch || []).filter(w => w.group || w.monitor) }, key = JSON.stringify(q);
  const run = async () => { const my = ++n.current; sb(true); se(""); let x, e = ""; try { x = await api("/ports/test", q); } catch (z) { e = z.message; } if (my === n.current) { sr(x || null); se(e); sb(false); } };
  useEffect(() => { const first = !r && !err, w = setTimeout(run, first ? 0 : 700); return () => { clearTimeout(w); n.current++; }; }, [go, key]);
  const seen = new Set(), all = r ? r.targets.flatMap(x => x.problems).filter(p => { const k = p.code + JSON.stringify(p.args); return !seen.has(k) && seen.add(k); }).sort((a, b) => RANK[a.level] - RANK[b.level]) : [];
  const level = err ? "bad" : !r ? "run" : r.level, dead = r ? r.targets.filter(x => x.level === "bad").length : 0, quiet = all.find(p => p.code.startsWith("udp_") && p.level === "tip")?.code;
  const title = err ? t("The test could not run") : !r ? t("Trying the servers…") : level === "bad" ? all.every(p => p.code === "monitor" || p.level !== "bad") ? t("The server is down by the active monitor") : t("Visitors would not connect") : level === "ok" ? quiet ? quiet === "udp_silent" ? t("The server is on, the port is not refused") : t("The port is not refused") : t("Everything works") : dead ? t("Some servers do not work") : t("It works, with a problem");
  const sub = err || (!r ? servers.join(", ") : dead && level === "warn" ? t("{a} of {b} answer.", { a: r.targets.length - dead, b: r.targets.length }) : `${proto.toUpperCase()} · ${[...new Set(r.targets.map(x => x.server))].join(", ")}`);
  return html`<section class=${"bt pt " + level + (busy ? " busy" : "")} aria-label=${t("Test of the servers")} aria-busy=${busy}>
    <header><div class="bt-v" role="status"><span class="bt-i"><${Ico} n=${level === "run" ? "refresh-cw" : level === "ok" ? "circle-check" : level === "warn" ? "triangle-alert" : "circle-alert"}/></span><div><b>${title}</b><span>${sub}</span></div></div>
      <div class="row"><${Btn} cls="s" icon="refresh-cw" busy=${busy} onClick=${run}>${t("Again")}</${Btn}>${close && html`<${Btn} kind="quiet" cls="s sq" icon="x" label=${t("Close")} onClick=${close}/>`}</div></header>
    ${(r ? r.targets : err ? [] : servers.map(addr => ({ addr, steps: null }))).map(x => html`<${Way} key=${x.addr} x=${x} q=${r || q}/>`)}
    ${all.length > 0 && html`<ul class="bt-l">${all.map(p => { const [a, b] = ((MORE[p.code] || SAY[p.code])?.(p.args)) || [p.code, ""]; return html`<li class=${p.level === "tip" ? "" : p.level} key=${p.code + JSON.stringify(p.args)}><${Ico} n=${p.level === "bad" ? "circle-alert" : p.level === "warn" ? "triangle-alert" : "info"}/><div><b>${a}</b><p>${b}</p></div>${fix && p.fixes.length > 0 && html`<div class="bt-f"><${Btn} cls="s" kind="primary" disabled=${busy} onClick=${() => { sf(true); fix(p.fixes[0]); }}>${t("Turn encryption off")}</${Btn}></div>`}</li>`; })}</ul>`}
    ${fixed && !busy && r && html`<p class="bt-s"><${Ico} n="save"/>${t("The test used the changed settings. Save the port to make them work for visitors.")}</p>`}
  </section>`;
}
function Way({ x, q }) {
  const S = STEP(), by = Object.fromEntries([...(x.steps || [])].reverse().map(s => [s.k, s])), named = !/^(\[|[\d.]+:|[\d.]+$|[\da-f]*:[\da-f:]*:)/i.test(x.server || x.addr);
  const keys = [...(by.dns || named && !x.steps ? ["dns"] : []), ...(q.proto === "udp" ? (!x.steps || by.ping || by.dns?.state === "bad" ? ["ping"] : []) : [...(by.ping ? ["ping"] : []), "connect"]), q.tls ? "tls" : "answer"], eyes = (x.steps || []).filter(s => s.k === "monitor" || s.k === "ping" && s !== by.ping);
  const cert = s => [s.proto?.replace("v", " "), s.names?.[0]].filter(Boolean).join(" · ");
  const text = (k, s) => s.must ? stepText(s) : s.error || (k === "dns" ? x.server.replace(/:\d+$/, "") : k === "connect" ? x.addr : k === "ping" ? s.state === "ok" ? x.addr.replace(/:\d+$/, "") : t("ping not answered, optional") : k === "tls" ? cert(s) : s.tls ? cert(s.tls) : s.text || (s.waits ? t("waits for the visitor") : s.silent ? t("sent, no reply") : s.state === "warn" ? t("closed") : t("answers")));
  const tip = (k, s) => s.tls?.to || s.to ? t("valid until {d}", { d: dt(s.tls?.to || s.to, { dateStyle: "medium" }) }) : text(k, s);
  return html`<ol class="bt-w" aria-label=${x.addr}>${[...keys.map(k => [k, by[k]]), ...eyes.map(s => [s.k, s])].map(([k, s], i) => { const st = !x.steps ? "wait" : s ? s.state : "skip"; return html`<li class=${st} key=${i} style=${`--i:${i}`}><span class="bt-d"><${Ico} n=${x.steps ? MARK[st] : S[k][0]}/></span><b>${S[k][1]}</b><span class=${"bt-t" + (s && bareIp(text(k, s)) ? " all" : "")} title=${s ? s.must ? what(MON(s.m)) : tip(k, s) : ""}>${s ? html`${text(k, s)}<${Ptr} ip=${text(k, s)}/>` : x.steps ? t("not reached") : ""}</span><span class="bt-m num">${s && !s.silent && !s.waits && !s.tls && s.state !== "off" ? `${nf(s.ms)} ms` : ""}</span></li>`; })}</ol>`;
}
