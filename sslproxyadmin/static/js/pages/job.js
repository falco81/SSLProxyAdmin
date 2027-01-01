// Long work on the server: updates, downloads, parameters.
import { html, useState, useEffect, useRef, Btn, Layer } from "../ui.js";
import { t } from "../i18n.js";
import { api } from "../state.js";
export const JOB = () => ({ "dnf-all": t("Update of all packages"), "dnf-security": t("Security updates"), stack: t("Update of nginx and the WAF"), "stack-auto": t("Update of nginx and the WAF"), crs: t("Update of the WAF rules"), geoip: t("Download of the country database"), "dh-2048": t("Diffie-Hellman parameters"), "dh-3072": t("Diffie-Hellman parameters"), "dh-4096": t("Diffie-Hellman parameters") });
/** Window with the output of a job. It opens on the page where the job was started. */
export function JobView({ id, close }) {
  const [x, sx] = useState({ text: "", state: "running" }), ref = useRef(), stop = useRef(false);
  useEffect(() => { let off = 0, text = ""; stop.current = false; (async () => { while (!stop.current) { try { const r = await api(`/jobs/${id}?off=${off}`); off = r.off; text += r.text; if (stop.current) return; const el = ref.current, end = el && el.scrollHeight - el.scrollTop - el.clientHeight < 60; sx({ text, state: r.state }); end && requestAnimationFrame(() => { el.scrollTop = el.scrollHeight; }); if (r.state !== "running") return; } catch (e) { if (e.status === 422 && !text) { sx({ text: e.message, state: "failed" }); return; } } await new Promise(r => setTimeout(r, 1200)); } })(); return () => { stop.current = true; }; }, [id]);
  return html`<${Layer} title=${JOB()[id.replace(/^\d+-\d+-/, "")] || t("Run")} width=${920} close=${close} foot=${html`<span class=${"tag " + (x.state === "done" ? "good" : x.state === "failed" ? "bad" : "warn")} role="status">${x.state === "done" ? t("done") : x.state === "failed" ? t("failed") : t("running")}</span><span class="grow dim small">${x.state === "running" && t("You can close this window, the work continues.")}</span><${Btn} onClick=${close}>${t("Close")}</${Btn}>`}><pre class="out" ref=${ref} style="min-height:16rem" tabindex="0">${x.text || t("Starting")}</pre></${Layer}>`;
}
