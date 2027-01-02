// Long work on the server: updates, downloads, parameters.
import { html, useState, useEffect, useRef, Btn, Layer, toast } from "../ui.js";
import { t } from "../i18n.js";
import { S, api, can, set } from "../state.js";
export const JOB = () => ({ "dnf-all": t("Update of all packages"), "dnf-security": t("Security updates"), stack: t("Update of nginx and the WAF"), "stack-auto": t("Update of nginx and the WAF"), crs: t("Update of the WAF rules"), geoip: t("Download of the country database"), "dh-2048": t("Diffie-Hellman parameters"), "dh-3072": t("Diffie-Hellman parameters"), "dh-4096": t("Diffie-Hellman parameters") });
const STEP = () => ({ sources: t("Downloading the sources"), modsec: t("Building ModSecurity"), modules: t("Building modules of nginx"), save: t("Saving the current state"), install: t("Installing"), back: t("Returning the previous state"), download: t("Downloading packages"), packages: t("Installing packages") });
const clock = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, "0")}`;
/** How far the work is. Without a number the bar only shows that something happens. */
export function Progress({ x, small }) {
  const known = x.pct != null, text = STEP()[x.step] || t("Working");
  return html`<div class=${"prog" + (small ? " small" : "")}><div class="row"><span class="grow">${text}</span>${x.secs != null && html`<span class="dim num">${clock(x.secs)}</span>`}${known && html`<b class="num">${x.pct} %</b>`}</div><div class=${"track" + (known ? "" : " any")} role="progressbar" aria-label=${text} aria-valuemin="0" aria-valuemax="100" aria-valuenow=${known ? x.pct : undefined}><i style=${known ? `width:${x.pct}%` : ""}></i></div></div>`;
}
/** The running job in the menu of every page: how far it is and a way back to its window. */
export function RunningJob() {
  const [x, sx] = useState(null), was = useRef("");
  useEffect(() => { if (!can("operator")) return; let w, off = false; const look = async () => { clearTimeout(w); let r = null; try { r = (await api("/jobs")).jobs; } catch { /* the server may be starting */ } if (off) return; if (r) { const run = r.find(j => j.state === "running") || null, end = was.current && r.find(j => j.id === was.current && j.state !== "running"); if (end && !document.querySelector(`[data-job="${end.id}"]`)) toast(`${JOB()[end.kind]}: ${end.state === "done" ? t("done") : t("failed")}`, { label: t("Open the log"), icon: "scroll-text", run: () => set({ job: end.id }) }); was.current = run?.id || ""; sx(run); } clearTimeout(w); w = setTimeout(look, was.current ? 3000 : 30000); }; look(); addEventListener("spa-job", look); return () => { off = true; clearTimeout(w); removeEventListener("spa-job", look); }; }, []);
  return html`${x && html`<button type="button" class="runjob" onClick=${() => set({ job: x.id, side: false })} title=${t("Show the progress")}><b>${JOB()[x.kind]}</b><${Progress} small x=${x}/></button>`}`;
}
/** The window opened from the menu; it is outside of the menu, which moves on a phone. */
export const JobWindow = () => S.job ? html`<${JobView} id=${S.job} close=${() => set({ job: null })}/>` : null;
/** Window with the output of a job. It opens on the page where the job was started. */
export function JobView({ id, close }) {
  const [x, sx] = useState({ text: "", state: "running" }), ref = useRef(), stop = useRef(false);
  useEffect(() => { let off = 0, text = ""; stop.current = false; dispatchEvent(new Event("spa-job")); (async () => { while (!stop.current) { try { const r = await api(`/jobs/${id}?off=${off}`); off = r.off; text += r.text; if (stop.current) return; const el = ref.current, end = el && el.scrollHeight - el.scrollTop - el.clientHeight < 60; sx({ text, state: r.state, step: r.step, pct: r.pct, secs: r.secs }); end && requestAnimationFrame(() => { el.scrollTop = el.scrollHeight; }); if (r.state !== "running") { dispatchEvent(new Event("spa-job")); return; } } catch (e) { if (e.status === 422 && !text) { sx({ text: e.message, state: "failed" }); return; } } await new Promise(r => setTimeout(r, 1200)); } })(); return () => { stop.current = true; }; }, [id]);
  return html`<${Layer} title=${JOB()[id.replace(/^\d+-\d+-/, "")] || t("Run")} width=${920} close=${close} foot=${html`<span class=${"tag " + (x.state === "done" ? "good" : x.state === "failed" ? "bad" : "warn")} role="status">${x.state === "done" ? t("done") : x.state === "failed" ? t("failed") : t("running")}</span><span class="grow dim small">${x.state === "running" && t("You can close this window, the work continues. The menu on the left shows how far it is.")}</span><${Btn} onClick=${close}>${t("Close")}</${Btn}>`}>${x.state === "running" && html`<${Progress} x=${x}/>`}<pre class="out" ref=${ref} data-job=${id} style="min-height:16rem" tabindex="0">${x.text || t("Starting")}</pre></${Layer}>`;
}
