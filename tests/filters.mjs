// Checks of the ready-made filters: node tests/filters.mjs
import { readFileSync } from "node:fs";
const { FILTERS, hits, winner, made, same, fits } = await import("data:text/javascript," + encodeURIComponent(readFileSync(new URL("../sslproxyadmin/static/js/filters.js", import.meta.url), "utf8")));
const l = FILTERS(x => x), bad = []; let n = 0;
for (const f of l) {
  for (const [u, want] of [...f.yes.map(u => [u, true]), ...f.no.map(u => [u, false])]) { n++; if (hits(f, u) !== want) bad.push(`${f.id}: ${u} should ${want ? "" : "not "}be caught`); }
  if (/["'\s;{}]/.test(f.path) || f.path.length > 499) bad.push(`${f.id}: characters that nginx or the form would refuse`);
  if (!f.best) continue;                                        // recommended for everybody, so they must not touch usual addresses
  for (const u of ["/", "/index.php", "/login", "/api/v1/items", "/assets/app.js", "/.well-known/openid-configuration", "/status.php", "/owa/", "/remote.php/dav/files/me/a.txt", "/config.json"]) if (hits(f, u)) bad.push(`${f.id}: catches ${u}`);
}
if (new Set(l.map(f => f.id)).size !== l.length || new Set(l.map(f => f.mod + f.path)).size !== l.length) bad.push("a filter is there twice");
const balance = readFileSync(new URL("../sslproxyadmin/balance.py", import.meta.url), "utf8").match(/^HIDDEN = r"(.*)"$/m)[1];
if (balance !== l.find(f => f.id === "hidden").path) bad.push("hidden files differ from HIDDEN in balance.py");
const P = [{ mod: "", path: "/" }, { mod: "", path: "/api/" }, { mod: "^~", path: "/files/" }, { mod: "=", path: "/x.bak" }, { mod: "~*", path: "\\.bak$" }, { mod: "~", path: "^/api/a" }];
for (const [u, i] of [["/a", 0], ["/api/b", 1], ["/api/a", 5], ["/files/a.bak", 2], ["/x.bak", 3], ["/X.BAK", 4], ["/a.bak?x=1", 4]]) if (winner(P, u) !== P[i]) bad.push(`${u} should go to ${P[i].path}`);
if (!same(made(l[0], "404"), l[0]) || made(l[0], "444").code !== "444" || !fits(l.find(f => f.id === "zabbix"), ["https://zabbix.example.com"])) bad.push("made, same or fits");
bad.forEach(x => console.log(x)); console.log(`${l.length} filters, ${n} addresses, ${bad.length} problems`); process.exit(bad.length ? 1 : 0);
