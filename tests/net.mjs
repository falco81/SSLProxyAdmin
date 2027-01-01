// Checks of the warnings about a gateway: node tests/net.mjs
import { readFileSync } from "node:fs";
const { gateway, server } = await import("data:text/javascript," + encodeURIComponent(readFileSync(new URL("../sslproxyadmin/static/js/net.js", import.meta.url), "utf8")));
const T = [["192.0.2.10/24", "192.0.2.1", ""], ["198.51.100.10/24", "192.0.2.1", "out"], ["192.0.2.10/28", "192.0.2.17", "out"], ["192.0.2.10/24, 198.51.100.5/24", "198.51.100.1", ""], ["192.0.2.10/24", "192.0.2.10", "own"],
  ["192.0.2.10/24", "192.0.2.255", "edge"], ["192.0.2.10/24", "192.0.2.0", "edge"], ["192.0.2.0/31", "192.0.2.1", ""], ["192.0.2.10/32", "192.0.2.1", "out"], ["192.0.2.10/0", "203.0.113.1", ""],
  ["192.0.2.10/24", "", ""], ["192.0.2.10", "198.51.100.1", ""], ["192.0.2.10/33", "198.51.100.1", ""], ["192.0.2.10/24", "192.0.2.300", ""], ["192.0.2.10/24", "192.0.", ""],
  ["2001:db8:1::10/64", "2001:db8:1::1", ""], ["2001:db8:1::10/64", "2001:db8:2::1", "out"], ["2001:db8:1::10/64", "fe80::1", ""], ["2001:DB8:1::10/64", "2001:db8:1:0:0:0:0:10", "own"], ["2001:db8:1::10/64", "2001:db8:1:::1", ""], ["2001:db8::1:0:0:1/64", "2001:db8::2", ""], ["::ffff:192.0.2.1/128", "::ffff:192.0.2.2", "out"]];
for (const [a, p, r] of [["2001:db8::12", 10000, "[2001:db8::12]:10000"], ["[2001:db8::12]", 53, "[2001:db8::12]:53"], ["[2001:db8::12]:99", 53, "[2001:db8::12]:99"], ["192.0.2.1", 53, "192.0.2.1:53"], ["192.0.2.1:9", 53, "192.0.2.1:9"], ["mail.example.com", 25, "mail.example.com:25"], ["2001:db8::12", "", "[2001:db8::12]"], ["", 5, ""]])
  if (server(a, p) !== r) { console.log(`server ${a}: ${server(a, p)}, expected ${r}`); process.exitCode = 1; }
const bad = T.filter(([a, g, r]) => gateway(a, g) !== r); for (const [a, g, r] of bad) console.log(`${a} ${g}: ${gateway(a, g)}, expected ${r}`);
console.log(`${T.length} gateways, ${bad.length} problems`); process.exit(bad.length || process.exitCode ? 1 : 0);
