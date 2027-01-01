/** Arithmetic with IP addresses for hints in forms. The server checks everything again. */
const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
/** [version, number] or null when it is not an address. */
export function parse(s) {
  s = s.trim(); const m = V4.exec(s);
  if (m) return m.slice(1).every(x => +x < 256) ? [4, m.slice(1).reduce((a, x) => a * 256n + BigInt(x), 0n)] : null;
  if (!/^[\da-f:.]+$/i.test(s) || !s.includes(":")) return null;
  let h; try { h = new URL(`http://[${s}]/`).hostname.slice(1, -1); } catch { return null; }
  const [a, b] = h.split("::").map(x => x ? x.split(":") : []), all = b ? [...a, ...Array(8 - a.length - b.length).fill("0"), ...b] : a;
  return [6, all.reduce((n, x) => n * 65536n + BigInt("0x" + x), 0n)];
}
/** A server as nginx wants it: brackets around IPv6 and a port when it is missing. */
export function server(s, port = "") {
  s = s.trim(); if (parse(s)?.[0] === 6) s = `[${s}]`;
  return s && port && !/:\d+$/.test(s.replace(/^\[.*\]/, "")) ? `${s}:${port}` : s;
}
/** What is wrong with the gateway: "" nothing or not complete yet, "own" the address of the server, "edge" the address of the network or broadcast, "out" outside of all its networks. */
export function gateway(addresses, gw) {
  const g = parse(gw), nets = addresses.split(/[\s,]+/).map(x => { const [a, p] = x.split("/"), n = parse(a), len = n?.[0] === 4 ? 32 : 128; return n && /^\d+$/.test(p || "") && +p <= len ? { v: n[0], n: n[1], host: BigInt(len - +p) } : null; }).filter(Boolean);
  if (!g || !nets.length || nets.some(x => x.v !== g[0])) return "";
  if (nets.some(x => x.n === g[1])) return "own";
  if (g[0] === 6 && g[1] >> 118n === 0x3fan) return ""; // fe80::/10 is valid on every link
  const at = nets.filter(x => x.n >> x.host === g[1] >> x.host); if (!at.length) return "out";
  return g[0] === 4 && at.every(x => x.host > 1n && [0n, (1n << x.host) - 1n].includes(g[1] & ((1n << x.host) - 1n))) ? "edge" : "";
}
