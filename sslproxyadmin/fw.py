"""Rules of iptables in the format of iptables-save: simple ones can be edited one by one, the rest keeps its text."""
from __future__ import annotations

import ipaddress
import re
import shlex


class FwError(Exception):
    pass


PORTS = re.compile(r"\d{1,5}(:\d{1,5})?(,\d{1,5}(:\d{1,5})?){0,14}")
KEYS = ("action", "proto", "ports", "source", "dest", "comment")
EMPTY = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"


def rule(line: str) -> dict:
    """{action, proto, ports, source, comment} of a simple rule, or {raw} with a description of a special one."""
    r = {"raw": line, "simple": False, "action": "", "proto": "", "ports": "", "source": "", "dest": "", "comment": "", "what": ""}
    try:
        a = shlex.split(line)[2:]
    except ValueError:
        return r
    i, other, new = 0, [], False
    while i < len(a):
        k, v = a[i], a[i + 1] if i + 1 < len(a) else ""
        i += 2
        if k == "-s":
            r["source"] = v
        elif k == "-d":
            r["dest"] = v
        elif k == "-p":
            r["proto"] = v
        elif k in ("--dport", "--dports"):
            r["ports"] = v
        elif k == "--comment":
            r["comment"] = v
        elif k == "-j":
            r["action"] = v
        elif k == "--reject-with":
            pass
        elif k == "-m" and v in ("tcp", "udp", "multiport", "comment", "state", "conntrack"):
            pass
        elif k == "--syn":
            i -= 1
        elif k == "--tcp-flags":
            i += 1
        elif k in ("--state", "--ctstate") and v == "NEW":
            new = True
        else:
            other += [k, v]
    t = " ".join(other)
    if not other and r["action"] in ("ACCEPT", "DROP", "REJECT") and (r["ports"] or r["source"] or r["proto"]) and "!" not in a:
        r["simple"] = True
    elif "ESTABLISHED" in t:
        r["what"] = "established"
    elif "INVALID" in t:
        r["what"] = "invalid"
    elif t == "-i lo":
        r["what"] = "loopback"
    elif r["proto"] in ("icmp", "ipv6-icmp"):
        r["what"] = "ping" if "type" in t else "icmp"
    if r["proto"] in ("icmp", "ipv6-icmp") and r["simple"]:
        r["simple"], r["what"] = False, "icmp"
    return r


def line(r: dict, v6: bool) -> str:
    """Text of a simple rule."""
    action, proto, ports = r.get("action"), r.get("proto") or "", str(r.get("ports") or "").replace(" ", "")
    if action not in ("ACCEPT", "DROP", "REJECT"):
        raise FwError("unknown action")
    if proto not in ("", "tcp", "udp"):
        raise FwError("unknown protocol")
    out = ["-A INPUT"]
    if r.get("source"):
        try:
            n = ipaddress.ip_network(str(r["source"]).strip(), strict=False)
        except ValueError:
            raise FwError(f"{r['source']} is not an address or a network") from None
        if (n.version == 6) != v6:
            raise FwError(f"{n} belongs to the other version of IP")
        out.append(f"-s {n}")
    if r.get("dest"):
        try:
            n = ipaddress.ip_network(str(r["dest"]).strip(), strict=False)
        except ValueError:
            raise FwError(f"{r['dest']} is not an address or a network") from None
        if (n.version == 6) != v6:
            raise FwError(f"{n} belongs to the other version of IP")
        out.append(f"-d {n}")
    if ports:
        if not PORTS.fullmatch(ports) or any(not 0 < int(p) < 65536 for p in re.split("[,:]", ports)):
            raise FwError("ports are numbers, for example 443 or 80,443 or 5000:5010")
        if not proto:
            raise FwError("choose TCP or UDP for a port")
    if not ports and not r.get("source"):
        raise FwError("enter a port or a source")
    if proto:
        out.append(f"-p {proto}" + (" --syn" if proto == "tcp" and action == "ACCEPT" else ""))
    if ports:
        out.append((f"-m multiport --dports {ports}" if "," in ports else f"--dport {ports}"))
    c = re.sub(r"[^\w .,:/()+-]", "", str(r.get("comment") or "")).strip()[:200]
    if c:
        out.append(f'-m comment --comment "{c}"')
    return " ".join([*out, f"-j {action}"])


def read(text: str) -> dict:
    l = (text or EMPTY).splitlines()
    at = [i for i, x in enumerate(l) if x.startswith("-A INPUT ")]
    pol = {m.group(1): m.group(2) for m in (re.match(r":(\w+) (\w+)", x) for x in l) if m}
    return {"policy": pol, "rules": [rule(l[i]) for i in at], "other": sum(1 for x in l if x.startswith("-A ")) - len(at)}


def write(text: str, rules: list, v6: bool) -> str:
    """The file with new rules of INPUT; everything else stays."""
    l = (text or EMPTY).splitlines()
    have = {x for x in l if x.startswith("-A INPUT ")}
    new = []
    for r in rules:
        if r.get("simple"):
            old = r.get("raw")
            if old in have and {k: rule(old)[k] for k in KEYS} == {k: r.get(k) or "" for k in KEYS}:
                new.append(old)
            else:
                new.append(line(r, v6))
        elif r.get("raw") in have:
            new.append(r["raw"])
        else:
            raise FwError("a special rule can only be changed in the text of the rules")
    first = next((i for i, x in enumerate(l) if x.startswith("-A INPUT ")), None)
    if first is None:
        f = next((i for i, x in enumerate(l) if x.strip() == "*filter"), None)
        if f is None:
            raise FwError("the table filter was not found")
        first = next(i for i in range(f, len(l)) if l[i].startswith(("-A ", "COMMIT")))
    head = [x for x in l[:first] if not x.startswith("-A INPUT ")]
    return "\n".join([*head, *new, *(x for x in l[first:] if not x.startswith("-A INPUT "))]) + "\n"


def for_port(text: str, v: int, note: str, proto: str | None, listen: str | None, nets: list[str], dests=("",)) -> list | None:
    """Rules with the ones a published port needs, found again by their comment. None when nothing has to change; no networks remove them. dests: addresses of this server, empty for all."""
    rules = read(text)["rules"]
    mine = [r for r in rules if r["simple"] and r["comment"] == note]
    # for everybody an address is tried that nobody has, so that only rules for everybody match
    want = [n for n in nets if not n or (":" in n) == (v == 6)]
    first = {n: str(ipaddress.ip_network(n, strict=False)[1 if "/" in n and not n.endswith(("/32", "/128")) else 0]) if n else "198.51.100.1" if v == 4 else "2001:db8:ffff::1" for n in want}
    want = [n for n in want if not ipaddress.ip_address(first[n]).is_loopback]
    ports = (listen or "").replace("-", ":")
    if not mine and all(passes(text, first[n], int(p), proto, d) for n in want for d in dests for p in re.split("[:,]", ports)):
        return None
    net = lambda a: a and str(ipaddress.ip_network(a, strict=False))
    if [(net(r["source"]), net(r["dest"]), r["proto"], r["ports"], r["action"]) for r in mine] == [(net(n), net(d), proto, ports, "ACCEPT") for d in dests for n in want]:
        return None
    rest = [r for r in rules if r not in mine]
    at = next((i for i, x in enumerate(rest) if x["simple"] and x["action"] != "ACCEPT"), len(rest))
    return [*rest[:at], *({"simple": True, "action": "ACCEPT", "proto": proto, "ports": ports, "source": n, "dest": d, "comment": note} for d in dests for n in want), *rest[at:]]


def passes(text: str, ip: str, port: int, proto="tcp", dest="") -> bool:
    """Would a new connection from this address get through? dest: one address of this server, empty for any of them."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    d = read(text)
    for r in d["rules"]:
        if not r["simple"]:
            if r["what"] == "loopback" and a.is_loopback:
                return True
            continue
        if r["source"] and a not in ipaddress.ip_network(r["source"], strict=False):
            continue
        if r["dest"] and (not dest or ipaddress.ip_address(dest) not in ipaddress.ip_network(r["dest"], strict=False)):
            continue
        if r["proto"] not in ("", proto):
            continue
        if r["ports"] and not any(int(p.split(":")[0]) <= port <= int(p.split(":")[-1]) for p in r["ports"].split(",")):
            continue
        return r["action"] == "ACCEPT"
    return d["policy"].get("INPUT", "ACCEPT") == "ACCEPT"
