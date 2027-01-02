#!/usr/bin/env python3
"""Lists texts without a Czech translation and translations that are not used any more. Ends with 1 when something is missing."""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sslproxyadmin")
JS = ROOT + "/static/js"


def text(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


def used():
    out = {}
    for d, _, fs in os.walk(JS):
        for f in fs:
            if f.endswith(".js") and f not in ("cs.js", "icons.js", "world.js", "i18n.js"):
                for m in re.finditer(r'\bt\(\s*"((?:\\.|[^"\\])*)"', text(f"{d}/{f}")):
                    out.setdefault(m.group(1).replace('\\"', '"').replace("\\\\", "\\"), f)
    return out


def messages():
    """Errors of the server that a person can see; changing parts are written as {}."""
    out = {}
    for f in ("web.py", "agent.py", "login.py", "revoked.py", "model.py", "fw.py", "release.py", "ngx.py", "balance.py", "delivery.py", "monitor.py", "clientcert.py", "shield.py", "remote.py", "targets.py", "plan.py", "mikrotik.py"):
        s = text(f"{ROOT}/{f}")
        for m in re.finditer(r'(?:ApiError|AgentError|ModelError|FwError|ReleaseError|PlanError|RemoteError|TargetError|RouterError)\(\s*(f?)"((?:\\.|[^"\\])*)"|\bneed\(.*?,\s*(f?)"((?:\\.|[^"\\])*)"\)\s*$', s, re.M):
            fs, t = (m.group(1), m.group(2)) if m.group(2) is not None else (m.group(3), m.group(4))
            if fs:
                t = re.sub(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", "{}", t)
            t = t.replace("\\\\", "\\")
            out.setdefault(t.replace('\\"', '"') + ("{}" if t.endswith(" ") else ""), f)
    return out


def main():
    cs = {m.group(1).replace('\\"', '"').replace("\\\\", "\\"): m.group(2) for m in re.finditer(r'^\s*"((?:\\.|[^"\\])*)":\s*"((?:\\.|[^"\\])*)",?$', text(JS + "/cs.js"), re.M)}
    u, e = used(), messages()
    miss = {k: v for k, v in {**e, **u}.items() if k not in cs and k != "{}"}
    for k, v in miss.items():
        print(f"missing  {v}: {k}")
    for k in cs:
        if k not in u and k not in e and "--all" in sys.argv:
            print(f"unused   {k}")
    for k, v in cs.items():
        a, b = set(re.findall(r"\{(\w*)\}", k)), set(re.findall(r"\{(\w*)\}", v))
        if a != b:
            print(f"differs  {k} -> {v}")
            miss[k] = ""
    print(f"{len(u)} texts, {len(e)} messages, {len(miss)} problems")
    return 1 if miss else 0


if __name__ == "__main__":
    sys.exit(main())
