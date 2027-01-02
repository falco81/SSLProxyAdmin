"""The language of the search fields: words, "phrases", field:a,b, -not, NOT, AND, OR, ( ), * for anything.

Parts next to each other must all be true. `address:` takes networks, numbers take 4xx, >1000 and 100-200. What is not
a known field is an ordinary word, so an address or a URL can be simply pasted. static/js/query.js is the same for lists in the browser."""
from __future__ import annotations

import ipaddress
import re

MAX, PARTS = 600, 60
TOKEN = re.compile(r'\s+|(?P<par>[()])|(?P<neg>-(?=[^\s)]))|(?P<str>"[^"]*"?)|(?P<word>[^\s()"]+)')
VALUE = re.compile(r'"([^"]*)"?|([^\s(),"]+)|(,)')


def tokens(text: str, fields) -> list[tuple]:
    out, i, text = [], 0, str(text or "")[:MAX]
    while i < len(text) and len(out) < 4 * PARTS:
        m = TOKEN.match(text, i)
        i = m.end()
        if m["par"] or m["neg"]:
            out.append(("(" if m["par"] == "(" else ")" if m["par"] else "not",))
        elif m["str"]:
            v = m["str"].strip('"')
            if v:
                out.append(("word", v, True))
        elif m["word"]:
            w = m["word"]
            f = re.match(r"([A-Za-z_]+):", w)
            if f and f[1].lower() in fields:
                i, vals = m.start() + f.end(), []
                while v := VALUE.match(text, i):                # values one after another, separated by commas only
                    i = v.end()
                    if v[3] is None and (v[1] or v[2]):
                        vals.append((v[1] or v[2], v[1] is not None))
                    if v[3] is None and text[i:i + 1] != ",":
                        break
                if vals:
                    out.append(("field", f[1].lower(), vals))
            elif w in ("AND", "&&"):
                out.append(("and",))
            elif w in ("OR", "||"):
                out.append(("or",))
            elif w in ("NOT", "!"):
                out.append(("not",))
            else:
                out.append(("word", w, False))
    return out


def parse(text: str, fields):
    """The tree of a query, None when it is empty. Anything can be typed, an unfinished query is read as far as it makes sense."""
    l, pos, left = tokens(text, fields), 0, PARTS

    def many(depth):
        nonlocal pos
        alts, cur = [], []
        while pos < len(l):
            k = l[pos][0]
            if k == ")":
                if depth:
                    break
                pos += 1
            elif k == "or":
                pos += 1
                alts.append(cur)
                cur = []
            elif k == "and":
                pos += 1
            else:
                x = one(depth)
                if x:
                    cur.append(x)
        alts = [("and", a) if len(a) > 1 else a[0] for a in [*alts, cur] if a]
        return ("or", alts) if len(alts) > 1 else alts[0] if alts else None

    def one(depth):
        nonlocal pos, left
        k = l[pos]
        pos += 1
        if k[0] == "not":
            no = 1
            while pos < len(l) and l[pos][0] == "not":
                pos, no = pos + 1, no + 1
            x = one(depth) if pos < len(l) and l[pos][0] in ("(", "word", "field") else None
            return ("not", x) if x and no % 2 else x
        if k[0] == "(":
            if depth > 8:
                return None
            x = many(depth + 1)
            pos += 1
            return x
        left -= 1
        return k if left >= 0 and k[0] in ("word", "field") else None
    return many(0)


def only(tree, name: str) -> str:
    """The value of a field that every result must have, when there is exactly one."""
    for x in tree[1] if tree and tree[0] == "and" else [tree] if tree else []:
        if x[0] == "field" and x[1] == name and len(x[2]) == 1 and "*" not in x[2][0][0]:
            return x[2][0][0]
    return ""


def without(tree, name: str):
    """The tree without a field that every result must have, for the list where that field is chosen."""
    mine = lambda x: x[0] == "field" and x[1] == name
    if tree and tree[0] == "and":
        l = [x for x in tree[1] if not mine(x)]
        return ("and", l) if len(l) > 1 else l[0] if l else None
    return None if tree and mine(tree) else tree


def _net(v: str):
    if "/" in v:
        try:
            return ipaddress.ip_network(v, strict=False)
        except ValueError:
            pass
    return None


def _inside(ip, net) -> bool:
    try:
        x = ipaddress.ip_network(str(ip or ""), strict=False)
        return x.version == net.version and x.subnet_of(net)
    except ValueError:
        return False


def _num(v: str):
    """(low, high) of a number, an interval, 4xx, >5 or <=5."""
    v = v.strip()
    n = r"(\d{1,15}(?:\.\d{1,6})?)"
    if m := re.fullmatch(r"([1-9])xx", v, re.I):
        return int(m[1]) * 100, int(m[1]) * 100 + 99
    if m := re.fullmatch(n + "-" + n, v):
        return float(m[1]), float(m[2])
    if m := re.fullmatch(r"(>=?|<=?|=)?" + n, v):
        x, big, e = float(m[2]), 1e18, 1e-9
        return {None: (x, x), "=": (x, x), ">": (x + e, big), ">=": (x, big), "<": (-big, x - e), "<=": (-big, x)}[m[1]]
    return None


def _glob(v: str):
    return re.compile(".*".join(re.escape(p) for p in v.lower().split("*")), re.S)


def _test(kind: str, v: str, quoted: bool):
    """A function that says whether a value fits."""
    star = "*" in v and not quoted
    if kind == "num":
        r = _num(v)
        return (lambda x: isinstance(x, (int, float)) and r[0] <= x <= r[1]) if r else lambda x: False
    if kind == "ip":
        n = _net(v)
        if n:
            return lambda x: _inside(x, n)
    if star:
        g = _glob(v)
        return lambda x: bool(g.fullmatch(str(x or "").lower()))
    w = v.lower()
    if kind == "text":
        return lambda x: w in str(x or "").lower()
    return lambda x: str(x or "").lower() == w


def predicate(tree, fields):
    """test(row, text) for a tree. `fields`: {name: (kind, key or function of a row)}."""
    if tree is None:
        return lambda r, s: True
    k = tree[0]
    if k in ("and", "or"):
        l = [predicate(x, fields) for x in tree[1]]
        return (lambda r, s: all(f(r, s) for f in l)) if k == "and" else lambda r, s: any(f(r, s) for f in l)
    if k == "not":
        f = predicate(tree[1], fields)
        return lambda r, s: not f(r, s)
    if k == "word":
        if "*" in tree[1] and not tree[2]:
            g = _glob(tree[1])
            return lambda r, s: bool(g.search(s.lower()))
        w = tree[1].lower()
        return lambda r, s: w in s.lower()
    kind, get = fields[tree[1]]
    l = [_test(kind, v, q) for v, q in tree[2]]
    return lambda r, s: any(f(v) for v in [get(r) if callable(get) else r.get(get)] for f in l)


def like(v: str, whole=False, quoted=True) -> str:
    p = re.sub(r"([\\%_])", r"\\\1", v)
    if not quoted:
        p = p.replace("*", "%")
    return p if whole else f"%{p}%"


def sql(tree, fields, words) -> tuple[str, list]:
    """The same as a condition of SQLite with parameters. `fields`: {name: (kind, column or function(value, quoted))}, `words`: columns for words."""
    if tree is None:
        return "1", []
    k = tree[0]
    if k in ("and", "or"):
        l = [sql(x, fields, words) for x in tree[1]]
        return "(" + f" {k.upper()} ".join(c for c, _ in l) + ")", [p for _, a in l for p in a]
    if k == "not":
        c, a = sql(tree[1], fields, words)
        return f"NOT COALESCE({c},0)", a
    if k == "word":
        p = like(tree[1], quoted=tree[2])
        return "(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in words) + ")", [p] * len(words)
    kind, col = fields[tree[1]]
    out, a = [], []
    for v, quoted in tree[2]:
        if callable(col):
            c, p = col(v, quoted)
        elif kind == "num":
            r = _num(v)
            c, p = (f"{col} BETWEEN ? AND ?", list(r)) if r else ("0", [])
        elif kind == "ip" and _net(v):
            c, p = f"in_net({col},?)", [v]
        elif "*" in v and not quoted:
            c, p = f"{col} LIKE ? ESCAPE '\\'", [like(v, True, False)]
        elif kind == "text":
            c, p = f"{col} LIKE ? ESCAPE '\\'", [like(v)]
        else:
            c, p = f"{col}=? COLLATE NOCASE", [v]
        out.append(c)
        a += p
    return "(" + " OR ".join(out) + ")", a


def prepare(db) -> None:
    """Functions that the conditions use."""
    def in_net(ip, net):
        n = _net(net)
        return int(bool(n) and _inside(ip, n))
    db.create_function("in_net", 2, in_net)
    db.create_function("ua", 1, lambda h: (re.search(r"(?im)^user-agent:\s*(.*)$", h or "") or [0, ""])[1].strip())


def span(a: dict, default: float = 0) -> tuple[int, int]:
    """(since, until) from `from` and `to`, or from the last `hours`; 0 is without a limit."""
    import time
    try:
        f, t, h = int(float(a.get("from") or 0)), int(float(a.get("to") or 0)), float(a.get("hours") if a.get("hours") not in (None, "") else default)
    except (ValueError, OverflowError):
        raise ValueError("wrong time") from None
    if not (0 <= f < 1 << 40 and 0 <= t < 1 << 40 and 0 <= h <= 9600):
        raise ValueError("wrong time")
    return (f, t) if f or t else (int(time.time() - h * 3600) if h else 0, 0)


def step(seconds: float) -> int:
    """Width of one column of a chart."""
    return next((s for k, s in ((3600, 60), (6 * 3600, 300), (48 * 3600, 1800), (8 * 86400, 10800)) if seconds <= k), 86400)
