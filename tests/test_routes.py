"""Every address that the web interface asks for has to exist on the server."""
import glob, os, re, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from sslproxyadmin import web  # noqa: E402

JS = os.path.join(os.path.dirname(web.__file__), "static", "js")
bad = n = 0
for f in sorted(glob.glob(JS + "/**/*.js", recursive=True)):
    if "/vendor/" in f:
        continue
    with open(f, encoding="utf-8") as o:
        text = o.read()
    for m in re.finditer(r"""(?:\b(?:api|save|fromLog)\((?:"",\s*\{\},\s*)?|fetch\(["`]/api(?=/))(["`]?)(/[\w/-]+)(\$\{|["`?]\s*(\+)?)""", text):
        path, end = m[2], m[3]
        n += 1
        open_end = end == "${" or path.endswith("/")             # the rest of the address is made in the page
        if not any(rx.fullmatch("/api" + path) or open_end and rx.fullmatch("/api" + path.rstrip("/") + "/x") or open_end and rx.pattern.startswith("/api" + path) for _, rx, *_ in web.ROUTES):
            bad += 1
            print(f"PROBLEM {os.path.relpath(f, JS)}: {path}")
print(f"{n} questions of the web interface, {bad} without an answer")
sys.exit(bool(bad or n < 100))
