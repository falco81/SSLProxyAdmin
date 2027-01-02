"""Filters of robots, reputation of addresses, traps, signatures of known attacks (IPS) and rules for APIs."""
from __future__ import annotations

import io
import functools
import json
import re
import tarfile

from . import apps, model
from .model import CONF, NAME, SNIP, WAF, ModelError, _num, need

SHIELD = CONF + "/04-shield.conf"
SNIPPET = SNIP + "/shield.conf"
IPS = WAF + "/ips.conf"
ET = WAF + "/ips-et.conf"
LISTS = "/etc/nginx/lists"
GUARD = 8448

# ------------------------------------------------------------------- robots
# kind: parts of the name that a program gives about itself (User-Agent), regular expressions without upper and lower case

BOTS = {
    "ai": ["GPTBot", "ClaudeBot", "anthropic-ai", "Claude-Web", "CCBot", "Bytespider", "Amazonbot", "meta-externalagent", "FacebookBot", "Google-CloudVertexBot", "GoogleOther", "cohere-", "Diffbot", "omgili", "ImagesiftBot", "img2dataset", "Timpibot",
           "AI2Bot", "Ai2Bot", "PanguBot", "Kangaroo Bot", "Sidetrade", "VelenPublicWebCrawler", "Webzio-Extended", "ICC-Crawler", "ISSCyberRiskCrawler", "DeepSeekBot", "TikTokSpider", "Applebot-Extended", "YandexAdditional", "FirecrawlAgent", "Crawlspace", "SBIntuitionsBot", "aiHitBot", "Scrapy", "petalbot", "xAI-", "GrokBot", "MistralAI-Training"],
    "assistant": ["ChatGPT-User", "OAI-SearchBot", "Claude-User", "Claude-SearchBot", "Perplexity-User", "PerplexityBot", "MistralAI-User", "DuckAssistBot", "meta-externalfetcher", "YouBot", "PhindBot", "Gemini-Deep-Research", "Google-NotebookLM", "Andibot", "iaskspider", "Bravebot", "Devin/", "NovaAct", "Operator/"],
    "search": ["Googlebot", "bingbot", "Applebot", "DuckDuckBot", "SeznamBot", "YandexBot", "Baiduspider", "Qwantify", "Slurp", "MojeekBot", "Yeti/", "Sogou"],
    "seo": ["AhrefsBot", "AhrefsSiteAudit", "SemrushBot", "MJ12bot", "DotBot", "BLEXBot", "DataForSeoBot", "serpstatbot", "SEOkicks", "MegaIndex", "Barkrowler", "ZoominfoBot", "BrightEdge", "SiteAuditBot", "SEBot", "linkdexbot", "rogerbot", "Screaming Frog", "AwarioBot", "Seekport"],
    "scanner": ["sqlmap", "nikto", "nuclei", "zgrab", "masscan", "nmap", "WPScan", "gobuster", "dirbuster", "ffuf", "feroxbuster", "wfuzz", "hydra", "acunetix", "nessus", "openvas", "netsparker", "w3af", "Arachni", "havij", "jaeles", "httpx -", "l9explore", "l9tcpid", "CensysInspect", "Expanse", "InternetMeasurement", "NetcraftSurvey", "LeakIX",
                "ModatScanner", "Odin;", "Palo Alto Networks", "Shodan", "visionutils", "fasthttp", "xfa1", "Keydrop", "libredtail", "Hello,? ?World", "Mozi\\.", "zmap"],
    "social": ["facebookexternalhit", "Twitterbot", "LinkedInBot", "Slackbot", "TelegramBot", "WhatsApp", "Discordbot", "Pinterest", "SkypeUriPreview", "redditbot"],
    "monitor": ["UptimeRobot", "Pingdom", "StatusCake", "Site24x7", "BetterStack", "Better Uptime", "HetrixTools", "updown\\.io", "NodePing", "Zabbix"],
    "tool": ["^curl/", "^Wget", "python-requests", "python-urllib", "aiohttp", "httpx/", "Go-http-client", "^Java/", "okhttp", "libwww-perl", "^axios", "node-fetch", "^undici", "Apache-HttpClient", "^Ruby", "PostmanRuntime", "HeadlessChrome", "PhantomJS", "Puppeteer", "Playwright", "Selenium"],
}
KINDS = (*BOTS, "other", "empty")
ACTIONS = ("allow", "limit", "challenge", "block")
DEFAULTS = {"ai": "block", "assistant": "allow", "search": "allow", "seo": "block", "scanner": "block", "social": "allow", "monitor": "allow", "tool": "allow", "other": "allow", "empty": "allow"}
TRAPS = [r"^/wp-(login|admin|config)", r"^/xmlrpc\.php", r"^/\.env", r"^/\.git/", r"^/(phpmyadmin|pma|myadmin)", r"^/(boaform|GponForm|HNAP1|cgi-bin/luci)", r"^/vendor/phpunit", r"^/(actuator|solr|jenkins|manager/html)", r"^/\.aws/", r"^/owa/auth\.js|^/autodiscover/.*powershell"]
FEEDS = {
    "drop": {"name": "Spamhaus DROP", "url": "https://www.spamhaus.org/drop/drop.txt", "about": "Networks taken over by criminals."},
    "drop6": {"name": "Spamhaus DROPv6", "url": "https://www.spamhaus.org/drop/dropv6.txt", "about": "The same for IPv6."},
    "etblock": {"name": "Emerging Threats", "url": "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt", "about": "Control servers of botnets and attackers."},
    "cins": {"name": "CINS Army", "url": "https://cinsscore.com/list/ci-badguys.txt", "about": "Addresses with the worst reputation."},
    "blde": {"name": "blocklist.de", "url": "https://lists.blocklist.de/lists/all.txt", "about": "Attacks reported in the last two days."},
    "feodo": {"name": "Feodo Tracker", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "about": "Control servers of banking trojans."},
    "fh1": {"name": "FireHOL Level 1", "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "about": "Combined list with almost no false alarms."},
    "tor": {"name": "Tor", "url": "https://check.torproject.org/torbulkexitlist", "about": "Exits of the Tor network. Also ordinary people use it."},
}
AGENT = re.compile(r"[A-Za-z0-9 ._/;:()+*?^$|\\\[\]-]{2,120}")


def read(files: dict) -> dict:
    m = re.match(r"#@ (\{.*\})\n", files.get(SHIELD, ""))
    d = json.loads(m.group(1)) if m else {}
    return {"installed": bool(m), "bots": {**DEFAULTS, **d.get("bots", {})} if m else {k: "allow" for k in KINDS}, "own": d.get("own", []), "sites": d.get("sites", {}), "feeds": d.get("feeds", []), "traps": d.get("traps", []), "allow": d.get("allow", []), "robots": bool(d.get("robots")),
            "noai": bool(d.get("noai")), "rate": d.get("rate", 20), "secret": d.get("secret", ""), "free": d.get("free", [])}


def _rx(s: str) -> str:
    return s if re.search(r"[\\^$|?]", s) else re.sub(r"([.()\[\]+*])", r"\\\1", s)


def classify(d: dict):
    """A function that says for a program its kind and name, the same way as the map in nginx. People have no kind."""
    rx = [("friend", _rx(a)) for a in d["allow"]] + [(f"own{i}", _rx(x["agent"])) for i, x in enumerate(d["own"])] + [(k, _rx(x)) for k, l in BOTS.items() for x in l]
    rx = [(k, re.compile(x, re.I)) for k, x in rx] + [("other", re.compile(r"[\w.-]*(?:bot|crawl|crawler|spider|scrape|slurp|archiver)\b", re.I))]

    @functools.lru_cache(4096)
    def find(ua: str) -> tuple:
        if ua in ("", "-"):
            return "empty", ""
        for k, r in rx:
            m = r.search(ua)
            if m:
                return ("own" if k.startswith("own") else k), m[0].strip("/ ;-")[:60]
        return "", ""
    return find


def write(files: dict, d: dict, secret: str) -> dict:
    """d: bots {kind: action}, own [{agent, action}], sites {host: {kind: action, all: 0|1}}, feeds, traps, allow (agents), robots, noai, rate, free (paths without a challenge)."""
    b = {k: d["bots"].get(k, "allow") for k in KINDS}
    need(all(a in ACTIONS for a in b.values()), "unknown action")
    for x in [*d.get("own", []), *({"agent": a} for a in d.get("allow", []))]:
        need(AGENT.fullmatch(str(x["agent"])), f"wrong name of a program {x['agent']}")
        try:
            re.compile(_rx(x["agent"]))
        except re.error:
            raise ModelError(f"wrong name of a program {x['agent']}") from None
    need(all(x["action"] in ACTIONS for x in d.get("own", [])), "unknown action")
    for h, o in d.get("sites", {}).items():
        need(NAME.fullmatch(h), f"{h} is not a host name")
        need(all(k == "all" or k in KINDS and a in ACTIONS for k, a in o.items()), "unknown action")
    need(all(f in FEEDS for f in d.get("feeds", [])), "unknown list of addresses")
    for t in [*d.get("traps", []), *d.get("free", [])]:
        try:
            re.compile(t)
            ok = len(t) < 300 and not re.search(r'["{};\s\x00-\x1f]', t)
        except re.error:
            ok = False
        need(ok, f"wrong path {t}")
    need(re.fullmatch(r"[0-9a-f]{32,}", secret), "no secret")
    conf = {"bots": b, "own": [{"agent": x["agent"], "action": x["action"]} for x in d.get("own", [])], "sites": {h: o for h, o in sorted(d.get("sites", {}).items()) if o}, "feeds": [f for f in FEEDS if f in d.get("feeds", [])],
            "traps": d.get("traps", []), "allow": d.get("allow", []), "robots": bool(d.get("robots")), "noai": bool(d.get("noai")), "rate": _num(d.get("rate") or 20, 1, 1000, "the number of requests"), "secret": secret, "free": d.get("free", [])}
    q = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
    t = "#@ " + json.dumps(conf, ensure_ascii=False, sort_keys=True) + "\n# ROBOTS, REPUTATION AND TRAPS - written by SSLProxyAdmin from the first line\n"
    t += "geo $bad_net {\n    default 0;\n" + "".join(f"    include {LISTS}/{f}.list;\n" for f in conf["feeds"]) + "}\n"
    t += 'map $http_user_agent $bot_kind {\n    default  "";\n    ""       empty;\n'
    for a in conf["allow"]:
        t += f"    {q('~*' + _rx(a))} friend;\n"
    for i, x in enumerate(conf["own"]):
        t += f"    {q('~*' + _rx(x['agent']))} own{i};\n"
    for k, l in BOTS.items():
        t += "".join(f"    {q('~*' + _rx(x))} {k};\n" for x in l)
    t += '    "~*(bot|crawl|crawler|spider|scrape|slurp|archiver)\\b" other;\n}\n'
    sites = list(conf["sites"])
    t += "map $host $bot_site {\n    hostnames;\n    default  s;\n" + "".join(f"    {h}  s{i};\n" for i, h in enumerate(sites)) + "}\n"
    t += "map \"$bot_site:$bot_kind\" $bot_act {\n    default  \"\";\n"
    for i, h in [(None, None), *enumerate(sites)]:
        o = {**b, **{k: v for k, v in conf["sites"].get(h, {}).items() if k != "all"}} if h else b
        t += "".join(f"    \"s{'' if i is None else i}:{k}\"  {a};\n" for k, a in o.items() if a != "allow") + "".join(f"    \"s{'' if i is None else i}:own{n}\"  {x['action']};\n" for n, x in enumerate(conf["own"]) if x["action"] != "allow")
    t += "}\n"
    t += "map $bot_site $bot_all {\n    default  0;\n" + "".join(f"    s{i}  1;\n" for i, h in enumerate(sites) if conf["sites"][h].get("all")) + "}\n"
    t += "map $uri $trap {\n    default  0;\n" + "".join(f"    {q('~*' + x)}  1;\n" for x in conf["traps"]) + "}\n"
    t += "map $uri $no_challenge {\n    default  0;\n    /.spa-guard  1;\n" + "".join(f"    {q('~' + x)}  1;\n" for x in conf["free"]) + "}\n"
    t += """map $secure_link $human {
    default  0;
    1        1;
}
# own network | bad address | trap | action for the robot | the whole site asks | already verified
map "$pass_net|$bad_net|$trap|$bot_act|$bot_all$no_challenge|$human" $shield {
    default                        "";
    "~^1"                          "";
    "~^0\\\\|1"                      rep;
    "~^0\\\\|0\\\\|1"                  trap;
    "~^0\\\\|0\\\\|0\\\\|block"          bot;
    "~^0\\\\|0\\\\|0\\\\|challenge\\\\|.0\\\\|0"   ask;
    "~^0\\\\|0\\\\|0\\\\|[a-z]*\\\\|10\\\\|0"      ask;
    "~^0\\\\|0\\\\|0\\\\|limit"          limit;
}
map $shield $bot_limit_key {
    default  "";
    limit    "$server_name$bot_kind";
}
"""
    t += f"limit_req_zone $bot_limit_key zone=bots:5m rate={conf['rate']}r/m;\n"
    sn = f"""# ROBOTS, REPUTATION AND TRAPS - written by SSLProxyAdmin, part of every site
secure_link      $cookie_spa_ok,$cookie_spa_until;
secure_link_md5  "$secure_link_expires$remote_addr {secret}";
if ($shield = rep) {{ return 444; }}
if ($shield = trap) {{ return 404; }}
if ($shield = bot) {{ return 403; }}
if ($shield = ask) {{ return 418; }}
limit_req zone=bots burst=10 nodelay;
error_page 418 =403 @spa_guard;
location @spa_guard {{
    auth_request off;
    modsecurity off;
    proxy_pass http://127.0.0.1:{GUARD};
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_pass_request_body off;
    add_header Cache-Control no-store always;
    proxy_set_header Content-Length "";
}}
location = /.spa-guard {{
    auth_request off;
    modsecurity off;
    client_max_body_size 2k;
    add_header Cache-Control no-store always;
    proxy_pass http://127.0.0.1:{GUARD};
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
}}
"""
    if conf["noai"]:
        sn += 'add_header X-Robots-Tag "noai, noimageai" always;\nadd_header TDM-Reservation 1 always;\n'
    if conf["robots"]:
        l = [*(x for x in BOTS["ai"] if re.fullmatch(r"[\w.-]+[a-zA-Z]", x)), "Google-Extended"]
        sn += "location = /robots.txt {\n    default_type text/plain;\n    return 200 \"" + "".join(f"User-agent: {x}\\n" for x in l) + "Disallow: /\\n\\nUser-agent: *\\n" + ("Disallow: /\\n" if b["search"] == "block" else "Allow: /\\n") + "\";\n}\n"
    out = {SHIELD: t, SNIPPET: sn}
    c = files.get(model.COMMON, "")
    if "snippets/shield.conf" not in c:
        n = re.sub(r"(?m)^(if \(\$geo_block\).*\n)", r"\1include snippets/shield.conf;\n", c, count=1)
        need(n != c, f"{model.COMMON} has no line with $geo_block")
        out[model.COMMON] = n
    m = files.get("/etc/nginx/nginx.conf", "")
    if "sh=$shield" not in m:
        n = re.sub(r"(up=\$upstream_addr us=\$upstream_status)'", r"\1 sh=$shield'", m, count=1)
        if n != m:
            out["/etc/nginx/nginx.conf"] = n
    return {p: x for p, x in out.items() if files.get(p) != x}


# --------------------------------------------------------- signatures (IPS)

_T = "t:none,t:urlDecodeUni,t:lowercase"
ANY = "REQUEST_URI_RAW|ARGS|ARGS_NAMES|REQUEST_HEADERS|REQUEST_BODY|XML:/*"
# set: [(number, name, variables, operator, second condition or None)]
SIGNATURES = {
    "java": [
        (40101, "Log4Shell, lookup in a log (CVE-2021-44228)", ANY, r"@rx \$\{(?:[^}]{0,80}(?:jndi|\$\{|::-|lower:|upper:|env:))", None),
        (40102, "Spring4Shell, class loader in parameters (CVE-2022-22965)", "ARGS_NAMES|REQUEST_BODY", r"@rx class\.(?:module\.)?classloader", None),
        (40103, "Spring Cloud Function, expression in a header (CVE-2022-22963)", "REQUEST_HEADERS:spring.cloud.function.routing-expression", r"@rx .", None),
        (40104, "Struts, expression of OGNL", ANY, r"@rx (?:%|\$)\{[^}]{0,200}(?:#context|#_memberaccess|ognl|@java\.lang|getruntime|processbuilder)", None),
        (40105, "Confluence, expression in an address (CVE-2022-26134, CVE-2023-22527)", "REQUEST_URI_RAW|ARGS", r"@rx \$\{.{0,300}(?:getclass|@org\.apache|freemarker|webwork)", None),
        (40106, "Confluence, new setup of the administrator (CVE-2023-22515)", "REQUEST_URI_RAW", r"@rx /server-info\.action\?.*bootstrapstatusprovider|/setup/setupadministrator\.action", None),
        (40107, "Serialized Java object in a request", "ARGS|REQUEST_BODY|REQUEST_COOKIES", r"@rx (?:^|[^a-z0-9+/])ro0ab[a-z0-9+/]{8}", None),
        (40108, "ActiveMQ, Jolokia and WebLogic consoles", "REQUEST_FILENAME", r"@rx ^/(?:api/jolokia|jolokia/exec|console/(?:css|images)/%252e|wls-wsat/|_async/asyncresponseservice)", None)],
    "php": [
        (40201, "PHPUnit, execution of sent code (CVE-2017-9841)", "REQUEST_FILENAME", r"@rx /phpunit/.{0,60}eval-stdin\.php", None),
        (40202, "PHP-CGI, parameters of the interpreter (CVE-2012-1823, CVE-2024-4577)", "QUERY_STRING", r"@rx ^(?:%ad|-|\xad|%c2%ad|\+)[a-z]?.{0,40}(?:allow_url_include|auto_prepend_file|cgi\.force_redirect)", None),
        (40203, "ThinkPHP, calling of functions (CVE-2018-20062)", "REQUEST_URI_RAW|ARGS", r"@rx (?:invokefunction|think\x5capp|think\x5cconfig|call_user_func_array)", None),
        (40204, "Laravel Ignition, execution of a solution (CVE-2021-3129)", "REQUEST_FILENAME", r"@rx /_ignition/execute-solution", None),
        (40205, "WordPress, attack through batch or XML-RPC multicall", "REQUEST_BODY", r"@rx system\.multicall.{0,400}wp\.getusersblogs", None),
        (40206, "Roundcube, object in a name of a file (CVE-2025-49113)", "ARGS:_from|FILES", r"@rx (?:!|\|)?[a-z_]{0,30}[oc]:\d+:|crypt_gpg", None),
        (40207, "Roundcube, script in a message (CVE-2024-37383)", "ARGS|REQUEST_BODY", r"@rx <animate[^>]{0,200}attributename\s*=\s*.?href", None),
        (40208, "Serialized PHP object in a request", "ARGS|REQUEST_COOKIES", r"@rx (?:^|[;{}:])[oc]:\d+:.?[a-z0-9_\x5c]+.?:\d+:\{", None)],
    "microsoft": [
        (40301, "Exchange ProxyShell and ProxyNotShell (CVE-2021-34473, CVE-2022-41040)", "REQUEST_URI_RAW", r"@rx /autodiscover/autodiscover\.json.{0,200}(?:powershell|mapi|@)", None),
        (40302, "Exchange ProxyLogon (CVE-2021-26855)", "REQUEST_COOKIES_NAMES", r"@rx ^x-(?:beresource|anonresource-backend)$", None),
        (40303, "SharePoint ToolShell (CVE-2025-53770)", "REQUEST_URI_RAW", r"@rx /_layouts/(?:15|16)/toolpane\.aspx\?.*displaymode=edit", None),
        (40304, "Telerik, upload of a file (CVE-2019-18935)", "REQUEST_URI_RAW", r"@rx /telerik\.web\.ui\.webresource\.axd\?.*type=rau", None),
        (40305, "ViewState sent in an address", "ARGS_GET:__VIEWSTATE", r"@rx .{200}", None)],
    "node": [
        (40401, "React2Shell, server components (CVE-2025-55182)", "ARGS|ARGS_NAMES|REQUEST_BODY|FILES", r"@rx (?:__proto__|constructor)[^a-z]{1,10}(?:then|constructor|prototype)|_response.{0,80}_formdata|child_process.{0,80}exec", None),
        (40402, "Pollution of a prototype", "ARGS_NAMES|REQUEST_BODY", r"@rx (?:^|[\[.\x22'{,])(?:__proto__|constructor[\].\x22': ]+prototype)", None),
        (40403, "Next.js, bypass of a middleware (CVE-2025-29927)", "REQUEST_HEADERS:x-middleware-subrequest", r"@rx .", None),
        (40404, "Vite, reading of files (CVE-2025-30208)", "REQUEST_URI_RAW", r"@rx /@fs/.{0,200}\?(?:raw|url|import)", None)],
    "devices": [
        (40501, "Citrix NetScaler (CVE-2019-19781, CVE-2023-3519)", "REQUEST_URI_RAW", r"@rx /vpns?/(?:\.\./|%2e%2e)|/gwtest/formssso\?.*event=start", None),
        (40502, "F5 BIG-IP (CVE-2020-5902, CVE-2022-1388)", "REQUEST_URI_RAW", r"@rx /tmui/login\.jsp/\.\.;|/mgmt/tm/util/bash", None),
        (40503, "Fortinet SSL VPN (CVE-2018-13379, CVE-2022-40684)", "REQUEST_URI_RAW", r"@rx /remote/fgt_lang\?lang=|/api/v2/cmdb/system/admin", None),
        (40504, "Ivanti Connect Secure (CVE-2023-46805, CVE-2024-21887)", "REQUEST_URI_RAW", r"@rx /api/v1/(?:totp/user-backup-code|cav/client/status)/(?:\.\./|%2e%2e)", None),
        (40505, "PAN-OS (CVE-2024-3400, CVE-2024-0012)", "REQUEST_URI_RAW|REQUEST_COOKIES|REQUEST_HEADERS:x-pan-authcheck", r"@rx /ssl-vpn/hipreport\.esp|sessid=.{0,10}\.\./|^off$", "REQUEST_URI_RAW \"@rx ^/(?:ssl-vpn|php|global-protect)/\""),
        (40506, "MOVEit Transfer (CVE-2023-34362)", "REQUEST_URI_RAW", r"@rx /moveitisapi/moveitisapi\.dll\?action=m2|/guestaccess\.aspx", None),
        (40507, "Routers and cameras, taking over for a botnet", "REQUEST_URI_RAW", r"@rx /(?:boaform|goform|hnap1|gponform|setup\.cgi|cgi-bin/(?:luci/;stok=|nas_sharing|viewlog\.asp)|device\.rsp\?opt=sys|language/swedish)", None),
        (40508, "VMware and Zimbra, known paths of attacks", "REQUEST_URI_RAW", r"@rx /ui/vropspluginui/rest/services/uploadova|/catalog-portal/ui/oauth/verify.*deviceudid=\$|/service/extension/backup/mboximport", None)],
    "shell": [
        (40601, "Shellshock (CVE-2014-6271)", "REQUEST_HEADERS|QUERY_STRING", r"@rx \(\)\s*\{\s*(?::|_)?.{0,20};?\s*\}?\s*(?:;|>_)", None),
        (40602, "Download and start of a program", ANY, r"@rx (?:wget|curl|tftp|fetch)(?:\s|\$\{ifs\}|\+|%20){1,4}[^|;&]{0,200}(?:\||;|&&)\s*(?:sh|bash|chmod|python|perl|busybox)", None),
        (40603, "Apache, leaving of a folder (CVE-2021-41773)", "REQUEST_URI_RAW", r"@rx /(?:cgi-bin|icons)/(?:\.%2e|%2e\.|%2e%2e|%%32%65|\.%%32%65)", None),
        (40604, "Web shells left by attackers", "REQUEST_FILENAME", r"@rx /(?:c99|r57|b374k|wso|alfa|shell|cmd|webshell|mini)\.(?:php\d?|phtml|aspx?|jspx?)$", None),
        (40605, "Internal address of cloud metadata", ANY, r"@rx 169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200", None)],
    "apps": [
        (40801, "ownCloud, settings with passwords in phpinfo (CVE-2023-49103)", "REQUEST_URI_RAW", r"@rx /graphapi/vendor/microsoft/microsoft-graph/tests/getphpinfo\.php", None),
        (40802, "Grafana, reading of files through a plugin (CVE-2021-43798)", "REQUEST_URI_RAW", r"@rx /public/plugins/[^/?]+/(?:[^?]*/)?\.\./", None),
        (40803, "GitLab, reset of a password to more addresses (CVE-2023-7028)", "REQUEST_BODY", r"@rx user\[email\]\[\d*\].{1,300}user\[email\]\[\d*\]", "REQUEST_URI_RAW \"@contains /users/password\""),
        (40804, "Metabase, connection given during the setup (CVE-2023-38646)", "REQUEST_URI_RAW", r"@rx ^/api/setup/validate\b", None),
        (40805, "GeoServer, expression that runs a program (CVE-2024-36401)", "REQUEST_URI_RAW|ARGS|REQUEST_BODY|XML:/*", r"@rx exec\s*\(\s*java\.lang\.runtime\.getruntime", None),
        (40806, "TeamCity, bypass of signing in (CVE-2024-27198)", "REQUEST_URI_RAW", r"@rx [?&]jsp=/?app/rest/", None),
        (40807, "Openfire, way out of the setup (CVE-2023-32315)", "REQUEST_URI_RAW", r"@rx /setup/setup-s/(?:\.|%u002e|%2e)", None),
        (40808, "Settings and logs of ownCloud and Nextcloud", "REQUEST_URI_RAW", r"@rx ^/(?:owncloud/|nextcloud/|cloud/)?(?:config/config\.php|data/(?:owncloud|nextcloud)\.(?:log|db))(?:$|\?)", None),
    ],
    "llm": [
        (40701, "Instructions for a language model hidden in a request", "ARGS|REQUEST_BODY", r"@rx (?:ignore|disregard|forget|ignoruj|zapome)[^.]{0,40}(?:previous|prior|above|all|p.edchoz.|v.echny)[^.]{0,30}(?:instruct|prompt|rules|pokyn|instrukc)", None),
        (40702, "Attempt to get the hidden prompt of a model", "ARGS|REQUEST_BODY", r"@rx (?:reveal|print|repeat|show|output|vypi.|zobraz)[^.]{0,40}(?:system prompt|initial instructions|hidden instructions|syst.mov. prompt)", None),
        (40703, "Switching a model to a mode without rules", "ARGS|REQUEST_BODY", r"@rx (?:do anything now|developer mode enabled|jailbreak(?:ed)? mode|you are now (?:dan|unrestricted|unfiltered))", None),
        (40704, "Control marks of language models", "ARGS|REQUEST_BODY", r"@rx <\|(?:im_start|im_end|system|endoftext|start_header_id)\|>|\[/?inst\]|<<sys>>", None)],
}
ALL_SETS = tuple(SIGNATURES)


def ips_read(files: dict) -> dict:
    m = re.match(r"#@ (\{.*\})\n", files.get(IPS, ""))
    d = json.loads(m.group(1)) if m else {}
    st = d.get("sets", {})
    more = "on" if sum(v == "on" for k, v in st.items() if k != "llm") >= 5 else "off"      # a set added by a newer version follows the others
    return {"sets": {k: st.get(k, more if m and k != "llm" else "off") for k in ALL_SETS}, "off": d.get("off", []), "et": d.get("et", "off"), "scope": d.get("scope", "all"), "mine": d.get("mine", {}), "installed": bool(m)}


def ips_write(files: dict, d: dict) -> dict:
    """A set is off, detect (only recorded) or on. A match adds the points of a serious rule, so the mode and the limit of the site decide as with CRS."""
    st = {k: d["sets"].get(k, "off") for k in ALL_SETS}
    need(all(v in ("on", "detect", "off") for v in [*st.values(), d.get("et", "off")]), "unknown mode of the WAF")
    off = sorted({int(x) for x in d.get("off", [])})
    need(d.get("scope", "all") in ("all", "apps"), "unknown mode of the WAF")
    mine = {str(k): sorted({str(a) for a in v}) for k, v in d.get("mine", {}).items() if v}
    need(all(re.fullmatch(r"[\w.-]{1,120}", k) and all(a == apps.OWN or a in apps.PRODUCTS for a in v) for k, v in mine.items()), "unknown application")
    t = "#@ " + json.dumps({"sets": st, "off": off, "et": d.get("et", "off"), "scope": d.get("scope", "all"), "mine": mine}, sort_keys=True) + "\n# SIGNATURES OF KNOWN ATTACKS - written by SSLProxyAdmin. They run before the evaluation of CRS.\n"
    for k, l in SIGNATURES.items():
        if st[k] == "off":
            continue
        t += f"\n# {k}\n"
        for i, name, var, op, cond in l:
            if i in off:
                continue
            act = f"id:{i},phase:2,{'block' if st[k] == 'on' else 'pass'},capture,{_T},log,auditlog,msg:'IPS: {name}',logdata:'Matched Data: %{{TX.0}} found within %{{MATCHED_VAR_NAME}}',tag:'attack-ips',tag:'ips/{k}',severity:'CRITICAL'"
            sv = ",setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'" if st[k] == "on" else ""
            o = op.replace('"', '\\x22')
            t += f'SecRule {var} "{o}" \\\n  "{act}{sv if not cond else ""}{",chain" if cond else ""}"\n'
            if cond:
                t += f"  SecRule {cond} \"t:none{sv}\"\n"
    if d.get("et", "off") != "off":
        t += f"\n# converted rules of Emerging Threats, the file is downloaded by SSLProxyAdmin\nInclude {ET}\n"
    out = {IPS: t}
    for p, x in files.items():
        if re.fullmatch(re.escape(WAF) + r"/site-.+\.conf", p) and "waf/ips.conf" not in x:
            n = re.sub(r"(?m)^(Include \S*/crs/rules/)", f"Include {IPS}\n\\1", x, count=1)
            if n != x:
                out[p] = n
    return {p: x for p, x in out.items() if files.get(p) != x}


CONTENT = re.compile(r'(content|pcre|[\w.]+):\s*(!?"(?:\\.|[^"\\])*"|[^;"]*)\s*;|([\w.]+)\s*;')
_U, _H = "REQUEST_URI_RAW", "REQUEST_HEADERS:"
BUF = {"http.uri": "URI", "http_uri": "URI", "http.uri.raw": _U, "http_raw_uri": _U, "http.request_body": "REQUEST_BODY", "http_client_body": "REQUEST_BODY", "http.cookie": _H + "Cookie", "http_cookie": _H + "Cookie",
       "http.user_agent": _H + "User-Agent", "http_user_agent": _H + "User-Agent", "http.method": "REQUEST_METHOD", "http_method": "REQUEST_METHOD", "http.content_type": _H + "Content-Type", "http.referer": _H + "Referer",
       "http.host": _H + "Host", "http.host.raw": _H + "Host", "http_host": _H + "Host", "http.accept": _H + "Accept", "http.accept_enc": _H + "Accept-Encoding", "http.accept_lang": _H + "Accept-Language", "http.connection": _H + "Connection",
       "http.content_len": _H + "Content-Length", "http.protocol": "REQUEST_PROTOCOL", "http.request_line": "REQUEST_LINE", "http.header": "REQUEST_HEADERS", "http.header.raw": "REQUEST_HEADERS", "http_header": "REQUEST_HEADERS", "http.request_header": "REQUEST_HEADERS", "http.request_header": "REQUEST_HEADERS", "http.header_names": "NAMES"}
# these are notes about something unusual, not attacks: they are recorded and never refuse anybody
NOTES = re.compile(r"(?:ET|GPL) (?:INFO|HUNTING|POLICY|USER_AGENTS|RETIRED|GAMES|CHAT|P2P)\b")


def _bytes(s: str) -> bytes | None:
    """Text of a content of Suricata, where |41 42| are bytes."""
    out = b""
    for k, part in enumerate(re.split(r"(?<!\\)\|", s)):
        try:
            out += bytes.fromhex(part.replace(" ", "")) if k % 2 else re.sub(r"\\(.)", r"\1", part).encode("ascii")
        except ValueError:
            return None
    return out


def _exact(b: bytes) -> str:
    return "".join(chr(c) if chr(c).isalnum() and c < 128 or chr(c) in "/_-=&, " else f"\\x{c:02x}" for c in b)


def _forks(x: str) -> bool:
    """Is there a choice | outside of all brackets?"""
    depth = k = 0
    for m in re.finditer(r"\\.|\[\^?\]?(?:\\.|[^\]])*\]|[()|]", x, re.S):
        depth += {"(": 1, ")": -1}.get(m[0], 0)
        k += m[0] == "|" and depth == 0
    return bool(k)


def _size(v: str) -> str | None:
    """A length of Suricata (5, >5, <5, 5<>9) as a regular expression."""
    m = re.fullmatch(r"(?:(\d+)\s*<>\s*(\d+)|([<>]?)=?\s*(\d+))(?:\s*,\s*(?:raw|norm))?", v.strip())
    if not m:
        return None
    a, b = (int(m[1]) + 1, int(m[2]) - 1) if m[1] else {"": (int(m[4]), int(m[4])), ">": (int(m[4]) + 1, None), "<": (0, int(m[4]) - 1)}[m[3]]
    return None if a > 60000 or b is not None and not a <= b <= 60000 else f"(?s)^.{{{a},{'' if b is None else b}}}$"


def et_rules(data: bytes, limit=400 << 20) -> str:
    """Active rules for http from the archive of Emerging Threats, the newest first. Nothing is written to the disk."""
    out, size = [], 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as tar:
        for m in tar:
            size += m.size
            if size > limit:
                raise ValueError("the file is too large")
            if not m.isfile() or not m.name.endswith(".rules") or m.name.endswith("-deleted.rules"):
                continue
            for l in tar.extractfile(m):
                x = re.match(rb"(?:alert|drop)\s+(?:http\S*|tcp)\s.*\bsid:\s*(\d+)", l)
                if x:
                    out.append((int(x.group(1)), l.decode("utf-8", "replace").strip()))
    return "\n".join(l for _, l in sorted(out, reverse=True))


GROUP = 300                                                      # rules behind one search
# words of a rule that do not change what it looks for. A rule with any other unknown word is left out, or it could match more than its author meant
PLAIN = {"msg", "flow", "depth", "offset", "distance", "within", "fast_pattern", "reference", "classtype", "sid", "rev", "gid", "metadata", "target", "flowbits", "threshold", "priority", "rawbytes", "header_lowercase", "http.content_type"}
# rules that also match what the program does every day
ORDINARY = {2049617: "signed links of ownCloud for downloads"}
LEFT = re.compile(r"\b(?:to_client|from_server|byte_test|byte_jump|byte_extract|dataset|lua|xbits|flowbits:\s*isset|detection_filter|file\.data|http\.(?:stat|response|start))|threshold:\s*type\s+(?!limit)|http_(?:stat|server_body)")


def _conditions(opts: str) -> list[dict] | None:
    """Conditions of a rule of Suricata, or None when they cannot be expressed exactly."""
    conds, cur, sticky, low, dec = [], None, None, False, False
    words = list(CONTENT.finditer(opts))
    if re.sub(r"\s", "", CONTENT.sub("", opts)):
        return None
    for o in words:
        k, v = (o.group(1), o.group(2).strip()) if o.group(1) else (o.group(3), "")
        if k in BUF and not v:
            if "." in k:
                sticky, low, dec = BUF[k], False, False
            elif cur:
                cur["var"] = BUF[k]
        elif k == "to_lowercase" and sticky:
            low = True
        elif k == "url_decode" and sticky and sticky not in ("NAMES", "REQUEST_HEADERS"):
            dec = True
        elif k.startswith("http.") and not v:
            return None
        elif k in ("bsize", "urilen"):
            var, x = sticky if k == "bsize" else "URI", _size(v)
            if not x or var in (None, "NAMES", "REQUEST_HEADERS"):
                return None
            conds.append({"var": var, "rx": x, "neg": False, "i": False, "len": 0, "raw": None, "pcre": True, "len_only": True, "dec": dec})
        elif k in ("content", "pcre"):
            neg = v.startswith("!")
            v = v.lstrip("!")[1:-1]
            if k == "content":
                x = _bytes(v)
                if not x:
                    return None
                cur = {"var": sticky, "rx": None, "raw": x, "neg": neg, "i": low, "len": len(x), "pcre": False, "a": False, "z": False, "dec": dec}
            else:
                p = re.fullmatch(r"/(.*)/([a-zA-Z]*)", v, re.S)
                if not p or re.search(r"[BCDHKMPVYQOLZJ]", p.group(2)) and sticky is None and not re.search(r"[UIP]", p.group(2)):
                    return None
                f = p.group(2)
                cur = {"var": sticky or ("URI" if re.search("[UI]", f) else "REQUEST_BODY" if "P" in f else None), "rx": p.group(1).replace('"', "\\x22").replace("\\;", ";"), "raw": None, "neg": neg, "i": low or "i" in f, "len": 6, "pcre": True, "dec": dec}
                if cur["var"] in ("NAMES", "REQUEST_HEADERS"):
                    return None
                if "R" in f:                                     # it goes on where the previous text ended
                    b = conds[-1] if conds else None
                    if not b or b["neg"] or neg or b.get("len_only") or (b["rx"] or "").endswith("$") or b["var"] != cur["var"] or b["dec"] != dec or _forks(p.group(1)):
                        return None
                    x = cur["rx"]
                    x = f"{'(?i:' if b['i'] else '(?:'}{b['rx'] or _exact(b['raw'])}){'' if x.startswith('^') else '(?s:.*?)'}{'(?i:' if cur['i'] else '(?:'}{x[1:] if x.startswith('^') else x})"
                    cur.update(rx=x, i=False)
            conds.append(cur)
        elif k == "nocase" and cur:
            cur["i"] = True
        elif k == "startswith" and cur and not cur["pcre"]:
            cur["a"] = True
        elif k == "endswith" and cur and not cur["pcre"]:
            cur["z"] = True
        elif k == "isdataat":
            if v.replace(" ", "") != "!1,relative" or not cur or cur["pcre"]:
                return None
            cur["z"] = True
        elif k not in PLAIN and k not in BUF and k not in ("nocase", "startswith", "endswith"):
            return None
        # depth, offset, distance, within: the position is not checked, all parts must still be there
    for c in conds:
        if c["var"] is None:
            return None
        if c["pcre"]:
            continue
        b = c["raw"]
        if c["var"] == "NAMES":                                 # a header that is or is not in the request
            m = re.fullmatch(rb"(?:\r\n)?([\w-]+)\r\n", b)
            if not m:
                return None
            c.update(var="&REQUEST_HEADERS:" + m[1].decode(), op="@eq 0", neg=not c["neg"], len=0, raw=None, pcre=True)
            continue
        if c["var"] == "REQUEST_HEADERS":                       # Name: value
            m = re.fullmatch(rb"(?:\r\n)?([\w-]+):(?: ?(.*?))(\r\n)?", b, re.S)
            if m and not m[2] and not m[3]:
                c.update(var="&REQUEST_HEADERS:" + m[1].decode(), op="@eq 0", neg=not c["neg"], len=0, raw=None, pcre=True)
                continue
            if m:
                c.update(var=_H + m[1].decode(), a=True, z=bool(m[3]))
                b = c["raw"] = m[2]
            elif b.endswith(b"\r\n"):
                b, c["z"] = b[:-2], True
                c["raw"] = b
            if b"\n" in b or c["neg"] and not m or not m and b":" in b:
                return None
        c["rx"] = "^" * c["a"] + _exact(b) + "$" * c["z"]
        if not c["raw"]:
            c["raw"], c["pcre"] = None, True
    return conds


def _dec(c: dict) -> str:
    """Changes of a value before it is compared. An address is checked as it came and decoded, so a code like %3C does not hide an attack."""
    if c["var"] == "URI":
        return "t:none,t:urlDecodeUni" + ("" if c["neg"] or c.get("len_only") else ",multiMatch")
    return "t:none,t:urlDecodeUni" if c.get("dec") else "t:none"


def _phrase(b: bytes) -> str:
    """One word of @pm, other characters as |41 42|."""
    return "".join(chr(c) if chr(c).isalnum() and c < 128 or chr(c) in "/_-.=&" else f"|{c:02x}|" for c in b)


def convert(text: str, mode: str, limit=12000, only: list | None = None, index: list | None = None) -> tuple[str, int, int]:
    """Rules of Emerging Threats for requests of http as rules of ModSecurity. Returns (text, used, left out).

    only: products whose rules are used, None for all. Rules against attacks in general are always used. index gets a line about every rule.

    Rules go in groups by what they look at. Each group starts with one search for a text of every rule in it (@pm), and when none is there, the whole
    group is skipped. An ordinary request so passes thousands of rules for the price of a few. Left out are only those for requests from the internet
    that cannot be expressed exactly; others watch outgoing traffic, answers or other protocols and have nothing to do with a proxy."""
    rules, skip, seen = [], 0, set()
    for l in text.splitlines():
        m = re.match(r"(?:alert|drop)\s+(\S+)\s+(\S+)\s+\S+\s+->\s+(\S+)\s+\S+\s+\((.*)\)\s*$", l.strip())
        if not m or "http" not in m[1] and not re.search(r"\bhttp[._]\w", m[4]) or "EXTERNAL_NET" in m[3] or "HOME_NET" in m[2] or re.search(r"\bto_client|\bfrom_server|\bfile[._]data|\bhttp[._](?:stat|response|server)", m[4]):
            continue
        opts = m[4]
        sid, msg = re.search(r"\bsid:\s*(\d+)", opts), re.search(r'\bmsg:\s*"((?:\\.|[^"\\])*)"', opts)
        conds = None if not sid or not msg or int(sid[1]) in ORDINARY or LEFT.search(opts) else _conditions(opts)
        conds = [c for c in conds or [] if not (c["var"] == "REQUEST_METHOD" and len(conds) == 1)]
        # a single short text would match ordinary requests
        if not conds or sum(c["len"] for c in conds if not c["neg"] and c["var"] != "REQUEST_METHOD") < 10 or len(conds) > 14:
            skip += 1
            continue
        try:
            for c in conds:
                c.get("rx") and re.compile(c["rx"])
        except (re.error, OverflowError):
            skip += 1
            continue
        conds.sort(key=lambda c: (c["neg"], c["pcre"], c["var"] == "REQUEST_METHOD", -c["len"]))
        i = 7000000 + int(sid[1]) % 3000000
        if i in seen:
            continue
        seen.add(i)
        name = re.sub(r"[^\w .,:()/+-]", " ", msg[1])[:160]
        app = apps.product(name)
        used = only is None or not app or app in only
        act = mode == "on" and not NOTES.match(name) and not re.search(r"\bconfidence Low\b|\bsignature_severity Informational\b", opts)
        if index is not None:
            index.append([i, name, app, int(act), int(used)])
        if not used:
            continue
        mark = f",tag:'app/{app}'" if app else ""
        sv, t = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'" if act else "", ""
        for k, c in enumerate(conds):
            last = k == len(conds) - 1
            a = [f"id:{i},phase:2,{'block' if act else 'pass'},{_dec(c)},log,auditlog,msg:'IPS: {name}',tag:'attack-ips',tag:'ips/et'{mark},severity:'{'CRITICAL' if act else 'NOTICE'}'"] if not k else [_dec(c)]
            a += ([] if last else ["chain"]) + ([sv] if last and sv else [])
            op = c.get("op") or "@rx " + ("(?i)" if c["i"] else "") + re.sub(r"\\.|%", lambda m: "\\x25" if m[0][-1] == "%" else m[0], c["rx"])
            t += "  " * bool(k) + f"SecRule {_U if c['var'] == 'URI' else c['var']} \"{'!' if c['neg'] else ''}{op}\" \"{','.join(a)}\"\n"
        c = conds[0]
        ok = c["raw"] and not c["neg"] and len(c["raw"]) >= 4
        rules.append(((c["var"], _dec(c)) if ok else ("", ""), c["raw"] if ok else b"", t))
        if len(rules) >= limit:
            break
    groups: dict = {}
    for var, raw, t in rules:
        groups.setdefault(var, []).append((raw, t))
    out, n = [], 0
    for var, tr in sorted(groups):
        l = groups[var, tr]
        for k in range(0, len(l), GROUP):
            part = l[k:k + GROUP]
            body = "".join(t for _, t in part)
            if var and len(part) > 3:
                words = " ".join(sorted({_phrase(r.lower()) for r, _ in part}))
                v, skip_to = _U if var == "URI" else var, f"skipAfter:SPA-ET-{n}"
                first = f'SecRule {v} "!@pm {words}" "id:{6900000 + n},phase:2,pass,nolog,'
                first += f'{tr},{skip_to}"\n' if var != "URI" else f't:none,chain,{skip_to}"\n  SecRule {v} "!@pm {words}" "t:none,t:urlDecodeUni"\n'
                body = f"{first}{body}SecMarker SPA-ET-{n}\n"
                n += 1
            out.append(body)
    return "# Emerging Threats Open (BSD license), converted by SSLProxyAdmin\n" + "".join(out), len(rules), skip


# ---------------------------------------------------------------------- API

API_KEYS = ("path", "methods", "types", "auth", "header", "depth", "args", "body", "endpoints", "unknown", "llm", "note")
PARAM = {"integer": r"-?\d{1,19}", "number": r"-?\d{1,19}(?:\.\d+)?", "boolean": "(?:true|false)", "uuid": r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", "date": r"\d{4}-\d\d-\d\d", "": r"[^/]{1,300}"}


def openapi(text: str) -> dict:
    """Paths and methods of a description of an API (OpenAPI or Swagger in JSON)."""
    try:
        d = json.loads(text)
        need(isinstance(d, dict) and isinstance(d.get("paths"), dict) and ("openapi" in d or "swagger" in d), "this is not a description of an API (OpenAPI) in JSON")
    except ValueError:
        raise ModelError("this is not a description of an API (OpenAPI) in JSON") from None
    base, hosts, plain = str(d.get("basePath") or ""), [str(d["host"])] if d.get("host") else [], d.get("schemes") == ["http"]
    for n, s in enumerate(x for x in d.get("servers") or [] if isinstance(x, dict)):
        v = s.get("variables") if isinstance(s.get("variables"), dict) else {}
        u = re.sub(r"\{([^}]+)\}", lambda m: str((v.get(m[1]) or {}).get("default") or ""), str(s.get("url") or ""))
        m = re.match(r"(?:(https?)://([^/?#]+))?(/[^?#]*)?", u)
        if m[2]:
            hosts.append(m[2])
        if not n:
            base, plain = m[3] or "", m[1] == "http"
    hosts = list(dict.fromkeys(h.rsplit("@", 1)[-1].split(":")[0].lower() for h in hosts))[:20]
    base = "" if base == "/" else base.rstrip("/")

    def ref(x):
        for _ in range(5):
            if isinstance(x, dict) and "$ref" in x:
                y = d
                for k in str(x["$ref"]).lstrip("#/").split("/"):
                    y = y.get(k.replace("~1", "/").replace("~0", "~"), {}) if isinstance(y, dict) else {}
                x = y
        return x if isinstance(x, dict) else {}
    comp = d.get("components") if isinstance(d.get("components"), dict) else {}
    ways, used = {str(k): ref(v) for k, v in (comp.get("securitySchemes") or d.get("securityDefinitions") or {}).items()}, set()

    def way(k):
        """How a scheme signs in, as the rules know it: bearer, name of a header, or ? for everything else."""
        x = ways.get(k) or {}
        kind, scheme = str(x.get("type")), str(x.get("scheme")).lower()
        if kind in ("oauth2", "openIdConnect") or kind == "http" and scheme == "bearer":
            return "bearer"
        return "header:" + str(x.get("name")) if kind == "apiKey" and x.get("in") == "header" and re.fullmatch(r"[A-Za-z0-9-]{1,60}", str(x.get("name"))) else "?"
    out, types = [], set()
    for p, item in d["paths"].items():
        item = ref(item)
        for m in ("get", "put", "post", "delete", "options", "head", "patch"):
            o = item.get(m)
            if not isinstance(o, dict):
                continue
            kinds, query = {}, []
            for x in [*(item.get("parameters") or []), *(o.get("parameters") or [])]:
                x = ref(x)
                sc = ref(x.get("schema") or x)
                if x.get("in") == "path":
                    kinds[x.get("name")] = {"enum": [str(e) for e in sc["enum"]]} if sc.get("enum") else sc.get("format") if sc.get("format") in PARAM else sc.get("type") if sc.get("type") in PARAM else ""
                if x.get("in") == "query" and x.get("name"):
                    query.append(str(x["name"]))

            def part(s):
                k = kinds.get(s.group(1), "")
                return "(?:" + "|".join(re.escape(e) for e in k["enum"]) + ")" if isinstance(k, dict) else PARAM[k]
            rx = "".join(part(re.fullmatch(r"\{(.+)\}", s)) if re.fullmatch(r"\{.+\}", s) else re.escape(s).replace(r"\-", "-").replace(r"\/", "/") for s in re.split(r"(\{[^}]+\})", base + str(p)))
            need(len(rx) < 1000 and not re.search(r'["\s]', rx), f"wrong path {p}")
            sec = o["security"] if isinstance(o.get("security"), list) else d.get("security") or []
            free = not sec or {} in sec
            used |= set() if free else {way(k) for x in sec if isinstance(x, dict) for k in x}
            out.append({"method": m.upper(), "path": base + str(p), "rx": rx, "query": sorted(set(query)), **({"open": True} if free else {})})
            types |= set(ref(o.get("requestBody")).get("content") or o.get("consumes") or [])
    need(out, "the description has no paths")
    need(len(out) <= 2000, "the description has too many paths")
    top = base
    if not top:                                                  # the address has no path, so what all paths have in common
        for part_ in zip(*(e["path"].split("/")[1:-1] for e in out)):
            if len(set(part_)) > 1 or not re.fullmatch(r"[\w.~-]+", part_[0]):
                break
            top += "/" + part_[0]
    one = next(iter(used)) if len(used) == 1 else ""
    auth, header = ("bearer", "") if one == "bearer" else ("header", one[7:]) if one.startswith("header:") else ("", "")
    if not auth:        # then nothing is checked, so nothing is an exception from it either
        for e in out:
            e.pop("open", None)
    warn = [k for k, x in (("whole", not top), ("plain", plain), ("nosign", not used), ("othersign", bool(used) and not auth), ("nohost", not hosts)) if x]
    return {"auth": auth, "header": header, "hosts": hosts, "warn": warn, "version": str((d.get("info") or {}).get("version") or "")[:40], "endpoints": out, "types": sorted(t for t in types if re.fullmatch(r"[\w.+/-]+", t)), "base": top or "/", "name": str((d.get("info") or {}).get("title") or "")[:100]}


# What the OWASP rules let through when nobody says more. Methods and types of a described API are added to it, but only under its path.
CRS_ALLOWED = {"allowed_methods": "|GET| |HEAD| |POST| |OPTIONS|", "allowed_request_content_type": "|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|"}


def _also(name: str, l: list[str], i: int) -> str:
    l = sorted(x for x in set(l) if f"|{x}|" not in CRS_ALLOWED[name])
    return (f'SecRule &TX:{name} "@eq 0" "id:{i},phase:1,pass,nolog,t:none,setvar:\'tx.{name}={CRS_ALLOWED[name]}\'"\n'
            f'SecAction "id:{i + 1},phase:1,pass,nolog,t:none,setvar:\'tx.{name}=%{{tx.{name}}} {" ".join(f"|{x}|" for x in l)}\'"\n') if l else ""


def _endpoint(e: dict) -> str:
    need(re.fullmatch(r"[A-Z]{3,12}", str(e["method"])) and not re.search(r'["\s\x00-\x1f]', e["rx"]) and len(e["rx"]) < 1000, "wrong path " + str(e.get("path")))
    try:
        re.compile(e["rx"])
    except re.error:
        raise ModelError("wrong path " + str(e.get("path"))) from None
    return e["rx"]


def api_rules(l: list[dict], start=30000) -> str:
    """Positive rules: what an API accepts. Everything else under its path is refused."""
    t = ""
    for n, a in enumerate(l):
        path = str(a.get("path") or "")
        need(re.fullmatch(r"/[^\s\"'\\\x00-\x1f]{0,300}", path), "a path starts with / and has no spaces or quotes")
        b = start + n * 30
        mark = f"API-END-{b}"
        d = lambda k, code, msg: f"id:{b + k},phase:%d,deny,status:{code},t:none,log,auditlog,msg:'API: {msg}',tag:'attack-api',severity:'CRITICAL'"
        sk = f'SecRule REQUEST_FILENAME "!@beginsWith {path}" "id:%d,phase:%d,pass,nolog,t:none,skipAfter:{mark}-%d"\n'
        t1, t2 = sk % (b, 1, 1), sk % (b + 1, 2, 2)
        ms = [str(m).upper() for m in a.get("methods") or []]
        need(all(re.fullmatch(r"[A-Z]{3,12}", m) for m in ms), "unknown method")
        if ms:
            t1 += f'SecRule REQUEST_METHOD "!@within {" ".join(sorted({*ms, "OPTIONS"}))}" "{d(2, 405, "method is not allowed") % 1}"\n'
            t1 += _also("allowed_methods", ms, b + 9)
        ty = [str(x).lower().strip() for x in a.get("types") or [] if str(x).strip()]
        need(all(re.fullmatch(r"[\w.+*/-]{3,80}", x) for x in ty), "wrong type of data")
        if ty:
            rx = "|".join(re.escape(x).replace(r"\*", ".*").replace(r"\-", "-").replace(r"\/", "/") for x in ty)
            t1 += f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH)$" "{d(3, 415, "type of data is not allowed") % 1},chain"\n  SecRule REQUEST_HEADERS:Content-Type "!@rx ^(?i:{rx})(?:\\s*;|$)" "t:none"\n'
            t1 += f'SecRule REQUEST_HEADERS:Content-Type "@rx ^(?i:application/[\\w.+-]*json)" "id:{b + 4},phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"\n'
            t1 += _also("allowed_request_content_type", [x for x in ty if "*" not in x], b + 11)
        au = a.get("auth") or ""
        need(au in ("", "bearer", "header"), "unknown way of signing in")
        if au:
            h = "Authorization" if au == "bearer" else str(a.get("header") or "")
            need(re.fullmatch(r"[A-Za-z0-9-]{1,60}", h), "the name of a header has letters, digits and dashes")
            # paths for which nobody has to be signed in, for example the sign-in itself
            op: dict = {}
            for e in a.get("endpoints") or []:
                if e.get("open"):
                    op.setdefault(e["method"], set()).add(_endpoint(e))
            for m, k in zip(sorted(op), range(10)):
                l2 = sorted(op[m])
                for c in range(0, len(l2), 60):
                    t1 += f'SecRule REQUEST_METHOD "@streq {m}" "id:{b * 1000 + k * 40 + c // 60},phase:1,pass,nolog,t:none,chain"\n  SecRule REQUEST_FILENAME "@rx ^(?:{"|".join(l2[c:c + 60])})/?$" "t:none,setvar:tx.api_open_{b}=1"\n'
            free = f'\n  SecRule &TX:api_open_{b} "@eq 0" "t:none' if op else ""
            t1 += f'SecRule REQUEST_METHOD "!@streq OPTIONS" "{d(5, 401, "the request is not signed in") % 1},chain"\n  SecRule &REQUEST_HEADERS:{h} "@eq 0" "t:none{",chain" + chr(34) + free if free else ""}"\n'
            if au == "bearer":
                t1 += f'SecRule REQUEST_HEADERS:Authorization "!@rx ^Bearer [A-Za-z0-9._~+/=-]{{16,8192}}$" "{d(6, 401, "wrong form of a token") % 1}{",chain" + chr(34) + free if free else ""}"\n'
                # {"alg":"none"} at any place of the head of a token
                t1 += f'SecRule REQUEST_HEADERS:Authorization "@rx ^Bearer ([A-Za-z0-9_-]+)\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*$" "{d(7, 401, "a token without a signature") % 1},capture,chain"\n  SecRule TX:1 "@rx (?i)\\x22alg\\x22\\s*:\\s*\\x22(?:none|)\\x22" "t:none,t:base64DecodeExt"\n'
        if a.get("body"):
            kb = _num(a["body"], 1, 10 ** 6, "the size")
            t1 += f'SecRule REQUEST_HEADERS:Content-Length "@gt {kb * 1024}" "{d(8, 413, "the request is too large") % 1}"\n'
        eps = a.get("endpoints") or []
        if eps and a.get("unknown", "deny") != "allow":
            need(len(eps) <= 2000, "the description has too many paths")
            by: dict = {}
            for e in eps:
                by.setdefault(e["method"], []).append(_endpoint(e))
            for m, k in zip(sorted(by), range(10, 20)):
                l2 = sorted(set(by[m]))
                # long lists are split: each part only marks the request as known
                for c in range(0, len(l2), 60):
                    t1 += f'SecRule REQUEST_METHOD "@streq {m}" "id:{b * 1000 + k * 40 + c // 60},phase:1,pass,nolog,t:none,chain"\n  SecRule REQUEST_FILENAME "@rx ^(?:{"|".join(l2[c:c + 60])})/?$" "t:none,setvar:tx.api_known_{b}=1"\n'
            t1 += f'SecRule REQUEST_METHOD "!@streq OPTIONS" "{d(20, 404, "the path is not in the description") % 1},chain"\n  SecRule &TX:api_known_{b} "@eq 0" "t:none"\n'
        t2 += f'SecRule REQBODY_ERROR "!@eq 0" "{d(21, 400, "data cannot be read") % 2}"\n' if ty else ""
        if a.get("args"):
            t2 += f'SecRule &ARGS "@gt {_num(a["args"], 1, 100000, "the number of values")}" "{d(22, 400, "too many values") % 2}"\n'
        if a.get("depth"):
            k = _num(a["depth"], 1, 100, "the depth")
            t2 += f'SecRule ARGS_NAMES "@rx ^json(?:\\.[^.]*){{{k + 1},}}" "{d(23, 400, "data is nested too deep") % 2}"\n'
        t += t1 + f"SecMarker {mark}-1\n" + t2 + f"SecMarker {mark}-2\n"
    return t


def api_clean(l) -> list[dict]:
    need(isinstance(l, list) and len(l) <= 20, "too many rules for APIs")
    return [{k: a[k] for k in API_KEYS if a.get(k) not in (None, "", [], False)} for a in l]


def summary(files: dict) -> dict:
    """Short answer for the check of sites."""
    s, i = read(files), ips_read(files)
    return {"bots_on": s["installed"] and s["bots"]["scanner"] == "block", "ai": s["bots"]["ai"] != "allow", "ips": sum(v == "on" for k, v in i["sets"].items() if k != "llm") >= 5, "rep": bool(s["feeds"]), "traps": bool(s["traps"])}


PRESET = {"bots": DEFAULTS, "traps": TRAPS, "feeds": ["drop", "drop6", "feodo", "etblock"], "robots": False, "noai": False}
IPS_PRESET = {"sets": {k: "off" if k == "llm" else "on" for k in ALL_SETS}, "off": [], "et": "off"}
