"""Filters of robots, reputation of addresses, traps, signatures of known attacks (IPS) and rules for APIs."""
from __future__ import annotations

import io
import functools
import json
import re
import tarfile

from . import model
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
    modsecurity off;
    proxy_pass http://127.0.0.1:{GUARD};
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_pass_request_body off;
    add_header Cache-Control no-store always;
    proxy_set_header Content-Length "";
}}
location = /.spa-guard {{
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
    return {"sets": {k: d.get("sets", {}).get(k, "off") for k in ALL_SETS}, "off": d.get("off", []), "et": d.get("et", "off"), "installed": bool(m)}


def ips_write(files: dict, d: dict) -> dict:
    """A set is off, detect (only recorded) or on. A match adds the points of a serious rule, so the mode and the limit of the site decide as with CRS."""
    st = {k: d["sets"].get(k, "off") for k in ALL_SETS}
    need(all(v in ("on", "detect", "off") for v in [*st.values(), d.get("et", "off")]), "unknown mode of the WAF")
    off = sorted({int(x) for x in d.get("off", [])})
    t = "#@ " + json.dumps({"sets": st, "off": off, "et": d.get("et", "off")}, sort_keys=True) + "\n# SIGNATURES OF KNOWN ATTACKS - written by SSLProxyAdmin. They run before the evaluation of CRS.\n"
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
BUF = {"http.uri": "REQUEST_URI_RAW", "http_uri": "REQUEST_URI_RAW", "http.uri.raw": "REQUEST_URI_RAW", "http_raw_uri": "REQUEST_URI_RAW", "http.request_body": "REQUEST_BODY", "http_client_body": "REQUEST_BODY", "http.cookie": "REQUEST_HEADERS:Cookie", "http_cookie": "REQUEST_HEADERS:Cookie",
       "http.user_agent": "REQUEST_HEADERS:User-Agent", "http_user_agent": "REQUEST_HEADERS:User-Agent", "http.method": "REQUEST_METHOD", "http_method": "REQUEST_METHOD", "http.content_type": "REQUEST_HEADERS:Content-Type", "http.referer": "REQUEST_HEADERS:Referer"}


def _literal(s: str) -> str | None:
    """Text of a content of Suricata with |41 42| bytes as a regular expression."""
    out, hexa = "", False
    for k, part in enumerate(re.split(r"(?<!\\)\|", s)):
        if k % 2:
            try:
                b = bytes.fromhex(part.replace(" ", ""))
            except ValueError:
                return None
            out += "".join(f"\\x{x:02x}" for x in b)
        else:
            part = re.sub(r"\\(.)", r"\1", part)
            if any(ord(c) > 126 or ord(c) < 32 for c in part):
                return None
            out += "".join(c if c.isalnum() or c in "/_-=&, " else f"\\x{ord(c):02x}" for c in part)
    return out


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
                x = re.match(rb"(?:alert|drop)\s+(?:http|tcp)\s.*\bsid:\s*(\d+)", l)
                if x:
                    out.append((int(x.group(1)), l.decode("utf-8", "replace").strip()))
    return "\n".join(l for _, l in sorted(out, reverse=True))


def convert(text: str, mode: str, limit=10000) -> tuple[str, int, int]:
    """Rules of Emerging Threats for requests of http as rules of ModSecurity. What cannot be expressed exactly is left out. Returns (text, converted, left out)."""
    out, n, skip = [], 0, 0
    for l in text.splitlines():
        m = re.match(r"(?:alert|drop)\s+(?:http|tcp)\s+\S+\s+\S+\s+->\s+(\S+)\s+\S+\s+\((.*)\)\s*$", l.strip())
        if not m:
            continue
        opts = m.group(2)
        sid, msg = re.search(r"\bsid:\s*(\d+)", opts), re.search(r'\bmsg:\s*"((?:\\.|[^"\\])*)"', opts)
        if not sid or not msg or "EXTERNAL_NET" in m.group(1) or re.search(r"\b(?:to_client|from_server|byte_test|byte_jump|dataset|lua|xbits|flowbits:\s*isset|threshold|detection_filter|isdataat|urilen|bsize|file\.data|http\.(?:stat|response|header|host|start|request_line|accept|protocol|connection|content_len))", opts):
            skip += 1
            continue
        conds, cur, sticky, bad = [], None, None, False
        for o in CONTENT.finditer(opts):
            k, v = (o.group(1), o.group(2).strip()) if o.group(1) else (o.group(3), "")
            if k in BUF and not v:
                if "." in k:
                    sticky = BUF[k]
                elif cur:
                    cur["var"] = BUF[k]
                continue
            if k in ("content", "pcre"):
                neg = v.startswith("!")
                v = v.lstrip("!")[1:-1]
                if k == "content":
                    x = _literal(v)
                    if x is None:
                        bad = True
                        break
                    cur = {"var": sticky, "rx": x, "neg": neg, "i": False, "len": len(re.sub(r"\\x..", "_", x)), "pcre": False}
                else:
                    p = re.fullmatch(r"/(.*)/([a-zA-Z]*)", v, re.S)
                    if not p or re.search(r"[BCDHKMPVYQOLZJ]", p.group(2)) and sticky is None and not re.search(r"[UIP]", p.group(2)):
                        bad = True
                        break
                    f = p.group(2)
                    cur = {"var": sticky or ("REQUEST_URI_RAW" if re.search("[UI]", f) else "REQUEST_BODY" if "P" in f else None), "rx": p.group(1).replace('"', "\\x22").replace("\\;", ";"), "neg": neg, "i": "i" in f, "len": 0, "pcre": True}
                conds.append(cur)
            elif k == "nocase" and cur:
                cur["i"] = True
            elif k in ("startswith",) and cur:
                cur["rx"] = "^" + cur["rx"]
            elif k in ("endswith",) and cur:
                cur["rx"] += "$"
            elif k in ("depth", "offset", "distance", "within", "isdataat", "fast_pattern", "rawbytes"):
                pass                                            # the position is not checked; all parts must still be there
        conds = [c for c in conds if not (c["var"] == "REQUEST_METHOD" and len(conds) == 1)]
        # a single short text would match ordinary requests
        if bad or not conds or any(c["var"] is None for c in conds) or sum(c["len"] for c in conds if not c["neg"] and c["var"] != "REQUEST_METHOD") < 10 or len(conds) > 12:
            skip += 1
            continue
        try:
            for c in conds:
                re.compile(c["rx"])
        except (re.error, OverflowError):
            skip += 1
            continue
        conds.sort(key=lambda c: (c["neg"], c["pcre"], c["var"] == "REQUEST_METHOD", -c["len"]))
        name = re.sub(r"[^\w .,:()/+-]", " ", msg.group(1))[:160]
        i = 7000000 + int(sid.group(1)) % 3000000
        sv = "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'" if mode == "on" else ""
        t = ""
        for k, c in enumerate(conds):
            last = k == len(conds) - 1
            a = [f"id:{i},phase:2,{'block' if mode == 'on' else 'pass'},t:none,log,auditlog,msg:'IPS: {name}',tag:'attack-ips',tag:'ips/et',severity:'CRITICAL'"] if not k else ["t:none"]
            a += ([] if last else ["chain"]) + ([sv] if last and sv else [])
            rx = ("(?i)" if c["i"] else "") + c["rx"]
            t += "  " * bool(k) + f"SecRule {c['var']} \"{'!' if c['neg'] else ''}@rx {rx}\" \"{','.join(a)}\"\n"
        out.append(t)
        n += 1
        if n >= limit:
            break
    return "# Emerging Threats Open (BSD license), converted by SSLProxyAdmin\n" + "".join(out), n, skip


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
    base = str(d.get("basePath") or "")
    for s in d.get("servers") or []:
        m = re.match(r"(?:https?://[^/]+)?(/[^?#]*)", str(s.get("url") or ""))
        if m:
            base = m.group(1)
            break
    base = "" if base == "/" else base.rstrip("/")

    def ref(x):
        for _ in range(5):
            if isinstance(x, dict) and "$ref" in x:
                y = d
                for k in str(x["$ref"]).lstrip("#/").split("/"):
                    y = y.get(k.replace("~1", "/").replace("~0", "~"), {}) if isinstance(y, dict) else {}
                x = y
        return x if isinstance(x, dict) else {}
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
            out.append({"method": m.upper(), "path": base + str(p), "rx": rx, "query": sorted(set(query))})
            types |= set(ref(o.get("requestBody")).get("content") or o.get("consumes") or [])
    need(out, "the description has no paths")
    need(len(out) <= 2000, "the description has too many paths")
    return {"endpoints": out, "types": sorted(t for t in types if re.fullmatch(r"[\w.+/-]+", t)), "base": base or "/", "name": str((d.get("info") or {}).get("title") or "")[:100]}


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
        ty = [str(x).lower().strip() for x in a.get("types") or [] if str(x).strip()]
        need(all(re.fullmatch(r"[\w.+*/-]{3,80}", x) for x in ty), "wrong type of data")
        if ty:
            rx = "|".join(re.escape(x).replace(r"\*", ".*").replace(r"\-", "-").replace(r"\/", "/") for x in ty)
            t1 += f'SecRule REQUEST_METHOD "@rx ^(?:POST|PUT|PATCH)$" "{d(3, 415, "type of data is not allowed") % 1},chain"\n  SecRule REQUEST_HEADERS:Content-Type "!@rx ^(?i:{rx})(?:\\s*;|$)" "t:none"\n'
            t1 += f'SecRule REQUEST_HEADERS:Content-Type "@rx ^(?i:application/[\\w.+-]*json)" "id:{b + 4},phase:1,pass,nolog,t:none,ctl:requestBodyProcessor=JSON"\n'
        au = a.get("auth") or ""
        need(au in ("", "bearer", "header"), "unknown way of signing in")
        if au:
            h = "Authorization" if au == "bearer" else str(a.get("header") or "")
            need(re.fullmatch(r"[A-Za-z0-9-]{1,60}", h), "the name of a header has letters, digits and dashes")
            t1 += f'SecRule REQUEST_METHOD "!@streq OPTIONS" "{d(5, 401, "the request is not signed in") % 1},chain"\n  SecRule &REQUEST_HEADERS:{h} "@eq 0" "t:none"\n'
            if au == "bearer":
                t1 += f'SecRule REQUEST_HEADERS:Authorization "!@rx ^Bearer [A-Za-z0-9._~+/=-]{{16,8192}}$" "{d(6, 401, "wrong form of a token") % 1}"\n'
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
                need(re.fullmatch(r"[A-Z]{3,12}", e["method"]) and not re.search(r'["\s\x00-\x1f]', e["rx"]) and len(e["rx"]) < 1000, "wrong path " + str(e.get("path")))
                re.compile(e["rx"])
                by.setdefault(e["method"], []).append(e["rx"])
            for m, k in zip(sorted(by), range(10, 20)):
                l2 = sorted(set(by[m]))
                # long lists are split: each part only marks the request as known
                for c in range(0, len(l2), 60):
                    t1 += f'SecRule REQUEST_METHOD "@streq {m}" "id:{b * 1000 + k * 40 + c // 60},phase:1,pass,nolog,t:none,chain"\n  SecRule REQUEST_FILENAME "@rx ^(?:{"|".join(l2[c:c + 60])})/?$" "t:none,setvar:tx.api_known=1"\n'
            t1 += f'SecRule REQUEST_METHOD "!@streq OPTIONS" "{d(20, 404, "the path is not in the description") % 1},chain"\n  SecRule &TX:api_known "@eq 0" "t:none"\n'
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
