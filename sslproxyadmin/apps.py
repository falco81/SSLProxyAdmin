"""Which applications are published, and which signatures of Emerging Threats belong to them.

A server of a website is asked for its ordinary page, like a browser would, and known marks of applications are searched in the answer.
The result only chooses signatures of concrete products. Nothing is left out while a single website is not recognised, and general rules
against attacks always stay."""
from __future__ import annotations
import re

# key: (name, kind, marks in headers and the page, names in rules of Emerging Threats)
PRODUCTS: dict[str, tuple] = {
    "roundcube": ("Roundcube", "mail", r"roundcube_sessid|rcube_webmail|\brcmail\b", r"roundcube"),
    "sogo": ("SOGo", "mail", r"/SOGo(?:\.woa)?/|\bSOGo\b", r"\bSOGo\b"),
    "zimbra": ("Zimbra", "mail", r"\bZM_(?:TEST|AUTH_TOKEN)|zimbra", r"zimbra"),
    "exchange": ("Microsoft Exchange", "mail", r"X-OWA-Version|X-FEServer|/owa/auth/|OutlookSession", r"(?<!link )\bexchange (?:server|rce|-|owa|ssrf|pre|post|auth|proxy|autodiscover)|microsoft exchange|\bOWA\b|proxy(?:shell|logon|notshell)|outlook web"),
    "horde": ("Horde", "mail", r"Horde_?(?:Mime|Core|\b)|horde_secret_key", r"horde"),
    "iredadmin": ("iRedAdmin", "mail", r"iRedAdmin", r"iredadmin"),
    "owncloud": ("ownCloud Infinite Scale", "files", r"ownCloud Web|web-app-files|owncloud-web|<title>ownCloud", r"owncloud"),
    "nextcloud": ("Nextcloud", "files", r"nc_sameSiteCookie|data-requesttoken=.*nextcloud|\bNextcloud\b", r"nextcloud"),
    "seafile": ("Seafile", "files", r"sfcsrftoken|seafile", r"seafile"),
    "synology": ("Synology DSM", "files", r"Synology|SYNO\.(?:SDS|Core)", r"synology"),
    "qnap": ("QNAP", "files", r"\bQNAP\b|/cgi-bin/QTS", r"\bqnap\b|\bQTS\b"),
    "truenas": ("TrueNAS", "files", r"TrueNAS|FreeNAS", r"truenas|freenas"),
    "collabora": ("Collabora Online", "files", r"Collabora|\bcoolwsd\b|loleaflet", r"collabora online|\bcoolwsd"),
    "onlyoffice": ("ONLYOFFICE", "files", r"ONLYOFFICE|/web-apps/apps/api/documents", r"onlyoffice"),
    "jitsi": ("Jitsi Meet", "communication", r"Jitsi Meet|interfaceConfig|lib-jitsi-meet", r"jitsi"),
    "rocketchat": ("Rocket.Chat", "communication", r"Rocket\.Chat|__meteor_runtime_config__", r"rocket\.?chat"),
    "mattermost": ("Mattermost", "communication", r"Mattermost", r"mattermost"),
    "matrix": ("Matrix, Element", "communication", r"/_matrix/|<title>Element</title>", r"\bmatrix synapse"),
    "authelia": ("Authelia", "sign-in", r"Authelia|authelia_session", r"authelia"),
    "authentik": ("authentik", "sign-in", r"\bauthentik\b", r"authentik"),
    "keycloak": ("Keycloak", "sign-in", r"Keycloak|/realms/|KC_RESTART", r"keycloak"),
    "vaultwarden": ("Vaultwarden, Bitwarden", "sign-in", r"Vaultwarden|Bitwarden", r"bitwarden|vaultwarden"),
    "zabbix": ("Zabbix", "monitoring", r"zbx_session|\bZabbix\b", r"zabbix"),
    "grafana": ("Grafana", "monitoring", r"grafanaBootData|grafana_session", r"grafana"),
    "nagios": ("Nagios, Icinga, Centreon", "monitoring", r"Nagios|Icinga|Centreon", r"nagios|icinga|centreon"),
    "cacti": ("Cacti", "monitoring", r"\bCacti\b", r"\bcacti\b"),
    "librenms": ("LibreNMS", "monitoring", r"LibreNMS", r"librenms"),
    "kibana": ("Kibana, Elasticsearch", "monitoring", r"kbn-name|kibana|elasticsearch", r"kibana|elastic ?search"),
    "prtg": ("PRTG", "monitoring", r"PRTG Network Monitor", r"\bprtg\b"),
    "wordpress": ("WordPress", "website", r"/wp-(?:content|includes|json)/|WordPress", r"wordpress|\bWP\b|wp-|woocommerce|elementor"),
    "joomla": ("Joomla", "website", r"Joomla!|/media/(?:jui|system)/js/", r"joomla|\bcom_\w+"),
    "drupal": ("Drupal", "website", r"Drupal", r"drupal"),
    "typo3": ("TYPO3", "website", r"TYPO3", r"typo3"),
    "magento": ("Magento", "website", r"Magento|mage-cache|/static/version\d+/frontend/", r"magento|adobe commerce"),
    "prestashop": ("PrestaShop", "website", r"PrestaShop", r"prestashop"),
    "phpbb": ("phpBB", "website", r"phpBB", r"phpbb"),
    "vbulletin": ("vBulletin", "website", r"vBulletin", r"vbulletin"),
    "mediawiki": ("MediaWiki", "website", r"MediaWiki|mw\.config", r"mediawiki"),
    "moodle": ("Moodle", "website", r"MoodleSession|\bmoodle\b", r"moodle"),
    "matomo": ("Matomo, Piwik", "website", r"Matomo|Piwik", r"matomo|piwik"),
    "coldfusion": ("Adobe ColdFusion", "website", r"\bCFID=|\bCFTOKEN=", r"coldfusion|\bcfm\b"),
    "phpmyadmin": ("phpMyAdmin", "administration", r"phpMyAdmin|pma_lang", r"phpmyadmin"),
    "webmin": ("Webmin", "administration", r"Webmin|MiniServ", r"webmin|usermin|virtualmin"),
    "cpanel": ("cPanel, Plesk", "administration", r"cPanel|X-Powered-By: PleskLin|plesk", r"cpanel|plesk|\bwhm\b"),
    "proxmox": ("Proxmox", "administration", r"Proxmox|pvemanagerlib", r"proxmox"),
    "vmware": ("VMware", "administration", r"VMware|vSphere|ID_VC_Welcome", r"vmware|vcenter|vsphere|workspace one|horizon"),
    "unifi": ("UniFi", "administration", r"UniFi|ubnt", r"unifi|ubiquiti"),
    "portainer": ("Portainer", "administration", r"Portainer", r"portainer"),
    "glpi": ("GLPI", "administration", r"\bGLPI\b", r"\bglpi\b"),
    "gitlab": ("GitLab", "development", r"_gitlab_session|GitLab", r"gitlab"),
    "gitea": ("Gitea, Forgejo", "development", r"i_like_gitea|Gitea|Forgejo", r"gitea|forgejo|\bgogs\b"),
    "jenkins": ("Jenkins", "development", r"X-Jenkins|X-Hudson|Jenkins", r"jenkins"),
    "atlassian": ("Confluence, Jira, Bitbucket", "development", r"X-Confluence|ajs-(?:version|base-url)|atlassian", r"confluence|\bjira\b|atlassian|bitbucket|crowd\b"),
    "teamcity": ("TeamCity", "development", r"TeamCity", r"teamcity"),
    "nexus": ("Nexus, Artifactory", "development", r"Sonatype|Nexus Repository|JFrog", r"sonatype|nexus repository|artifactory"),
    "homeassistant": ("Home Assistant", "home", r"Home Assistant", r"home assistant"),
    "plex": ("Plex, Jellyfin, Emby", "home", r"X-Plex|Jellyfin|\bEmby\b", r"\bplex\b|jellyfin|\bemby\b"),
    "sharepoint": ("SharePoint", "company", r"MicrosoftSharePointTeamServices|_spPageContextInfo", r"sharepoint|toolshell"),
    "sap": ("SAP", "company", r"SAP NetWeaver|sap-system|sap-ui-", r"\bSAP\b"),
    "oracle": ("Oracle WebLogic, E-Business", "company", r"WebLogic|Oracle E-Business|ADFFaces", r"weblogic|oracle|peoplesoft"),
    "manageengine": ("ManageEngine", "company", r"ManageEngine|Zoho", r"manageengine|zoho|servicedesk plus"),
    "citrix": ("Citrix NetScaler", "company", r"/vpn/(?:index|js)|NSC_(?:AAAC|TMAS)|Citrix", r"citrix|netscaler|xenmobile"),
    "dns": ("NSAdmin, PowerDNS, Pi-hole", "administration", r"Pi-hole|PowerDNS|PoweradminDNS", r"pi-?hole|powerdns"),
}
OWN = "own"                                                      # an application of the owner, no signature is made for it
KINDS = ("mail", "files", "communication", "sign-in", "monitoring", "website", "administration", "development", "home", "company")
_MARK = {k: re.compile(v[2], re.I if k not in ("sap", "jenkins") else 0) for k, v in PRODUCTS.items()}
_RULE = {k: re.compile(v[3], re.I if k not in ("sap", "wordpress", "sogo") else 0) for k, v in PRODUCTS.items()}
_RULE["wordpress"] = re.compile(r"(?i:wordpress|wp-\w|woocommerce|elementor)|\bWP\b")
SELF = re.compile(r"SSLProxyAdmin")


def recognise(head: str, body: str) -> list[str]:
    """Applications with their marks in the answer of a server."""
    t = head[:20000] + "\n" + body[:400000]
    return [k for k, x in _MARK.items() if x.search(t)]


def product(msg: str) -> str:
    """Whom a rule is for: a product, `named` for other named software, empty for general attacks."""
    m = re.sub(r"^(?:ET|GPL|ETPRO) [A-Z_]+ ", "", msg)
    if re.match(r"(?:ET|GPL|ETPRO) (?:SCAN|MALWARE|ATTACK_RESPONSE|USER_AGENTS|TROJAN|WORM|DOS) ", msg) or re.search(r"web ?shell", m, re.I):
        return ""                                                # what attackers leave and use anywhere
    for k, x in _RULE.items():
        if x.search(m):
            return k
    return "named" if re.match(r"(?:ET|GPL|ETPRO) WEB_SPECIFIC_APPS ", msg) else ""


def wanted(ips: dict, sites: list[dict], found: dict) -> dict:
    """What is published: {apps, unknown: sites with a server that is not recognised, sites: {id: applications}}. A choice of the owner wins over what was found."""
    by = {s["id"]: ips["mine"].get(s["id"]) or found.get(s["id"], {}).get("apps", []) for s in sites if s["enabled"] and not s["admin"] and any(l["kind"] == "proxy" for l in s["locations"])}
    return {"apps": sorted({a for l in by.values() for a in l if a in PRODUCTS}), "unknown": sorted(i for i, l in by.items() if not l or not ips["mine"].get(i) and found.get(i, {}).get("rest")), "sites": by}


def choice(ips: dict, w: dict) -> list[str] | None:
    """Products whose signatures are used, None for all of them."""
    return None if ips["scope"] != "apps" or w["unknown"] or not w["sites"] else w["apps"]
