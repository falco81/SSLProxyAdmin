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
    "exchange": ("Microsoft Exchange", "microsoft", r"X-OWA-Version|X-FEServer|/owa/auth/|OutlookSession", r"(?<!link )\bexchange (?:server|rce|-|owa|ssrf|pre|post|auth|proxy|autodiscover)|microsoft exchange|\bOWA\b|proxy(?:shell|logon|notshell)|outlook web"),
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
    "magento": ("Magento", "shop", r"Magento|mage-cache|/static/version\d+/frontend/", r"magento|adobe commerce"),
    "prestashop": ("PrestaShop", "shop", r"PrestaShop", r"prestashop"),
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
    "unifi": ("UniFi", "network", r"UniFi|ubnt", r"\bunifi\b|ubiquiti|\bubnt\b"),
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
    "sharepoint": ("SharePoint", "microsoft", r"MicrosoftSharePointTeamServices|_spPageContextInfo", r"sharepoint|toolshell"),
    "sap": ("SAP", "company", r"SAP NetWeaver|sap-system|sap-ui-", r"\bSAP\b"),
    "oracle": ("Oracle WebLogic, E-Business", "company", r"WebLogic|Oracle E-Business|ADFFaces", r"weblogic|oracle|peoplesoft"),
    "manageengine": ("ManageEngine", "administration", r"ManageEngine|Zoho", r"manageengine|zoho|servicedesk plus"),
    "citrix": ("Citrix NetScaler", "network", r"/vpn/(?:index|js)|NSC_(?:AAAC|TMAS)|Citrix", r"citrix|netscaler|xenmobile"),
    "dns": ("NSAdmin, PowerDNS, Pi-hole", "administration", r"Pi-hole|PowerDNS|PoweradminDNS", r"pi-?hole|powerdns"),
}
# Added later. Marks are a title, a cookie, a header or a file of the product, because names of companies are on many ordinary pages. {T} is the beginning of a short title:
# a longer one is an article about the product. A mark that fits something else would take signatures away from that website, so there is rather none.
# Rules that used to count as general stay general, so adding a product here never switches off anything that was on.
_T = r"<title[^>]*>\s*(?=[^<]{0,60}</title>)(?:(?:Welcome to|Login|Log in|Sign in|Sign In)(?: to)?[\s:|-]*)?"
MORE: dict[str, tuple] = {
    "rdweb": ("Remote Desktop Web, RD Gateway", "microsoft", r"RDWebAccess|{T}(?:RD Web Access|Work Resources)|TSWAFeatureCheckCookie|RemoteDesktopGateway", r"remote desktop (?:web|gateway)|\brd ?(?:web|gateway)\b"),
    "adfs": ("AD FS", "microsoft", r"/adfs/portal/|MSISSamlRequest", r"\bad ?fs\b|active directory federation"),
    "adcs": ("AD Certificate Services", "microsoft", r"{T}Microsoft Active Directory Certificate Services", r"certsrv|active directory certificate"),
    "wac": ("Windows Admin Center", "microsoft", r"{T}Windows Admin Center", r"windows admin center"),
    "devops": ("Azure DevOps Server, TFS", "microsoft", r"X-TFS-|X-VSS-|/_static/tfs/", r"azure devops|team foundation"),
    "dynamics": ("Dynamics 365, NAV, Business Central", "microsoft", r"{T}(?:Microsoft )?Dynamics (?:365|NAV|CRM)|/_common/global\.ashx|CrmOwinAuth|Microsoft\.Dynamics\.Nav", r"microsoft dynamics|dynamics (?:365|crm|nav|ax)|business central"),
    "reports": ("SQL Server Reporting Services, Power BI", "microsoft", r"{T}(?:SQL Server Reporting Services|Power BI Report Server)|assets/js/reportserver", r"reporting services|power ?bi"),
    "skype": ("Skype for Business, Lync", "microsoft", r"X-MS-Server-Fqdn|{T}(?:Skype for Business|Lync)", r"skype for business|\blync\b"),
    "office": ("Office Online Server", "microsoft", r"X-OfficeVersion|X-WacFrontEnd|<wopi-discovery", r"office (?:online server|web apps)|\bwopi\b"),
    "wsus": ("WSUS", "microsoft", r"ClientWebService/Client\.asmx|SimpleAuthWebService", r"\bwsus\b|windows server update"),
    "sysctr": ("System Center, Configuration Manager", "microsoft", r"/(?:CMGateway|AdminService|SMS_MP)/|{T}(?:System Center|Configuration Manager)", r"microsoft (?:system center|configuration manager)|\bsccm\b"),
    "owa_old": ("Mail servers: Kerio, MDaemon, SmarterMail, IceWarp, Axigen", "mail", r"{T}(?:Kerio Connect|MDaemon Webmail|SmarterMail|IceWarp|AXIGEN)|Server: (?:Kerio|MDaemon|IceWarp)", r"kerio|mdaemon|smarter(?:mail|tools)|icewarp|axigen|mailenable"),
    "webmails": ("SquirrelMail, RainLoop, SnappyMail", "mail", r"SQMSESSID|rlsession|/rainloop/|/snappymail/", r"squirrelmail|rainloop|snappymail"),
    "mailgate": ("Mail gateways: Barracuda, SEPPmail, Websense, IronPort", "mail", r"{T}(?:Barracuda (?:Email|Spam|Web|Networks)|SEPPmail|Cisco (?:IronPort|Secure Email))", r"barracuda|seppmail|websense|ironport"),
    "moveit": ("MOVEit Transfer", "transfer", r"{T}MOVEit|MOVEitISAPI|MIDMZLang", r"moveit"),
    "transfer": ("GoAnywhere, CrushFTP, Serv-U, WS_FTP, Wing FTP", "transfer", r"{T}(?:GoAnywhere|CrushFTP|Serv-U|WS_FTP|Wing FTP)|CrushAuth|Server: (?:Serv-U|Wing FTP|CrushFTP)", r"goanywhere|crushftp|serv-u|ws_ftp|wing ftp"),
    "exchangefiles": ("Aspera, FileCatalyst, Accellion, ShareFile, Gladinet", "transfer", r"{T}(?:IBM Aspera|FileCatalyst|Kiteworks|Gladinet|CentreStack|ShareFile)", r"aspera|filecatalyst|accellion|kiteworks|sharefile|gladinet|centrestack|\bcleo\b"),
    "connectwise": ("ConnectWise ScreenConnect", "remote", r"{T}ScreenConnect|Server: ScreenConnect|SC\.(?:event|util)\.", r"screenconnect|connectwise"),
    "rmm": ("Kaseya, N-able, SimpleHelp, BeyondTrust", "remote", r"{T}(?:Kaseya (?:VSA|Login)|N-central|N-able|SimpleHelp|BeyondTrust)", r"kaseya|n-able|n-central|simplehelp|beyondtrust|bomgar"),
    "guacamole": ("Apache Guacamole", "remote", r"{T}(?:Apache )?Guacamole|guac-login|guacamole-common", r"guacamole"),
    "rustdesk": ("RustDesk, MeshCentral", "remote", r"{T}(?:MeshCentral|RustDesk)", r"meshcentral|rustdesk"),
    "fortinet": ("Fortinet FortiGate, FortiWeb, FortiMail", "network", r"{T}(?:FortiGate|FortiWeb|FortiMail|FortiManager|FortiAuthenticator)|/remote/(?:login|fgt_lang)|fgt_lang|SVPNCOOKIE", r"\bforti(?:net|gate|web|mail|os|manager|nac|siem|sandbox|wlm|logger|client|proxy|adc)?\w*"),
    "paloalto": ("Palo Alto PAN-OS, GlobalProtect", "network", r"{T}GlobalProtect|/global-protect/", r"palo ?alto|pan-os|globalprotect"),
    "sonicwall": ("SonicWall", "network", r"{T}SonicWall|Server: SonicWALL|swlStore", r"sonicwall|sonicos"),
    "ivanti": ("Ivanti, Pulse Secure", "network", r"/dana-(?:na|cached)/|DSSignInURL|{T}(?:Ivanti|Pulse Connect Secure|MobileIron)", r"ivanti|pulse (?:connect )?secure|mobileiron"),
    "f5": ("F5 BIG-IP", "network", r"/my\.policy|MRHSession|{T}BIG-IP", r"\bbig-?i[pq]\b|\bf5\b"),
    "cisco": ("Cisco", "network", r"/\+CSCO[EU]\+/|webvpn(?:login|context)|{T}Cisco (?:ASDM|Secure|Unified|Identity|IOS|Prime|Expressway|Webex Meetings Server)", r"\bcisco\b"),
    "firewalls": ("Sophos, WatchGuard, Check Point, Juniper, Zyxel", "network", r"{T}(?:Sophos (?:Firewall|UTM|Web)|User Portal|WatchGuard|Check ?Point (?:SSL|Mobile|Gaia)|ZyXEL|ZyWALL|USG FLEX)|/sslvpn/Login/Login", r"sophos|watchguard|check ?point|juniper|zyxel|zywall"),
    "pfsense": ("pfSense, OPNsense, IPFire", "network", r"{T}(?:pfSense|OPNsense|IPFire)", r"pfsense|opnsense|ipfire"),
    "mikrotik": ("MikroTik RouterOS", "network", r"{T}RouterOS|mikrotik_logo|/webfig/", r"mikrotik|routeros"),
    "routers": ("Routers: D-Link, TP-Link, Netgear, ASUS, Tenda, TOTOLINK, Linksys, DrayTek", "network", r"{T}(?:D-Link|TP-?LINK|NETGEAR|ASUS (?:Login|Wireless)|Tenda|TOTOLINK|Linksys|DrayTek|Vigor ?\d)|WWW-Authenticate: Basic realm=\"?(?:NETGEAR|TP-LINK|D-Link|Linksys)", r"d-?link|tp-?link|netgear|\basus\b|tenda|totolink|linksys|draytek|belkin|trendnet|edimax|wavlink|comfast|gl[.-]inet|\butt\b|planet |nexxt|h3c"),
    "wifi": ("Aruba, Ruckus, Omada, OpenWrt", "network", r"{T}(?:Aruba(?:OS| Central| Instant)|Ruckus (?:Unleashed|Wireless)|Omada Controller|OpenWrt|LuCI)", r"\baruba\b|ruckus|omada|openwrt|dd-wrt"),
    "nac": ("Infoblox, Progress Kemp, WhatsUp Gold", "network", r"{T}(?:Infoblox|LoadMaster|WhatsUp Gold)", r"infoblox|\bkemp\b|whatsup"),
    "hikvision": ("Hikvision, Dahua, Reolink, Axis", "camera", r"/doc/page/login\.asp|{T}(?:Hikvision|Reolink|AXIS (?:Camera|OS))|DahuaPlugin|Server: (?:DNVRS-Webs|App-webs)", r"hikvision|dahua|reolink|\baxis\b"),
    "cameras": ("Other cameras and recorders, ZoneMinder, Frigate, Synology SS", "camera", r"{T}(?:ZoneMinder|ZM - |Frigate|AVTECH|Network Camera|IP Camera)", r"zoneminder|avtech|flir\b|geutebrueck|brickcom|nuuo|\bnvr\b|\bdvr\b|ip camera|network camera|foscam"),
    "intercoms": ("3CX, FreePBX, Asterisk", "communication", r"{T}(?:3CX (?:Webclient|Phone|Web Client)|FreePBX|Elastix|Issabel|VICIdial)", r"\b3cx\b|freepbx|asterisk|elastix|issabel|vicidial|magnusbilling"),
    "phones": ("Mitel, Avaya, Yealink, Grandstream", "communication", r"{T}(?:Mitel (?:Login|MiCollab)|MiCollab|Avaya (?:Aura|IP Office)|Yealink (?:Phone|T\d)|Grandstream (?:Device|UCM))", r"mitel|micollab|avaya|yealink|grandstream"),
    "openfire": ("Openfire, ejabberd", "communication", r"{T}(?:Openfire|ejabberd)", r"openfire|ejabberd"),
    "bigbluebutton": ("BigBlueButton, Nextcloud Talk, MiroTalk", "communication", r"{T}(?:BigBlueButton|Greenlight|MiroTalk)|/bigbluebutton/", r"bigbluebutton"),
    "shops": ("OpenCart, osCommerce, Zen Cart, CubeCart, VirtueMart", "shop", r"catalog/view/(?:theme|javascript)|osCsid|zenid=|content=\"CubeCart|com_virtuemart", r"opencart|oscommerce|zen ?cart|cubecart|virtuemart|x-cart"),
    "shopware": ("Shopware, Sylius, nopCommerce", "shop", r"/bundles/storefront/|sw-context-token|\.Nop\.|content=\"nopCommerce", r"shopware|sylius|nopcommerce"),
    "netcms": ("Sitecore, Kentico, Umbraco, DNN", "website", r"SC_ANALYTICS_GLOBAL_COOKIE|/sitecore/|CMSPreferredCulture|/umbraco/|\.DOTNETNUKE|dnn_IsMobile", r"sitecore|kentico|umbraco|\bdnn|dotnetnuke"),
    "javacms": ("Adobe Experience Manager, Liferay, XWiki", "website", r"/etc\.clientlibs/|/content/dam/|Liferay-Portal|Liferay\.(?:Theme|Language)|{T}XWiki|data-xwiki-", r"experience manager|\baem\b|liferay|xwiki"),
    "phpcms": ("October, Craft, Concrete, MODX, Grav, Ghost", "website", r"october_session|CraftSessionId|X-Powered-By: Craft|X-Powered-By: MODX|content=\"GravCMS|content=\"Ghost ", r"october ?cms|craft ?cms|concrete ?(?:5|cms)|\bmodx\b|grav cms|ghost cms"),
    "wikis": ("DokuWiki, Tiki, BookStack, Outline", "website", r"content=\"DokuWiki|tiki-index\.php|bookstack_session", r"dokuwiki|tiki ?wiki|\btiki\b|bookstack"),
    "forums": ("Discourse, Invision, WoltLab, MyBB, SMF", "website", r"content=\"Discourse|ips4_|IPSSession|woltlab_\w+=|mybb\[|SMFCookie|{T}MyBB", r"discourse|invision|\bips\b community|woltlab|mybb|\bsmf\b|punbb"),
    "nukes": ("PHP-Nuke, XOOPS, e107, PHP-Fusion", "website", r"content=\"PHP-Nuke|content=\"XOOPS|xoops_\w+=|e107_\w+=|content=\"PHP-Fusion", r"php-?nuke|xoops|e107|php-fusion|nukesentinel"),
    "galleries": ("Coppermine, Piwigo, Immich, PhotoPrism", "website", r"content=\"Coppermine|content=\"Piwigo|pwg_id|{T}(?:Immich|PhotoPrism)", r"coppermine|piwigo|immich|photoprism"),
    "learning": ("Chamilo, Docebo, Dokeos, Canvas", "website", r"content=\"(?:Chamilo|Docebo|Dokeos)|ch_sid|_normandy_session", r"chamilo|docebo|dokeos"),
    "panels": ("Control Web Panel, CyberPanel, CloudPanel, Hestia, ISPConfig, aaPanel", "administration", r"{T}(?:CentOS WebPanel|Control Web Panel|CyberPanel|CloudPanel|Hestia Control|VestaCP|ISPConfig|DirectAdmin|aaPanel)", r"centos web ?panel|control web panel|cyberpanel|cloudpanel|hestia|vesta ?cp|ispconfig|directadmin|aapanel"),
    "cockpit": ("Cockpit, Nginx UI, Nginx Proxy Manager, Traefik", "administration", r"cockpit1=|{T}(?:Nginx UI|Nginx Proxy Manager|Traefik)|window\.is_cockpit", r"\bcockpit\b|nginx ui|nginx proxy manager|traefik"),
    "bmc": ("iDRAC, iLO, Supermicro, IPMI", "administration", r"{T}(?:iDRAC|iLO \d|Supermicro BMC|MegaRAC)", r"\bidrac|\bilo ?\d?\b|supermicro|ipmi|megarac|openmanage"),
    "helpdesk": ("osTicket, OTRS, Zammad, SysAid, FootPrints", "administration", r"OSTSESSID|{T}(?:osTicket|OTRS|Znuny|Zammad|SysAid|FootPrints)", r"osticket|\botrs\b|znuny|zammad|sysaid|footprints"),
    "itop": ("iTop, Snipe-IT, OCS Inventory", "administration", r"{T}(?:iTop login|Snipe-IT|OCS Inventory)|snipeit_session", r"\bitop\b|snipe-?it|ocs inventory"),
    "backup": ("Commvault, Veeam, Veritas, Proxmox Backup", "administration", r"{T}(?:Commvault|Veeam (?:Backup|Service)|NetBackup)", r"commvault|veeam|veritas|netbackup|arcserve"),
    "papercut": ("PaperCut, printers", "administration", r"{T}(?:PaperCut Login|PaperCut MF|PaperCut NG|HP (?:Color )?LaserJet|Lexmark \w+\d|CentreWare)", r"papercut|lexmark|laserjet|xerox|\bricoh\b"),
    "solarwinds": ("SolarWinds", "monitoring", r"{T}SolarWinds (?:Orion|Platform|N-central|Web Help)|/Orion/Login", r"solarwinds|\borion\b"),
    "splunk": ("Splunk", "monitoring", r"splunkweb_|splunkd_|{T}Splunk \d", r"splunk"),
    "monitors": ("Zenoss, Pandora FMS, Checkmk, Uptime Kuma, Netdata", "monitoring", r"{T}(?:Zenoss Login|Pandora FMS|Checkmk \w|Uptime Kuma|Netdata (?:Agent|Dashboard)|OpenNMS)", r"zenoss|pandora ?fms|check_?mk|uptime kuma|netdata|opennms"),
    "siem": ("Wazuh, Graylog, OSSIM, QRadar", "monitoring", r"{T}(?:Wazuh</|Graylog</|Graylog Web|AlienVault|QRadar)", r"wazuh|graylog|ossim|alienvault|qradar"),
    "redmine": ("Redmine, MantisBT, Bugzilla, Trac", "development", r"_redmine_session|{T}(?:Redmine|MantisBT|Bugzilla)|MANTIS_|content=\"Redmine", r"redmine|mantisbt|bugzilla|\btrac\b"),
    "github": ("GitHub Enterprise, Gerrit, SonarQube", "development", r"{T}(?:GitHub Enterprise|Gerrit Code Review|SonarQube)|_gh_ent|gerrit_ui", r"github enterprise|gerrit|sonarqube"),
    "kubernetes": ("Kubernetes, Rancher, Argo CD, Harbor", "development", r"{T}(?:Kubernetes Dashboard|Rancher</|Argo CD|Harbor</)", r"kubernetes|rancher|argo ?cd|\bharbor\b"),
    "ai": ("Open WebUI, Ollama, Flowise, Langflow, n8n, Dify, ComfyUI", "data", r"{T}(?:Open WebUI|Flowise|Langflow|n8n[ .]|Dify</|ComfyUI)|Ollama is running|n8n-", r"ollama|open ?webui|flowise|langflow|\bn8n\b|\bdify\b|comfyui"),
    "jupyter": ("Jupyter, MLflow, Airflow, Superset", "data", r"{T}(?:Jupyter|MLflow|Airflow|Superset)|jupyterhub-", r"jupyter|mlflow|airflow|superset"),
    "analytics": ("Metabase, Tableau, Qlik, Redash", "data", r"metabase\.(?:DEVICE|SESSION)|{T}(?:Metabase</|Tableau Server|Qlik Sense|Redash</)|X-Qlik", r"metabase|tableau|\bqlik|redash"),
    "databases": ("Solr, ActiveMQ, RabbitMQ, CouchDB, Adminer, pgAdmin", "data", r"{T}(?:Solr Admin|ActiveMQ|RabbitMQ Management|Adminer|pgAdmin)|\"couchdb\":|pga4_session", r"\bsolr\b|activemq|rabbitmq|couchdb|adminer|pgadmin"),
    "minio": ("MinIO, Ceph", "data", r"Server: MinIO|{T}(?:MinIO (?:Console|Browser)|Ceph</)", r"\bminio\b|\bceph\b"),
    "maps": ("GeoServer, ArcGIS", "data", r"{T}GeoServer|{T}ArcGIS (?:REST|Server|Enterprise)|geoserver/web", r"geoserver|arcgis"),
    "erp": ("Odoo, ERPNext, Dolibarr", "company", r"/web/static/src/|odoo\.__session|content=\"Odoo|DOLSESSID_|frappe\.", r"\bodoo\b|erpnext|dolibarr|frappe"),
    "crm": ("SugarCRM, SuiteCRM, vtiger, EspoCRM", "company", r"{T}(?:SugarCRM|SuiteCRM|vtiger|EspoCRM)|sugar_user_theme|data/client/espo", r"sugarcrm|suitecrm|vtiger|vtenext|espocrm"),
    "servicenow": ("ServiceNow", "company", r"glide_user|{T}ServiceNow", r"servicenow"),
    "ofbiz": ("Apache OFBiz, Bonita, Jasper Reports", "company", r"OFBiz\.Visitor|{T}(?:OFBiz|Bonita|JasperReports)", r"ofbiz|bonita|jasper ?(?:reports|server)"),
    "ibm": ("IBM WebSphere, Domino, Aspera", "company", r"WASReqURL|/names\.nsf|Server: (?:Lotus-)?Domino|{T}WebSphere", r"websphere|lotus|\bdomino\b|\bibm\b"),
    "groupware": ("GroupWise, EGroupware, Group-Office, Kopano", "company", r"{T}(?:Novell GroupWise|GroupWise WebAccess|EGroupware|Group-Office|Kopano WebApp)", r"groupwise|egroupware|group-office|kopano|novell"),
    "paperless": ("Paperless-ngx, Alfresco, OpenKM", "files", r"{T}(?:Paperless-ngx|Alfresco|OpenKM)|pngx-", r"paperless|alfresco|openkm"),
    "nasother": ("Western Digital, TerraMaster, ASUSTOR, OpenMediaVault", "files", r"{T}(?:WD My ?Cloud|TerraMaster|ASUSTOR|openmediavault)|X-OPENMEDIAVAULT", r"western digital|my ?cloud|terramaster|asustor|openmediavault|seagate|lacie"),
    "sync": ("Syncthing, Pydio, File Browser, ProjectSend", "files", r"{T}(?:Syncthing|Pydio|File Browser|ProjectSend)|X-Syncthing", r"syncthing|pydio|file ?browser|projectsend"),
    "sso": ("Okta, Zitadel, Authentik proxy, LemonLDAP, WSO2", "sign-in", r"{T}(?:ZITADEL|LemonLDAP|WSO2)", r"zitadel|lemonldap|wso2|\bokta\b"),
    "passwords": ("Passbolt, Psono, Pleasant Password", "sign-in", r"passbolt_session|{T}(?:Passbolt|Psono|Pleasant Password)", r"passbolt|psono"),
    "arr": ("Sonarr, Radarr, qBittorrent, Transmission, Nextcloud AIO", "home", r"{T}(?:Sonarr|Radarr|Lidarr|Prowlarr|qBittorrent|Transmission Web)|X-Transmission-Session-Id", r"sonarr|radarr|qbittorrent|transmission"),
    "smarthome": ("openHAB, Domoticz, Node-RED, ioBroker, Loxone", "home", r"{T}(?:openHAB|Domoticz|Node-RED|ioBroker|Loxone)", r"openhab|domoticz|node-red|iobroker|loxone"),
    "ics": ("Siemens, Schneider, Rockwell, ABB, Phoenix Contact, Moxa, Advantech", "industry", r"{T}(?:SIMATIC|SINEMA|Allen-Bradley|MOXA \w+\d|WebAccess/SCADA|FactoryTalk)", r"siemens|schneider|rockwell|allen-bradley|\babb\b|phoenix contact|\bmoxa\b|advantech|scada|microhard"),
    "chargers": ("Charging stations, photovoltaics", "industry", r"{T}(?:Mennekes (?:Charge|AMTRON)|SolarView|Fronius (?:Solar|GEN24|Datamanager))", r"mennekes|solarview|altenergy|fronius|victron"),
}
MORE = {k: (n, kind, m.replace("{T}", _T), r) for k, (n, kind, m, r) in MORE.items()}
PLAIN = set(PRODUCTS)                                            # the first ones also own rules for web servers
PRODUCTS.update(MORE)
# Software that other applications are built on. Its signatures are always used, because nobody sees from outside what is inside.
BASE = re.compile(r"\bstruts ?\d?\b|\btomcat\b|log4(?:j|shell)|\bspring(?:shell|4shell| framework| cloud| boot|-)|\bjboss\b|wildfly|\bjetty\b|telerik|asp\.net|\biis\b|laravel|symfony|thinkphp|next\.js|\breact\b|node\.js|\bdjango\b|ruby on rails|phpunit|apache (?:http|tika|shiro|axis|solr|commons)|php-cgi|ghostscript|imagemagick|ckeditor|fckeditor|tinymce|jquery|elfinder|ysoserial", re.I)
OWN = "own"                                                      # an application of the owner, no signature is made for it
KINDS = ("microsoft", "mail", "files", "transfer", "communication", "sign-in", "website", "shop", "company", "monitoring", "administration", "remote", "development", "data", "network", "camera", "home", "industry")
_MARK = {k: re.compile(v[2], re.I if k not in ("sap", "jenkins") else 0) for k, v in PRODUCTS.items()}
_RULE = {k: re.compile(v[3], re.I if k not in ("sap", "wordpress", "sogo") else 0) for k, v in PRODUCTS.items()}
_RULE["wordpress"] = re.compile(r"(?i:wordpress|wp-\w|woocommerce|elementor)|\bWP\b")
# Services of Microsoft are not on the first page of their server, so they are asked for by their own addresses: {address: application}
PATHS = {"/owa/auth/logon.aspx": "exchange", "/RDWeb/Pages/en-US/login.aspx": "rdweb", "/adfs/ls/IdpInitiatedSignOn.aspx": "adfs", "/certsrv/": "adcs", "/ReportServer": "reports", "/Reports/": "reports",
         "/_layouts/15/start.aspx": "sharepoint", "/hosting/discovery": "office", "/ClientWebService/Client.asmx": "wsus", "/tfs/": "devops"}
WINDOWS = re.compile(r"(?im)^Server: Microsoft-(?:IIS|HTTPAPI)/")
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
    named = bool(re.match(r"(?:ET|GPL|ETPRO) WEB_SPECIFIC_APPS ", msg))
    for k, x in _RULE.items():
        if (named or k in PLAIN) and x.search(m):
            return k
    return "named" if named and not BASE.search(m) else ""


def wanted(ips: dict, sites: list[dict], found: dict) -> dict:
    """What is published: {apps, unknown: sites with a server that is not recognised, sites: {id: applications}}. A choice of the owner wins over what was found."""
    by = {s["id"]: ips["mine"].get(s["id"]) or found.get(s["id"], {}).get("apps", []) for s in sites if s["enabled"] and not s["admin"] and any(l["kind"] == "proxy" for l in s["locations"])}
    return {"apps": sorted({a for l in by.values() for a in l if a in PRODUCTS}), "unknown": sorted(i for i, l in by.items() if not l or not ips["mine"].get(i) and found.get(i, {}).get("rest")), "sites": by}


def choice(ips: dict, w: dict) -> list[str] | None:
    """Products whose signatures are used, None for all of them."""
    return None if ips["scope"] != "apps" or w["unknown"] or not w["sites"] else w["apps"]
