// Ready-made paths of a website: what usually has no business on the internet. Only data, without other modules, so tests/filters.mjs can read it.
const R = String.raw;
/** yes, no: addresses that the pattern has to catch and to leave alone; also examples for people. app: names that suggest the application. */
export const FILTERS = t => [
  { id: "hidden", cat: "files", best: true, icon: "eye-off", title: t("Hidden and forgotten files"), text: t("Folders like .git, files .env, backups, databases and logs."), mod: "~*", files: true,
    path: R`/\.(?:git|svn|hg|bzr|env|aws|ssh|ht|DS_Store|vscode|idea)|/(?:\.?composer|package-lock|docker-compose|phpinfo)[^/]*$|\.(?:bak|old|orig|swp|sql|log)$`,
    yes: ["/.git/config", "/.env", "/backup.sql", "/app/index.php.bak", "/composer.json"], no: ["/", "/.well-known/acme-challenge/x", "/login", "/environment"] },
  { id: "config", cat: "files", icon: "key-round", title: t("Settings and private keys"), text: t("Files with passwords and keys that an application left where it runs."), mod: "~*", files: true,
    path: R`\.(?:ini|conf|cfg|ya?ml|toml|properties|pem|key|p12|pfx|jks|kdbx|ppk)$`, yes: ["/config.ini", "/app/settings.yml", "/server.key", "/keys/site.pfx"], no: ["/config.json", "/config", "/style.css"] },
  { id: "dumps", cat: "files", best: true, icon: "archive", title: t("Archives of the whole website"), text: t("A packed copy or database left in the main folder. Attackers try these names first."), mod: "~*",
    path: R`^/(?:backups?|dump|db|database|sites?|www|html|public_html|wwwroot|old|web|website)[^/]*\.(?:zip|rar|7z|tar|t?gz|bz2|xz|sql)$`, yes: ["/backup.zip", "/www.tar.gz", "/db_2026.sql"], no: ["/files/backup.zip", "/webmail", "/download/app.zip"] },
  { id: "build", cat: "files", icon: "package", title: t("Files of developers"), text: t("Lists of parts of the application. They tell which known holes to try."), mod: "~*",
    path: R`/(?:Dockerfile|Makefile|Gruntfile\.js|gulpfile\.js|webpack\.config\.js|package\.json|yarn\.lock|pnpm-lock\.yaml|requirements\.txt|Pipfile(?:\.lock)?|Gemfile(?:\.lock)?|web\.config|vendor/(?:bin|phpunit|composer)/.*)$`, yes: ["/package.json", "/Dockerfile", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/web.config"], no: ["/vendor/jquery.js", "/package"] },
  { id: "version", cat: "files", icon: "info", title: t("Files that tell the version"), text: t("README, CHANGELOG and similar files in the main folder."), mod: "~*",
    path: R`^/(?:readme|changelog|changes|licen[sc]e|install|upgrad(?:e|ing)|version|todo|contributing)(?:\.(?:txt|md|html?|rst))$`, yes: ["/readme.html", "/CHANGELOG.md", "/license.txt"], no: ["/install", "/docs/readme.html", "/version"] },

  { id: "status", cat: "tools", best: true, icon: "activity", title: t("State of the server"), text: t("Pages of Apache, nginx and PHP with details about the server and its visitors."), mod: "~*",
    path: R`^/(?:server-(?:status|info)|nginx_status|stub_status|fpm-(?:status|ping)|(?:php_?)?info\.php|i\.php|test\.php)$`, yes: ["/server-status", "/phpinfo.php", "/info.php"], no: ["/status", "/status.php", "/info"] },
  { id: "dbadmin", cat: "tools", best: true, icon: "database", title: t("Administration of databases"), text: "phpMyAdmin, Adminer, pgAdmin", mod: "~*",
    path: R`^/(?:phpmyadmin|pma|myadmin|adminer[^/]*|dbadmin|sqladmin|mysql-?admin|pgadmin4?|phppgadmin)(?:/|$)`, yes: ["/phpmyadmin/", "/pma/index.php", "/adminer-4.8.1.php"], no: ["/admin", "/pmatch"] },
  { id: "java", cat: "tools", icon: "server-cog", title: t("Consoles of Java servers"), text: "Spring Actuator, Tomcat Manager, JMX, Jolokia, H2", mod: "~*",
    path: R`^/(?:actuator|manager/(?:html|text|status|jmxproxy)|host-manager|jmx-console|web-console|invoker|jolokia|heapdump|h2-console)(?:/|$)`, yes: ["/actuator/env", "/manager/html", "/heapdump"], no: ["/manager", "/actuators"] },
  { id: "debug", cat: "tools", icon: "wrench", title: t("Tools for finding errors"), text: "Symfony, Laravel, Go pprof, ASP.NET", mod: "~*",
    path: R`^/(?:_profiler|_wdt|_debugbar|_ignition|telescope|debug/pprof|elmah\.axd|trace\.axd)(?:/|$)`, yes: ["/_profiler/phpinfo", "/_ignition/execute-solution", "/debug/pprof/"], no: ["/debug", "/profile"] },
  { id: "docs", cat: "tools", icon: "file-text", title: t("Documentation of the API"), text: t("Swagger, OpenAPI and GraphiQL show everything that the API can do."), mod: "~*",
    path: R`^/(?:(?:api/)?swagger(?:-ui|-resources)?(?:\.html)?|(?:v[23]/)?api-docs|openapi\.(?:json|ya?ml)|redoc|graphiql)(?:/|$)`, yes: ["/swagger-ui.html", "/swagger/index.html", "/v3/api-docs", "/openapi.json"], no: ["/api", "/graphql"] },
  { id: "metrics", cat: "tools", icon: "gauge", title: t("Numbers for monitoring"), text: t("Prometheus metrics. Monitoring should read them inside the network."), mod: "~*",
    path: R`^/(?:-/)?metrics(?:/|$)`, yes: ["/metrics", "/-/metrics"], no: ["/metrics-dashboard", "/api/metrics"] },

  { id: "upload", cat: "scripts", icon: "upload", title: t("Programs in uploaded files"), text: t("A PHP file that somebody uploaded as a picture will not run."), mod: "~*",
    path: R`/(?:uploads?|files|images?|img|media|avatars?|cache|te?mp)/.*\.(?:php\d?|phtml|phar|pht)(?:/|$)`, yes: ["/uploads/2026/shell.php", "/images/a.phtml", "/media/x.php/y"], no: ["/index.php", "/uploads/photo.jpg", "/media.php"] },
  { id: "foreign", cat: "scripts", icon: "terminal", title: t("PHP, ASP, JSP and CGI"), text: t("For an application that is not written in any of them. Robots try them all the time."), warn: t("A PHP, ASP or Java application would stop working."), mod: "~*",
    path: R`\.(?:php\d?|phtml|phar|aspx?|ashx|asmx|jspx?|cgi|pl)(?:/|$)`, yes: ["/wp-login.php", "/shell.jsp", "/cgi-bin/test.cgi"], no: ["/", "/app.js", "/example.plan"] },

  { id: "zabbix", cat: "apps", app: /zabbix/, name: "Zabbix", icon: "activity", title: t("Zabbix: installer and inner folders"), text: t("The installer and folders that only the application itself reads."), mod: "~*",
    path: R`^/(?:zabbix/)?(?:setup\.php|(?:app|conf|include|local|locale|vendor)(?:/|$))`, yes: ["/setup.php", "/conf/zabbix.conf.php", "/zabbix/include/config.inc.php"], no: ["/zabbix.php", "/index.php", "/assets/styles/dark-theme.css", "/jsrpc.php", "/api_jsonrpc.php"] },
  { id: "wp", cat: "apps", app: /wordpress|wp|blog/, name: "WordPress", icon: "file-code", title: t("WordPress: inner files"), text: t("Settings, the installer and parts that visitors never open directly."), mod: "~*",
    path: R`^/(?:wp-config[^/]*|wp-admin/(?:install|setup-config)\.php|wp-content/debug\.log|wp-includes/(?!js/tinymce/wp-tinymce\.php$|ms-files\.php$).*\.php)$`, yes: ["/wp-config.php", "/wp-admin/install.php", "/wp-includes/version.php"], no: ["/wp-login.php", "/wp-admin/", "/wp-includes/js/jquery/jquery.min.js", "/wp-includes/js/tinymce/wp-tinymce.php", "/wp-cron.php"] },
  { id: "xmlrpc", cat: "apps", app: /wordpress|wp|blog/, name: "WordPress", icon: "ban", title: t("WordPress: xmlrpc.php"), text: t("An old interface used for guessing of passwords."), warn: t("Jetpack and old mobile applications need it."), mod: "=", path: "/xmlrpc.php", yes: ["/xmlrpc.php"], no: ["/index.php"] },
  { id: "wpusers", cat: "apps", app: /wordpress|wp|blog/, name: "WordPress", icon: "users", title: t("WordPress: list of users"), text: t("Anybody can read sign-in names from it."), warn: t("Choosing of an author in the editor will not work."), mod: "~*",
    path: R`^/wp-json/wp/v2/users(?:/|$)`, yes: ["/wp-json/wp/v2/users", "/wp-json/wp/v2/users/1"], no: ["/wp-json/wp/v2/posts"] },
  { id: "nextcloud", cat: "apps", app: /nextcloud|cloud/, name: "Nextcloud", icon: "hard-drive", title: t("Nextcloud and ownCloud 10: inner folders"), text: t("The same that their own instructions recommend. Not for ownCloud Infinite Scale."), mod: "~",
    path: R`^/(?:(?:build|tests|config|lib|3rdparty|templates|data)(?:/|$)|(?:\.|autotest|occ|issue|indie|db_|console)(?!well-known))`, yes: ["/config/config.php", "/data/admin/files/a.txt", "/occ", "/3rdparty/x"], no: ["/index.php", "/remote.php/dav/files/a", "/status.php", "/core/js/main.js", "/.well-known/caldav"] },
  { id: "dav", cat: "apps", app: /nextcloud|cloud/, name: "Nextcloud", icon: "calendar", title: t("Nextcloud: calendar and contacts in phones"), text: t("Sends phones that look for them to the right address."), mod: "~", kind: "redirect", code: "301", target: "/remote.php/dav/", path: R`^/\.well-known/(?:carddav|caldav)/?$`, yes: ["/.well-known/caldav", "/.well-known/carddav"], no: ["/.well-known/acme-challenge/x"] },
  { id: "roundcube", cat: "apps", app: /mail|post|roundcube/, name: "Roundcube", icon: "mail", title: t("Roundcube: installer and inner folders"), text: t("Settings, logs and the installer, also under /mail/."), mod: "~",
    path: R`^/(?:(?:mail|webmail|roundcube(?:mail)?)/)?(?:config|temp|logs|SQL|bin|installer|vendor)(?:/|$)`, yes: ["/config/config.inc.php", "/mail/installer/", "/logs/errors.log"], no: ["/mail/", "/mail/skins/elastic/styles/styles.min.css", "/program/js/app.js", "/SOGo/"] },
  { id: "joomla", cat: "apps", app: /joomla/, name: "Joomla", icon: "file-code", title: t("Joomla: inner files"), text: t("Settings, the installer and parts that visitors never open directly."), mod: "~*",
    path: R`^/(?:(?:installation|cli|logs|tmp)(?:/|$)|(?:configuration\.php.*|(?:libraries|includes|language|layouts)/.*\.php)$)`, yes: ["/configuration.php", "/installation/index.php", "/libraries/src/x.php"], no: ["/index.php", "/administrator/", "/language/cs-CZ"] },
  { id: "drupal", cat: "apps", app: /drupal/, name: "Drupal", icon: "file-code", title: t("Drupal: inner files"), text: t("Settings, the installer and parts that visitors never open directly."), mod: "~*",
    path: R`^/(?:core/(?:install|rebuild)\.php|sites/[^/]+/(?:settings[^/]*\.php|private/.*|files/.*\.php)|.*\.(?:engine|inc|install|module|profile|theme|twig))$`, yes: ["/core/install.php", "/sites/default/settings.php", "/core/modules/node/node.module"], no: ["/index.php", "/core/misc/drupal.js", "/user/login"] },
  { id: "exchange", cat: "apps", app: /exchange|owa|outlook|autodiscover/, name: "Exchange", icon: "mail", title: t("Exchange: remote PowerShell"), text: t("It was used by the attacks ProxyShell and ProxyNotShell. Outlook and phones do not need it."), mod: "~*",
    path: R`^/powershell(?:/|$)`, yes: ["/powershell/", "/PowerShell"], no: ["/owa/", "/mapi/emsmdb", "/Microsoft-Server-ActiveSync"] },
  { id: "keycloak", cat: "apps", app: /keycloak|sso|^id\.|auth/, name: "Keycloak", icon: "fingerprint", title: t("Keycloak: administration"), text: t("The administration, metrics and health of the server. People sign in through other addresses."), warn: t("Administrators must use an address inside the network."), mod: "~",
    path: R`^/(?:auth/)?(?:admin|metrics|health)(?:/|$)`, yes: ["/admin/master/console/", "/auth/admin/", "/metrics"], no: ["/realms/main/account", "/resources/x/admin/a.js"] },
];
export const same = (l, f) => l.mod === f.mod && l.path === f.path;
/** A path of a site made from a filter. */
export const made = (f, code) => ({ mod: f.mod, path: f.path, kind: f.kind || "return", code: f.code || code, target: f.target || "", first: true });
/** What a path catches, the same way as nginx would; null when the pattern is not for a browser. */
export function hits(l, url) {
  const u = url.replace(/[?#].*$/, "");
  try { return l.mod === "=" ? u === l.path : l.mod[0] === "~" ? new RegExp(l.path, l.mod === "~*" ? "i" : "").test(u) : u.startsWith(l.path); } catch { return null; }
}
/** The path that takes an address: exact, then the longest beginning with ^~, then the first pattern, then the longest beginning. */
export function winner(list, url) {
  const ok = list.filter(l => hits(l, url)), long = ok.filter(l => ["", "^~"].includes(l.mod)).sort((a, b) => b.path.length - a.path.length)[0];
  return ok.find(l => l.mod === "=") || (long?.mod === "^~" ? long : null) || ok.find(l => l.mod[0] === "~") || long || null;
}
/** Filters for the application that the name or the address of the server suggests. */
export const fits = (f, words) => !!f.app && words.some(w => f.app.test(w.toLowerCase()));
