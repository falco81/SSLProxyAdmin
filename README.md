# SSLProxyAdmin

**Web administration of an nginx reverse proxy that protects what it publishes.** Sites, load balancing, TCP and UDP ports, WAF, signatures of known attacks, robots, countries, certificates, the firewall and the server itself in a browser, while editing the files by hand keeps working.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)
[![Checks](https://github.com/falco81/SSLProxyAdmin/actions/workflows/check.yml/badge.svg)](https://github.com/falco81/SSLProxyAdmin/actions/workflows/check.yml)

![Overview](docs/screenshots/overview.png)

## What it does

- **Publishes sites.** A wizard asks for the name, the servers, who may enter and what kind of application it is, and sets everything else by good practice. Every site is redirected from http to https; it can be turned off for one site, and its name then does not answer on port 80.
- **Balances load** among groups of servers for websites (L7) and ports (L4): in turn, by load, by address or page, with weights, backup servers, maintenance and cookies that keep a visitor on one server.
- **Checks servers of groups** actively: a request with a chosen method, headers and body, expected codes and text, or a TCP, UDP or ping check. A broken server is taken out of use and returns by itself.
- **Tests a backend** with a real request, step by step from the name to the page, explains why visitors would get error 502 and offers a repair.
- **Explains every refusal**: a visitor sees the number of the request, the administrator finds the event by it and repairs the rule in two clicks, only for that path and part of the request.
- **Easy wizards** for a new site, port or group of servers: one question at a time, the rest is found and set up by itself.
- **Publishes TCP and UDP ports** (L4) for mail, databases, DNS or remote access, with the same balancing, TLS that ends here or goes through by name, and rules of who may connect.
- **Blocks attacks.** ModSecurity with OWASP CRS, settings and exceptions for each site, an exception from an event with one click, a test of any request, own rules.
- **Knows particular attacks (IPS).** Signatures of holes in Java, PHP, Microsoft, JavaScript, self-hosted applications and network devices, and optionally thousands of rules of Emerging Threats Open converted for the WAF.
- **Knows what you publish.** It recognizes applications behind the websites and can use only the signatures that they need. While one website is not recognized, nothing is left out.
- **Protects APIs** by what is right: methods, types, sign-in, size and depth of data, and paths read from an OpenAPI description. The file is tied to the published website that has the address written in it, or to one that you choose. The page offers [a guide for developers](sslproxyadmin/static/data/api-guide.md): what an application has to do and what to hand over.
- **Signs people in before a website**: with an account from Active Directory or LDAP, one-time codes over RADIUS, a certificate, or their combination, and only members of chosen groups.
- **Filters robots and AI** by kind: let in, slow down, verify in the browser or refuse. Traps, lists of bad addresses, false search engines and automatic blocking by behaviour.
- **Log of robots and traps**: which programs read the sites, what they opened and how it ended, with charts for a day, a week or a month.
- **Attackers to a MikroTik router**: fills its own IPv4 and IPv6 address list over the RouterOS API, so the router can drop them before they reach this server. Addresses and reasons are in Blocked addresses, the connection is in Settings. Addresses that are always allowed are one list for this server and the router.
  Separate from blocked addresses of the application, with its own rules, time limits and addresses that are never sent. It can only read the router and change its own entries in its own list.
- **Measures every request**: the log shows how long the backend worked and how long the way to the visitor took, for every site. Events of the WAF have the same view.
- **Blocked and allowed addresses**: an allowed address passes from any country, has no limits and is never blocked.
- **Checks security of sites** and explains and fixes what is missing: headers, cookies, hidden files, methods, TLS.
- **Lets in only chosen countries**, for all sites or differently for each one, on a map.
- **Everything about nginx.** A form for the whole server, the structure of any file with a catalogue of all 589 directives, and plain text. Diffie-Hellman parameters too, also different ones for each website.
- **The whole server.** Firewall, certificates, services, updates, SSH, network, SELinux, kernel settings, logs. It watches the load and says when the machine needs more resources.
- **Backups.** Scheduled locked backups of everything to SFTP, SCP, SMB, FTPS, FTP or a folder, with retention, tests and restore on an empty server.
- **Nothing breaks.** Each change is tried by nginx on a copy and shown as a difference before it is used. Every change can be taken back, including edits made by hand. Changes of the firewall and the network go back by themselves when they are not confirmed.
- **English and Czech**, dark and light, usable on a phone.

| | |
|---|---|
| **Websites**<br>![Websites](docs/screenshots/sites.png) | **TCP/UDP ports**<br>![TCP/UDP ports](docs/screenshots/ports.png) |
| **Load balancing**<br>![Load balancing](docs/screenshots/balance.png) | **Ready-made filters of a website**<br>![Ready-made filters of a website](docs/screenshots/filters.png) |
| **Protection in one view**<br>![Protection in one view](docs/screenshots/protection.png) | **Event of the WAF**<br>![Event of the WAF](docs/screenshots/waf.png) |
| **Security of a site**<br>![Security of a site](docs/screenshots/secure.png) | **Why an address is blocked**<br>![Why an address is blocked](docs/screenshots/blocked.png) |
| **Robots and AI**<br>![Robots and AI](docs/screenshots/bots.png) | **Countries**<br>![Countries](docs/screenshots/countries.png) |
| **Log of requests**<br>![Log of requests](docs/screenshots/logs.png) | **Log of sign-ins**<br>![Log of sign-ins](docs/screenshots/signins.png) |
| **Structure of nginx**<br>![Structure of nginx](docs/screenshots/nginx.png) | **Firewall**<br>![Firewall](docs/screenshots/firewall.png) |
| **Virtual addresses**<br>![Virtual addresses](docs/screenshots/vips.png) | **Looks of the picture**<br>![Looks of the picture](docs/screenshots/appearance.png) |

The screenshots show an invented network.

## Requirements

- AlmaLinux or RHEL 9, a clean installation is enough. Two processors and 4 GB of memory are recommended, 2 GB is the minimum.
- Internet access during installation. The WAF is built on the server, which takes 5 to 15 minutes.
- A name for the administration in DNS and a certificate, best a wildcard. Without one a temporary certificate is made.

## Installation

```bash
dnf -y install git-core
git clone https://github.com/falco81/SSLProxyAdmin
cd SSLProxyAdmin
bash install.sh
```

The installer asks for the name, your networks, countries, certificate and firewall, shows a summary and does the rest. At the end it prints the address and the password of the user `admin`.

`install.sh --yes` takes the answers from the environment, `install.sh --help` lists them. It can be run again at any time.

On a server that already has nginx in the same layout (see `stack/base` and `tests/nginx`) it only adds the application and keeps the sites. Any other configuration of nginx is moved to `/root/nginx-before-…` and its sites have to be entered again.

## ownCloud: links for everybody, the rest with a certificate

A site can require a client certificate (page of the site, *Access*). With *Public links of ownCloud without the certificate* a shared link of ownCloud Infinite Scale opens in any browser, including its password, upload and download. The sign-in page, files of users and all other interfaces stay closed without the certificate, even for somebody who knows the password of an account. Give links a password and an expiry date. The rules are written to `snippets/mtls-links.conf`.

## Updates

### The application

**In the browser.** Settings in the main menu, Updates, *Look for a new version* lists everything newer than the running version with its changes and installs the version you choose. The sites keep running. If the new version does not start, the previous one comes back. The address of releases is set on the same page, by default it is the folder [`release`](release) of this repository.

**From the command line**, also without access to the internet when the package is copied to the server:

```bash
curl -fLO https://raw.githubusercontent.com/falco81/SSLProxyAdmin/main/release/sslproxyadmin-1.37.1.tar.gz
tar xzf sslproxyadmin-1.37.1.tar.gz
bash sslproxyadmin-1.37.1/install.sh --upgrade
```

Settings, accounts, statistics and the configuration of nginx stay.

**Version 1.0.0 has to be upgraded once from the command line**, because releases are signed with a new key since 1.1.0. Later versions install from the browser.

**Signatures.** The list of versions and every package are signed (Ed25519). An update from the browser is verified with the key that came with the installed application: when it is downloaded, by the helper with root rights, and once more just before the installation. `install.sh` never checks signatures, so the first installation and an upgrade from the command line always work, also after the release keys were replaced.

### The rest of the server

- **nginx, ModSecurity and the rules**: Settings, Updates. They are built for the newest stable nginx, and the previous state comes back when nginx does not start.
- **The system**: security updates install by themselves every day.

## Schedules of updates

**Settings, Updates** is the one place for updates of everything on the server. Each kind has a switch, a schedule, the last and the next run, its error and a button to run it now.

| What | Until you change it | What can be chosen |
|---|---|---|
| looking for new versions of this application | every day | day, week, off |
| installing them, always with a check of the signature | off | day, week, off |
| WAF rules OWASP CRS, without a restart of nginx | off | day, week, month, off |
| IPS signatures Emerging Threats, when they are in use | every 6 hours | 1, 6 or 12 hours, day, week, off |
| lists of attackers, when some are in use | every 6 hours | 1, 6 or 12 hours, day, week, off |
| database of countries | every month from DB-IP, twice a week with a key of MaxMind | day, twice a week, week, month, off |
| nginx, ModSecurity and their modules; the program of MaxMind | off | day, week, month, off |
| packages of the system (dnf-automatic), only security fixes or all, with or without a restart | as its timer on the server | day, week, off |
| looking for updates of the system, nginx and the WAF | every 12 hours | 6 or 12 hours, day, week, off |

Modules of nginx are built on the server, which takes several minutes and ends with a restart of nginx. It happens only when something newer exists, and the previous state comes back when nginx does not start. A `crs-setup.conf` edited by hand stays. Timers of systemd are changed by a drop-in `sslproxyadmin.conf`, a schedule made by hand stays until you save another one here.

## Ready-made filters

In the settings of a website, **Where requests go, Ready-made filters** opens a list of what usually has no business on the internet: hidden files and backups, state pages of servers, phpMyAdmin, consoles of Java, and inner folders
of Zabbix, WordPress, Nextcloud, Roundcube, Joomla, Drupal, Exchange and Keycloak. Turn a filter on and its path is filled in. Filters for the application that the name of the website suggests come first. At the bottom you can try an address
and see whether it would pass. Filters are ordinary `location` blocks in the file of the website, before its other paths, and nothing is changed on the server behind. The recommended ones are already chosen for a new website.

## Why an address is blocked

Click the reason in **Blocked addresses**, on this proxy, on the router or in the log. You see the rule that decided and the records that led to it, and you can open the same records in the log with the filter filled in.

## Groups of servers and active checks

A website (L7) and a TCP or UDP port (L4) lead either to one server, or to a group from **Load balancing**. One group can serve both. A port with more servers gets a group by itself when it is saved. A dual service, one server over IPv4 and one over IPv6, needs no group: the port keeps both addresses and each version of IP uses its own.

nginx alone notices a broken server only when a request of a visitor fails. With **Watch the servers** the application checks every server itself: a page with a method, headers, body, expected codes and text, or a TCP, UDP or ping check. After a chosen number of failures the server is taken out of use, after successes it returns. When all servers fail, all of them stay in use. Every such change loads the configuration of nginx, which closes running UDP connections of published ports.

A server can have up to six checks and work when all of them, or at least a chosen number, pass. A broken server can be checked at another interval, prove itself for a time before it returns, or wait until somebody returns it by hand.

A website or a port with one server can have an **active monitor** too, with the same kinds of checks. It is off until you turn it on and never changes where visitors go: it shows at once that the server is down and since when, in Overview, on the card of the service and in the log of checks.

| Part of a group | What can be set |
|---|---|
| Servers | weight, most connections, backup, maintenance, **finishing** (only visitors that the server already has), or **order**: servers of the next order start when fewer than a chosen number of the previous ones work |
| Balancing | in turn, least busy, random, random of two, or calculated from the address, the page, the name of the site, a header, a cookie or a parameter |
| Persistence | a cookie of the proxy (time, path, domain, other sites), the address of a visitor or its network, the cookie of the application, a header, a parameter or the client certificate, each **with the time after which a silent visitor is forgotten** and the size of the memory |
| Failures | when another server gets the request, how many servers and how long to try, how long to wait for a connection and an answer |
| Connections | how many ready connections to keep, their idle time, age and number of requests |

The memory of visitors belongs to nginx on this server. It survives a reload of the configuration, not a restart of nginx. Published ports have no such memory in nginx: for them the server is calculated from the address, without a time. nginx also cannot start a returned server slowly or keep requests in a queue when all servers are full.

What nginx has no directive for is a comment in the group in `/etc/nginx/conf.d/05-pools.conf`: settings of checks and the order of servers. Settings of failures are written to `/etc/nginx/snippets/lb-NAME.conf`, which paths leading to the group include; a path with its own `proxy_next_upstream` or timeouts keeps them. Changes made by checks are listed in Load balancing and not in the history.


## WAF and IPS

The first tab, **Overview**, shows everything that a request passes, what each layer has found and what to improve:

| Layer | What it knows |
|---|---|
| Robots, traps and lists | known attackers, scanners and who touches a trap |
| Signatures of this application | the most abused holes of known products, chosen by hand, updated with new versions of the application |
| Emerging Threats | a public database with thousands of attacks on concrete products, downloaded regularly |
| OWASP rules (CRS) | ways of attacks in any application, also in your own |
| Own rules | what only you know |

**Rules** lists the rules of all layers in one place, with filters, switches and exceptions.

Signatures of Emerging Threats can be used all, which is the default, or **only for my applications**. The proxy asks servers of websites for their ordinary page and recognizes the application; it can also be chosen by hand. General attacks always stay. A new website that is not recognized brings all signatures back by itself until you say what it is, and what was found once is never taken away by itself. Every website with the WAF has its own copy of the rules in memory, about 20 kB for each signature.

A download that fails, or rules that nginx refuses, never replace those in use.

## Virtual addresses

**Virtual addresses** adds more IPv4 and IPv6 addresses to the server and binds websites, ports and checks to them. An address can be dual, IPv4 only or IPv6 only, and its services listen accordingly. The address of the server itself is the *default address*. It is always there, and everything uses it until you choose another one.

- A new address is first checked for a conflict in the network and added on trial for 90 seconds. It is saved only when the browser still reaches the server, otherwise it disappears by itself. It must be outside the range of DHCP.
- Requests to servers leave from the address that the service listens on. Another address, or the one chosen by the system, can be set at the service or at a group of servers; a choice at the service wins. Checks leave from the same address as requests, or from their own.
- **IPv4 visitors to IPv4 servers, IPv6 to IPv6** makes one service of two. Two ports that were divided by the version of IP can be joined with one button.
- The firewall opens only the address of the service, on trial like every other change. Rules follow when the address changes.
- Services of the default address listen on all addresses of the server. A website on it is not answered on other virtual addresses, a port is, unless the same port is published on that address separately.
- Ports 80 and 443 TCP belong to websites on all addresses. When servers of one path have both IPv4 and IPv6 addresses, nginx can have only one source for them, so the system chooses it.

The list is in comments of `/etc/nginx/conf.d/02-vips.conf`, so it is in the history, backups and exports. The root helper adds the addresses to network cards next to what NetworkManager manages and returns them after a restart. After `uninstall.sh` a small service `sslproxy-addresses` keeps them.

### How websites and ports deliver

| | Website (L7) | TCP/UDP port (L4) |
|---|---|---|
| Visitors | HTTP/2, **HTTP/3** (UDP 443 is offered to the firewall), compression, times for slow visitors | own certificate, versions of TLS, ciphers, ALPN and client certificates when TLS ends here |
| Rules to another group | share of visitors, country, network, browser, language, cookie, header, parameter, kind of request | share of visitors, country, network |
| Limits | size of uploads, speed of downloads, times for each path | speed both ways, connections from one address, packets of a session |
| To the server | host name, real address, own headers, HTTP/1.0 to HTTP/2, copies of requests to another group | verification of its certificate, PROXY protocol sent and accepted |
| Memory of answers | scripts, styles and fonts, or everything public; old answers help when the server fails | |

Answers are remembered in `/var/cache/nginx/spa`. Requests with a sign-in are never answered from memory; those with a cookie get only scripts, styles and fonts from it, and an answer that the server marks as private is not kept.
Rules of a site are in `/etc/nginx/conf.d/11-to-SITE.conf` and its own headers for the server in `/etc/nginx/snippets/proxy-SITE.conf`, made from `proxy.conf`.

## Encryption with servers

A path of a website with an `https://` target and a TCP port with an encrypted connection to the server can have:

- **a client certificate** that the proxy shows to the server,
- **versions of TLS and ciphers** that it offers.

Checks of groups can sign in with a client certificate too, and can require a version of TLS, one of chosen ciphers, and a certificate of the server that stays valid for some days. TCP checks can be encrypted, for example for IMAPS.

The certificates are chosen from **Certificates**. They are files in `/etc/nginx/cert`, `NAME.pem` with `NAME.key`, so acme-agent or another program can renew them. nginx takes a new file after a reload, checks with the next check. The same name must be allowed in the policy of acme-agent.

## Sign-in of visitors

A website can ask people to sign in before it opens. The proxy shows its own page; until then nothing of the website is reachable. It is turned on
for each website, in its settings or in the wizard of a new one.

**Connectors** are in *Sign-in of visitors*:

- **Directories**: Active Directory or another LDAP directory, as many as you need. LDAPS and StartTLS with verification of the certificate, more
  servers, an ordinary account for looking people up, and groups whose members may enter, also through a group inside a group.
- **Servers of one-time codes** over RADIUS. The application makes no codes itself. Add the proxy on your server as a RADIUS client, in the mode
  where the code is sent alone without a password, because the proxy asks the directory for the password.

After a right code the page shows the real name from the directory and asks only for the password. A website can allow another account for the
password (*Name for the password*), for example for administrators with a separate account. The log then says whose code it was.

The test of a connector shows every step: the server, encryption, the account, the person, groups and the password.

| Steps | What happens |
| --- | --- |
| Password | name and password from the directory |
| Code, then password | name and code first; the page for the password appears only after a right code, with the same name |
| Only a code | name and code |

**Certificates of people** from the authority of your domain can replace the password (the code is still asked for when it is on), replace everything,
or be needed in addition. In both cases the name is taken from the certificate: the person sees their name from the directory and is not asked for it.
*Name at the first step* in the settings of the website lets people type it instead; it has to be the person whose certificate it is. The person is found in the directory by the sign-in name in the certificate; a certificate with the SID of another account is
refused. Client certificates that have nothing to do with a directory work as before, with sign-in or without it.

**Language.** The page is in English or in Czech. The website has its default (English, Czech or the language of the browser) and visitors can change it on the page.

**Protection of the page.** It has its own rules in the WAF (*Sign-in (AAA)*): only the fields, steps and methods of its form are accepted. They work on
every website with the sign-in and with the WAF on. The general WAF and the IPS of the website watch it too, and it has the stricter limit of requests for sign-ins. Wrong attempts are
counted for the account and for the address. Who goes on guessing is blocked as an address: *Failed sign-ins before websites* is one of the reasons of
automatic blocking, and one of the modules for the address list of a MikroTik router. Keep the number of attempts lower than in the directory, so that
a stranger cannot lock accounts there.

People who are signed in can be seen and signed out. Their account is looked at again every ten minutes; when it is disabled or leaves the group, the
session ends. Everything is in *Logs, Sign-ins (AAA)*: who, where, how, why not, and for how long.

Good to know:

- When the service `sslproxyadmin-login` does not run, websites with sign-in stay closed.
- Programs that cannot show a page, for example synchronization of files, need an open path or a network that does not sign in.
- Redirects and fixed answers of nginx are given also without signing in.
- The website can get the name, the address and the groups of the person in headers. It must accept them only from this proxy.

## Rules for client certificates

By default every certificate of your authority opens the whole site. A site can have its own rules:

- **Where**: the whole site, only some paths, everything except some paths, or nowhere, when the backend only learns who came.
- **Who**: name, e-mail, organization, department, place, issuing authority, serial number or fingerprint is, or is not, one of chosen values. `*` stands for anything.
- **Only allowed certificates**: exactly those that you choose, by their fingerprint. A certificate that comes for the first time is refused and waits in the list until you allow it.
- **Blocked certificates**, for example of a lost phone, networks that do not need a certificate, and the shortest remaining validity.
- **What the others see**: a refusal, nothing, or another page.
- **Headers** `X-SSL-Client-*` for the backend. The same headers from visitors are replaced. A path with its own `proxy_set_header` in the file does not get them.

Certificates that come are listed with what the rules do with them, also before the rules are saved. **Open the list** shows all of them with search, filters by state and sorting, also when there are thousands. They can be allowed, blocked and deleted one by one or many at once. Deleting only clears the list: the lines stay in the log until it is rotated away, and a certificate that comes again is listed again. Certificates can be added in advance, from files (PEM, CER, DER, P7B) or from a smart card: the card is shown by the browser when you open the website. The settings are a comment in `/etc/nginx/snippets/mtls-site-NAME.conf`.

## Certificates

All sites use one common certificate until you choose another one for a site. **Certificates** keeps all of them: add a certificate with its key, replace it when it is renewed, see which sites use it and choose the common one. A site only refers to it, in **Certificate and encryption** of its settings. There it can also have its own versions of TLS, ciphers and Diffie-Hellman parameters.

**Client authorities** work the same way. Each site that requires a client certificate can trust another authority, and one authority can have more certificates. When your certificates are issued by a subordinate authority, add it together with the root: choose both files at once (PEM, CER, DER or P7B), they are put in order and a missing one is named.

**Revoked certificates** are not checked until you turn it on at the authority. The proxy then downloads its lists (CRL) on a schedule, verifies who signed them, and nginx refuses everybody who is in them, on websites and on ports; a connection remembered from before the revocation is refused too. Every certificate of the authority, the root as well, needs its own list: an `http://` or `https://` address, an `ldap:///` address read through a connected directory, or a file that you upload. Missing addresses are looked for when the form opens: in certificates that people used on websites with the sign-in, beside the lists of the other certificates of the authority, and among lists published in the connected Active Directory. An address can also be read from a smart card (the form offers a website that asks for the card) or from a file of a certificate. Whatever is found is used only when the authority signed it. The check is turned on only when all of them are valid. Choose what happens when a list is outdated and no new one comes: everybody is refused (default), or the check stops until there is one. A warning appears before that. Delta lists are not supported by nginx, so a revocation applies from the next full list.

Certificates that are links to files of another program, for example an ACME client, are only shown here.

Diffie-Hellman parameters can be different for each website. Make them right in its settings under **Certificate and encryption**, or in **Certificates, Encryption**, where **Websites** chooses who uses them.

## Export and import

**Settings, Export and import** makes one file with everything: sites, ports, WAF, countries, certificates, accounts, settings, history, the list sent to MikroTik, the other settings of the server and all logs of the system, also the rotated ones. It is locked with a password that you choose and that is not stored anywhere.

An import first shows what is in the package and how it differs from this server. Choose everything or only some things, for example one site. Files that the chosen things need are added. nginx tries the result before it is used and the state before the import is saved. The settings of the server and the logs are in the package only for reading.

Never in the package: passwords of accounts of the system, private keys of the SSH service and private keys of other programs. Copy those yourself.

With **For sending to somebody else** the package has no private keys and passwords. Names, addresses and logs stay in it. Whoever gets it can change it with a tool from this repository:

```bash
tools/package.py open FILE FOLDER
```

```bash
tools/package.py pack FOLDER NEW_FILE --notes CHANGES.md
```

The import then offers exactly what was changed, shows the notes and warns when the server has changed in the meantime.

**Settings, Access** shows from which networks the administration can be opened, who signed in and who was refused.

## Filters and time in logs

Every log has a choice of the time, from the last 15 minutes to everything stored, or your own **From – to**. A click on a column of a chart opens exactly its time. Links from overviews open the log with the filter already filled in.

Every search field suggests. Open the suggestions with the funnel in the field or with **Ctrl+Space**: first names of fields, then values that really are in the log, the most frequent first.

| Write | It finds |
|---|---|
| `status:404,5xx` | any of the values |
| `-country:CZ` or `NOT country:CZ` | everything else |
| `address:10.1.0.0/16` | a network, also `10.1.*` |
| `time:>1000`, `status:400-499` | numbers |
| `path:/api/* method:POST` | both together, the same as `AND` |
| `(result:waf OR result:geo) -site:shop.example.com` | either, with parentheses |
| `"any text"` | the text anywhere |

Next to addresses are their names from DNS (PTR). They are looked up in the background by the name servers of this server and remembered for a week, so a page never waits for them.

## Time

**Now** in Overview shows the traffic of every website and port at this moment, and the width of its stream follows it. Websites, ports, groups, their servers and virtual addresses have download, upload, open connections and the most at once; a click opens a graph of the last hour, day, week or month. The numbers come from the kernel (`nf_conntrack`), so a transfer is seen while it runs, also over UDP. Connections that were open before the application started counting are not included. A website that shares its servers with another service or answers from the memory is counted from the log, when a request ends.

**Settings, Appearance** sets how the picture of requests moves in Overview, at ports, load balancing and blocked addresses: stream, particles (the default), metro, optical fibres, conveyor or pulse. It is the same for everybody. A server or a site that does not answer is red in all of them. Nothing moves for those who turned animations off in their system.

**Settings, Time** sets how times are shown to everybody: 24 or 12 hours and the time zone, by default 24 hours and Europe/Prague. Summer and winter time change by themselves. Schedules run by the clock of the server.

## Backups

**Settings, Backups** makes one file with everything a new server needs, and sends it to other places. The file is always locked with the password of the backups (AES-256, PBKDF2). Nobody can open it without that password, so keep it outside this server too. No backup is made until the password and at least one place are set.

| In the backup | Not in the backup |
|---|---|
| nginx with the WAF, countries and blocked addresses, certificates with their keys | programs of the system, nginx and ModSecurity |
| users, settings, history of changes, statistics, addresses on the MikroTik router with the time they have left, the key that opens stored passwords | the database of countries |
| settings of the server: network, firewall, name resolution, cron, SSH service, kernel, system services | accounts of the system with their passwords, private keys of the SSH service |
| log files from `/var/log` with the rotated ones and the journal, only for reading; how many days is set in the schedule | passwords of the system |
| the installation package and a list of installed packages, addresses, routes and disks | files over 512 MB, they are named in the result |

- **Places:** a folder on this server or a mounted disk, SFTP, SCP, FTPS, FTP, SMB. A backup goes to every place that is switched on. **Try** signs in, writes, reads and removes a small file. It also shows the key or the certificate of a new server, so that it can be trusted.
- **When:** every day or every week. A failed backup is repeated every hour, at most three times. The menu shows a mark when the last backup or its test failed.
- **Try backups:** the newest backup is fetched and everything a restore needs is checked, including that nginx accepts its configuration. Nothing is changed. It runs by hand, after every backup or once a week.
- **Restore:** from a place or from a file, everything or only a part. The current state is saved first to `/var/lib/sslproxyadmin/before-restore`, the last three are kept. If nginx refuses the restored files, the current ones come back. Settings of the server are never put back by themselves.

After a disaster, install a new server from the package inside the backup and put the data back from the command line. Every backup carries `RESTORE.md` with the exact steps:

```bash
sslproxyadmin restore sslproxyadmin-SERVER-DATE.tar.gz.enc
```

A new folder on this server is created for the account `sslproxyadmin`. An existing one stays as it is, so give the account the right to write there. Home and system folders cannot be used.

## Safety

- The administration answers only to your networks, everybody else gets no answer. Passwords are stored with scrypt, sign-in can have a second step, and sensitive changes ask for the password again.
- The web application runs without any rights. A separate helper does a closed list of operations as root.
- The application needs only Python of the system and its standard library.
- Nothing is sent anywhere. Lists of addresses and versions are only downloaded.

## Forgotten password

```bash
sslproxyadmin passwd admin
```

## Files

| | |
|---|---|
| `/opt/sslproxyadmin` | the application |
| `/var/lib/sslproxyadmin` | accounts, statistics, history, the key that opens stored passwords |
| `/etc/sslproxyadmin`, `/var/lib/sslproxyadmin-login` | connectors for the sign-in service, and who is signed in |
| `/var/lib/sslproxyadmin/before-restore` | the state before the last three restores |
| `/var/backups/sslproxyadmin` | nightly backups of versions before 1.2.0, they are not locked and no new ones are made |
| `/etc/nginx` | the configuration, the only source of truth |

`uninstall.sh` removes the application. The sites, the WAF and the firewall keep running.

## Development

The code is Python 3.9 without packages and JavaScript without a build. `python3 tests/test_core.py`, `tests/test_release.py`, `tests/test_remote.py`, `tests/test_transfer.py`, `tests/test_plan.py` and `tools/check_i18n.py` must pass. `tests/pages.js` opens every page of a test server in a browser.

A release is made by raising the version in `sslproxyadmin/__init__.py`, describing it in `tools/changes.json` and running `python3 tools/release.py build --key FILE`. The private key never belongs to the repository; the tool refuses a key inside it, and `tools/release.py check` and the checks on GitHub look for private keys in all files and packages.

To replace the keys, run `tools/release.py keygen DIR`, copy the new `release.pub` to `sslproxyadmin/release.pub` and build with `--new-keys`. Installed applications then need one upgrade from the command line. More rules are in [CLAUDE.md](CLAUDE.md).

## License

[MIT](LICENSE.md). Parts made by others are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
