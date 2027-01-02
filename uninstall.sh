#!/bin/bash
# Removes SSLProxyAdmin. The sites, the WAF and the firewall keep running with their current settings.
#   uninstall.sh           keeps accounts, statistics and history in /var/lib/sslproxyadmin
#   uninstall.sh --purge   deletes them too; backups stay where they were sent
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
case "$#:${1:-}" in 0:) PURGE= ;; 1:--purge) PURGE=1 ;; *) sed -n '2,4p' "$0"; exit 2 ;; esac
C=/etc/nginx/conf.d/15-admin.conf
if [ -f $C ]; then # only the page that shows the certificate stays on this name
  cp -p $C /root/15-admin.conf.removed
  python3 - $C <<'P'
import re, sys
p = sys.argv[1]; t = open(p).read()
t = re.sub(r"(?s)    location / \{.*?\n    \}\n", '    location / { return 200 "OK\\\\n"; }\n', t)
open(p, "w").write(t)
P
  if nginx -t 2>/dev/null; then systemctl reload nginx; else cp -p /root/15-admin.conf.removed $C; echo "nginx refused the change, $C stays"; fi
fi
V=/var/lib/sslproxyadmin/root/vips.json U=/etc/systemd/system/sslproxy-addresses.service
if [ -s $V ] && [ "$(cat $V)" != "{}" ]; then # nginx keeps using the virtual addresses, so a small service adds them from now on
  python3 - $V > $U <<'P'
import ipaddress, json, re, sys
print("[Unit]\nDescription=Virtual addresses of nginx\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes")
for a, d in json.load(open(sys.argv[1])).items():
    a = ipaddress.ip_address(a)
    if re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", d):
        print(f"ExecStart=/usr/sbin/ip addr replace {a}/{a.max_prefixlen} dev {d}" + (" preferred_lft 0" if a.version == 6 else ""))
print("\n[Install]\nWantedBy=multi-user.target")
P
  ADDRESSES=1
fi
systemctl disable --now sslproxyadmin-web sslproxyadmin-agent sslproxyadmin-guard sslproxyadmin-login 2>/dev/null || true
rm -f /etc/systemd/system/sslproxyadmin-{agent,web,guard,login,update}.service /usr/local/sbin/sslproxyadmin
systemctl daemon-reload
if [ -n "${ADDRESSES:-}" ]; then systemctl enable --now sslproxy-addresses 2>/dev/null && echo "The virtual addresses stay, sslproxy-addresses.service adds them."; fi
rm -rf /opt/sslproxyadmin /etc/sslproxyadmin
grep -lq "@spa_login" /etc/nginx/snippets/login-*.conf 2>/dev/null && echo "Websites that ask visitors to sign in stay closed without this application. Remove the line include snippets/login-*.conf from their files to open them."
if [ -n "$PURGE" ]; then rm -rf /var/lib/sslproxyadmin /var/lib/sslproxyadmin-login; userdel sslproxyadmin 2>/dev/null; userdel sslproxyadmin-login 2>/dev/null || true; fi
echo "SSLProxyAdmin was removed."
