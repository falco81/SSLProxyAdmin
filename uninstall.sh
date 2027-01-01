#!/bin/bash
# Removes SSLProxyAdmin. The sites, the WAF and the firewall keep running with their current settings.
#   uninstall.sh           keeps accounts, statistics and history in /var/lib/sslproxyadmin
#   uninstall.sh --purge   deletes them too; backups in /var/backups/sslproxyadmin stay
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
systemctl disable --now sslproxyadmin-web sslproxyadmin-agent sslproxyadmin-guard 2>/dev/null || true
rm -f /etc/systemd/system/sslproxyadmin-{agent,web,guard,update}.service /usr/local/sbin/sslproxyadmin
systemctl daemon-reload
rm -rf /opt/sslproxyadmin
if [ -n "$PURGE" ]; then rm -rf /var/lib/sslproxyadmin; userdel sslproxyadmin 2>/dev/null || true; fi
echo "SSLProxyAdmin was removed."
