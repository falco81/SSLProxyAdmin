#!/bin/bash
# nginx from nginx.org with ModSecurity 3, its connector, the GeoIP2 module and OWASP CRS, built for the newest stable nginx.
#   stack.sh packages adds the repository of nginx and everything needed for the build
#   stack.sh install  first installation: build, nginx, the basic configuration from stack/base
#   stack.sh geo      downloads the database of countries (MaxMind with a key, otherwise DB-IP)
#   stack.sh latest   prints the newest versions
#   stack.sh auto     the same as update, but only when something newer exists or a module is missing; for the schedule
#   stack.sh crs      only the rules of OWASP CRS, without a build and without a restart
#   stack.sh update   builds and installs them; the previous state comes back when nginx does not start
# The configuration in /etc/nginx stays, only the rules of CRS and waf/base.conf are replaced. waf/crs/crs-setup.conf stays when it was edited.
set -Eeuo pipefail
W=/usr/local/src/sslproxy PFX=/usr/local/modsecurity MOD=/usr/lib64/nginx/modules SAVE=/var/lib/sslproxyadmin/root/stack
GH=https://github.com
MODSEC=$GH/owasp-modsecurity/ModSecurity CONN=$GH/owasp-modsecurity/ModSecurity-nginx GEO2=$GH/leev/ngx_http_geoip2_module CRS=$GH/coreruleset/coreruleset
HERE=$(cd "$(dirname "$0")" && pwd)
NGXDNF=(dnf -y --disableexcludes=all --disablerepo='*' --enablerepo=baseos --enablerepo=nginx-stable)
say() { printf '\n=== %s\n' "$*"; }
newest() { # url, pattern of a release tag
  git ls-remote --tags --refs "$1" | sed 's,.*refs/tags/,,' | grep -E "$2" | sort -V | tail -1
}
nginx_newest() { dnf -q --disableexcludes=all --disablerepo='*' --enablerepo=nginx-stable repoquery --latest-limit=1 --arch "$(uname -m)" --qf '%{version}\n' nginx | grep -E '^[0-9.]+$' | sort -V | tail -1; }
installed() { nginx -v 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+'; }

have_modsec() { basename "$(readlink -f "$PFX/lib/libmodsecurity.so.3")" | sed 's/^.*\.so\.//'; }
have_crs() { grep -oEm1 'ver\. ?[0-9.]+' /etc/nginx/waf/crs/rules/REQUEST-901-INITIALIZATION.conf | grep -oE '[0-9]+\.[0-9]+\.[0-9]+'; }
newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]; } # is the first version newer than the second

latest() {
  echo "nginx=$(nginx_newest)"
  echo "modsecurity=$(newest $MODSEC '^v3\.[0-9]+\.[0-9]+$' | tr -d v)"
  echo "crs=$(newest $CRS '^v4\.[0-9]+\.[0-9]+$' | tr -d v)"
}

fetch() { # folder, url, tag
  rm -rf "${W:?}/$1"
  git -c advice.detachedHead=false clone -q --depth 1 -b "$3" --recurse-submodules --shallow-submodules "$2" "$W/$1"
  echo "$1 $3 $(git -C "$W/$1" rev-parse HEAD)"
}

packages() {
  say "Repositories"
  dnf -y install dnf-plugins-core ca-certificates
  dnf config-manager --set-enabled crb >/dev/null 2>&1 || dnf config-manager --set-enabled "codeready-builder-for-rhel-9-$(uname -m)-rpms"
  if [ ! -f /etc/yum.repos.d/nginx.repo ]; then
    cat > /etc/yum.repos.d/nginx.repo <<'R'
[nginx-stable]
name=nginx stable
baseurl=https://nginx.org/packages/rhel/$releasever/$basearch/
gpgcheck=1
gpgkey=https://nginx.org/keys/nginx_signing.key
module_hotfixes=1
# off on purpose: nginx is updated by SSLProxyAdmin together with its modules
enabled=0
R
    sed -i "s/\$releasever/9/" /etc/yum.repos.d/nginx.repo
  fi
  # nginx of the distribution would replace the one from nginx.org
  grep -q '^excludepkgs=' /etc/dnf/dnf.conf || echo 'excludepkgs=nginx*' >> /etc/dnf/dnf.conf
  say "Packages for the build"
  dnf -y install gcc gcc-c++ make automake autoconf libtool pkgconf-pkg-config git-core tar gzip flex bison file diffutils \
    pcre2-devel yajl yajl-devel libxml2-devel libcurl-devel openssl-devel zlib-devel libmaxminddb libmaxminddb-devel
}

geoprogram() { # the program of MaxMind, newest release; it is in no repository, so dnf does not update it. Every step has to succeed.
  T=$(mktemp -d); G=$GH/maxmind/geoipupdate/releases
  N=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$G/latest" | sed 's,.*/v,,') && [[ $N =~ ^[0-9.]+$ ]] || return 1
  if [ "$(rpm -q --qf '%{VERSION}' geoipupdate 2>/dev/null)" = "$N" ]; then rm -rf "$T"; echo "geoipupdate $N is the newest"; return 0; fi
  F=geoipupdate_${N}_linux_amd64.rpm
  curl -fsSL -o "$T/$F" "$G/download/v$N/$F" && curl -fsSL -o "$T/sum" "$G/download/v$N/checksums-sha256.txt" &&
    (cd "$T" && grep " $F\$" sum | sha256sum -c -) && dnf -y install "$T/$F" && rm -rf "$T"
}

maxmind() { # with a timer twice a week
  geoprogram
  cat > /etc/systemd/system/geoipupdate.service <<'R'
[Unit]
Description=Download of the GeoLite2 database
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/geoipupdate
R
  cat > /etc/systemd/system/geoipupdate.timer <<'R'
[Unit]
Description=Download of the GeoLite2 database twice a week
[Timer]
OnCalendar=Wed,Sat 04:00
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
R
  systemctl daemon-reload; systemctl enable --now geoipupdate.timer
}

geo() {
  D=/usr/share/GeoIP/GeoLite2-Country.mmdb; mkdir -p /usr/share/GeoIP
  if grep -qE '^LicenseKey +[A-Za-z0-9_]{10,}' /etc/GeoIP.conf 2>/dev/null && ! command -v geoipupdate >/dev/null; then maxmind; fi
  if command -v geoipupdate >/dev/null && grep -qE '^LicenseKey +[A-Za-z0-9_]{10,}' /etc/GeoIP.conf 2>/dev/null; then geoipupdate -v; return; fi
  T=$(mktemp -d)
  for M in "$(date +%Y-%m)" "$(date -d '-15 days' +%Y-%m)"; do
    if curl -fsSL -o "$T/db.gz" "https://download.db-ip.com/free/dbip-country-lite-$M.mmdb.gz"; then break; fi
  done
  gzip -dc "$T/db.gz" > "$T/db"; rm -f "$T/db.gz"
  mmdblookup --file "$T/db" --ip 8.8.8.8 country iso_code | grep -q '"US"'
  install -m 644 "$T/db" "$D.new"; mv "$D.new" "$D"; rm -rf "$T"
  if command -v restorecon >/dev/null; then restorecon -RF /usr/share/GeoIP; fi
  echo "Database of countries: DB-IP Lite (https://db-ip.com, CC BY 4.0)"
}

jobs() { # one compiler needs about 1.5 GB of memory
  M=$(($(awk '/MemAvailable|SwapFree/ {s+=$2} END {print s}' /proc/meminfo) / 1500000)); N=$(nproc)
  echo $((M < 1 ? 1 : M < N ? M : N))
}

EDITED=
setup_edited() { # crs-setup.conf changed by hand stays; without the sources of its version nobody can tell, so it stays too
  S=/etc/nginx/waf/crs/crs-setup.conf; EDITED=
  if [ -f "$S" ] && ! cmp -s "$S" "$W/crs/crs-setup.conf.example"; then EDITED=1; echo "crs-setup.conf was edited, it stays"; fi
}

build() {
  mkdir -p "$W"; chmod 700 "$W"
  J=$(jobs); export J
  V=$(nginx_newest); [ -n "$V" ]
  say "Sources"
  fetch nginx $GH/nginx/nginx "release-$V"
  fetch modsec $MODSEC "$(newest $MODSEC '^v3\.[0-9]+\.[0-9]+$')"
  fetch connector $CONN "$(newest $CONN '^v1\.[0-9]+\.[0-9]+$')"
  fetch geoip2 $GEO2 "$(newest $GEO2 '^3\.[0-9]+$')"
  setup_edited
  fetch crs $CRS "$(newest $CRS '^v4\.[0-9]+\.[0-9]+$')"
  say "ModSecurity, this takes a few minutes"
  rm -rf "$W/stage"
  export W PFX
  bash -Eeuo pipefail -c '
    cd "$W/modsec"; ./build.sh
    ./configure --prefix="$PFX" --with-pcre2 --without-lua --without-ssdeep --without-lmdb --disable-examples --disable-doxygen-doc
    grep -q -- "-DWITH_YAJL" src/Makefile || { echo "JSON is not supported"; exit 1; }
    make -j"$J"; make install DESTDIR="$W/stage"' > "$W/build.log" 2>&1 || { tail -30 "$W/build.log"; return 1; }
  rm -f "$W/stage$PFX"/lib/*.a "$W/stage$PFX"/lib/*.la
  strip --strip-unneeded "$W/stage$PFX"/lib/libmodsecurity.so.3.*
  say "Modules for nginx $V"
  bash -Eeuo pipefail -c '
    cd "$W/nginx"
    export MODSECURITY_INC="$W/stage$PFX/include" MODSECURITY_LIB="$W/stage$PFX/lib" NGX_IGNORE_RPATH=YES
    auto/configure --with-compat --with-stream --with-stream_ssl_module --with-ld-opt="-Wl,-rpath,$PFX/lib" --add-dynamic-module="$W/connector" --add-dynamic-module="$W/geoip2"
    make -j"$J" modules' > "$W/modules.log" 2>&1 || { tail -30 "$W/modules.log"; return 1; }
}

labels() { # a library copied from the sources would keep a label that SELinux does not let nginx use
  if command -v restorecon >/dev/null; then restorecon -RF "$PFX" "$MOD" /etc/nginx/waf; fi
}

put() {
  rm -rf "$PFX"; mkdir -p "$PFX"; cp -r --no-preserve=context "$W/stage$PFX/." "$PFX/" 2>/dev/null || cp -r "$W/stage$PFX/." "$PFX/"
  chown -R root:root "$PFX"
  ln -sfn "$(basename "$(ls "$PFX"/lib/libmodsecurity.so.3.*)")" "$PFX/lib/libmodsecurity.so.3"
  ln -sfn libmodsecurity.so.3 "$PFX/lib/libmodsecurity.so"
  mkdir -p "$MOD"
  install -m 755 "$W"/nginx/objs/ngx_http_modsecurity_module.so "$W"/nginx/objs/ngx_http_geoip2_module.so "$W"/nginx/objs/ngx_stream_geoip2_module.so "$MOD/"
  mkdir -p /etc/nginx/waf/crs
  rm -rf /etc/nginx/waf/crs/rules; cp -r "$W/crs/rules" /etc/nginx/waf/crs/
  [ -n "$EDITED" ] || cp "$W/crs/crs-setup.conf.example" /etc/nginx/waf/crs/crs-setup.conf
  cp "$W/modsec/unicode.mapping" /etc/nginx/waf/
  sed -E -e 's/^SecRuleEngine .*/SecRuleEngine On/' -e 's#^SecAuditLog .*#SecAuditLog /var/log/nginx/modsec/audit.log#' -e 's/^SecAuditLogParts .*/SecAuditLogParts ABHZ/' \
    -e 's/^SecAuditLogRelevantStatus .*/SecAuditLogRelevantStatus "^(?:403|413|5)"/' -e 's#^Sec(Tmp|Data)Dir .*#Sec\1Dir /var/cache/nginx/modsec/#' \
    -e 's/^SecPcreMatchLimit .*/SecPcreMatchLimit 50000/' -e 's/^SecPcreMatchLimitRecursion .*/SecPcreMatchLimitRecursion 50000/' \
    -e 's#^SecUnicodeMapFile .*#SecUnicodeMapFile /etc/nginx/waf/unicode.mapping 20127#' "$W/modsec/modsecurity.conf-recommended" > /etc/nginx/waf/base.conf
  chmod -R u=rwX,go=rX /etc/nginx/waf; chown -R root:root /etc/nginx/waf
  labels
}

install_all() {
  [ ! -f /etc/nginx/waf/base.conf ] || { echo "It is already installed, use: stack.sh update"; exit 1; }
  build
  if [ -d /etc/nginx ]; then
    OLD=/root/nginx-before-$(date +%Y%m%d-%H%M%S)
    systemctl stop nginx 2>/dev/null || true
    mv /etc/nginx "$OLD"; echo "The previous configuration is in $OLD"
    if rpm -q nginx >/dev/null 2>&1; then dnf -y --disableexcludes=all remove 'nginx*'; rm -rf /etc/nginx; fi
  fi
  say "Installation of nginx $V"
  "${NGXDNF[@]}" install nginx
  rm -f /etc/nginx/conf.d/*.conf
  cp -r "$HERE/base/." /etc/nginx/
  mkdir -p /etc/nginx/cert /etc/nginx/client-ca /etc/nginx/stream.d /etc/nginx/lists /etc/nginx/dh /var/log/nginx/modsec
  chmod 700 /etc/nginx/cert; chmod 750 /var/log/nginx/modsec
  if [ ! -e /proc/net/if_inet6 ]; then sed -i '/listen \[::\]/d' /etc/nginx/conf.d/*.conf; fi
  install -d -o nginx -g root -m 700 /var/cache/nginx/modsec
  put
  chown -R root:root /etc/nginx
  mkdir -p /etc/systemd/system/nginx.service.d
  cat > /etc/systemd/system/nginx.service.d/hardening.conf <<'R'
[Service]
LimitNOFILE=65535
Restart=on-failure
RestartSec=5s
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=full
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
R
  cat > /etc/logrotate.d/nginx-modsec <<'R'
/var/log/nginx/modsec/audit.log {
    daily
    rotate 30
    maxsize 200M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
R
  systemctl daemon-reload
}

update() {
  OLD=$(installed)
  build
  say "Saving the current state"
  rm -rf "$SAVE"; mkdir -p "$SAVE"; chmod 700 "$SAVE"
  cp -a "$PFX" "$SAVE/modsecurity"; cp -a "$MOD" "$SAVE/modules"; cp -a /etc/nginx/waf "$SAVE/waf"
  say "Installation of nginx $V"
  back() {
    trap - ERR
    say "It did not work, the previous state comes back"
    if [ "$(installed)" != "$OLD" ]; then "${NGXDNF[@]}" downgrade "nginx-$OLD" || echo "nginx $OLD could not be installed again"; fi
    rm -rf "$PFX" "$MOD" /etc/nginx/waf
    cp -a "$SAVE/modsecurity" "$PFX"; cp -a "$SAVE/modules" "$MOD"; cp -a "$SAVE/waf" /etc/nginx/waf; labels
    nginx -t && systemctl restart nginx && echo "nginx runs as before"
    exit 1
  }
  trap back ERR
  "${NGXDNF[@]}" upgrade nginx
  put
  nginx -t
  systemctl restart nginx
  sleep 2
  systemctl is-active nginx
  trap - ERR
  say "Done: nginx $(installed), ModSecurity $(ls "$PFX"/lib | grep -oE 'so\.3\.[0-9]+\.[0-9]+' | head -1 | cut -c4-), CRS $(grep -oEm1 'ver\. ?[0-9.]+' /etc/nginx/waf/crs/rules/REQUEST-901-INITIALIZATION.conf | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
}

auto() {
  if rpm -q geoipupdate >/dev/null 2>&1; then geoprogram || echo "geoipupdate could not be updated"; fi
  NEW=$(latest)
  for X in nginx modsecurity crs; do grep -qE "^$X=[0-9.]+$" <<< "$NEW" || { echo "The newest version of $X could not be found"; exit 1; }; done
  v() { grep "^$1=" <<< "$NEW" | cut -d= -f2; }
  echo "installed: nginx $(installed), ModSecurity $(have_modsec), CRS $(have_crs)"; echo "newest:    nginx $(v nginx), ModSecurity $(v modsecurity), CRS $(v crs)"
  if newer "$(v nginx)" "$(installed)" || newer "$(v modsecurity)" "$(have_modsec)" || newer "$(v crs)" "$(have_crs)"; then update
  elif [ ! -f "$MOD/ngx_stream_geoip2_module.so" ]; then echo "The module for countries of TCP and UDP ports is missing, it is built now."; update; else echo "Nothing newer exists."; fi
}

crs() {
  T=$(newest $CRS '^v4\.[0-9]+\.[0-9]+$'); [ -n "$T" ]; H=$(have_crs)
  if ! newer "${T#v}" "$H"; then echo "OWASP CRS $H is the newest."; return; fi
  mkdir -p "$W"; chmod 700 "$W"; setup_edited
  fetch crs $CRS "$T"
  rm -rf "$SAVE-crs"; mkdir -p "$SAVE-crs"; chmod 700 "$SAVE-crs"; cp -a /etc/nginx/waf/crs "$SAVE-crs/"
  back() {
    trap - ERR
    say "It did not work, the previous rules come back"
    rm -rf /etc/nginx/waf/crs; cp -a "$SAVE-crs/crs" /etc/nginx/waf/crs; labels
    nginx -t && systemctl reload nginx
    exit 1
  }
  trap back ERR
  rm -rf /etc/nginx/waf/crs/rules; cp -r "$W/crs/rules" /etc/nginx/waf/crs/
  [ -n "$EDITED" ] || cp "$W/crs/crs-setup.conf.example" /etc/nginx/waf/crs/crs-setup.conf
  chmod -R u=rwX,go=rX /etc/nginx/waf/crs; chown -R root:root /etc/nginx/waf/crs; labels
  nginx -t
  systemctl reload nginx
  trap - ERR
  say "Done: OWASP CRS $H -> $(have_crs)"
}
case "${1:-}" in latest|update|auto|crs|packages|geo) "$1" ;; install) install_all ;; *) sed -n '2,11p' "$0"; exit 2 ;; esac
