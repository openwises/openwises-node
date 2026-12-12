#!/bin/sh
# OpenWises route relay: install or upgrade (idempotent). Run as root:
#   curl -fsSL https://openwises.com/relay/install.sh | sh -s -- --code <one-time code>
# or by the centre over SSH with the same flags. A rerun upgrades only when
# the reviewed binary changed. Never prints the code, keys or certificates.
#   --code C        one-time enrolment code from the admin page (required on first install)
#   --centre URL    default https://openwises.com
#   --host NAME     relay host name (default: from enrolment)
#   --tls auto|files  auto = ACME on :443 (fresh VPS, DNS-only record already set);
#                     files = /etc/ow-relay/tls/{fullchain,privkey}.pem present
set -eu
CENTRE=https://openwises.com CODE= HOST= TLS=
while [ $# -gt 0 ]; do
  case "$1" in
    --code) CODE=$2; shift 2;; --centre) CENTRE=$2; shift 2;;
    --host) HOST=$2; shift 2;; --tls) TLS=$2; shift 2;;
    *) echo "unknown option: $1" >&2; exit 64;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }
umask 077
ETC=/etc/ow-relay LIB=/usr/local/lib/ow-relay
mkdir -p "$ETC/tls" "$LIB"; chmod 700 "$ETC" "$ETC/tls"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
say() { printf 'ow-relay install: %s\n' "$*"; }

# 1. Enrolment (first install) or the current release (upgrade).
if [ -n "$CODE" ]; then
  printf '{"code":"%s","host":"%s"}' "$CODE" "$HOST" > "$TMP/req"
  curl -fsS --max-time 30 -H 'Content-Type: application/json' --data @"$TMP/req" "$CENTRE/relay/v1/enrol" > "$TMP/enrol" \
    || { say "enrolment failed (code used or expired?)"; exit 1; }
  python3 - "$TMP/enrol" "$ETC" <<'PY'
import json,sys,os
d=json.load(open(sys.argv[1])); etc=sys.argv[2]
need=["relay_id","port","centre_pub","binary_url","binary_sha256"]
miss=[k for k in need if not d.get(k)]
if miss: sys.exit("enrolment reply misses "+",".join(miss))
open(os.path.join(etc,"centre-pub"),"w").write(d["centre_pub"].strip()+"\n")
env="RELAY_ID=%s\nRELAY_PORT=%s\nMAX_SESSIONS=%s\nSESSION_KBPS=%s\nRELAY_HOST=%s\nTLS_MODE=%s\n"%(d["relay_id"],d["port"],d.get("max_sessions",40),d.get("session_kbps",2048),d.get("host",""),d.get("tls_mode","files"))
open(os.path.join(etc,"relay.env"),"w").write(env)
open(os.path.join(etc,"release"),"w").write(d["binary_url"]+" "+d["binary_sha256"]+"\n")
PY
  say "enrolled"
fi
[ -s "$ETC/relay.env" ] && [ -s "$ETC/centre-pub" ] || { say "not enrolled yet: run with --code"; exit 1; }
. "$ETC/relay.env"
[ -n "$TLS" ] || TLS=${TLS_MODE:-files}
if [ -z "$CODE" ]; then
  curl -fsS --max-time 30 "$CENTRE/relay/v1/release" > "$TMP/rel" 2>/dev/null && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["binary_url"], d["binary_sha256"])' "$TMP/rel" > "$ETC/release" || true
fi
read -r URL SHA < "$ETC/release"

# 2. Binary: download, verify, swap only when it changed.
CUR=$(sha256sum "$LIB/ow-relay" 2>/dev/null | cut -c1-64 || true)
CHANGED=0
if [ "$CUR" != "$SHA" ]; then
  curl -fsS --max-time 120 -o "$TMP/ow-relay" "$URL"
  [ "$(sha256sum "$TMP/ow-relay" | cut -c1-64)" = "$SHA" ] || { say "downloaded binary does not match the reviewed sha256"; exit 1; }
  [ -f "$LIB/ow-relay" ] && cp "$LIB/ow-relay" "$LIB/ow-relay.prev"
  install -m 0755 "$TMP/ow-relay" "$LIB/ow-relay"; CHANGED=1; say "binary updated"
else
  say "binary unchanged"
fi

# 3. TLS.
case "$TLS" in
  files) [ -s "$ETC/tls/fullchain.pem" ] && [ -s "$ETC/tls/privkey.pem" ] || { say "TLS files missing in $ETC/tls"; exit 1; };;
  auto) [ "${RELAY_PORT}" = 443 ] || { say "--tls auto needs RELAY_PORT=443"; exit 1; };;
  *) say "unknown --tls $TLS"; exit 64;;
esac

# 4. Units (capped) and watchdog; idempotent.
UNITS_CHANGED=0
put() { if ! cmp -s "$1" "$2" 2>/dev/null; then install -m 0644 "$1" "$2"; UNITS_CHANGED=1; fi; }
cat > "$TMP/ow-relay.service" <<UNIT
[Unit]
Description=OpenWises route relay
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=$ETC/relay.env
LoadCredential=centre-pub:$ETC/centre-pub
$( [ "$TLS" = files ] && printf 'LoadCredential=cert:%s/tls/fullchain.pem\nLoadCredential=key:%s/tls/privkey.pem\n' "$ETC" "$ETC" )
DynamicUser=yes
StateDirectory=ow-relay
RuntimeDirectory=ow-relay
RuntimeDirectoryMode=0755
ExecStart=/bin/sh -c 'exec $LIB/ow-relay -id "\$RELAY_ID" -listen "0.0.0.0:\$RELAY_PORT" $( [ "$TLS" = files ] && printf -- '-tls-cert "$CREDENTIALS_DIRECTORY/cert" -tls-key "$CREDENTIALS_DIRECTORY/key"' || printf -- '-acme-host "$RELAY_HOST" -acme-cache /var/lib/ow-relay/acme' ) -centre-pub "\$CREDENTIALS_DIRECTORY/centre-pub" -max-sessions "\$MAX_SESSIONS" -session-kbps "\$SESSION_KBPS" -per-ip-per-minute 60 -drain-file /run/ow-relay/drain'
Restart=on-failure
RestartSec=5
CPUQuota=15%
MemoryMax=64M
TasksMax=128
Nice=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
$( [ "$TLS" = auto ] && printf 'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n' || printf 'CapabilityBoundingSet=\n' )
[Install]
WantedBy=multi-user.target
UNIT
put "$TMP/ow-relay.service" /etc/systemd/system/ow-relay.service
[ "$UNITS_CHANGED" = 1 ] && systemctl daemon-reload
command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active" && ufw allow "${RELAY_PORT}/tcp" comment "ow-relay" >/dev/null || true
systemctl enable ow-relay >/dev/null 2>&1 || true
if [ "$CHANGED" = 1 ] || [ "$UNITS_CHANGED" = 1 ] || ! systemctl is-active -q ow-relay; then systemctl restart ow-relay; fi

# 5. Health check.
sleep 2
if [ -n "${RELAY_HOST:-}" ]; then
  CHECK="curl -fsS --max-time 10 --resolve $RELAY_HOST:$RELAY_PORT:127.0.0.1 https://$RELAY_HOST:$RELAY_PORT/healthz"
else
  CHECK="curl -fsSk --max-time 10 https://127.0.0.1:$RELAY_PORT/healthz"
fi
if $CHECK 2>/dev/null | grep -q '"ok":true'; then
  say "healthy: relay $RELAY_ID on :$RELAY_PORT"
else
  say "installed, but the health check failed: journalctl -u ow-relay"; exit 2
fi
