#!/usr/bin/env bash
# OpenWises node installer (one-command install, owner 2026-11-11).
#
# Run the command from the user centre (「下载与安装 / Downloads and
# installation」 -> 「安装节点 / Install a node」); it downloads this
# script, checks its sha256, and runs it with a single-use install code:
#
#   sudo bash ow-node.sh owi_<32 hex>
#
# This file is generated per release by scripts/build_node_release.py:
# @VERSION@, @ORIGIN@ and the bundle sha256 values are filled in there,
# so the bundle downloaded below is verified against hashes that came
# with the script the user already verified.
#
# Windows PCs (WSL2) and Macs (an Ubuntu VM) run it through
# node-windows.ps1 / node-mac.sh from the centre (/install/).
#
# What it installs (Linux, systemd, x86_64 or arm64; Debian 12+ / Ubuntu
# 22.04+ tested targets):
#   - account "openwises" (system user, home /var/lib/openwises, 0700),
#     its systemd user manager kept running (loginctl enable-linger)
#   - /opt/openwises/releases/<version> (bundle) and /opt/openwises/current
#   - user units: openwises-gateway, openwises-modproxy (+ .path/.service
#     pair that restarts it when the sharer price file changes),
#     openwises-instance-web, openwises-agent; the agent adds the
#     connector (tunnel) unit itself after the owner confirms
#   - Claude Code, pinned version + SHA-256 from Anthropic's release host
#     (/opt/openwises/claude-code/<version>, /usr/local/bin/claude)
#   - cloud workspace (on by default; selling seats needs it): code-server
#     (bundled .deb), every pinned root job and worker under
#     /usr/local/lib/openwises/jobs, their sudoers rule, and once the node
#     has its hostname the IDE job configurations; the switch is turned on
#     through the instance's own (audited) one-shot, which also allows
#     desktop connections for the site
#
# Repair mode, no install code (owner 2026-11-13): on an installed node
#
#   sudo bash ow-node.sh --enable-workspaces
#
# Automatic updates (owner 2026-11-14): node.sh --auto-update [--now], run
# by the root timer it installs; see "Automatic update" below.
#
# installs whatever the cloud workspace still lacks (same steps, nothing
# twice) and turns the 设置 → 「云端工作区」 switch on when it ends.
# Then it trades the install code for the agent configuration, starts the
# agent's "connect" and prints the confirmation link the owner opens in
# the signed-in browser. Re-running on an installed node only refreshes
# the code (release, units); data, keys and the agent state are kept, and
# the install code may then be left out.
#
# Checks first (1.0.13, owner 2026-11-21 「先检测本地环境，没有的弥补，有的跳过」):
# every install and update starts with one line per check, ✓ (fine),
# 已修复 / repaired (it was missing and this script fixed it), 跳过 /
# skipped (already in place), 提示 / note (worth knowing, never a stop:
# network problems are notes, owners never have to touch routers), ✗
# (cannot go on, with the reason). With OPENWISES_MACHINE=1 (OpenWises
# Desktop and the Windows / Mac installers) also machine lines:
#   OWCHECK node.<check> <ok|repaired|skipped|warn|failed> <english detail>
#   OWLINK <confirmation url>
#   OWDONE <connected|pending|failed>
#
# Removing a node from a Linux server (after 删除节点 under 我的节点):
#   sudo bash ow-node.sh --uninstall --yes
#
# Optional settings (environment): OPENWISES_SSH_HOST / OPENWISES_SSH_PORT,
# the address and port buyers use for direct workspace SSH (default: none,
# Desktop goes through /market/channel; port 22); OPENWISES_BUNDLE_DIR, a root-only
# directory that caches the bundle (the container edition keeps it on its
# state volume; a cached bundle is used only when its sha256 matches).
set -euo pipefail
umask 077

VERSION="@VERSION@"
ORIGIN="${OPENWISES_ORIGIN:-@ORIGIN@}"
SHA_AMD64="@SHA_AMD64@"
SHA_ARM64="@SHA_ARM64@"

ACCOUNT=openwises
HOME_DIR=/var/lib/openwises
DATA_DIR=$HOME_DIR/data
CONFIG_DIR=$HOME_DIR/config
AGENT_DIR=$HOME_DIR/agent
UNIT_DIR=$HOME_DIR/.config/systemd/user
ENV_DIR=$HOME_DIR/.config/openwises
ROOT=/opt/openwises
JOBS=/usr/local/lib/openwises/jobs
PRICES=$DATA_DIR/modproxy-prices.json

# run_as <user> <command...>: root runs a command as the service account
# with setpriv (no PAM: no sudo or runuser session / auth lines in the
# journal), in the clean environment sudo -H gave; sudo only without setpriv.
run_as() {
  local u="$1" h g; shift
  h="$(getent passwd "$u" | cut -d: -f6 || true)"; g="$(id -g "$u" 2>/dev/null || true)"
  if command -v setpriv >/dev/null 2>&1 && [[ -n "$g" ]]; then
    setpriv --reuid="$u" --regid="$g" --init-groups -- env -i HOME="${h:-/}" USER="$u" LOGNAME="$u" SHELL=/bin/sh LANG="${LANG:-C.UTF-8}" \
      PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$@"
  else
    sudo -u "$u" -H "$@"
  fi
}
# Machine mode (OPENWISES_MACHINE=1, Desktop and the host scripts): a
# bilingual "English / 中文" line goes out as "OWSAY <中文>\t<english>" so
# the reader can show one language; other lines stay as they are.
say() {
  local s="$*" a b
  if [[ "${MACHINE_LINES:-}" == 1 && "$s" == *" / "* ]]; then
    a="${s%% / *}"; b="${s#* / }"
    if [[ "$a" != *[![:ascii:]]* && "$b" == *[![:ascii:]]* ]]; then printf 'OWSAY %s\t%s\n' "$b" "$a"; return 0; fi
    if [[ "$a" == *[![:ascii:]]* && "$b" != *[![:ascii:]]* ]]; then printf 'OWSAY %s\t%s\n' "$a" "$b"; return 0; fi
  fi
  printf '%s\n' "$s"
}

# Hosts that sleep or go offline (WSL on a Windows PC, a VM on a Mac or
# another desktop VM app, a laptop): one reminder line at the end, never
# a refusal. The Windows / Mac installers set OPENWISES_HOST_KIND
# (OPENWISES_SYSROOT only points tests at a fake /proc and /sys).
host_kind() {
  local root="${OPENWISES_SYSROOT:-}" virt="" t="" b=""
  case "${OPENWISES_HOST_KIND:-}" in
    windows-wsl|mac-vm) printf '%s' "$OPENWISES_HOST_KIND"; return ;;
  esac
  if grep -qi microsoft "$root/proc/sys/kernel/osrelease" 2>/dev/null; then printf windows-wsl; return; fi
  [[ -z "$root" ]] && virt="$(systemd-detect-virt --vm 2>/dev/null || true)"
  case "$virt" in oracle|parallels|apple) printf desktop-vm; return ;; esac
  for b in "$root"/sys/class/power_supply/BAT*; do [[ -e "$b" ]] && { printf laptop; return; }; done
  t="$(cat "$root/sys/class/dmi/id/chassis_type" 2>/dev/null || true)"
  case "$t" in 8|9|10|14|31|32) printf laptop ;; esac
}
host_note() {
  case "$(host_kind)" in
    windows-wsl) say "Note: this node runs in WSL on a Windows PC. Keep the PC on, awake and online, or buyers cannot use it; for long-term seat sales use an always-on Linux server. / 提示：节点运行在 Windows 电脑的 WSL 中，电脑需保持开机、不睡眠、联网，否则使用者无法使用；长期卖席位建议用一直开机的 Linux 服务器。" ;;
    mac-vm|desktop-vm) say "Note: this node runs in a VM on a personal computer. Keep the computer on, awake and online, or buyers cannot use it; for long-term seat sales use an always-on Linux server. / 提示：节点运行在个人电脑的虚拟机中，电脑需保持开机、不睡眠、联网，否则使用者无法使用；长期卖席位建议用一直开机的 Linux 服务器。" ;;
    laptop) say "Note: this looks like a laptop. Keep it on, awake and online, or buyers cannot use the node; for long-term seat sales use an always-on Linux server. / 提示：这台机器像是笔记本，需保持开机、不睡眠、联网，否则使用者无法使用；长期卖席位建议用一直开机的 Linux 服务器。" ;;
  esac
}
MACHINE_LINES="${OPENWISES_MACHINE:-}"
owdone() { [[ "$MACHINE_LINES" == 1 ]] && printf 'OWDONE %s\n' "$1"; return 0; }
# Owner API (1.0.15, owner-api-spec.md): OpenWises Desktop on this machine
# reads the owner key and the loopback port. The key is never printed.
owowner() { [[ "$MACHINE_LINES" == 1 ]] && printf 'OWOWNER port=%s\n' "$1"; return 0; }
OWNER_KEY_HOST="${OW_OWNER_KEY_FILE:-/etc/openwises/owner-api.key}"
OWNER_KEY_MOUNT=/run/openwises-host/owner-api.key
# owner_key_ensure <file> <owner>: 32 random bytes (base64url) in a 0600
# file, created once and kept across updates.
owner_key_ensure() {
  local f="$1" o="$2" t
  if [[ -s "$f" && ! -L "$f" ]]; then chown "$o" "$f" 2>/dev/null || true; chmod 0600 "$f"; return 0; fi
  install -d -m 0755 "$(dirname "$f")"
  t="$(mktemp "$(dirname "$f")/.owner-key.XXXXXX")"
  head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > "$t"
  chown "$o" "$t" 2>/dev/null || true; chmod 0600 "$t"
  mv -f "$t" "$f"
}
die() { printf 'OpenWises: %s\n' "$*" >&2; owdone failed; exit 1; }
# step <id> <ok|repaired|skipped|warn|failed> <english> <chinese>
step() {
  local mark
  case "$2" in
    ok) mark="✓" ;; repaired) mark="已修复 / repaired" ;; skipped) mark="跳过 / skipped" ;;
    warn) mark="提示 / note" ;; *) mark="✗" ;;
  esac
  if [[ "$MACHINE_LINES" == 1 ]]; then
    # one row per check: "OWCHECK <id> <status> <english>\t<中文>"
    printf 'OWCHECK %s %s %s\t%s\n' "$1" "$2" "$(printf '%s' "$3" | tr -d '\r\n\t')" "$(printf '%s' "$4" | tr -d '\r\n\t')"
  else
    say "[$mark] $4 / $3"
  fi
  return 0
}

# ---- Automatic update (owner 2026-11-14 「做自动更新」) ----------------------
# node.sh installs a copy of itself as /usr/local/lib/openwises/node-update/node.sh
# and four root units: openwises-node-update.timer (every 10 minutes) runs
#
#   node.sh --auto-update          once a day, at a minute drawn from the
#                                  machine id and the date inside the owner's
#                                  window (设置 → 自动更新, default 03:00-05:00
#                                  node-local), only while it is on
#   node.sh --auto-update --now    「立即检查」 (the instance web leaves
#                                  <data>/node-update/check-now; a .path unit)
#
# One run: fetch $ORIGIN/install/latest.json, check its ed25519 signature
# (message "openwises-node-release-v1\n<version>\n<installer sha256>\n")
# with the key pinned below AND with the installed agent's own pinned key,
# go on only for a newer version, download that node.sh and check its
# sha256, keep the current release tree, binaries, units and settings,
# then run the new node.sh exactly like an owner on an installed node (no
# install code; identity, data and keys stay). Afterwards the node checks
# itself (services active, /healthz, the proof path, the agent's new
# heartbeat, the API refusing a request without a key); on any failure it
# puts everything back, restarts, and records why. A version that was
# rolled back is not tried again by the daily run (「立即检查」 does).
# Only one install or update runs at a time (flock on $NODE_LOCK; a manual
# run waits for it). Log: /var/lib/openwises-node-update/update.log.
# Container edition: updates come with a new image (nothing installed).
RELEASE_KEY="@RELEASE_KEY@"
NODE_LOCK=/run/lock/openwises-node.lock
UPD_STATE=/var/lib/openwises-node-update
UPD_LIB=/usr/local/lib/openwises/node-update
CONTAINER_MARK=/usr/local/share/openwises-container/VERSION

auto_update() {
  local now_mode="$1"
  [[ "$(id -u)" == 0 ]] || die "run as root."
  local account=openwises home=/var/lib/openwises
  local agent="$home/agent" nu="$home/data/node-update"
  local log="$UPD_STATE/update.log" T cur rel_prev reason="" ver="" isha=""
  install -d -m 0700 -o root -g root "$UPD_STATE"
  if [[ -f "$log" ]] && (( $(stat -c %s "$log") > 2097152 )); then mv -f "$log" "$log.1"; fi
  ulog() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$log"; }
  [[ -e "$CONTAINER_MARK" ]] && { ulog "container edition: updates come with a new image"; return 0; }
  if [[ ! -e /opt/openwises/current ]] && command -v docker >/dev/null && docker inspect "$CTR_NAME" >/dev/null 2>&1; then
    host_auto_update "$now_mode"; return 0
  fi
  [[ -s "$agent/config.json" && -f /opt/openwises/current/VERSION ]] || { ulog "no installed node in the standard layout"; return 0; }
  id "$account" >/dev/null 2>&1 || return 0
  exec 9>>"$NODE_LOCK"
  if [[ "$now_mode" == now ]]; then flock -w 3600 9 || { ulog "lock busy"; return 0; }
  else flock -n 9 || { ulog "another install or update is running"; return 0; }; fi
  export OPENWISES_NODE_LOCK_HELD=1
  acct() { run_as "$account" "$@"; }
  ucl() { systemctl --user -M "$account@" "$@"; }
  T="$(mktemp -d)"; trap 'rm -rf "${T:-}"; trap - RETURN' RETURN
  [[ "$now_mode" == now ]] && acct rm -f "$nu/check-now"
  acct mkdir -p -m 0700 "$nu"
  # json value of a root-owned copy (sqlite3 is installed by node.sh)
  jx() { sqlite3 :memory: "SELECT json_extract(CAST(readfile('$1') AS TEXT), '$2');" 2>/dev/null | head -n1; }
  cur="$(tr -cd '0-9.' < /opt/openwises/current/VERSION)"
  # owner settings (written by the instance web as the account)
  local enabled=1 ws=180 we=300 v
  if acct test -f "$nu/settings.json"; then
    acct head -c 4096 "$nu/settings.json" > "$T/settings.json" 2>/dev/null || true
    [[ "$(jx "$T/settings.json" '$.enabled')" == 0 ]] && enabled=0
    v="$(jx "$T/settings.json" '$.window_start')"; [[ "$v" =~ ^([01][0-9]|2[0-3]):([0-5][0-9])$ ]] && ws=$((10#${BASH_REMATCH[1]} * 60 + 10#${BASH_REMATCH[2]}))
    v="$(jx "$T/settings.json" '$.window_end')"; [[ "$v" =~ ^([01][0-9]|2[0-3]):([0-5][0-9])$ ]] && we=$((10#${BASH_REMATCH[1]} * 60 + 10#${BASH_REMATCH[2]}))
    (( we > ws )) || { ws=180; we=300; }
  fi
  # status.json for the instance web and the agent: built from root state
  write_status() { # running(0|1) check_result
    local last="" chk=""
    [[ -s "$UPD_STATE/last.json" ]] && last=",\"last\":$(cat "$UPD_STATE/last.json")"
    [[ -s "$UPD_STATE/check.json" ]] && chk=",\"check\":$(cat "$UPD_STATE/check.json")"
    local c; c="$(tr -cd '0-9.' < /opt/openwises/current/VERSION)"
    printf '{"schema_version":1,"installed":true,"auto_update":%s,"window_start":"%02d:%02d","window_end":"%02d:%02d","current":"%s","running":%s%s%s}\n' \
      "$([[ $enabled == 1 ]] && echo true || echo false)" $((ws / 60)) $((ws % 60)) $((we / 60)) $((we % 60)) "$c" \
      "$([[ $1 == 1 ]] && echo true || echo false)" "$chk" "$last" | acct tee "$nu/.status.json.new" >/dev/null && acct mv -f "$nu/.status.json.new" "$nu/status.json"
  }
  record_check() { # result latest
    printf '{"at":%s,"result":"%s","latest":"%s"}' "$(date +%s)" "$1" "$2" > "$UPD_STATE/check.json"
  }
  record_last() { # result from to reason
    printf '{"result":"%s","from":"%s","to":"%s","at":%s,"reason":"%s"}' "$1" "$2" "$3" "$(date +%s)" "$4" > "$UPD_STATE/last.json"
    ulog "result $1 $2 -> $3 ${4:-}"
  }
  if [[ "$now_mode" != now ]]; then
    local today mins slot seed
    today="$(date +%F)"
    if [[ "$enabled" != 1 ]]; then
      acct grep -q '"auto_update":false' "$nu/status.json" 2>/dev/null || write_status 0
      return 0
    fi
    [[ "$(cat "$UPD_STATE/last-day" 2>/dev/null)" == "$today" ]] && return 0
    mins=$((10#$(date +%H) * 60 + 10#$(date +%M)))
    seed="$(printf '%s %s' "$(cat /etc/machine-id 2>/dev/null)" "$today" | cksum | cut -d' ' -f1)"
    slot=$((ws + seed % (we - ws)))
    (( mins >= slot && mins < we )) || return 0
    echo "$today" > "$UPD_STATE/last-day"
  fi
  ulog "check (current $cur, ${now_mode:-daily})"
  write_status 1
  # the node must be connected: an unconfirmed node is the installer's job
  if ! acct /opt/openwises/current/bin/openwises-agent status --config "$agent/config.json" --state-dir "$agent" 2>/dev/null | grep -q '"state":"ready"'; then
    record_check not_connected ""; write_status 0; ulog "skip: the node is not connected"; return 0
  fi
  local origin="$ORIGIN"
  if [[ -f /etc/openwises/node-update.env ]]; then # root-only override (tests)
    v="$(grep -E '^OPENWISES_ORIGIN=https://[a-z0-9.-]+$' /etc/openwises/node-update.env | tail -n1 | cut -d= -f2)"
    [[ -n "$v" ]] && origin="$v"
  fi
  fail_check() { record_check "$1" "${2:-}"; write_status 0; ulog "check failed: $1"; }
  if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 --max-filesize 1048576 -o "$T/latest.json" "$origin/install/latest.json"; then
    fail_check download; return 0
  fi
  ver="$(jx "$T/latest.json" '$.version')"; isha="$(jx "$T/latest.json" '$.installer_sha256')"
  local sig alg
  sig="$(jx "$T/latest.json" '$.signature.sig')"; alg="$(jx "$T/latest.json" '$.signature.alg')"
  if ! [[ "$ver" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$ && "$isha" =~ ^[0-9a-f]{64}$ && "$alg" == ed25519 && "$sig" =~ ^[A-Za-z0-9+/]{86}==$ ]]; then
    fail_check signature; return 0
  fi
  printf 'openwises-node-release-v1\n%s\n%s\n' "$ver" "$isha" > "$T/msg"
  printf '%s' "$sig" | base64 -d > "$T/sig" 2>/dev/null
  printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$RELEASE_KEY" > "$T/key.pem"
  if ! openssl pkeyutl -verify -pubin -inkey "$T/key.pem" -rawin -in "$T/msg" -sigfile "$T/sig" >/dev/null 2>&1; then
    fail_check signature; return 0
  fi
  if [[ "$(/opt/openwises/current/bin/openwises-agent release-verify "$T/latest.json" 2>/dev/null)" != "ok $ver $isha" ]]; then
    fail_check signature; return 0
  fi
  if [[ "$ver" == "$cur" || "$(printf '%s\n%s\n' "$cur" "$ver" | sort -V | tail -n1)" != "$ver" ]]; then
    record_check up_to_date "$ver"; write_status 0; ulog "up to date ($cur, served $ver)"; return 0
  fi
  if [[ "$now_mode" != now && "$(cat "$UPD_STATE/bad-version" 2>/dev/null)" == "$ver" ]]; then
    record_check skipped "$ver"; write_status 0; ulog "skip $ver: it was rolled back before"; return 0
  fi
  if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 --max-filesize 4194304 -o "$T/node.sh" "$origin/install/node.sh" \
      || ! echo "$isha  $T/node.sh" | sha256sum -c --quiet - >/dev/null 2>&1 || ! grep -qx "VERSION=\"$ver\"" "$T/node.sh"; then
    record_check download "$ver"; record_last failed "$cur" "$ver" download; write_status 0; return 0
  fi
  record_check update "$ver"
  # keep what the new release replaces
  local B="$UPD_STATE/backup" was_seq
  rm -rf "$B"; install -d -m 0700 "$B"
  rel_prev="$(readlink -f /opt/openwises/current)"
  cp -a /usr/local/bin/openwises-gateway "$B/openwises-gateway"
  readlink /usr/local/bin/claude > "$B/claude.link" || true
  cp -a /etc/sudoers.d/openwises "$B/sudoers"
  tar -C "$home" -cpf "$B/account.tar" .config/systemd/user .config/openwises agent/config.json
  cp -a "$UPD_LIB/node.sh" "$B/updater-node.sh"
  for u in /etc/systemd/system/openwises-node-update*; do cp -a "$u" "$B/"; done
  was_seq="$(acct /opt/openwises/current/bin/openwises-agent status --config "$agent/config.json" --state-dir "$agent" 2>/dev/null | grep -o '"last_heartbeat_sequence":[0-9]*' | cut -d: -f2)"
  ulog "update $cur -> $ver (previous tree $rel_prev)"
  local ok=1
  if ! timeout 10800 env OPENWISES_NODE_LOCK_HELD=1 OPENWISES_ORIGIN="$origin" bash "$T/node.sh" >> "$log" 2>&1; then
    ok=0; reason=install
  fi
  # self check (two passes in a row, up to 7 minutes)
  node_check() {
    local u c s
    for u in openwises-gateway openwises-modproxy openwises-instance-web openwises-agent; do
      ucl is-active --quiet "$u.service" || { reason=units; return 1; }
    done
    c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:8765/healthz)"; [[ "$c" == 200 ]] || { reason=healthz; return 1; }
    # the proof path answers only for the node's own public name (none
    # yet before the owner's network consent: nothing to check then)
    s="$(acct sqlite3 :memory: "SELECT json_extract(CAST(readfile('$agent/credentials.json') AS TEXT), '\$.connector_hostname');" 2>/dev/null | head -n1)"
    if [[ "$s" =~ ^[a-z0-9.-]{1,253}$ ]]; then
      c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: $s" http://127.0.0.1:8765/.well-known/openwises/health)"; [[ "$c" == 200 ]] || { reason=proof; return 1; }
    fi
    s="$(acct /opt/openwises/current/bin/openwises-agent status --config "$agent/config.json" --state-dir "$agent" 2>/dev/null)"
    [[ "$s" == *'"state":"ready"'* ]] || { reason=agent; return 1; }
    c="$(printf '%s' "$s" | grep -o '"last_heartbeat_sequence":[0-9]*' | cut -d: -f2)"
    [[ -z "$was_seq" || ( -n "$c" && "$c" -gt "$was_seq" ) ]] || { reason=agent; return 1; }
    # workspaces: the node web's SSH port must be one sshd listens on (else
    # every Desktop channel fails while the node looks healthy)
    local sp sps
    sp="$(grep -m1 '^PLATFORM_SSH_PORT=' "$home/.config/openwises/instance-web.env" 2>/dev/null | cut -d= -f2)"
    sps="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ')"
    if [[ -n "$sp" && -n "$sps" && " $sps" != *" $sp "* ]]; then reason=sshport; return 1; fi
    c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X POST -H 'Content-Type: application/json' --data '{}' http://127.0.0.1:3427/v1/messages)"
    [[ "$c" == 401 ]] || { reason=modproxy; return 1; }
    return 0
  }
  check_twice() {
    local end=$(( $(date +%s) + ${1:-420} )) passes=0
    while (( $(date +%s) < end )); do
      if node_check; then passes=$((passes + 1)); (( passes >= 2 )) && { reason=""; return 0; }
      else passes=0; fi
      sleep 10
    done
    return 1
  }
  if [[ "$ok" == 1 ]] && ! check_twice 420; then ok=0; fi
  if [[ "$ok" == 1 ]]; then
    # the new release may have rewritten user units after its own reload
    # (pilot node 1.0.20: "unit file ... changed on disk"): reload the service
    # account's manager once more so nothing runs on a stale unit
    ucl daemon-reload >/dev/null 2>&1 || true
    record_last updated "$cur" "$ver" ""; rm -f "$UPD_STATE/bad-version"; write_status 0; return 0
  fi
  local why="$reason"
  ulog "self check failed ($why): rolling back to $rel_prev"
  ln -sfn "$rel_prev" /opt/openwises/current.new && mv -T /opt/openwises/current.new /opt/openwises/current
  install -m 0755 -o root -g root "$B/openwises-gateway" /usr/local/bin/openwises-gateway.new && mv -f /usr/local/bin/openwises-gateway.new /usr/local/bin/openwises-gateway
  if [[ -s "$B/claude.link" ]]; then ln -sfn "$(cat "$B/claude.link")" /usr/local/bin/claude.new && mv -T /usr/local/bin/claude.new /usr/local/bin/claude; fi
  install -m 0440 -o root -g root "$B/sudoers" /etc/sudoers.d/.openwises.new && mv -f /etc/sudoers.d/.openwises.new /etc/sudoers.d/openwises
  rm -rf "$home/.config/systemd/user" "$home/.config/openwises"
  tar -C "$home" -xpf "$B/account.tar"
  install -m 0755 -o root -g root "$B/updater-node.sh" "$UPD_LIB/node.sh.new" && mv -f "$UPD_LIB/node.sh.new" "$UPD_LIB/node.sh"
  rm -f /etc/systemd/system/openwises-node-update*; cp -a "$B"/openwises-node-update* /etc/systemd/system/
  systemctl daemon-reload
  ucl daemon-reload
  ucl restart openwises-gateway.service openwises-modproxy.service openwises-modproxy-prices.path openwises-instance-web.service openwises-agent.service || true
  echo "$ver" > "$UPD_STATE/bad-version"
  reason=""
  if check_twice 420; then record_last rolled_back "$cur" "$ver" "$why"
  else record_last rolled_back "$cur" "$ver" rollback_failed; ulog "after the rollback: ${reason:-?} still failing"; fi
  write_status 0
  return 0
}

# Installs this script as the updater and its root units (fresh installs
# and upgrades). The container edition only reports its version.
install_updater() {
  local self="${BASH_SOURCE[0]}" nu="$DATA_DIR/node-update"
  if [[ "${HOST_MODE:-0}" == 1 ]]; then
    # container host: the node admin's files live in the container's volume
    nu="$(docker volume inspect -f '{{.Mountpoint}}' "$CTR_NAME")/openwises/data/node-update"
    install -d -m 0700 -o 990 -g 990 "$nu"
    printf '{"schema_version":1,"installed":true,"mode":"container-host","auto_update":true,"window_start":"03:00","window_end":"05:00","current":"%s","running":false}\n' "$VERSION" > "$nu/.status.json.new"
    chown 990:990 "$nu/.status.json.new"; chmod 0600 "$nu/.status.json.new"; mv -f "$nu/.status.json.new" "$nu/status.json"
  else
    as_acct mkdir -p -m 0700 "$nu"
  fi
  if [[ -e "$CONTAINER_MARK" ]]; then
    printf '{"schema_version":1,"installed":false,"mode":"container","auto_update":false,"current":"%s"}\n' "$VERSION" \
      | as_acct tee "$nu/.status.json.new" >/dev/null && as_acct mv -f "$nu/.status.json.new" "$nu/status.json"
    return 0
  fi
  if [[ ! -f "$self" ]] || ! grep -qx "VERSION=\"$VERSION\"" "$self"; then
    say "Note: automatic updates were not set up (run node.sh from a downloaded file). / 提示：未设置自动更新（请先下载 node.sh 再运行）。"
    return 0
  fi
  install -d -m 0755 -o root -g root "$UPD_LIB"
  install -m 0755 -o root -g root "$self" "$UPD_LIB/node.sh.new" && mv -f "$UPD_LIB/node.sh.new" "$UPD_LIB/node.sh"
  cat > /etc/systemd/system/openwises-node-update.service <<UNIT
# OpenWises node: daily automatic update check (node.sh --auto-update).
[Unit]
Description=OpenWises node automatic update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $UPD_LIB/node.sh --auto-update
TimeoutStartSec=11400
UNIT
  cat > /etc/systemd/system/openwises-node-update.timer <<UNIT
# OpenWises node: the update check runs every 10 minutes; it acts once a day
# inside the owner's update window (设置 → 自动更新).
[Unit]
Description=OpenWises node automatic update (timer)

[Timer]
OnCalendar=*:0/10
RandomizedDelaySec=60

[Install]
WantedBy=timers.target
UNIT
  cat > /etc/systemd/system/openwises-node-update-now.service <<UNIT
# OpenWises node: 「立即检查」 from the node admin.
[Unit]
Description=OpenWises node update check now
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $UPD_LIB/node.sh --auto-update --now
TimeoutStartSec=11400
UNIT
  cat > /etc/systemd/system/openwises-node-update-now.path <<UNIT
# OpenWises node: the node admin leaves check-now for 「立即检查」.
[Unit]
Description=OpenWises node update check request

[Path]
PathExists=$nu/check-now
Unit=openwises-node-update-now.service

[Install]
WantedBy=paths.target
UNIT
  chmod 0644 /etc/systemd/system/openwises-node-update*
  systemctl daemon-reload
  systemctl enable --now openwises-node-update.timer openwises-node-update-now.path >/dev/null 2>&1 || say "Note: automatic updates could not be switched on. / 提示：自动更新未能启用。"
}

# ---- Checks before installing or updating (1.0.13) ---------------------------
# Read-only except: nothing. Packages, linger, sshd and the clock are
# repaired where they are installed (steps below), each with its own line.
# --- release-prune.sh (verbatim copy; scripts/test_release_prune.py checks it) ---
release_in_use() {
  local root="$1" v="$2"; shift 2
  local ref="$root/releases/$v/" d p exe
  for d in "$@"; do
    [[ -d "$d" ]] || continue
    grep -rqsF -- "$ref" "$d" && return 0
  done
  for p in "${PROC_ROOT:-/proc}"/[0-9]*; do
    exe="$(readlink "$p/exe" 2>/dev/null || true)"
    [[ "$exe" == "$ref"* ]] && return 0
    tr '\0' ' ' < "$p/cmdline" 2>/dev/null | grep -qF -- "$ref" && return 0
  done
  return 1
}

# prune_releases <root> <keep> [unit dirs...]: prints each removed version.
prune_releases() {
  local root="$1" keep="$2"; shift 2
  local cur v n=0
  [[ -L "$root/current" && -d "$root/current" ]] || return 0  # no current release: remove nothing
  cur="$(basename "$(readlink -f "$root/current")")"
  while read -r v; do
    [[ -n "$v" && -d "$root/releases/$v" ]] || continue
    n=$((n + 1))
    [[ "$v" == "$cur" || "$n" -le "$keep" ]] && continue
    release_in_use "$root" "$v" "$@" && continue
    rm -rf -- "${root:?}/releases/$v" && echo "$v"
  done < <(ls -1 "$root/releases" 2>/dev/null | sort -rV)
}

# drop_old_bundles <cache dir> <keep file>: removes other cached node bundles
# (and unfinished .part downloads); prints each removed name. Node 1.0.31:
# an update on a nearly full disk frees this space before it gives up.
drop_old_bundles() {
  local dir="$1" keep="$2" f
  [[ -d "$dir" ]] || return 0
  for f in "$dir"/openwises-node-*-linux-*.tar.gz "$dir"/openwises-node-*-linux-*.tar.gz.part; do
    [[ -f "$f" && ! -L "$f" ]] || continue
    [[ "$(basename "$f")" == "$keep" ]] && continue
    rm -f -- "$f" && basename "$f"
  done
}
# --- end release-prune.sh ---

preflight() {
  local id ver pretty
  # shellcheck disable=SC1091
  id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
  ver="$(. /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-}")"
  pretty="$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-Linux}")"
  case "$id" in
    debian) if [[ "${ver%%.*}" =~ ^[0-9]+$ ]] && (( ${ver%%.*} >= 12 )); then step node.os ok "$pretty" "$pretty"
            else step node.os warn "$pretty is older than the tested Debian 12" "$pretty 早于已测试的 Debian 12"; fi ;;
    ubuntu) if [[ "${ver%%.*}" =~ ^[0-9]+$ ]] && (( ${ver%%.*} >= 22 )); then step node.os ok "$pretty" "$pretty"
            else step node.os warn "$pretty is older than the tested Ubuntu 22.04" "$pretty 早于已测试的 Ubuntu 22.04"; fi ;;
    *) step node.os warn "$pretty is not a tested system (Debian 12+ or Ubuntu 22.04+)" "$pretty 不是已测试的系统（Debian 12+ 或 Ubuntu 22.04+）" ;;
  esac
  step node.arch ok "$ARCH" "$ARCH"
  # Disk: the bundle, its unpacked release, code-server and the IDE extension template.
  # Node 1.0.31: an update of an installed node needs about 1.3 GB (bundle + one
  # release tree); when it is short it first removes release trees nothing uses
  # (keeping the current and the newest two) and other cached bundles, so a
  # nearly full node can still update itself. A fresh install keeps the 2 GB rule.
  local d kb min="" need=$((2 * 1024 * 1024)) upd=0 freed
  [[ -s "$AGENT_DIR/config.json" && -e "$ROOT/current" ]] && { upd=1; need=$((1300 * 1024)); }
  disk_min() {
    min=""
    for d in /opt /var/lib; do
      [[ -d "$d" ]] || d=/
      kb="$(df -Pk "$d" 2>/dev/null | awk 'NR==2{print $4}' || true)"
      [[ "$kb" =~ ^[0-9]+$ ]] || continue
      if [[ -z "$min" || "$kb" -lt "$min" ]]; then min="$kb"; fi
    done
  }
  disk_min
  if [[ "$upd" == 1 && -n "$min" ]] && (( min < need )); then
    freed="$( { prune_releases "$ROOT" 2 /etc/systemd/system "$UNIT_DIR"; drop_old_bundles "${OPENWISES_BUNDLE_DIR:-/var/cache/openwises-node}" "openwises-node-$VERSION-linux-$ARCH.tar.gz"; } 2>/dev/null | tr '\n' ' ')"
    disk_min
    step node.disk_cleanup ok "freed space for the update: ${freed:-nothing to remove}" "为更新腾出空间：${freed:-没有可删除的内容}"
  fi
  if [[ -z "$min" ]]; then step node.disk warn "free disk space could not be read" "无法读取剩余磁盘空间"
  elif (( min < need )); then
    step node.disk failed "only $((min / 1024)) MB free; at least $((need / 1024)) MB is needed" "仅剩 $((min / 1024)) MB，至少需要 $((need / 1024)) MB"
    die "not enough disk space: free at least $((need / 1024)) MB under /opt and /var/lib, then run the same command again. / 磁盘空间不足：请在 /opt 和 /var/lib 下腾出至少 $((need / 1024)) MB，再重新运行同一命令。"
  elif (( min < 5 * 1024 * 1024 )); then step node.disk warn "$((min / 1024 / 1024)) GB free; 5 GB or more is better for seats" "剩余 $((min / 1024 / 1024)) GB，卖席位建议 5 GB 以上"
  else step node.disk ok "$((min / 1024 / 1024)) GB free" "剩余 $((min / 1024 / 1024)) GB"; fi
  local mem
  mem="$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || true)"
  if [[ ! "$mem" =~ ^[0-9]+$ ]]; then step node.memory warn "memory size could not be read" "无法读取内存大小"
  elif (( mem < 1536 * 1024 )); then step node.memory warn "$((mem / 1024)) MB memory; seats may be slow below 2 GB" "内存 $((mem / 1024)) MB，低于 2 GB 时席位可能较慢"
  else step node.memory ok "$(( (mem + 524288) / 1048576 )) GB memory" "内存 $(( (mem + 524288) / 1048576 )) GB"; fi
  # Local ports of the node services: free, or already ours.
  local port busy="" who pid ours
  ours="$(id -u "$ACCOUNT" 2>/dev/null || echo none)"
  if [[ "${HOST_MODE:-0}" == 1 ]]; then
    step node.ports skipped "the node's ports stay inside its container" "节点端口在容器内"
  elif command -v ss >/dev/null; then
    for port in 8765 3425 3427; do
      pid="$(ss -Hltnp "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | head -n1 | cut -d= -f2 || true)"
      [[ -n "$pid" ]] || continue
      who="$(awk '/^Uid:/{print $2}' "/proc/$pid/status" 2>/dev/null || true)"
      [[ "$who" == "$ours" ]] || busy+="${busy:+, }$port ($(tr -cd '[:alnum:]._-' < "/proc/$pid/comm" 2>/dev/null || true))"
    done
    if [[ -n "$busy" ]]; then
      step node.ports failed "port $busy is used by another program" "端口 $busy 已被其他程序占用"
      die "ports the node needs are in use: $busy. Stop that program, then run the same command again. / 节点需要的端口被占用：$busy。请停止该程序后重新运行同一命令。"
    fi
    step node.ports ok "8765, 3425 and 3427 are free for the node" "8765、3425、3427 端口可用"
  else
    step node.ports skipped "ports not checked (no ss command)" "未检查端口（缺少 ss 命令）"
  fi
  # Containers: the node runs on the host itself; the container edition has its own image.
  local virt
  virt="$(systemd-detect-virt --container 2>/dev/null || true)"
  if [[ -e "$CONTAINER_MARK" ]]; then step node.container skipped "OpenWises container edition" "OpenWises 容器版"
  elif [[ -n "$virt" && "$virt" != none && "$virt" != wsl ]]; then step node.container warn "running inside a $virt container; seats need a full server or VM" "运行在 $virt 容器中；卖席位需要完整的服务器或虚拟机"
  elif [[ "${HOST_MODE:-0}" == 1 ]]; then
    if command -v docker >/dev/null 2>&1; then step node.container ok "runs as the OpenWises container under Docker" "以 OpenWises 容器运行在 Docker 中"
    else step node.container warn "Docker Engine is not installed yet; it is installed next" "尚未安装 Docker Engine，接下来自动安装"; fi
  else step node.container ok "runs directly on this server (Docker or Podman not needed)" "直接运行在本机（不需要 Docker 或 Podman）"; fi
  # Egress: notes only (never a stop, nothing for the owner to change on a router).
  local bad="" host
  if ! command -v curl >/dev/null; then
    step node.egress skipped "network checked after curl is installed" "安装 curl 后再检查网络"
  else
  for host in "${ORIGIN#https://}" downloads.claude.ai open-vsx.org; do
    curl -s -o /dev/null --max-time 10 --proto '=https' "https://$host/" || bad+="${bad:+, }$host"
  done
  timeout 6 bash -c 'exec 3<>/dev/tcp/region1.v2.argotunnel.com/7844' 2>/dev/null || bad+="${bad:+, }Cloudflare tunnel (port 7844)"
  if [[ -n "$bad" ]]; then step node.egress warn "cannot reach $bad now; the install retries, and the node uses other paths when it can" "暂时无法访问 $bad；安装会重试，节点会尽量改用其他线路"
  else step node.egress ok "OpenWises, Claude Code, Open VSX and Cloudflare are reachable" "可访问 OpenWises、Claude Code、Open VSX 和 Cloudflare"; fi
  fi
  # Clock: synchronised, or switched on; a large offset is a note (certificates, tokens).
  local sync off=""
  sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
  if [[ "$sync" == yes ]]; then step node.clock ok "clock synchronised" "时钟已同步"
  elif [[ -e "$CONTAINER_MARK" ]] || [[ -n "$virt" && "$virt" != none && "$virt" != wsl ]]; then step node.clock skipped "clock is set by the host" "时钟由宿主机设置"
  elif [[ "$(timedatectl show -p NTP --value 2>/dev/null)" != yes ]] && timedatectl set-ntp true >/dev/null 2>&1 \
       && [[ "$(timedatectl show -p NTP --value 2>/dev/null)" == yes ]]; then
    step node.clock repaired "time synchronisation switched on" "已开启时间同步"
  else
    command -v curl >/dev/null && off="$(curl -sI --max-time 10 "$ORIGIN/install/latest.json" 2>/dev/null | tr -d '\r' | awk -F': ' 'tolower($1)=="date"{print $2}' || true)"
    if [[ -n "$off" ]] && off="$(( $(date +%s) - $(date -d "$off" +%s 2>/dev/null || date +%s) ))" && (( ${off#-} > 300 )); then
      step node.clock warn "clock is ${off#-} s off and time sync has not corrected it" "时钟偏差 ${off#-} 秒，时间同步尚未校正"
    else
      step node.clock warn "time sync is not synchronised yet; the clock looks right for now" "时间同步尚未完成；目前时钟看起来正常"
    fi
  fi
}

# Is the node's current binding still in use at the platform? Only for an
# explicit install code on an installed node: "ready" alone is not proof
# (a node removed under 我的节点 stays "ready" until its next token
# rotation), so the agent is paused for one heartbeat. Prints the reason.
binding_alive() {
  local st out
  st="$(as_acct "$BIN/openwises-agent" status --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" 2>/dev/null || true)"
  # removed at the centre (agent 1.0.14: device_revoked is terminal): the
  # old instance id can never be bound again, so re-enrol with a new one.
  # credentials.removed.json stays until a re-enrolment sets the whole agent
  # directory aside (node-removed.json goes at the agent's next init).
  if [[ -e "$AGENT_DIR/node-removed.json" || -e "$AGENT_DIR/credentials.removed.json" ]]; then echo refused; return 1; fi
  case "$st" in
    *'"lock_reason":"node_removed"'*) echo refused; return 1 ;;
    *'"state":"ready"'*) ;;
    *'"state":"pending"'*|*'"state":"new"'*|*'"state":"uninitialized"'*|"") echo unconfirmed; return 0 ;;
    *) echo stuck; return 1 ;;
  esac
  systemctl --user -M "$ACCOUNT@" stop openwises-agent.service >/dev/null 2>&1 || true
  out="$(run_as "$ACCOUNT" timeout 90 "$BIN/openwises-agent" tick --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" --apply 2>/dev/null || true)"
  systemctl --user -M "$ACCOUNT@" start openwises-agent.service >/dev/null 2>&1 || true
  case "$out" in
    *'"state":"accepted"'*) echo live; return 0 ;;
  esac
  # A network outage is not a removal: only a platform answer counts.
  if ! curl -s -o /dev/null --max-time 10 "$ORIGIN/install/latest.json"; then echo unknown; return 0; fi
  echo refused; return 1
}

# ---- node.sh --uninstall --yes (1.0.13; Linux servers) ----------------------
uninstall() {
  [[ "$(id -u)" == 0 ]] || die "run with sudo. / 请用 sudo 运行。"
  [[ -e "$CONTAINER_MARK" ]] && die "this is the container edition: remove the container and its volume instead. / 这是容器版：请直接删除容器及其数据卷。"
  if [[ "${1:-}" != --yes ]]; then
    say "This removes the OpenWises node from this server: its services, the openwises account and its data ($HOME_DIR), /opt/openwises, the update units and the IDE jobs."
    say "这会从本机删除 OpenWises 节点：服务、openwises 账号及其数据（$HOME_DIR）、/opt/openwises、自动更新和 IDE 任务。"
    say "Remove the node under My nodes first, then run: sudo bash ow-node.sh --uninstall --yes"
    say "请先在「我的节点」中删除节点，然后运行：sudo bash ow-node.sh --uninstall --yes"
    exit 4
  fi
  exec 9>>"$NODE_LOCK"; flock -w 900 9 || die "another OpenWises install or update is running; try again in a few minutes. / 另一个安装或更新正在进行，请几分钟后再试。"
  if [[ ! -e "$ROOT/current" ]] && command -v docker >/dev/null && docker inspect "$CTR_NAME" >/dev/null 2>&1; then
    if docker exec "$CTR_NAME" sh -c 'cd /tmp && sudo -u openwises -H /opt/openwises/current/bin/openwises-agent status --config /var/lib/openwises/agent/config.json --state-dir /var/lib/openwises/agent' 2>/dev/null | grep -q '"state":"ready"' \
       && docker exec "$CTR_NAME" sh -c 'cd /tmp && timeout 90 sudo -u openwises -H /opt/openwises/current/bin/openwises-agent tick --config /var/lib/openwises/agent/config.json --state-dir /var/lib/openwises/agent --apply' 2>/dev/null | grep -q '"state":"accepted"'; then
      die "this node is still connected. Remove it under My nodes on OpenWises first, then run this again. / 节点仍处于连接状态。请先在 OpenWises「我的节点」中删除它，再重新运行。"
    fi
    say "Removing the OpenWises node container and its data volume / 正在删除 OpenWises 节点容器及其数据卷…"
    systemctl disable --now openwises-node-update.timer openwises-node-update-now.path openwises-node-update.service >/dev/null 2>&1 || true
    docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
    docker volume rm "$CTR_NAME" >/dev/null 2>&1 || true
    docker image ls --format '{{.Repository}}:{{.Tag}}' | grep "^$CTR_NAME:" | xargs -r docker image rm >/dev/null 2>&1 || true
    rm -rf /usr/local/lib/openwises /var/cache/openwises-node "$UPD_STATE" /etc/systemd/system/openwises-node-update* "$OWNER_KEY_HOST"
    systemctl daemon-reload
    say "Removed. Docker Engine stays installed. / 已删除。Docker Engine 保留。"
    return 0
  fi
  BIN="$ROOT/current/bin"
  if id "$ACCOUNT" >/dev/null 2>&1 && [[ -s "$AGENT_DIR/config.json" && -x "$BIN/openwises-agent" ]]; then
    as_acct() { run_as "$ACCOUNT" "$@"; }
    if [[ "$(binding_alive)" == live ]]; then
      die "this node is still connected. Remove it under My nodes on OpenWises first, then run this again. / 节点仍处于连接状态。请先在 OpenWises「我的节点」中删除它，再重新运行。"
    fi
  fi
  say "Removing the OpenWises node / 正在删除 OpenWises 节点…"
  # seat isolation first: every machine change it made (firewall table,
  # PAM block, sysctl drop-in, /proc option, units, groups) is undone
  for g in /usr/local/lib/openwises-seat/openwises-seat-guard "$ROOT/current/share/seat/openwises-seat-guard"; do
    if [[ -x "$g" ]]; then timeout 120 "$g" revert >/dev/null 2>&1 || true; break; fi
  done
  systemctl disable --now openwises-node-update.timer openwises-node-update-now.path openwises-node-update.service openwises-ide-template.service >/dev/null 2>&1 || true
  local u
  for u in $(systemctl list-units --plain --no-legend 'code-server@*' 2>/dev/null | awk '{print $1}'); do systemctl disable --now "$u" >/dev/null 2>&1 || true; done
  if id "$ACCOUNT" >/dev/null 2>&1; then
    loginctl disable-linger "$ACCOUNT" >/dev/null 2>&1 || true
    systemctl stop "user@$(id -u "$ACCOUNT").service" >/dev/null 2>&1 || true
    pkill -KILL -u "$ACCOUNT" >/dev/null 2>&1 || true
    userdel "$ACCOUNT" >/dev/null 2>&1 || true
  fi
  rm -rf "$HOME_DIR" "$ROOT" /usr/local/lib/openwises /usr/local/bin/openwises-gateway /var/cache/openwises-node "$UPD_STATE" \
    /var/lib/openwises-ide-template /var/lib/openwises-ide-stage /etc/sudoers.d/openwises /etc/systemd/system/openwises-node-update* \
    /etc/systemd/system/code-server@.service.d/openwises-webview-copy.conf /etc/openwises/owner-api.key
  [[ "$(readlink /usr/local/bin/claude 2>/dev/null)" == "$ROOT/"* ]] && rm -f /usr/local/bin/claude
  [[ "$(readlink /usr/local/bin/ow-term 2>/dev/null)" == "$ROOT/"* ]] && rm -f /usr/local/bin/ow-term
  if [[ -f /etc/ssh/sshd_config.d/60-openwises-workspace.conf || -f /etc/ssh/sshd_config.d/59-openwises-loopback.conf ]]; then
    rm -f /etc/ssh/sshd_config.d/60-openwises-workspace.conf /etc/ssh/sshd_config.d/59-openwises-loopback.conf
    systemctl reload ssh >/dev/null 2>&1 || systemctl reload sshd >/dev/null 2>&1 || true
  fi
  systemctl daemon-reload
  say "Removed. Workspace accounts (u_*) and their files are kept; code-server stays installed. / 已删除。工作区账号（u_*）及其文件保留；code-server 未卸载。"
}

# ---- Container host (1.0.14, owner 2026-11-21: every sharer node runs the
# container edition) ------------------------------------------------------
# A Linux server without a native node gets the signed container edition:
# Docker Engine (installed from Docker's own apt repository when missing,
# key fingerprint pinned), the image this release names (sha256 + image id
# below, filled in when the release was built), one volume, auto-restart,
# and the host-side daily update with rollback. A native node (the
# standard layout) keeps updating natively; moving it is opt-in.
# OPENWISES_NATIVE=1 forces the native install.
CTR_AMD64_SHA="@CTR_AMD64_SHA@"
CTR_AMD64_ID="@CTR_AMD64_ID@" # config digest, manifest digest
CTR_ARM64_SHA="@CTR_ARM64_SHA@"
CTR_ARM64_ID="@CTR_ARM64_ID@"
CTR_NAME=openwises-node
DOCKER_KEY_FPR=9DC858229FC7DD38854AE2D88D81803C0EBFCD88

host_mode_wanted() {
  [[ -e "$CONTAINER_MARK" ]] && return 1
  [[ "${OPENWISES_NATIVE:-}" == 1 ]] && return 1
  [[ -e /opt/openwises/current || -s "$AGENT_DIR/config.json" ]] && return 1
  return 0
}

# docker_step: Docker Engine present, running, rootful and not Podman.
docker_step() {
  local v fpr id codename info
  if command -v docker >/dev/null; then
    if docker --version 2>/dev/null | grep -qi podman; then
      step node.docker failed "the docker command is Podman; the node needs Docker Engine" "docker 命令实际是 Podman；节点需要 Docker Engine"
      die "the docker command on this server is Podman. Install Docker Engine (https://docs.docker.com/engine/install/) or remove the Podman alias, then run the same command again. Nothing was changed. / 这台服务器的 docker 命令是 Podman。请安装 Docker Engine 或去掉 Podman 别名后重新运行。未做任何更改。"
    fi
    step node.docker ok "Docker Engine $(docker version --format '{{.Client.Version}}' 2>/dev/null || echo installed)" "已安装 Docker Engine"
  else
    # shellcheck disable=SC1091
    id="$(. /etc/os-release 2>/dev/null; printf '%s' "${ID:-}")"
    codename="$(. /etc/os-release 2>/dev/null; printf '%s' "${VERSION_CODENAME:-}")"
    if ! { [[ "$id" == debian || "$id" == ubuntu ]] && [[ -n "$codename" ]] && command -v apt-get >/dev/null; }; then
      step node.docker failed "Docker Engine is missing and this system is not Debian or Ubuntu" "缺少 Docker Engine，且本系统不是 Debian 或 Ubuntu"
      die "install Docker Engine for this system (https://docs.docker.com/engine/install/), start it, then run the same command again. Nothing was changed. / 请为本系统安装并启动 Docker Engine 后重新运行同一命令。未做任何更改。"
    fi
    say "Installing Docker Engine from Docker's repository / 正在从 Docker 官方源安装 Docker Engine…"
    export DEBIAN_FRONTEND=noninteractive
    local APT_OPTS=(-o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=3)
    timeout 600 apt-get "${APT_OPTS[@]}" update -qq >/dev/null || die "the package lists could not be updated within 10 minutes. / 10 分钟内未能更新软件包列表。"
    timeout 1200 apt-get "${APT_OPTS[@]}" install -y -qq ca-certificates curl gnupg openssl >/dev/null || die "curl / gnupg could not be installed. / 无法安装 curl / gnupg。"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors --retry-delay 3 -o "$TMP/docker.asc" "https://download.docker.com/linux/$id/gpg" \
      || die "Docker's signing key could not be downloaded (download.docker.com). / 无法下载 Docker 签名密钥。"
    fpr="$(gpg --show-keys --with-colons "$TMP/docker.asc" 2>/dev/null | awk -F: '/^fpr/{print $10; exit}')"
    [[ "$fpr" == "$DOCKER_KEY_FPR" ]] || die "Docker's signing key does not match the pinned fingerprint. Nothing was installed. / Docker 签名密钥与固定指纹不符，未安装。"
    install -d -m 0755 /etc/apt/keyrings
    install -m 0644 "$TMP/docker.asc" /etc/apt/keyrings/docker.asc
    printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
      "$(dpkg --print-architecture)" "$id" "$codename" > /etc/apt/sources.list.d/docker.list
    timeout 600 apt-get "${APT_OPTS[@]}" update -qq >/dev/null || die "Docker's package list could not be read. / 无法读取 Docker 软件包列表。"
    timeout 1800 apt-get "${APT_OPTS[@]}" install -y -qq --no-install-recommends docker-ce docker-ce-cli containerd.io >/dev/null \
      || die "Docker Engine could not be installed within 30 minutes. / 30 分钟内未能安装 Docker Engine。"
    step node.docker repaired "installed Docker Engine $(docker version --format '{{.Client.Version}}' 2>/dev/null)" "已安装 Docker Engine"
  fi
  if docker info >/dev/null 2>&1; then
    step node.daemon ok "Docker is running" "Docker 运行中"
  elif systemctl enable --now docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    step node.daemon repaired "Docker started and set to start at boot" "已启动 Docker 并设为开机启动"
  else
    step node.daemon failed "the Docker daemon does not answer" "Docker 服务没有响应"
    die "Docker does not answer (systemctl status docker). Fix Docker, then run the same command again. Nothing was changed. / Docker 没有响应，请修复后重新运行。未做任何更改。"
  fi
  systemctl is-enabled --quiet docker 2>/dev/null || systemctl enable docker >/dev/null 2>&1 || true
  info="$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null)"
  case "$info" in
    *rootless*) step node.daemon failed "Docker runs rootless; the node needs a rootful Docker (systemd, users, firewall in the container)" "Docker 以 rootless 方式运行；节点需要普通（root）Docker"
      die "this Docker is rootless. Use the system Docker service (rootful), then run the same command again. Nothing was changed. / 当前 Docker 是 rootless 模式，请改用系统 Docker 服务后重新运行。未做任何更改。" ;;
    *userns*) step node.daemon failed "Docker uses user-namespace remapping (userns-remap), which privileged containers cannot use" "Docker 启用了 userns-remap，特权容器无法使用"
      die "this Docker has userns-remap on; the node's privileged container cannot run with it. Turn it off (/etc/docker/daemon.json) or use another server. Nothing was changed. / Docker 启用了 userns-remap，节点无法运行。请关闭后重新运行。未做任何更改。" ;;
  esac
  v="$(docker info --format '{{.CgroupVersion}}' 2>/dev/null)"
  if [[ "$v" == 2 ]]; then step node.cgroup ok "cgroup v2" "cgroup v2"
  else step node.cgroup warn "cgroup v${v:-?}: works, cgroup v2 is recommended" "cgroup v${v:-?}：可用，建议 cgroup v2"; fi
}

# Docker keeps .State.Running true while a crashing container waits to be
# restarted, so look at the status and the restart flag instead.
ctr_running() { [[ "$(docker inspect -f '{{.State.Status}} {{.State.Restarting}}' "$CTR_NAME" 2>/dev/null || true)" == "running false" ]]; }
# ctr_fresh_ok: the container host_run just created runs and has not been
# restarted (an image whose init exits is restarted by the policy forever).
ctr_fresh_ok() { [[ "$(docker inspect -f '{{.State.Status}} {{.State.Restarting}} {{.RestartCount}}' "$CTR_NAME" 2>/dev/null || true)" == "running false 0" ]]; }

# host_follow: print the container installer's output until it ends; returns
# 0 connected, 2 pending, 1 failed. The container's own check lines are
# about the container, so only its link and done lines pass as machine lines.
host_follow() {
  # time-based: slow links take long for Claude Code (~360 MB) inside
  local shown=0 n out st done="" deadline=$((SECONDS + 10800))
  while (( SECONDS < deadline )); do
    out="$(docker exec "$CTR_NAME" journalctl -u openwises-node-setup.service -o cat --no-pager 2>/dev/null | grep -v '^OWCHECK ' || true)"
    n=0; [[ -n "$out" ]] && n="$(printf '%s\n' "$out" | grep -c '')"
    if (( n > shown )); then
      printf '%s\n' "$out" | sed -n "$((shown + 1)),\$p" | grep -v '^OWDONE ' || true
      shown="$n"
    fi
    done="$(printf '%s\n' "$out" | sed -n 's/^OWDONE //p' | tail -n1)"
    st="$(docker exec "$CTR_NAME" systemctl show -p ActiveState --value openwises-node-setup.service 2>/dev/null || true)"
    if [[ -n "$done" ]] || [[ "$st" == failed ]] || [[ "$st" == active && "$(docker exec "$CTR_NAME" systemctl show -p SubState --value openwises-node-setup.service 2>/dev/null)" == exited ]]; then
      break
    fi
    ctr_fresh_ok || { docker logs --tail 30 "$CTR_NAME" 2>&1 | sed 's/^/  /'; return 1; }
    sleep 2
  done
  case "$done" in connected) return 0 ;; pending) return 2 ;; failed) return 1 ;; esac
  [[ "$st" == active ]] && return 0
  return 1
}

# host_run <image> [code]: (re)create the container on the volume.
host_run() {
  # the owner key for Desktop on this machine (kept across updates)
  OWNER_MOUNT=""
  if owner_key_ensure "$OWNER_KEY_HOST" root:root 2>/dev/null; then OWNER_MOUNT="$OWNER_KEY_HOST"; fi
  docker rm -f "$CTR_NAME" >/dev/null 2>&1 || true
  docker volume create "$CTR_NAME" >/dev/null
  docker run -d --name "$CTR_NAME" --hostname "$CTR_NAME" --restart unless-stopped \
    --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -v "$CTR_NAME:/state" \
    ${OWNER_MOUNT:+-v "$OWNER_MOUNT:$OWNER_KEY_MOUNT:ro"} ${OWNER_MOUNT:+-p 127.0.0.1:18768:8768} \
    ${2:+-e "OPENWISES_INSTALL_CODE=$2"} ${MACHINE_LINES:+-e "OPENWISES_MACHINE=$MACHINE_LINES"} \
    "$1" >/dev/null 2>"$TMP/run.err"
}

host_install() {
  local csha cid file f got prev="" rc
  docker_step
  case "$ARCH" in amd64) csha="$CTR_AMD64_SHA"; cid="$CTR_AMD64_ID" ;; *) csha="$CTR_ARM64_SHA"; cid="$CTR_ARM64_ID" ;; esac
  [[ "$csha" =~ ^[0-9a-f]{64}$ && "$cid" =~ ^[0-9a-f]{64}\ [0-9a-f]{64}$ ]] || die "this release has no $ARCH container image. / 此版本没有 $ARCH 容器镜像。"
  file="openwises-node-$VERSION-container-$ARCH.tar.gz"
  CACHE="${OPENWISES_BUNDLE_DIR:-/var/cache/openwises-node}"
  install -d -m 0700 -o root -g root "$CACHE"
  f="$CACHE/$file"
  if ! echo "$csha  $f" | sha256sum -c --quiet - >/dev/null 2>&1; then
    say "Downloading the node image ($file) / 正在下载节点镜像（$file）…"
    curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors --retry-delay 3 -o "$f.part" "$ORIGIN/install/$file" || die "the node image could not be downloaded. / 无法下载节点镜像。"
    echo "$csha  $f.part" | sha256sum -c --quiet - || { rm -f "$f.part"; die "download check failed (sha256). Nothing was changed. / 下载校验失败，未做任何更改。"; }
    mv -f "$f.part" "$f"
  fi
  docker load -i "$f" >/dev/null || die "the image could not be loaded. / 镜像导入失败。"
  got="$(docker image inspect --format '{{.Id}}' "$CTR_NAME:$VERSION" 2>/dev/null || true)"; got="${got#sha256:}"
  [[ -n "$got" && " $cid " == *" $got "* ]] || die "image check failed. Nothing was started. / 镜像校验失败，未启动。"
  find "$CACHE" -maxdepth 1 -name 'openwises-node-*-container-*.tar.gz' ! -name "$file" -delete 2>/dev/null || true
  prev="$(docker inspect -f '{{.Config.Image}}' "$CTR_NAME" 2>/dev/null || true)"
  if [[ "$prev" == "$CTR_NAME:$VERSION" ]] && ctr_running && [[ -z "$CODE" ]]; then
    say "The node container already runs $VERSION. / 节点容器已是 $VERSION。"
    install_updater
    docker port "$CTR_NAME" 8768/tcp >/dev/null 2>&1 && owowner 18768
    owdone connected; return 0
  fi
  [[ -n "$prev" ]] && say "Updating the node container $prev -> $CTR_NAME:$VERSION (the volume keeps all data) / 正在更新节点容器（数据卷保留全部数据）…"
  host_run "$CTR_NAME:$VERSION" "$CODE" || die "the container did not start: $(head -c 300 "$TMP/run.err"). / 容器未能启动。"
  rc=0; host_follow || rc=$?
  if [[ $rc == 1 && -n "$prev" && "$prev" != "$CTR_NAME:$VERSION" ]] && docker image inspect "$prev" >/dev/null 2>&1; then
    say "The new container did not come up; going back to $prev. / 新容器未能启动，正在恢复 $prev。"
    host_run "$prev" "" && host_follow >/dev/null
    owdone failed; return 1
  fi
  install_updater
  say ""
  say "Container: $CTR_NAME · data volume: $CTR_NAME · logs: docker logs $CTR_NAME / 容器：$CTR_NAME · 数据卷：$CTR_NAME"
  say "The node container runs privileged (systemd, workspace users and its own firewall rules inside). / 节点容器以特权模式运行（容器内需要 systemd、工作区用户和防火墙规则）。"
  host_note
  [[ -n "${OWNER_MOUNT:-}" && $rc != 1 ]] && owowner 18768
  case $rc in 0) owdone connected; return 0 ;; 2) owdone pending; return 0 ;; *) owdone failed; return 1 ;; esac
}

# host_auto_update: the daily check for a container host (root timer).
host_auto_update() {
  local now_mode="$1" log="$UPD_STATE/update.log" T cur ver isha sig alg v enabled=1 ws=180 we=300 nu mp origin="$ORIGIN"
  install -d -m 0700 -o root -g root "$UPD_STATE"
  if [[ -f "$log" ]] && (( $(stat -c %s "$log") > 2097152 )); then mv -f "$log" "$log.1"; fi
  hlog() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >> "$log"; }
  mp="$(docker volume inspect -f '{{.Mountpoint}}' "$CTR_NAME" 2>/dev/null || true)"
  nu="${mp:+$mp/openwises/data/node-update}"
  # 「立即检查」: take the request first, so the path unit never loops on it
  [[ "$now_mode" == now && -n "$nu" ]] && rm -f "$nu/check-now"
  exec 9>>"$NODE_LOCK"
  if [[ "$now_mode" == now ]]; then flock -w 3600 9 || { hlog "lock busy"; return 0; }
  else flock -n 9 || { hlog "another install or update is running"; return 0; }; fi
  export OPENWISES_NODE_LOCK_HELD=1
  T="$(mktemp -d)"; trap 'rm -rf "${T:-}"; trap - RETURN' RETURN
  cur="$(docker exec "$CTR_NAME" cat /usr/local/share/openwises-container/VERSION 2>/dev/null | tr -cd '0-9.' || true)"
  [[ -n "$cur" && -d "$nu" ]] || { hlog "no node container"; return 0; }
  # the owner's update settings, inside the volume (instance web)
  head -c 4096 "$nu/settings.json" > "$T/settings.json" 2>/dev/null || true
  grep -q '"enabled": *false' "$T/settings.json" 2>/dev/null && enabled=0
  v="$(grep -o '"window_start": *"[0-9:]*"' "$T/settings.json" 2>/dev/null | grep -o '[0-9][0-9]:[0-9][0-9]' || true)"
  [[ "$v" =~ ^([01][0-9]|2[0-3]):([0-5][0-9])$ ]] && ws=$((10#${BASH_REMATCH[1]} * 60 + 10#${BASH_REMATCH[2]}))
  v="$(grep -o '"window_end": *"[0-9:]*"' "$T/settings.json" 2>/dev/null | grep -o '[0-9][0-9]:[0-9][0-9]' || true)"
  [[ "$v" =~ ^([01][0-9]|2[0-3]):([0-5][0-9])$ ]] && we=$((10#${BASH_REMATCH[1]} * 60 + 10#${BASH_REMATCH[2]}))
  (( we > ws )) || { ws=180; we=300; }
  # status.json for the node admin and the agent (same shape as native)
  hstatus() { # running(0|1)
    local last="" chk=""
    [[ -s "$UPD_STATE/last.json" ]] && last=",\"last\":$(cat "$UPD_STATE/last.json")"
    [[ -s "$UPD_STATE/check.json" ]] && chk=",\"check\":$(cat "$UPD_STATE/check.json")"
    printf '{"schema_version":1,"installed":true,"mode":"container-host","auto_update":%s,"window_start":"%02d:%02d","window_end":"%02d:%02d","current":"%s","running":%s%s%s}\n' \
      "$([[ $enabled == 1 ]] && echo true || echo false)" $((ws / 60)) $((ws % 60)) $((we / 60)) $((we % 60)) "$cur" \
      "$([[ $1 == 1 ]] && echo true || echo false)" "$chk" "$last" > "$nu/.status.json.new" || return 0
    chown 990:990 "$nu/.status.json.new"; chmod 0600 "$nu/.status.json.new"; mv -f "$nu/.status.json.new" "$nu/status.json"
  }
  hcheck() { printf '{"at":%s,"result":"%s","latest":"%s"}' "$(date +%s)" "$1" "$2" > "$UPD_STATE/check.json"; }
  hlast() { # result from to reason
    printf '{"result":"%s","from":"%s","to":"%s","at":%s,"reason":"%s"}' "$1" "$2" "$3" "$(date +%s)" "$4" > "$UPD_STATE/last.json"
    hlog "result $1 $2 -> $3 ${4:-}"
  }
  # A container restart (or host reboot) reruns the image's setup, which
  # writes the container-only status (installed:false, auto_update:false):
  # put the host's back on the next timer run, or the node admin and the
  # centre show updates off and 「立即检查」 disappears until the window.
  grep -q '"mode":"container-host"' "$nu/status.json" 2>/dev/null || hstatus 0
  if [[ "$now_mode" != now ]]; then
    local today mins slot seed
    if [[ "$enabled" != 1 ]]; then
      grep -q '"auto_update":false' "$nu/status.json" 2>/dev/null || hstatus 0
      return 0
    fi
    today="$(date +%F)"
    [[ "$(cat "$UPD_STATE/last-day" 2>/dev/null)" == "$today" ]] && return 0
    mins=$((10#$(date +%H) * 60 + 10#$(date +%M)))
    seed="$(printf '%s %s' "$(cat /etc/machine-id 2>/dev/null)" "$today" | cksum | cut -d' ' -f1)"
    slot=$((ws + seed % (we - ws)))
    (( mins >= slot && mins < we )) || return 0
    echo "$today" > "$UPD_STATE/last-day"
  fi
  if [[ -f /etc/openwises/node-update.env ]]; then # root-only override (tests)
    v="$(grep -E '^OPENWISES_ORIGIN=https://[a-z0-9.-]+$' /etc/openwises/node-update.env | tail -n1 | cut -d= -f2 || true)"
    [[ -n "$v" ]] && origin="$v"
  fi
  hlog "check (container $cur, ${now_mode:-daily})"
  hstatus 1
  hfail() { hcheck "$1" "${2:-}"; hstatus 0; hlog "check failed: $1"; }
  curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 --max-filesize 1048576 -o "$T/latest.json" "$origin/install/latest.json" || { hfail download; return 0; }
  jv() { { grep -o "\"$1\": *\"[^\"]*\"" "$T/latest.json" || true; } | head -n1 | sed 's/.*: *"//; s/"$//'; }
  # top-level keys: the ide_extensions entries carry their own "version"
  # (sorted keys put them first), so take the release's own key at one
  # space of indentation (the builder writes indent=1); a misread fails
  # the signature check below, never installs
  jtop() { { grep -oE "^ \"$1\": *\"[^\"]*\"" "$T/latest.json" || true; } | head -n1 | sed 's/^ *"[^"]*": *"//; s/"$//'; }
  ver="$(jtop version)"; isha="$(jtop installer_sha256)"; sig="$(jv sig)"; alg="$(jv alg)"
  if ! [[ "$ver" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$ && "$isha" =~ ^[0-9a-f]{64}$ && "$alg" == ed25519 && "$sig" =~ ^[A-Za-z0-9+/]{86}==$ ]]; then
    hfail signature; return 0
  fi
  printf 'openwises-node-release-v1\n%s\n%s\n' "$ver" "$isha" > "$T/msg"
  printf '%s' "$sig" | base64 -d > "$T/sig" 2>/dev/null
  printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$RELEASE_KEY" > "$T/key.pem"
  openssl pkeyutl -verify -pubin -inkey "$T/key.pem" -rawin -in "$T/msg" -sigfile "$T/sig" >/dev/null 2>&1 || { hfail signature; return 0; }
  if [[ "$ver" == "$cur" || "$(printf '%s\n%s\n' "$cur" "$ver" | sort -V | tail -n1)" != "$ver" ]]; then
    hcheck up_to_date "$ver"; hstatus 0; hlog "up to date ($cur, served $ver)"; return 0
  fi
  if [[ "$now_mode" != now && "$(cat "$UPD_STATE/bad-version" 2>/dev/null)" == "$ver" ]]; then
    hcheck skipped "$ver"; hstatus 0; hlog "skip $ver: it was rolled back before"; return 0
  fi
  if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 --max-filesize 4194304 -o "$T/node.sh" "$origin/install/node.sh" \
      || ! echo "$isha  $T/node.sh" | sha256sum -c --quiet - >/dev/null 2>&1 || ! grep -qx "VERSION=\"$ver\"" "$T/node.sh"; then
    hcheck download "$ver"; hlast failed "$cur" "$ver" download; hstatus 0; return 0
  fi
  hcheck update "$ver"
  local from="$cur"
  hlog "update $cur -> $ver"
  # the new node.sh loads its image, replaces the container on the same
  # volume and goes back to the previous image when the new one does not
  # come up (host_install)
  if timeout 10800 env OPENWISES_NODE_LOCK_HELD=1 OPENWISES_ORIGIN="$origin" bash "$T/node.sh" >> "$log" 2>&1; then
    cur="$ver"; rm -f "$UPD_STATE/bad-version"
    hlast updated "$from" "$ver" ""
  else
    echo "$ver" > "$UPD_STATE/bad-version"
    v="$(docker exec "$CTR_NAME" cat /usr/local/share/openwises-container/VERSION 2>/dev/null | tr -cd '0-9.' || true)"
    if [[ "$v" == "$ver" ]]; then hlast failed "$from" "$ver" install; cur="$v"
    else hlast rolled_back "$from" "$ver" install; cur="${v:-$from}"; fi
  fi
  hstatus 0
  return 0
}

CODE="${1:-}"
MODE=install
if [[ "$CODE" == --uninstall ]]; then
  uninstall "${2:-}"
  exit 0
fi
if [[ "$CODE" == --auto-update ]]; then
  auto_update "$([[ "${2:-}" == --now ]] && echo now)"
  exit 0
fi
if [[ "$CODE" == --enable-workspaces ]]; then
  MODE=workspaces; CODE=""
  [[ -s "$AGENT_DIR/config.json" && -e "$ROOT/current" ]] || die "no OpenWises node is installed on this server; use the install command from your user center. / 这台服务器还没有安装 OpenWises 节点，请使用用户中心的安装命令。"
fi
# The install code is optional on a node that is already installed.
# No code: an update of an installed node, native (agent config on the
# host) or container host (the node container exists; its agent config is
# in the volume, and the image's setup still asks for a code without one).
has_node_ctr() { command -v docker >/dev/null 2>&1 && docker inspect "$CTR_NAME" >/dev/null 2>&1; }
[[ "$MODE" == workspaces ]] || [[ -z "$CODE" && -s "$AGENT_DIR/config.json" ]] || { [[ -z "$CODE" ]] && has_node_ctr; } || [[ "$CODE" =~ ^owi_[0-9a-f]{32}$ ]] || die "missing or invalid install code. Copy the full command from your OpenWises user center again. / 安装码缺失或无效，请回到 OpenWises 用户中心重新复制完整命令。"
[[ "$(id -u)" == 0 ]] || die "run with sudo. / 请用 sudo 运行。"
[[ "$(uname -s)" == Linux ]] || die "this command is for Linux. On Windows or a Mac use the Windows / Mac command from your user center. / 此命令仅用于 Linux；Windows 或 Mac 请用用户中心里的 Windows / Mac 命令。"
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || die "systemd is required. / 需要 systemd。"
# One install or update at a time (the automatic update holds the lock
# and passes OPENWISES_NODE_LOCK_HELD=1 to the node.sh it runs).
if [[ "${OPENWISES_NODE_LOCK_HELD:-}" != 1 ]]; then
  install -d -m 0755 /run/lock
  exec 9>>"$NODE_LOCK"
  flock -w 900 9 || die "another OpenWises install or update is running; try again in a few minutes. / 另一个安装或更新正在进行，请几分钟后再试。"
fi
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64; WANT="$SHA_AMD64" ;;
  aarch64|arm64) ARCH=arm64; WANT="$SHA_ARM64" ;;
  *) die "unsupported CPU $(uname -m) (x86_64 or arm64). / 不支持的 CPU。" ;;
esac
[[ "$WANT" =~ ^[0-9a-f]{64}$ ]] || die "this release has no $ARCH build. / 此版本没有 $ARCH 安装包。"
HOST_MODE=0
[[ "$MODE" == install ]] && host_mode_wanted && HOST_MODE=1
[[ "$HOST_MODE" == 1 ]] || command -v apt-get >/dev/null || die "Debian or Ubuntu (apt) is required. / 需要 Debian 或 Ubuntu。"

say "OpenWises node $VERSION ($ARCH) — installing / 正在安装…"
preflight
if [[ "$HOST_MODE" == 1 ]]; then
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  host_install; exit $?
fi
export DEBIAN_FRONTEND=noninteractive
# dbus-user-session: the account's user manager needs its own bus for
# systemctl --user (absent on minimal Debian images). apt runs only when
# one of them is missing (the container image has them all).
PKGS=(curl ca-certificates sqlite3 sudo openssh-server dbus-user-session nftables)
# openssl: the automatic update checks the release signature with it
[[ -e "$CONTAINER_MARK" ]] || PKGS+=(openssl)
MISSING_PKGS=()
for p in "${PKGS[@]}"; do
  [[ "$(dpkg-query -W -f='${Status}' "$p" 2>/dev/null)" == "install ok installed" ]] || MISSING_PKGS+=("$p")
done
if (( ${#MISSING_PKGS[@]} == 0 )); then
  step node.packages skipped "system packages already installed" "系统软件包已安装"
fi
for p in "${MISSING_PKGS[@]}"; do
  if :; then
    # Bounded: a stalled mirror must not leave the install silent for good.
    APT_OPTS=(-o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=3)
    say "Installing system packages (apt) / 正在安装系统软件包…"
    timeout 600 apt-get "${APT_OPTS[@]}" update -qq >/dev/null \
      || die "the package lists could not be updated within 10 minutes (apt mirror unreachable or slow). Check the server's network or apt sources, then run the same command again. / 10 分钟内未能更新软件包列表（apt 源无法访问或太慢）。请检查服务器网络或 apt 源后重新运行同一命令。"
    timeout 1200 apt-get "${APT_OPTS[@]}" install -y -qq "${PKGS[@]}" >/dev/null \
      || die "the system packages could not be installed within 20 minutes. Check the server's network or apt sources, then run the same command again. / 20 分钟内未能安装系统软件包。请检查服务器网络或 apt 源后重新运行同一命令。"
    step node.packages repaired "installed ${MISSING_PKGS[*]}" "已安装 ${MISSING_PKGS[*]}"
    break
  fi
done
# sshd: workspaces and Desktop connections go through it.
if [[ -e "$CONTAINER_MARK" ]]; then
  step node.sshd skipped "SSH is managed by the container edition" "SSH 由容器版管理"
elif systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null; then
  if sshd -t 2>/dev/null; then step node.sshd ok "SSH server running" "SSH 服务运行中"
  else step node.sshd warn "SSH server running, but its configuration has errors (sshd -t)" "SSH 服务运行中，但配置有错误（sshd -t）"; fi
elif systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1; then
  step node.sshd repaired "SSH server started" "已启动 SSH 服务"
else
  step node.sshd warn "SSH server could not be started; workspaces stay unavailable until it runs" "SSH 服务无法启动；在它运行前工作区不可用"
fi

BUNDLE="openwises-node-$VERSION-linux-$ARCH.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BFILE="$TMP/$BUNDLE"
# The verified bundle is kept (root-only, current version only) so that
# --enable-workspaces or a rerun does not fetch the ~500 MB again.
CACHE="${OPENWISES_BUNDLE_DIR:-/var/cache/openwises-node}"
if [[ -n "$CACHE" ]] && echo "$WANT  $CACHE/$BUNDLE" | sha256sum -c --quiet - >/dev/null 2>&1; then
  BFILE="$CACHE/$BUNDLE"
else
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors --retry-delay 3 -o "$BFILE" "$ORIGIN/install/$BUNDLE"
  echo "$WANT  $BFILE" | sha256sum -c --quiet - || die "download check failed (sha256). Nothing was installed. / 下载校验失败，未安装任何内容。"
  if [[ -n "$CACHE" ]]; then
    install -d -m 0700 -o root -g root "$CACHE"
    rm -f "$CACHE"/openwises-node-*.tar.gz
    cp "$BFILE" "$CACHE/$BUNDLE.part" && mv -f "$CACHE/$BUNDLE.part" "$CACHE/$BUNDLE"
  fi
fi

# Release tree (root-owned, read-only for the account).
REL="$ROOT/releases/$VERSION"
install -d -m 0755 "$ROOT" "$ROOT/releases"
rm -rf "$REL.new"; install -d -m 0755 "$REL.new"
tar -xzf "$BFILE" -C "$REL.new" --no-same-owner --no-same-permissions
chmod -R u=rwX,go=rX "$REL.new"
[[ "$(cat "$REL.new/VERSION")" == "$VERSION" ]] || die "bundle version mismatch."
rm -rf "$REL"; mv "$REL.new" "$REL"
ln -sfn "$REL" "$ROOT/current.new" && mv -T "$ROOT/current.new" "$ROOT/current"
BIN="$ROOT/current/bin"

# Account and private directories.
if ! id "$ACCOUNT" >/dev/null 2>&1; then
  useradd --system --home-dir "$HOME_DIR" --create-home --shell /usr/sbin/nologin "$ACCOUNT"
fi
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$HOME_DIR" "$DATA_DIR" "$CONFIG_DIR" "$AGENT_DIR" \
  "$DATA_DIR/platform-orders" "$HOME_DIR/.config" "$UNIT_DIR" "$ENV_DIR" "$HOME_DIR/.config/openwises-gateway"
as_acct() { run_as "$ACCOUNT" "$@"; }
for f in master.key session.secret; do
  [[ -s "$CONFIG_DIR/$f" ]] || { head -c 32 /dev/urandom > "$CONFIG_DIR/$f"; chown "$ACCOUNT:" "$CONFIG_DIR/$f"; chmod 0600 "$CONFIG_DIR/$f"; }
done
if [[ ! -s "$DATA_DIR/platform.db" ]]; then
  as_acct sqlite3 "$DATA_DIR/platform.db" < "$ROOT/current/share/platform-schema.sql" >/dev/null
fi
chmod 0600 "$DATA_DIR/platform.db"
# Sharer price file (MODPROXY_PRICES): the instance web rewrites it from
# the main site's 用量单价; until then the official list prices apply.
if [[ ! -s "$PRICES" ]]; then
  printf '{"models":{}}\n' > "$PRICES"; chown "$ACCOUNT:" "$PRICES"; chmod 0600 "$PRICES"
fi

# Pieces shipped in the bundle (pinned by the bundle hash). A node still on
# the previous gateway (before 2.x) keeps that program aside: the store
# migration below reads its key counters through it.
GW_PREV=""
if [[ -x /usr/local/bin/openwises-gateway ]] && ! /usr/local/bin/openwises-gateway --version 2>/dev/null | grep -Eq '^openwises-gateway [2-9]\.'; then
  install -d -m 0755 -o root -g root "$ROOT/gateway-prev"
  GW_PREV="$ROOT/gateway-prev/openwises-gateway"
  install -m 0755 -o root -g root /usr/local/bin/openwises-gateway "$GW_PREV"
fi
install -m 0755 "$BIN/openwises-gateway" /usr/local/bin/openwises-gateway
if ! dpkg -s code-server >/dev/null 2>&1 || [[ "$(dpkg-query -W -f='${Version}' code-server)" != "$(cat "$ROOT/current/share/code-server.version")" ]]; then
  apt-get install -y -qq "$ROOT/current/share/code-server.deb" >/dev/null
fi
# IDE startup extension built from our own source (share/claude-startup-*.vsix):
# the provision and extensions jobs install it from the data dir's cache.
install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$DATA_DIR/ide-extension-cache"
for v in "$ROOT/current/share"/claude-startup-*.vsix "$ROOT/current/share"/anthropic.claude-code-*.vsix; do
  if [[ -f "$v" ]]; then install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$v" "$DATA_DIR/ide-extension-cache/$(basename "$v")"; fi
done

# Claude Code for the gateway's Claude subscription path (owner decision Q4,
# 2026-11-12): one pinned version, downloaded from Anthropic's own release
# host, accepted only when Anthropic's manifest lists the same SHA-256 as the
# value pinned here and the downloaded file matches it. Root-owned, never from
# a package registry, never auto-updated (the gateway also runs it with
# DISABLE_AUTOUPDATER=1). Bump the version and all checksums together, and keep it
# equal to the IDE extension pin (third-party.sha256, anthropic.claude-code-<v>).
CLAUDE_CODE_VERSION=2.1.323
declare -A CLAUDE_CODE_SHA=(
  [linux-x64]=604d29a6869409106b6a1110bdadcc8b72e8654a5a865d23258f938a696e348e
  [linux-arm64]=452dddff140b5caf00a5410333a3d6db82c73ea2dec74b1541fae18e97d47dca
  [linux-x64-musl]=8ba3c07a4531a04843048d1ecd4abad2c41fd9a5a52476789a23280ed227d399
  [linux-arm64-musl]=62ab6e3383909ca8bd50c5b4422f1730d653052cc527ea62c000de867d0ceb24
)
case "$(uname -m)" in
  x86_64|amd64) CC_PLAT=linux-x64 ;;
  aarch64|arm64) CC_PLAT=linux-arm64 ;;
  *) die "unsupported CPU for Claude Code: $(uname -m). / 不支持的 CPU。" ;;
esac
if ldd --version 2>&1 | grep -qi musl; then CC_PLAT="$CC_PLAT-musl"; fi
CC_SHA="${CLAUDE_CODE_SHA[$CC_PLAT]}"
CC_DIR="$ROOT/claude-code/$CLAUDE_CODE_VERSION"
if [[ ! -x "$CC_DIR/claude" ]] || [[ "$(sha256sum "$CC_DIR/claude" | cut -d' ' -f1)" != "$CC_SHA" ]]; then
  CC_BASE="https://downloads.claude.ai/claude-code-releases/$CLAUDE_CODE_VERSION"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors --retry-delay 3 -o "$TMP/claude-code-manifest.json" "$CC_BASE/manifest.json" \
    || die "Claude Code manifest download failed. / Claude Code 清单下载失败。"
  tr -d '\n' < "$TMP/claude-code-manifest.json" \
    | grep -Eq "\"$CC_PLAT\"[[:space:]]*:[[:space:]]*[{][^{}]*\"checksum\"[[:space:]]*:[[:space:]]*\"$CC_SHA\"" \
    || die "Claude Code manifest does not list the pinned checksum. / Claude Code 清单校验失败。"
  say "Downloading Claude Code $CLAUDE_CODE_VERSION (about 360 MB; slow links take several minutes) / 正在下载 Claude Code（约 360 MB，网络慢时需要几分钟）…"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors --retry-delay 3 --speed-limit 1024 --speed-time 300 -o "$TMP/claude" "$CC_BASE/$CC_PLAT/claude" \
    || die "Claude Code download failed. / Claude Code 下载失败。"
  echo "$CC_SHA  $TMP/claude" | sha256sum -c --quiet - || die "Claude Code check failed (sha256). / Claude Code 校验失败。"
  install -d -m 0755 -o root -g root "$ROOT/claude-code" "$CC_DIR"
  install -m 0755 -o root -g root "$TMP/claude" "$CC_DIR/claude"
  rm -f "$TMP/claude" "$TMP/claude-code-manifest.json"
fi
ln -sfn "$CC_DIR/claude" /usr/local/bin/claude.new && mv -T /usr/local/bin/claude.new /usr/local/bin/claude
# Terminal holder (1.0.15, docs/term-holder.md): Desktop opens seat terminals
# as `ow-term attach <tab> -- <command>` so a dropped route re-attaches.
if [[ -x "$ROOT/current/bin/ow-term" ]]; then
  ln -sfn "$ROOT/current/bin/ow-term" /usr/local/bin/ow-term.new && mv -T /usr/local/bin/ow-term.new /usr/local/bin/ow-term
fi
# IDE webviews (Claude chat panel): copy writes the html clipboard flavour
# with a UTF-8 declaration, so Chinese pastes intact into Notes/Word/Mail.
# The package stays unmodified: a code-server@ drop-in bind-mounts a
# prepared copy of its webview page per service (picked up at the next
# code-server start; see deploy/node/ide-webview).
install -d -m 0755 /usr/local/lib/openwises/ide-webview /etc/systemd/system/code-server@.service.d
install -m 0644 "$ROOT/current/share/ide-webview/openwises-webview-copy.js" /usr/local/lib/openwises/ide-webview/
install -m 0755 "$ROOT/current/share/ide-webview/openwises-ide-webview-prep" /usr/local/lib/openwises/ide-webview/
install -m 0644 "$ROOT/current/share/ide-webview/openwises-webview-copy.conf" /etc/systemd/system/code-server@.service.d/
# Workspace SSH is key-only (owner 2026-11-14 「默认开 SSH」): workspace accounts (u_*) never log in
# with a password. Applies only to u_* so the operator's own login is untouched.
if [[ -d /etc/ssh/sshd_config.d ]]; then
  printf 'Match User u_*\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    PermitEmptyPasswords no\n' > /etc/ssh/sshd_config.d/60-openwises-workspace.conf
  chmod 0644 /etc/ssh/sshd_config.d/60-openwises-workspace.conf
  if sshd -t 2>/dev/null; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  else rm -f /etc/ssh/sshd_config.d/60-openwises-workspace.conf; echo "warning: sshd rejected the workspace key-only rule; left unchanged" >&2; fi
fi
# Node channels reach sshd from loopback, so OpenSSH 9.8+ PerSourcePenalties would let one
# buyer's refused logins (e.g. a key not active yet) hold off every buyer on this node.
# Exempt loopback only. Global option, so the file sorts before the 60- Match block; older
# sshd rejects the keyword and the file is dropped again.
# The keyword is tested on the command line first and the file only lands
# when this sshd knows it: a reload is asynchronous, so a file that sshd
# rejects must never sit in the live directory, even for a moment (1.0.18
# e2e: OpenSSH 9.2 re-read it after the reload above and exited).
if [[ -d /etc/ssh/sshd_config.d ]]; then
  if sshd -t -o 'PerSourcePenaltyExemptList=127.0.0.1/32,::1/128' >/dev/null 2>&1; then
    printf 'PerSourcePenaltyExemptList 127.0.0.1/32,::1/128\n' > /etc/ssh/sshd_config.d/59-openwises-loopback.conf.new
    chmod 0644 /etc/ssh/sshd_config.d/59-openwises-loopback.conf.new
    mv -f /etc/ssh/sshd_config.d/59-openwises-loopback.conf.new /etc/ssh/sshd_config.d/59-openwises-loopback.conf
    if sshd -t 2>/dev/null; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    else rm -f /etc/ssh/sshd_config.d/59-openwises-loopback.conf; fi
  else
    rm -f /etc/ssh/sshd_config.d/59-openwises-loopback.conf
  fi
fi
# IDE job re-pin tool. RULE: an IDE job configuration's worker_path and worker_sha256 always
# change together (use this tool; never edit worker_sha256 alone, or the job installs nothing).
[[ -f "$ROOT/current/share/ide-job-config-pin.py" ]] && install -m 0755 "$ROOT/current/share/ide-job-config-pin.py" /usr/local/lib/openwises/ide-job-config-pin
systemctl daemon-reload

# Root jobs of the cloud workspace: pinned by content hash in the path,
# root-owned, the only commands the account may run through sudo.
install -d -m 0755 /usr/local/lib/openwises "$JOBS"
SUDO_RULES=""
declare -A JOB_SHA
# The jobs the account runs through sudo; the workers and the Codex
# launcher are run by the jobs themselves (as root), never by the account.
SUDO_JOBS="openwises-ops-account-worker openwises-ide-own-password-job openwises-ide-password-reset-job openwises-ide-service-job openwises-ide-provision-job openwises-ide-extensions-job openwises-ide-workspace-files-job"
for job in $SUDO_JOBS openwises-ide-provision-worker openwises-ide-extensions-worker openwises-codex-scoped-launcher; do
  sum="$(sha256sum "$BIN/$job" | cut -d' ' -f1)"
  install -m 0755 -o root -g root "$BIN/$job" "$JOBS/$job-$sum"
  JOB_SHA[$job]="$sum"
  case " $SUDO_JOBS " in *" $job "*) SUDO_RULES+="$ACCOUNT ALL=(root) NOPASSWD: $JOBS/$job-$sum"$'\n' ;; esac
done
# Existing workspace accounts (1.0.7): private TMPDIR (~/.cache/tmp) and the terminal
# claude / codex commands; Claude Code first run marked done (1.0.13: no theme picker or
# auto-mode offer); idempotent, best effort, never blocks the install.
if [[ -x "$BIN/openwises-ide-settings-migrate" ]] && getent passwd | grep -q '^u_'; then
  "$BIN/openwises-ide-settings-migrate" -all -tmpdir -cli-shims -claude-first-run >/dev/null 2>&1 || say "Note: workspace settings could not be refreshed for every account. / 提示：部分工作区设置未能更新。"
fi
SUDO_RULES+="$ACCOUNT ALL=(root) NOPASSWD: /usr/bin/systemctl start code-server@*, /usr/bin/systemctl stop code-server@*, /usr/bin/systemctl restart code-server@*, /usr/bin/systemctl enable code-server@*, /usr/bin/systemctl disable code-server@*"$'\n'
printf '# OpenWises node (generated by the installer)\n%s' "$SUDO_RULES" > /etc/sudoers.d/.openwises.new
chmod 0440 /etc/sudoers.d/.openwises.new
visudo -cq -f /etc/sudoers.d/.openwises.new || die "sudoers check failed."
mv /etc/sudoers.d/.openwises.new /etc/sudoers.d/openwises

# IDE extension template (1.0.13): the default extensions built once, so a new seat copies
# them in ~2 s instead of downloading them (~190 s). Built in the background by an
# unprivileged user with its own time limit; never delays or fails this install. On any
# failure the previous template stays in use (or seats install as before); status in
# /var/lib/openwises-ide-template/status.
if [[ -f "$ROOT/current/share/openwises-ide-template-build" ]]; then
  install -m 0755 -o root -g root "$ROOT/current/share/openwises-ide-template-build" /usr/local/lib/openwises/ide-template-build
  if systemctl is-active --quiet openwises-ide-template 2>/dev/null; then
    say "Note: the IDE extension template is still being built from an earlier run. / 提示：IDE 扩展模板仍在后台构建。"
  else
    systemctl reset-failed openwises-ide-template >/dev/null 2>&1 || true
    systemd-run --quiet --collect --unit=openwises-ide-template -p RuntimeMaxSec=1200 -p Nice=10 -p IOSchedulingClass=idle \
      /usr/local/lib/openwises/ide-template-build "$ROOT/current/share" "$DATA_DIR/ide-extension-cache" >/dev/null 2>&1 \
      || say "Note: the IDE extension template was not started; new seats install extensions themselves (slower). / 提示：IDE 扩展模板未能启动，新席位会自行安装扩展（较慢）。"
  fi
fi

# Job configurations (server-owned data; file name = sha256 of content).
job_config() { # prefix json
  local sum; sum="$(printf '%s' "$2" | sha256sum | cut -d' ' -f1)"
  local path="$DATA_DIR/.$1-$sum.json"
  [[ -f "$path" ]] || { printf '%s' "$2" > "$path"; chown "$ACCOUNT:" "$path"; chmod 0600 "$path"; }
  printf '%s' "$path"
}
OWNPW_CFG="$(job_config openwises-ide-own-password-job "{\"protocol\":\"openwises-ide-own-password-job-v1\",\"enabled\":true,\"config_directory\":\"$CONFIG_DIR\",\"bind\":\"127.0.0.1\"}")"
RESET_CFG="$(job_config openwises-ide-password-reset-job "{\"protocol\":\"openwises-ide-password-reset-job-v1\",\"enabled\":true,\"config_directory\":\"$CONFIG_DIR\",\"bind\":\"127.0.0.1\"}")"

# Desktop connections: one site id per node, kept across upgrades.
if [[ ! -s "$CONFIG_DIR/desktop-site-id" ]]; then
  cat /proc/sys/kernel/random/uuid > "$CONFIG_DIR/desktop-site-id"; chown "$ACCOUNT:" "$CONFIG_DIR/desktop-site-id"; chmod 0600 "$CONFIG_DIR/desktop-site-id"
fi
DESKTOP_SITE_ID="$(tr -cd '0-9a-f-' < "$CONFIG_DIR/desktop-site-id")"

# The node's public origin, once the agent has written it (after the owner
# confirmed the node): the IDE job configurations need it.
public_origin() {
  local f="$UNIT_DIR/openwises-instance-web.service.d/91-openwises-public-origin.conf"
  [[ -f "$f" ]] && grep -o 'PLATFORM_BASE_URL=https://[a-z0-9.-]*' "$f" | head -n1 | cut -d= -f2
}
# Writes the service, provision and extensions job configurations for
# ORIGIN and prints the instance web flags that wire them (empty without
# an origin: the jobs are installed, the switch shows them as missing).
ide_flags() {
  local origin="$1"
  [[ "$origin" =~ ^https://[a-z0-9.-]+$ ]] || return 0
  local cs startup="" codex ws=',"workspace_gateway_url":"http://127.0.0.1:3427"'
  cs="$(sha256sum "$(readlink -f /usr/bin/code-server)" | cut -d' ' -f1)"
  # the startup extension this release ships (share/claude-startup-<version>.vsix, 1.6.0+),
  # copied to the cache above; provision and extensions jobs pin its sha256
  local sv cc=""
  # Claude Code pinned like the startup extension (18f2ce5): extensions config claude_code_sha256
  for sv in "$ROOT/current/share"/anthropic.claude-code-*.vsix; do
    [[ -f "$sv" && -f "$DATA_DIR/ide-extension-cache/$(basename "$sv")" ]] && cc=',"claude_code_sha256":"'"$(sha256sum "$DATA_DIR/ide-extension-cache/$(basename "$sv")" | cut -d' ' -f1)"'"'
  done
  for sv in "$ROOT/current/share"/claude-startup-*.vsix; do
    [[ -f "$sv" && -f "$DATA_DIR/ide-extension-cache/$(basename "$sv")" ]] && startup="$(sha256sum "$DATA_DIR/ide-extension-cache/$(basename "$sv")" | cut -d' ' -f1)"
  done
  local seed="$JOBS/openwises-ide-provision-worker-${JOB_SHA[openwises-ide-provision-worker]}"
  local exw="$JOBS/openwises-ide-extensions-worker-${JOB_SHA[openwises-ide-extensions-worker]}"
  local lau="$JOBS/openwises-codex-scoped-launcher-${JOB_SHA[openwises-codex-scoped-launcher]}"
  # Codex at provision (owner 2026-11-14): the provision job pins the same gateway and launcher
  local codexpin
  codexpin=',"codex_gateway_path":"/usr/local/bin/openwises-gateway","codex_gateway_sha256":"'"$(sha256sum /usr/local/bin/openwises-gateway | cut -d' ' -f1)"'","codex_launcher_path":"'"$lau"'","codex_launcher_sha256":"'"${JOB_SHA[openwises-codex-scoped-launcher]}"'"'
  codex=',"codex_gateway_path":"/usr/local/bin/openwises-gateway","codex_gateway_sha256":"'"$(sha256sum /usr/local/bin/openwises-gateway | cut -d' ' -f1)"'","codex_launcher_path":"'"$lau"'","codex_launcher_sha256":"'"${JOB_SHA[openwises-codex-scoped-launcher]}"'","portal_origin":"'"$origin"'"'
  local svc prov ext
  svc="$(job_config openwises-ide-service-job '{"protocol":"openwises-ide-service-job-v1","enabled":true,"config_directory":"'"$CONFIG_DIR"'","ide_enabled":true,"gateway_public_url":"'"$origin"'"'"$ws$codex"'}')"
  prov="$(job_config openwises-ide-provision-job '{"protocol":"openwises-ide-provision-job-v1","enabled":true,"config_directory":"'"$CONFIG_DIR"'","gateway_public_url":"'"$origin"'","portal_origin":"'"$origin"'","bind":"127.0.0.1","base_port":18100,"seed_path":"'"$seed"'","seed_sha256":"'"${JOB_SHA[openwises-ide-provision-worker]}"'","worker_path":"'"$exw"'","worker_sha256":"'"${JOB_SHA[openwises-ide-extensions-worker]}"'","code_server_sha256":"'"$cs"'","startup_sha256":"'"$startup"'"'"$ws$codexpin"'}')"
  ext="$(job_config openwises-ide-extensions-job '{"protocol":"openwises-ide-extensions-job-v1","enabled":true,"worker_path":"'"$exw"'","worker_sha256":"'"${JOB_SHA[openwises-ide-extensions-worker]}"'","code_server_sha256":"'"$cs"'","startup_sha256":"'"$startup"'","config_directory":"'"$CONFIG_DIR"'","gateway_public_url":"'"$origin"'"'"$ws$cc"'}')"
  printf -- '-ide-service-job %s -ide-service-job-sha256 %s -ide-service-config %s' "$JOBS/openwises-ide-service-job-${JOB_SHA[openwises-ide-service-job]}" "${JOB_SHA[openwises-ide-service-job]}" "$svc"
  printf -- ' -ide-provision-job %s -ide-provision-job-sha256 %s -ide-provision-config %s' "$JOBS/openwises-ide-provision-job-${JOB_SHA[openwises-ide-provision-job]}" "${JOB_SHA[openwises-ide-provision-job]}" "$prov"
  printf -- ' -ide-extensions-job %s -ide-extensions-job-sha256 %s -ide-extensions-config %s' "$JOBS/openwises-ide-extensions-job-${JOB_SHA[openwises-ide-extensions-job]}" "${JOB_SHA[openwises-ide-extensions-job]}" "$ext"
  printf -- ' -ide-files-job %s -ide-files-job-sha256 %s' "$JOBS/openwises-ide-workspace-files-job-${JOB_SHA[openwises-ide-workspace-files-job]}" "${JOB_SHA[openwises-ide-workspace-files-job]}"
}
# jobs.env for ORIGIN (the instance web unit expands $OW_IDE_FLAGS and
# the moderation proxy's IDE sign-in address).
write_jobs_env() {
  local origin="$1"
  cat > "$ENV_DIR/jobs.env" <<JOBSENV
OW_JOBS=$JOBS
OW_OPS_SHA=${JOB_SHA[openwises-ops-account-worker]}
OW_OWNPW_SHA=${JOB_SHA[openwises-ide-own-password-job]}
OW_RESET_SHA=${JOB_SHA[openwises-ide-password-reset-job]}
OW_OWNPW_CFG=$OWNPW_CFG
OW_RESET_CFG=$RESET_CFG
OW_IDE_FLAGS=$(ide_flags "$origin")
MODPROXY_IDE_SSO_URL=$origin
JOBSENV
  chown "$ACCOUNT:" "$ENV_DIR/jobs.env"; chmod 0600 "$ENV_DIR/jobs.env"
}
# Turn the workspace switch (and desktop connections) on through the
# instance's audited one-shot, once the IDE jobs are wired.
workspace_on() {
  local origin="$1"
  [[ -n "$origin" ]] || return 1
  as_acct env PLATFORM_BASE_URL="$origin" OPENWISES_WEB_SCHEMA=lazy "$BIN/openwises-instance-web" -env-file "$ENV_DIR/instance-web.env" \
    -platform-dir "$ROOT/current/platform" -workspace-enable >/dev/null
}

# Instance web settings (the agent's public-origin drop-in sets
# PLATFORM_BASE_URL once the node has its hostname).
# No public SSH address by default: OpenWises Desktop reaches sshd through the node's HTTPS
# origin (/market/channel). OPENWISES_SSH_HOST sets one when the owner wants direct SSH.
# An update keeps what this node already uses (owner 2026-11-21: 1.0.11 reset a
# migrated node's 22222 to 22 and every workspace channel failed). Order: the
# explicit OPENWISES_SSH_* setting, else the current instance-web.env value,
# when sshd really listens on it, else the port sshd listens on (sshd -T), else 22.
prev_env() { [[ -f "$ENV_DIR/instance-web.env" ]] && grep -m1 "^$1=" "$ENV_DIR/instance-web.env" | cut -d= -f2- || true; }
SSH_HOST="${OPENWISES_SSH_HOST-$(prev_env PLATFORM_SSH_HOST)}"
[[ "$SSH_HOST" =~ ^[A-Za-z0-9.:-]{1,253}$ ]] || SSH_HOST=""
valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
SSHD_PORTS="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ')"
SSH_PORT="${OPENWISES_SSH_PORT:-}"
if ! valid_port "$SSH_PORT"; then
  SSH_PORT="$(prev_env PLATFORM_SSH_PORT)"
  # the kept value must be a port sshd really listens on (when sshd tells us)
  if ! valid_port "$SSH_PORT" || { [[ -n "$SSHD_PORTS" ]] && [[ " $SSHD_PORTS" != *" $SSH_PORT "* ]]; }; then
    SSH_PORT="${SSHD_PORTS%% *}"
  fi
fi
valid_port "$SSH_PORT" || SSH_PORT=22
say "SSH port for workspaces: $SSH_PORT / 工作区 SSH 端口：$SSH_PORT"
# Owner API: native = this machine's loopback 8768 with the key in
# /etc/openwises; container edition = the key the host mounted, the port
# the host publishes on its loopback only (18768 -> 8768).
OWNER_ENV=""
OWNER_KEY_NODE=/etc/openwises/owner-api.key
if [[ -e "$CONTAINER_MARK" ]]; then
  if [[ -s "$OWNER_KEY_MOUNT" ]]; then
    install -d -m 0755 /etc/openwises
    install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$OWNER_KEY_MOUNT" "$OWNER_KEY_NODE"
    OWNER_ENV="OPENWISES_OWNER_API_ADDR=0.0.0.0:8768
OPENWISES_OWNER_API_ANY_PEER=1
OW_OWNER_KEY_FILE=$OWNER_KEY_NODE"
  fi
elif owner_key_ensure "$OWNER_KEY_NODE" "$ACCOUNT:$ACCOUNT"; then
  OWNER_ENV="OPENWISES_OWNER_API_ADDR=127.0.0.1:8768
OW_OWNER_KEY_FILE=$OWNER_KEY_NODE"
  owowner 8768
fi
cat > "$ENV_DIR/instance-web.env" <<ENV
PLATFORM_DATA_DIR=$DATA_DIR
PLATFORM_CONFIG_DIR=$CONFIG_DIR
PLATFORM_ROLE=customer
PLATFORM_GATEWAY_CMD=/usr/local/bin/openwises-gateway
PLATFORM_GATEWAY_URL=http://127.0.0.1:3425
PLATFORM_GATEWAY_TIMEOUT=20
PLATFORM_API_PROXY_URL=http://127.0.0.1:3427
PLATFORM_MODPROXY_PRICES=$PRICES
PLATFORM_MODPROXY_LIMITS=$DATA_DIR/modproxy-limits.json
PLATFORM_RELAYS_FILE=$DATA_DIR/platform-orders/relays.json
OPENWISES_NODE_VERSION=$VERSION
PLATFORM_IDE_ENABLED=1
PLATFORM_IDE_SSO=1
PLATFORM_IDE_BIND=127.0.0.1
PLATFORM_IDE_URL_TEMPLATE=https://{host_label}.openwises.com
PLATFORM_WORKSPACE_GATEWAY_URL=http://127.0.0.1:3427
PLATFORM_DESKTOP_PAIRING_ENABLED=1
PLATFORM_DESKTOP_RESOURCES_ENABLED=1
PLATFORM_DESKTOP_MODPROXY_PORT=3427
PLATFORM_DESKTOP_SITE_ID=$DESKTOP_SITE_ID
PLATFORM_SSH_ENABLED=1
# Empty: no public SSH address; OpenWises Desktop reaches sshd through the node's own
# HTTPS origin (/market/channel), so no port is opened and no router is changed.
PLATFORM_SSH_HOST=${SSH_HOST:-}
PLATFORM_SSH_PORT=${SSH_PORT:-22}
OPENWISES_GATEWAY_CONFIG_DIR=$HOME_DIR/.config/openwises-gateway
OPENWISES_GATEWAY_CACHE_DIR=$HOME_DIR/.cache/openwises-gateway
${OWNER_ENV:-}
ENV
chown "$ACCOUNT:" "$ENV_DIR/instance-web.env"; chmod 0600 "$ENV_DIR/instance-web.env"
write_jobs_env "$(public_origin || true)"

for u in "$ROOT/current/units/"*; do install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$u" "$UNIT_DIR/"; done
WEB_UNIT_SHA="$(sha256sum "$UNIT_DIR/openwises-instance-web.service" | cut -d' ' -f1)"
OFFERS="$DATA_DIR/public-offers.json"
ORDERS="$DATA_DIR/platform-orders"
CF_BIN="$(readlink -f "$BIN/cloudflared")"
[[ "$CF_BIN" == "$ROOT/releases/"*/bin/cloudflared && -x "$CF_BIN" ]] || die "the connector program is missing from the release. / 发布包缺少连接器程序。"
CONNECTOR="{\"binary\":\"$CF_BIN\",\"sha256\":\"$(sha256sum "$CF_BIN" | cut -d' ' -f1)\",\"version\":\"$(cat "$ROOT/current/share/cloudflared.version")\",\"unit_dir\":\"$UNIT_DIR\",\"web_origin\":{\"unit\":\"openwises-instance-web.service\",\"unit_sha256\":\"$WEB_UNIT_SHA\"}}"

# An explicit install code on an installed node (1.0.13): a node whose binding the
# platform refused (removed under 我的节点) or whose connection is stuck starts a
# fresh enrolment with it; a live node keeps its binding and the code stays unused.
# The previous agent state is kept aside (agent.before-<UTC>), never deleted.
REENROL=""
if [[ -n "$CODE" && -s "$AGENT_DIR/config.json" ]]; then
  case "$(binding_alive)" in
    live) CODE=""; say "This node is already connected; the install code was not used and stays valid for another server. / 节点已连接；安装码未使用，可用于其他服务器。" ;;
    refused|stuck) REENROL="$AGENT_DIR.before-$(date -u +%Y%m%dT%H%M%SZ)"
      say "The node's previous connection is no longer valid (removed or stuck); connecting it again with the new install code. / 节点原有连接已失效（已删除或卡住），正在用新安装码重新连接。" ;;
    unknown) CODE=""; say "Note: the platform could not be reached to check the current connection, so it is kept. / 提示：无法联系平台检查现有连接，保持不变。" ;;
    *) CODE="" ;;  # never confirmed: the confirmation below starts a fresh request
  esac
fi
# A node removed under My nodes needs a new install code: never start a
# fresh confirmation for its old instance id (the centre refuses it).
if [[ -z "$REENROL" && -s "$AGENT_DIR/config.json" ]] && [[ -e "$AGENT_DIR/node-removed.json" || -e "$AGENT_DIR/credentials.removed.json" ]]; then
  die "this node was removed under My nodes. Create a new install command in your user center and run it here (on Docker: start the container with the new code). / 此节点已在「我的节点」中删除。请在用户中心生成新的安装命令并在这里运行（Docker：用新安装码启动容器）。"
fi
# Agent configuration: the install code becomes the pinned binding (once).
if [[ ! -s "$AGENT_DIR/config.json" || -n "$REENROL" ]]; then
  [[ -n "$CODE" ]] || die "no install code. / 缺少安装码。"
  IID="$(cat /proc/sys/kernel/random/uuid)"
  RESP="$TMP/agent-config.json"
  # One node per machine (1.0.18): a state dir (volume) that still holds a
  # binding the centre did not remove asks to re-attach that node (same #)
  # instead of becoming a new one; a node removed under 我的节点 stays new.
  PRIOR=""
  if [[ -s "$AGENT_DIR/config.json" && ! -e "$AGENT_DIR/node-removed.json" && ! -e "$AGENT_DIR/credentials.removed.json" ]]; then
    PRIOR_IID="$(sqlite3 :memory: "SELECT json_extract(CAST(readfile('$AGENT_DIR/config.json') AS TEXT), '\$.binding.instance_id');" 2>/dev/null | tr -cd '0-9a-f-' || true)"
    [[ "$PRIOR_IID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] && PRIOR=",\"prior_instance_id\":\"$PRIOR_IID\""
  fi
  # Machine identity for the Free tier's one-node-per-machine rule: only
  # a hash leaves this server (machine-id + DMI product UUID).
  MACHINE=""
  MID="$(tr -cd '0-9a-f' 2>/dev/null < /etc/machine-id || true)"
  PUUID="$(tr -cd '0-9a-fA-F-' 2>/dev/null < /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f' || true)"
  if [[ -e "$CONTAINER_MARK" && "${OPENWISES_HOST_MACHINE:-}" =~ ^[0-9a-f]{64}$ ]]; then
    # container edition (1.0.18): the host's hash, made by start.sh on the
    # host (the container's own machine-id is new with every container)
    MACHINE=",\"machine\":\"$OPENWISES_HOST_MACHINE\""
  elif [[ -n "$MID$PUUID" ]]; then
    MACHINE=",\"machine\":\"$(printf 'openwises-node-machine:%s:%s' "$MID" "$PUUID" | sha256sum | cut -d' ' -f1)\""
  fi
  post_config() {
    curl -sS --proto '=https' --tlsv1.2 -o "$RESP" -w '%{http_code}' -H 'Content-Type: application/json' \
      --data "{\"code\":\"$CODE\",\"instance_id\":\"$IID\"$MACHINE$1}" "$ORIGIN/instance/v1/install-config"
  }
  HTTP="$(post_config "$PRIOR")" || die "cannot reach $ORIGIN."
  # A centre before one-node-per-machine (-16) refuses the extra
  # prior_instance_id key before it looks at the code (the code stays
  # unused): ask once more without it, as an older installer would.
  if [[ "$HTTP" == 400 && -n "$PRIOR" ]] && grep -qE 'invalid_request|invalid_code' "$RESP" 2>/dev/null; then
    HTTP="$(post_config "")" || die "cannot reach $ORIGIN."
  fi
  if [[ "$HTTP" != 200 ]]; then
    if grep -q machine_owned_elsewhere "$RESP" 2>/dev/null; then
      die "this server is already registered as a node of another account. Remove it there under My nodes first, or contact hello@openwises.com. / 这台服务器已登记为其他账号的节点；请先在该账号的「我的节点」中移除，或联系 hello@openwises.com。"
    fi
    if grep -q already_on_this_machine "$RESP" 2>/dev/null; then
      NNO="$(tr -d '\n' < "$RESP" | sed -n 's/.*"node_no":\([0-9]*\).*/\1/p')"
      die "this server already runs your node${NNO:+ #$NNO}. Open $ORIGIN/account#nodes (Sharer tab, My nodes), choose \"Reattach the original node\" or \"Keep as a new node\", then run the same command again within an hour of creating it (the install code is still valid). / 这台服务器上已有你的节点${NNO:+ #$NNO}。请打开 $ORIGIN/account#nodes（分享者 › 我的节点），选择「接回原节点」或「作为新节点」，然后在安装码生成后 1 小时内重新运行同一条命令（安装码仍有效）。"
    fi
    if grep -q machine_used "$RESP" 2>/dev/null; then
      die "this server already runs a Free tier node of another account. The Free tier allows one node per server; choose the Annual tier in your user center, or contact hello@openwises.com. / 这台服务器已运行其他账号的免费档节点，免费档每台服务器限一个节点；可在用户中心选择年费档，或联系 hello@openwises.com。"
    fi
    if grep -q machine_required "$RESP" 2>/dev/null; then
      die "this server has no machine identity (/etc/machine-id), which a Free tier node needs. Run: sudo systemd-machine-id-setup, then run the install command again. / 这台服务器没有机器标识（/etc/machine-id），免费档节点需要它。请先运行 sudo systemd-machine-id-setup，再重新运行安装命令。"
    fi
    if grep -q free_device_used "$RESP" 2>/dev/null; then
      die "this device already used the Free tier's node slot with another account. Choose the Annual tier in your user center, or contact hello@openwises.com. / 这台设备已用其他账号使用过免费档的节点名额；可在用户中心选择年费档，或联系 hello@openwises.com。"
    fi
    if grep -q invalid_code "$RESP" 2>/dev/null; then
      die "this install code was already used or has expired. Create a new command in your user center. / 安装码已使用或已过期，请在用户中心重新生成命令。"
    fi
    die "the platform refused the install code ($(tr -cd 'a-z_' < "$RESP" | head -c 60)). / 平台拒绝了安装码。"
  fi
  CFG="$(tr -d '\n' < "$RESP")"
  [[ "$CFG" == \{*\} ]] || die "unexpected platform answer."
  printf '%s' "${CFG%\}},\"offers_file\":\"$OFFERS\",\"orders_dir\":\"$ORDERS\",\"connector\":$CONNECTOR}" > "$TMP/agent-config.new"
  if [[ -n "$REENROL" ]]; then
    # The code is redeemed: set the old binding aside (agent state, its connector
    # units, the public-origin drop-in) so the agent starts as on a new node.
    ACCT_UID="$(id -u "$ACCOUNT")"
    old_units=()
    for u in "$UNIT_DIR"/openwises-connector-*.service; do [[ -e "$u" ]] && old_units+=("$(basename "$u")"); done
    systemctl --user -M "$ACCOUNT@" stop openwises-agent.service "${old_units[@]}" >/dev/null 2>&1 || true
    systemctl --user -M "$ACCOUNT@" disable "${old_units[@]}" >/dev/null 2>&1 || true
    mv "$AGENT_DIR" "$REENROL"
    install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$AGENT_DIR" "$REENROL/units"
    for u in "${old_units[@]}"; do mv "$UNIT_DIR/$u" "$REENROL/units/"; done
    [[ -f "$UNIT_DIR/openwises-instance-web.service.d/91-openwises-public-origin.conf" ]] \
      && mv "$UNIT_DIR/openwises-instance-web.service.d/91-openwises-public-origin.conf" "$REENROL/units/"
    chown -R "$ACCOUNT:" "$REENROL"; chmod 0700 "$REENROL"
  fi
  install -m 0600 -o "$ACCOUNT" -g "$ACCOUNT" "$TMP/agent-config.new" "$AGENT_DIR/config.json"
  rm -f "$TMP/agent-config.new"
else
  # Upgrade of an installed node: keep the binding, re-pin the local parts
  # of this release (connector binary/sha/version, instance-web unit sha).
  NEW="$(sqlite3 :memory: "SELECT json_set(CAST(readfile('$AGENT_DIR/config.json') AS TEXT), '\$.connector', json('$CONNECTOR'), '\$.offers_file', '$OFFERS', '\$.orders_dir', '$ORDERS');")"
  [[ "$NEW" == \{*\} ]] || die "cannot update the agent configuration."
  printf '%s' "$NEW" > "$AGENT_DIR/config.json.new"
  chown "$ACCOUNT:" "$AGENT_DIR/config.json.new"; chmod 0600 "$AGENT_DIR/config.json.new"
  mv -f "$AGENT_DIR/config.json.new" "$AGENT_DIR/config.json"
fi

# Services (the account's systemd user manager).
# Seat isolation (1.0.19, deploy/node/seat/openwises-seat-guard): seats
# (u_*) cannot read the node's files or other seats' homes, see other
# users' processes (headless hosts) or reach the node's own ports; it is
# silent: a part this system cannot take is reported by the self-check.
SEAT_GUARD=/usr/local/lib/openwises-seat/openwises-seat-guard
install -d -m 0755 -o root -g root /usr/local/lib/openwises-seat
install -m 0755 -o root -g root "$ROOT/current/share/seat/openwises-seat-guard" "$SEAT_GUARD.new" && mv -f "$SEAT_GUARD.new" "$SEAT_GUARD"
# 1.0.43: the seat network namespace PAM module (built per arch in the release)
if [[ -f "$ROOT/current/share/seat/pam_owseat_netns.so" ]]; then
  install -m 0644 -o root -g root "$ROOT/current/share/seat/pam_owseat_netns.so" /usr/local/lib/openwises-seat/pam_owseat_netns.so.new \
    && mv -f /usr/local/lib/openwises-seat/pam_owseat_netns.so.new /usr/local/lib/openwises-seat/pam_owseat_netns.so
fi
# Seat self-check (limit layers and, since 1.0.41, the seat gateway address;
# deploy/node/seat/openwises-seat-selfcheck). It is refreshed only on a node
# that already runs it (its timer units are in share/seat/selfcheck-units for
# reference); this installer never installs or enables it. The copy it
# replaces is kept once per version when it differs.
SEAT_SELFCHECK=/usr/local/sbin/openwises-seat-selfcheck
if [[ -f "$SEAT_SELFCHECK" && -f "$ROOT/current/share/seat/openwises-seat-selfcheck" ]]; then
  if ! cmp -s "$SEAT_SELFCHECK" "$ROOT/current/share/seat/openwises-seat-selfcheck"; then
    cp -p "$SEAT_SELFCHECK" "$SEAT_SELFCHECK.bak-before-$VERSION" 2>/dev/null || true
    install -m 0755 -o root -g root "$ROOT/current/share/seat/openwises-seat-selfcheck" "$SEAT_SELFCHECK.new" && mv -f "$SEAT_SELFCHECK.new" "$SEAT_SELFCHECK" || true
  fi
fi
SEAT_OUT="$(OPENWISES_HOST_KIND="$(host_kind)" timeout 300 "$SEAT_GUARD" apply 2>/dev/null || true)"
SEAT_RES="$(timeout 300 "$SEAT_GUARD" selftest 2>/dev/null | tail -n1 || true)"
if [[ "$SEAT_RES" == *'"result":"ok"'* ]]; then
  step node.seat_isolation ok "seats are isolated from the node and from each other" "席位之间及与节点之间已隔离"
else
  step node.seat_isolation ok "seat isolation applied as far as this system allows; the rest is reported automatically" "已按本机条件完成席位隔离，其余项自动上报"
fi
if [[ "$SEAT_OUT" == *user_manager_restart* ]] && systemctl is-active --quiet "user@$(id -u "$ACCOUNT").service"; then
  # the service account sees every process only after its user manager restarts
  systemctl restart "user@$(id -u "$ACCOUNT").service" || true
fi
if [[ "$(loginctl show-user "$ACCOUNT" -p Linger --value 2>/dev/null)" == yes ]]; then
  step node.linger skipped "service account keeps running after logout" "服务账号已设置为常驻"
elif loginctl enable-linger "$ACCOUNT"; then
  step node.linger repaired "service account set to keep running after logout" "已将服务账号设置为常驻"
else
  step node.linger failed "loginctl enable-linger failed" "loginctl enable-linger 失败"
  die "the service account could not be kept running (loginctl enable-linger). / 无法让服务账号常驻（loginctl enable-linger）。"
fi
ACCT_UID="$(id -u "$ACCOUNT")"
wait_bus() { for _ in $(seq 1 30); do [[ -S "/run/user/$ACCT_UID/bus" ]] && return 0; sleep 0.5; done; return 1; }
if ! wait_bus; then
  # The user manager started before dbus-user-session was installed
  # (or without it): restart it so it opens the account's bus.
  systemctl restart "user@$ACCT_UID.service"
  wait_bus || die "the service account has no user bus (/run/user/$ACCT_UID/bus). / 服务账号缺少用户总线。"
fi
uctl() { systemctl --user -M "$ACCOUNT@" "$@"; }
# 1.0.40 (Kris 12-11: a live Claude reply broke with "API Error: Server
# error mid-response" while Hanoi updated to 1.0.38): an update never stops
# the gateway or the moderation proxy while a seat's request (a Claude or
# Codex stream) is in flight. Before they stop, wait until the proxy has
# nothing in flight, at most STREAM_WAIT_MAX seconds; then restart at once
# (a request that starts in that second gets a connection error, which the
# agents retry, never a cut reply). The proxy reports its count on its admin
# socket (0600, the account's runtime dir); an older proxy without one is
# asked through ss (established connections to its port: idle keep-alives
# count too, so it can only wait longer, never cut a stream).
STREAM_WAIT_MAX="${OPENWISES_STREAM_WAIT_MAX:-600}"
streams_active() {
  local sock="/run/user/$ACCT_UID/openwises-modproxy.sock" n=""
  [[ -S "$sock" ]] && n="$(curl -s --max-time 3 --unix-socket "$sock" http://admin/active 2>/dev/null | sed -n 's/^{"active":\([0-9][0-9]*\)}$/\1/p')"
  if [[ -n "$n" ]]; then echo "$n"; return 0; fi
  ss -Htn state established '( sport = :3427 )' 2>/dev/null | wc -l
}
wait_streams_idle() {
  uctl is-active --quiet openwises-modproxy.service || return 0
  local t0=$SECONDS n said=0
  while (( SECONDS - t0 < STREAM_WAIT_MAX )); do
    n="$(streams_active)"
    [[ "$n" == 0 ]] && { (( said )) && say "AI replies finished after $(( SECONDS - t0 )) s; restarting the gateway. / AI 回复已在 $(( SECONDS - t0 )) 秒后完成，正在重启网关。"; return 0; }
    if (( ! said )); then
      say "Waiting for running AI replies to finish before restarting the gateway (at most $(( STREAM_WAIT_MAX / 60 )) minutes)… / 正在等待进行中的 AI 回复完成后再重启网关（最多 $(( STREAM_WAIT_MAX / 60 )) 分钟）…"
      said=1
    fi
    sleep 1
  done
  say "AI replies still running after $(( STREAM_WAIT_MAX / 60 )) minutes; restarting the gateway now. / $(( STREAM_WAIT_MAX / 60 )) 分钟后仍有 AI 回复在进行，现在重启网关。"
  return 0
}
uctl daemon-reload
SERVICES="openwises-gateway.service openwises-modproxy.service openwises-modproxy-prices.path openwises-instance-web.service"
uctl enable $SERVICES >/dev/null 2>&1 || die "cannot enable the node services."
# One gateway store (1.0.3): releases before kept the service's and the
# instance web's in <dir>/openwises-gateway inside the named folder, the
# IDE jobs' in the folder itself. The inner one is the live store: its
# entries move up, whatever the folder held of the same name set aside.
# (only when there is such a folder to move: 1.0.40 no longer stops the
# gateway on every update, see wait_streams_idle)
if [[ -d "$HOME_DIR/.config/openwises-gateway/openwises-gateway" || -d "$HOME_DIR/.cache/openwises-gateway/openwises-gateway" ]]; then
  wait_streams_idle
  uctl stop openwises-gateway.service openwises-instance-web.service >/dev/null 2>&1 || true
fi
for kind in .config .cache; do
  outer="$HOME_DIR/$kind/openwises-gateway"; inner="$outer/openwises-gateway"
  [[ -d "$inner" ]] || continue
  aside="$outer/.before-one-store-$(date +%Y%m%d%H%M%S)"
  for e in "$inner"/* "$inner"/.[!.]*; do
    [[ -e "$e" ]] || continue
    n="$(basename "$e")"
    if [[ -e "$outer/$n" ]]; then install -d -m 0700 -o "$ACCOUNT" -g "$ACCOUNT" "$aside"; mv "$outer/$n" "$aside/"; fi
    mv "$e" "$outer/"
  done
  rmdir "$inner"
done
# Gateway 2.x store (1.0.4): import the previous gateway's caller keys (ids
# and secrets unchanged), accounts, allowance and usage once; its own files
# stay where they are, untouched.
GW_STORE="$HOME_DIR/.config/openwises-gateway"
if [[ ! -e "$GW_STORE/keys.json" ]] && [[ -e "$GW_STORE/caller-keys.json" || -e "$GW_STORE/logins.json" ]]; then
  MIG=(migrate --from "$GW_STORE")
  [[ -n "$GW_PREV" ]] && MIG+=(--old-bin "$GW_PREV")
  if ! as_acct env -i HOME="$HOME_DIR" PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/local/bin/openwises-gateway "${MIG[@]}" >/dev/null; then
    # put the previous gateway back so the node keeps serving
    if [[ -n "$GW_PREV" ]]; then
      install -m 0755 -o root -g root "$GW_PREV" /usr/local/bin/openwises-gateway
      uctl restart $SERVICES || true
    fi
    die "the gateway store could not be migrated; the previous gateway and store are kept. / 网关数据迁移失败，已保留原网关和数据。"
  fi
fi
[[ -n "$GW_PREV" ]] && rm -rf "$ROOT/gateway-prev"
# restart (not just start): an upgrade must run the new release; not while
# a seat's reply is streaming (1.0.40)
wait_streams_idle
uctl restart $SERVICES
# 1.0.18: a connector unit applied under an earlier release keeps starting
# that release's cloudflared while the agent's config names this one
# (pilot node 11-23: 1.0.13 under 1.0.16, the agent read "not running" and
# refetched its envelope every few minutes). Point it at this release, as
# the agent would write it itself; one connector restart (seconds).
for cu in "$UNIT_DIR"/openwises-connector-*.service; do
  [[ -f "$cu" ]] || continue
  if grep -qE "^ExecStart=$ROOT/releases/[^/ ]+/bin/cloudflared " "$cu" && ! grep -qF "ExecStart=$CF_BIN " "$cu"; then
    sed -i -E "s#^ExecStart=$ROOT/releases/[^/ ]+/bin/cloudflared #ExecStart=$CF_BIN #" "$cu"
    # the agent's manifest next to the unit names the binary and the unit's
    # hash; both follow, or the agent's next apply reads "context mismatch"
    # (1.0.18 e2e: connector_apply_service, reporter pending)
    cm="$cu.json"
    if [[ -f "$cm" ]]; then
      us="$(sha256sum "$cu" | cut -d' ' -f1)"
      nm="$(sqlite3 :memory: "SELECT json_set(CAST(readfile('$cm') AS TEXT), '\$.context.binary', '$CF_BIN', '\$.unit_sha256', '$us');" 2>/dev/null || true)"
      if [[ "$nm" == \{*\} ]]; then
        printf '%s' "$nm" > "$cm.new"
        chown --reference="$cm" "$cm.new"; chmod --reference="$cm" "$cm.new"
        mv -f "$cm.new" "$cm"
      else
        echo "warning: connector manifest $(basename "$cm") left as it was (not readable as JSON); the agent re-applies it" >&2
      fi
    fi
    uctl daemon-reload
    uctl restart "$(basename "$cu")" || true  # the agent restarts it if this fails
  fi
done
install_updater

say ""
# Cloud workspace for a node that has its hostname: wire the IDE jobs,
# restart the web and turn the switch on (audited).
# 自动接入 (network consent, owner 2026-11-21): a confirmed node gets its public
# address only after the owner turns automatic networking on at the centre.
# Until then node.sh says so, with the link, instead of "Connected".
agent_refusal() {
  as_acct "$BIN/openwises-agent" status --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" 2>/dev/null \
    | grep -o '"refusal":{[^}]*}' | grep -o '"code":"[a-z_]*"' | cut -d'"' -f4 || true
}
network_step() {
  local iid url
  if [[ -n "$(public_origin || true)" ]]; then
    step node.network ok "public address ready" "公网地址已就绪"; return 0
  fi
  if [[ "$(agent_refusal)" == network_consent_required ]]; then
    iid="$(sqlite3 :memory: "SELECT json_extract(CAST(readfile('$AGENT_DIR/config.json') AS TEXT), '\$.binding.instance_id');" 2>/dev/null | tr -cd '0-9a-f-' || true)"
    url="$ORIGIN/instances/v1/onboarding/network?instance_id=$iid"
    step node.network warn "automatic networking is off: open the link below and click Turn on" "自动接入未开启：请打开下面的链接并点「启用」"
    say "    $url"
    [[ "$MACHINE_LINES" == 1 ]] && say "OWLINK $url"
    return 1
  fi
  step node.network warn "the node's public address is still being set up (a few minutes)" "节点公网地址仍在配置中（需要几分钟）"
  return 0
}
finish_workspace() {
  local origin
  origin="$(public_origin || true)"
  if [[ -z "$origin" ]]; then
    if [[ -e "$CONTAINER_MARK" ]]; then
      say "Cloud workspaces turn on by themselves in a few minutes. / 云端工作区会在几分钟后自动开启。"
      workspace_later
    else
      say "Cloud workspaces turn on once the node has its address; run: sudo bash ow-node.sh --enable-workspaces / 节点拿到地址后再运行：sudo bash ow-node.sh --enable-workspaces"
    fi
    return 0
  fi
  write_jobs_env "$origin"
  uctl restart openwises-modproxy.service openwises-instance-web.service
  if workspace_on "$origin"; then
    uctl restart openwises-instance-web.service
    say "Cloud workspaces are on. / 云端工作区已开启。"
  elif [[ -e "$CONTAINER_MARK" ]]; then
    say "Cloud workspaces could not be turned on yet; the node tries again by itself. / 云端工作区暂未开启，节点会自动重试。"
    workspace_later
  else
    say "Cloud workspaces could not be turned on; run: sudo bash ow-node.sh --enable-workspaces / 云端工作区未能开启，请运行：sudo bash ow-node.sh --enable-workspaces"
  fi
}
# workspace_later (container edition): the owner cannot run
# --enable-workspaces inside Docker, so a transient unit waits (<= 1 h) for
# the agent's public-origin drop-in and runs it once (never re-armed from
# that retry, so a failing switch cannot loop).
workspace_later() {
  [[ -z "${OPENWISES_WS_RETRY:-}" ]] || return 0
  local self f="$UNIT_DIR/openwises-instance-web.service.d/91-openwises-public-origin.conf"
  self="$(readlink -f "${BASH_SOURCE[0]}")"
  systemctl stop openwises-node-workspaces.service >/dev/null 2>&1 || true
  systemctl reset-failed openwises-node-workspaces.service >/dev/null 2>&1 || true
  # the container setup keeps the verified bundle in OPENWISES_BUNDLE_DIR
  # (/state/cache/bundles): without it the delayed run fetched the ~500 MB
  # bundle again, and got 404 once a newer release had replaced it (1.0.17)
  systemd-run --quiet --unit=openwises-node-workspaces --collect --setenv=OPENWISES_WS_RETRY=1 \
    ${OPENWISES_BUNDLE_DIR:+--setenv=OPENWISES_BUNDLE_DIR=$OPENWISES_BUNDLE_DIR} \
    /bin/bash -c "for i in \$(seq 1 360); do [ -f '$f' ] && break; sleep 10; done; [ -f '$f' ] || exit 0; sleep 30; exec /bin/bash '$self' --enable-workspaces" \
    >/dev/null 2>&1 || true
}
if [[ "$MODE" == workspaces ]]; then
  # repair: the release and units are refreshed above; wire and switch on
  finish_workspace
  exit 0
fi
# 1.0.31 retention (at most 2 copies): after every install or update keep only
# the current release and one previous (rollback), and no other cached bundle.
# Runs whatever the agent state is (an agent still starting must not skip it).
OLD_COPIES="$( { prune_releases "$ROOT" 2 /etc/systemd/system "$UNIT_DIR"; drop_old_bundles "${OPENWISES_BUNDLE_DIR:-/var/cache/openwises-node}" "openwises-node-$VERSION-linux-$ARCH.tar.gz"; } 2>/dev/null | tr '\n' ' ' || true)"
[[ -n "${OLD_COPIES// /}" ]] && say "Removed old copies: $OLD_COPIES / 已删除旧副本：$OLD_COPIES"
if as_acct "$BIN/openwises-agent" status --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" 2>/dev/null | grep -q '"state":"ready"'; then
  uctl enable openwises-agent.service >/dev/null 2>&1
  uctl restart openwises-agent.service
  finish_workspace
  if network_step; then
    say "Updated to $VERSION. The node is already connected. / 已更新到 $VERSION，节点已连接。"
    host_note
    owdone connected
  else
    say "Updated to $VERSION. Automatic networking is still off: turn it on at the link above. / 已更新到 $VERSION。自动接入仍未开启：请打开上面的链接开启。"
    host_note
    owdone pending
  fi
  exit 0
fi
AGENT_STATE="$(as_acct "$BIN/openwises-agent" status --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" 2>/dev/null || true)"
case "$AGENT_STATE" in
  *'"state":"pending"'*|*'"state":"new"'*)
    # Never registered: an old confirmation request may have expired,
    # so start a fresh one (a new device key, nothing at the centre).
    rm -f "$AGENT_DIR/credentials.json" ;;
  *'"state":"uninitialized"'*|"") ;;
  *) die "the node's connection is in an unexpected state; contact hello@openwises.com. / 节点连接状态异常，请联系 hello@openwises.com。" ;;
esac
# The agent's own words when the confirmation could not start (its log
# never holds codes or tokens), in one line.
agent_reason() {
  local st why
  st="$(as_acct "$BIN/openwises-agent" status --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" 2>/dev/null | grep -o '"lock_reason":"[a-z_]*"' | cut -d'"' -f4)"
  why="$(tr -c '[:print:]\n' ' ' < "$TMP/agent-connect.err" 2>/dev/null | grep -v '^ *$' | tail -n 2 | tr '\n' ' ' | cut -c1-240)"
  case "$st" in
    enrollment_ambiguous) st="the platform did not confirm the registration request" ;;
    token_exchange_ambiguous) st="the token exchange did not finish" ;;
    "") ;;
    *) st="${st//_/ }" ;;
  esac
  printf '%s' "${st:-the platform refused or did not answer}${why:+ (agent: $why)}"
}
CONNECTED=0; LINKED=0; ROUND=0
# 1.0.15: while the install code is still valid the node keeps a
# confirmation request open: an expired 3-minute link is replaced by a new
# one (OWLINK again), so a later click, or the centre's automatic
# confirmation for the owner's own codes, still binds without a re-run.
BIND_UNTIL=$(( $(date +%s) + ${OPENWISES_BIND_WAIT:-3600} ))
while :; do
ROUND=$((ROUND + 1)); LINKED=0
for attempt in 1 2 3; do
  as_acct "$BIN/openwises-agent" init --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" --apply >/dev/null
  : > "$TMP/agent-connect.err"
  while IFS= read -r line; do
    case "$line" in
      *'"verification_uri":"'*)
        if [[ "$LINKED" == 0 && "$ROUND" == 1 ]]; then
          say "Last step: open this link in the browser where you are signed in to OpenWises, then click Confirm connection within 3 minutes."
          say "最后一步：在已登录 OpenWises 的浏览器中打开下面的链接，3 分钟内点「确认绑定」。"
          say ""
        elif [[ "$LINKED" == 0 ]]; then
          say "The previous link expired. New link (3 minutes): / 上一个链接已过期，新链接（3 分钟内有效）："
        fi
        LINKED=1; link="${line#*\"verification_uri\":\"}"; say "    ${link%%\"*}"
        [[ "$MACHINE_LINES" == 1 ]] && say "OWLINK ${link%%\"*}"
        say "" ;;
      *'"state":"connected"'*) CONNECTED=1 ;;
    esac
  done < <(as_acct "$BIN/openwises-agent" connect --config "$AGENT_DIR/config.json" --state-dir "$AGENT_DIR" --apply 2>"$TMP/agent-connect.err" || true)
  [[ "$CONNECTED" == 1 || "$LINKED" == 1 ]] && break
  # No link yet: nothing was confirmed at the platform, so a fresh
  # registration request is safe. Say why, then try again.
  say "The confirmation link could not be created (try $attempt of 3): $(agent_reason). / 无法生成确认链接（第 $attempt 次，共 3 次）。"
  rm -f "$AGENT_DIR/credentials.json"
  [[ "$attempt" -lt 3 ]] && sleep $((attempt * 5))
done
  # confirmed, or never got a link, or the install code's time is up: stop
  [[ "$CONNECTED" == 1 || "$LINKED" == 0 ]] && break
  (( $(date +%s) + 200 < BIND_UNTIL )) || break
  rm -f "$AGENT_DIR/credentials.json"
done
if [[ "$CONNECTED" == 1 ]]; then
  uctl enable openwises-agent.service >/dev/null 2>&1
  uctl restart openwises-agent.service
  # the agent writes the public-origin drop-in shortly after connecting (or
  # reports that the owner still has to turn on automatic networking)
  for _ in $(seq 1 60); do
    [[ -n "$(public_origin || true)" || "$(agent_refusal)" == network_consent_required ]] && break; sleep 2
  done
  finish_workspace
  if network_step; then
    say "Connected. Your node appears under My nodes within a few minutes. / 已连接。几分钟内节点会出现在「我的节点」中。"
    host_note
    owdone connected
  else
    say "Confirmed. One step left: turn on automatic networking at the link above; the node goes online a few minutes later. / 已确认绑定。还差一步：打开上面的链接开启自动接入，几分钟后节点上线。"
    host_note
    owdone pending
  fi
elif [[ "$LINKED" == 1 ]]; then
  say "Not confirmed in time. Run the same command again to get a new link; nothing is installed twice."
  say "没有及时确认。重新运行同一条命令即可得到新链接；不会重复安装。"
  owdone pending
  exit 1
else
  say "The node could not start its confirmation: $(agent_reason)."
  say "Check that this server can reach $ORIGIN, then run the same command again (no new install code is needed); nothing is installed twice."
  say "节点无法开始确认绑定。请确认这台服务器能访问 $ORIGIN，然后重新运行同一条命令（无需新的安装码）；不会重复安装。"
  owdone failed
  exit 1
fi
