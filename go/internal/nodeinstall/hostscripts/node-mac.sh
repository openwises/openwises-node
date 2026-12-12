#!/bin/bash
# OpenWises node on a Mac: an Ubuntu 24.04 VM (Multipass) that runs the
# normal Linux node installer. The user center (「安装节点」 ->
# 「Mac 电脑」) shows one Terminal line that downloads this file, checks
# its sha256 and runs it with the install code and the sha256 of node.sh:
#
#   bash ow-node-mac.sh [--yes] owi_<32 hex> <node.sh sha256>
#
# It asks nothing itself (--yes is accepted for callers that pass it to
# every installer); only sudo may ask for the Mac password, unless it
# runs as root or sudo has a cached ticket.
#
# Steps: check macOS 13.3+ and virtualization; install Multipass (pinned
# version, sha256 + Canonical's Developer ID signature checked) unless it
# is already installed; create the VM "openwises" (2 vCPU, 4 GB, 40 GB)
# or start the existing one; run node.sh inside it; keep the VM running
# (a launchd job starts it at boot and every 5 minutes); stop the Mac
# from sleeping while it is on the power adapter. Written for the macOS
# system bash (3.2). Never blocks on a laptop: it only warns.
set -euo pipefail
umask 022

ORIGIN="@ORIGIN@"
VM=openwises
MP_VERSION=1.16.4
MP_URL="https://github.com/canonical/multipass/releases/download/v1.16.4/multipass-1.16.4%2Bmac-Darwin.pkg"
MP_SHA256=e481704f65bc1650ae8aa5c873eb9137e8b9b403eac60aa603b68d8b4d2c281c
MP_SIGNER="Developer ID Installer: Canonical Group Limited (X4QN7LTP59)"
JOB=com.openwises.node-vm

say() { printf '%s\n' "$*"; }
die() { printf 'OpenWises: %s\n' "$*" >&2; exit 1; }

YES=0
ARGS=()
for a in "$@"; do
  case "$a" in
    --yes|-y) YES=1 ;;
    *) ARGS+=("$a") ;;
  esac
done
CODE="${ARGS[0]:-}"
NODE_SHA="${ARGS[1]:-}"
[[ "$CODE" =~ ^owi_[0-9a-f]{32}$ ]] || die "missing or invalid install code. Copy the full command from your OpenWises user center again. / 安装码缺失或无效，请回到 OpenWises 用户中心重新复制完整命令。"
[[ "$NODE_SHA" =~ ^[0-9a-f]{64}$ ]] || die "the command is incomplete. Copy the full command from your user center again. / 命令不完整，请回到用户中心重新复制完整命令。"
[[ "$(uname -s)" == Darwin ]] || die "this command is for macOS. On Linux use the Linux command. / 此命令仅用于 macOS；Linux 请用 Linux 命令。"

# macOS 13.3+ (Multipass $MP_VERSION), Apple Silicon or Intel with VT-x.
OSV="$(sw_vers -productVersion)"
MAJ="${OSV%%.*}"; REST="${OSV#*.}"; MIN="${REST%%.*}"
[[ "$REST" == "$OSV" ]] && MIN=0
if (( MAJ < 13 || (MAJ == 13 && MIN < 3) )); then
  die "macOS 13.3 or later is needed (this Mac has $OSV). Update macOS, or use a Linux server. / 需要 macOS 13.3 及以上（当前 $OSV）。请升级 macOS，或改用 Linux 服务器。"
fi
case "$(uname -m)" in
  arm64|x86_64) ;;
  *) die "unsupported CPU $(uname -m). / 不支持的 CPU。" ;;
esac
[[ "$(sysctl -n kern.hv_support 2>/dev/null || echo 0)" == 1 ]] || die "this Mac does not offer virtualization (kern.hv_support=0), so it cannot run the VM. Use a Linux server. / 这台 Mac 不支持虚拟化，无法运行虚拟机；请改用 Linux 服务器。"
MEM_GB=$(( $(sysctl -n hw.memsize) / 1073741824 ))
FREE_GB=$(( $(df -k / | awk 'NR==2{print $4}') / 1048576 ))
(( FREE_GB >= 15 )) || die "only ${FREE_GB} GB free on the disk; free at least 15 GB (the VM can grow to 40 GB). / 磁盘仅剩 ${FREE_GB} GB，请至少腾出 15 GB（虚拟机最多占用 40 GB）。"
(( MEM_GB >= 8 )) || say "Note: this Mac has ${MEM_GB} GB memory; the VM uses 4 GB, so the Mac may get slow. / 提示：这台 Mac 内存 ${MEM_GB} GB，虚拟机占用 4 GB，可能变慢。"
(( FREE_GB >= 45 )) || say "Note: ${FREE_GB} GB free on the disk; the VM can grow to 40 GB. / 提示：磁盘剩余 ${FREE_GB} GB，虚拟机最多占用 40 GB。"

SUDO=""
[[ "$(id -u)" == 0 ]] || SUDO=sudo
if [[ -n "$SUDO" ]]; then
  [[ "$YES" == 1 ]] ||
  say "Some steps need your Mac password (sudo). / 部分步骤需要输入 Mac 登录密码（sudo）。"
  sudo -v || die "sudo is needed. Use an administrator account. / 需要 sudo，请用管理员账号运行。"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. Multipass (kept when already installed).
MP="$(command -v multipass || true)"
[[ -z "$MP" && -x /usr/local/bin/multipass ]] && MP=/usr/local/bin/multipass
if [[ -z "$MP" ]]; then
  say "Installing Multipass $MP_VERSION (the Ubuntu VM tool) … / 正在安装 Multipass $MP_VERSION（Ubuntu 虚拟机工具）…"
  curl -fsSL --proto '=https' --tlsv1.2 -o "$TMP/multipass.pkg" "$MP_URL" || die "cannot download Multipass. Check the network and run the command again. / 无法下载 Multipass，请检查网络后重新运行。"
  echo "$MP_SHA256  $TMP/multipass.pkg" | shasum -a 256 -c - >/dev/null || die "Multipass download check failed (sha256). Nothing was installed. / Multipass 下载校验失败，未安装任何内容。"
  pkgutil --check-signature "$TMP/multipass.pkg" | grep -qF "$MP_SIGNER" || die "Multipass signature check failed. Nothing was installed. / Multipass 签名校验失败，未安装任何内容。"
  $SUDO installer -pkg "$TMP/multipass.pkg" -target / >/dev/null || die "Multipass install failed. / Multipass 安装失败。"
  MP=/usr/local/bin/multipass
fi
[[ -x "$MP" ]] || die "Multipass is not at $MP. / 找不到 Multipass。"
for _ in $(seq 1 60); do "$MP" version 2>/dev/null | grep -q multipassd && break; sleep 2; done
"$MP" version 2>/dev/null | grep -q multipassd || die "the Multipass service did not start. Restart the Mac and run the command again. / Multipass 服务未启动，请重启 Mac 后重新运行命令。"

# 2. The VM (2 vCPU, 4 GB, 40 GB). A re-run reuses it.
if "$MP" info "$VM" >/dev/null 2>&1; then
  say "Starting the existing VM \"$VM\" … / 正在启动已有的虚拟机 \"$VM\"…"
  "$MP" start "$VM" >/dev/null
else
  say "Creating the Ubuntu 24.04 VM \"$VM\" (2 CPU, 4 GB, 40 GB). The first time takes a few minutes … / 正在创建 Ubuntu 24.04 虚拟机 \"$VM\"（2 核、4 GB、40 GB），首次需要几分钟…"
  "$MP" launch 24.04 --name "$VM" --cpus 2 --memory 4G --disk 40G --timeout 1200 || die "the VM could not be created. Run the command again; if it fails again, contact hello@openwises.com. / 虚拟机创建失败，请重新运行；仍失败请联系 hello@openwises.com。"
fi

# 3. Keep it running: a launchd job starts the VM at boot and every 5
# minutes (a no-op while it runs). Root's Multipass client is checked
# first; when it is not accepted, a login job of this user does it.
PLIST="$(cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$JOB</string>
<key>ProgramArguments</key><array><string>$MP</string><string>start</string><string>$VM</string></array>
<key>RunAtLoad</key><true/>
<key>StartInterval</key><integer>300</integer>
<key>StandardOutPath</key><string>/dev/null</string>
<key>StandardErrorPath</key><string>/dev/null</string>
</dict></plist>
PLIST
)"
KEEP=""
if $SUDO "$MP" info "$VM" >/dev/null 2>&1; then
  printf '%s\n' "$PLIST" > "$TMP/job.plist"
  $SUDO install -m 0644 -o root -g wheel "$TMP/job.plist" "/Library/LaunchDaemons/$JOB.plist"
  $SUDO launchctl bootout "system/$JOB" >/dev/null 2>&1 || true
  $SUDO launchctl bootstrap system "/Library/LaunchDaemons/$JOB.plist" && KEEP=boot
fi
if [[ -z "$KEEP" && "$(id -u)" != 0 ]]; then
  mkdir -p "$HOME/Library/LaunchAgents"
  printf '%s\n' "$PLIST" > "$HOME/Library/LaunchAgents/$JOB.plist"
  launchctl bootout "gui/$(id -u)/$JOB" >/dev/null 2>&1 || true
  launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$JOB.plist" && KEEP=login
fi

# 4. No system sleep on the power adapter (the display may still sleep).
OLD_SLEEP="$(pmset -g custom 2>/dev/null | awk '/^AC Power/{ac=1} /^Battery Power/{ac=0} ac&&$1=="sleep"{print $2; exit}')"
if [[ "$OLD_SLEEP" != 0 ]]; then
  $SUDO pmset -c sleep 0 >/dev/null 2>&1 && say "On the power adapter this Mac no longer goes to sleep (undo: sudo pmset -c sleep ${OLD_SLEEP:-1}). / 接电源时这台 Mac 不再自动睡眠（恢复：sudo pmset -c sleep ${OLD_SLEEP:-1}）。"
fi

# 5. The node installer inside the VM (same checks as on a server).
say "Installing the node inside the VM … / 正在虚拟机中安装节点…"
set +e
# shellcheck disable=SC2016 # expanded inside the VM
"$MP" exec "$VM" -- sudo env OPENWISES_HOST_KIND=mac-vm bash -c '
set -euo pipefail
cd /root
curl -fsSL --proto "=https" --tlsv1.2 -o ow-node.sh "$1/install/node.sh"
echo "$2  ow-node.sh" | sha256sum -c --quiet - || { echo "OpenWises: node.sh check failed (sha256). Create a new command in your user center. / node.sh 校验失败，请在用户中心重新生成命令。" >&2; exit 1; }
bash ow-node.sh "$3"' _ "$ORIGIN" "$NODE_SHA" "$CODE"
RC=$?
set -e

say ""
case "$KEEP" in
  boot) say "The VM starts when the Mac starts and is restarted within 5 minutes if it stops. / 虚拟机随 Mac 开机启动，停止后 5 分钟内自动重启。" ;;
  login) say "The VM starts when you log in to this Mac and is restarted within 5 minutes if it stops. / 登录这台 Mac 后虚拟机自动启动，停止后 5 分钟内自动重启。" ;;
  *) say "Could not set up the automatic start; after a restart run: multipass start $VM / 未能设置自动启动；Mac 重启后请运行：multipass start $VM" ;;
esac
if pmset -g batt 2>/dev/null | grep -q InternalBattery; then
  say "This is a laptop: closing the lid or running on battery puts it to sleep, and buyers cannot use the node then. / 这是笔记本：合盖或用电池时会睡眠，此时使用者无法使用节点。"
fi
say "A Mac suits trials. For long-term seat sales use an always-on Linux server: when the Mac sleeps or goes offline, buyers cannot use the node. / Mac 适合试用；长期卖席位建议用一直开机的 Linux 服务器——电脑睡眠或断网时使用者无法使用。"
exit "$RC"
