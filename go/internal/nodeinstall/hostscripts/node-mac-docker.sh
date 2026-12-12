#!/bin/bash
# OpenWises node on a Mac: the signed OpenWises container (the same node.sh
# inside) under Docker Desktop (owner 2026-11-21: every node runs in
# Docker). The user center (「安装节点」 -> 「Mac 电脑」) shows one Terminal
# line that downloads this file, checks its sha256 and runs it; OpenWises
# Desktop (「成为分享者 → 在这台电脑上部署节点」) runs the same file:
#
#   bash ow-node-mac.sh [--yes] [--allow-power] owi_<32 hex> [<node.sh sha256, ignored>]
#   --allow-power: the person agreed (OpenWises Desktop's consent box) that the
#                  Mac never sleeps on the power adapter, powers back on after a
#                  power cut and drops scheduled shutdowns; without it the
#                  power settings are left alone (one note line)
#   bash ow-node-mac.sh --check-only          checks only, changes nothing
#   bash ow-node-mac.sh                       repairs an installed node
#   bash ow-node-mac.sh --update              the daily job: newer signed image
#   bash ow-node-mac.sh --uninstall --yes     removes the node from this Mac
#                                             (after it was removed under
#                                             「我的节点」 in the user center)
#
# Served by the centre with @ORIGIN@, @VERSION@ and, per architecture, the
# container tarball sha256 and image ids from the signed latest.json filled
# in: user-center page (https) -> this file's sha256 -> tarball sha256 ->
# image id. Docker Desktop is a pinned version: sha256 below and Docker
# Inc's Apple code signature (team 9BNSXJN65R).
#
# It asks nothing itself; only sudo may ask for the Mac password. Exit
# codes: 0 done, 1 failed, 4 an answer is needed (--uninstall without --yes),
# 6 Docker Desktop did not finish starting (OWRESUME docker; nothing used the
# install code, the same command continues).
# Every check prints one line: ✓ (fine), 已修复 / repaired, 跳过 / skipped,
# 提示 / note, ✗ (cannot go on, with the reason). With OPENWISES_MACHINE=1
# (set by OpenWises Desktop) also  OWCHECK <id> <status> <detail>  and the
# confirmation link  OWLINK <url>.
# Docker Desktop runs only while a user is logged in: a Mac that must
# restart unattended needs automatic login. Written for the macOS system
# bash (3.2). Never blocks on a laptop: it only warns.
set -uo pipefail
umask 022

ORIGIN="@ORIGIN@"
VERSION="@VERSION@"
CTR_AMD64_SHA="@CTR_AMD64_SHA@"
CTR_AMD64_ID="@CTR_AMD64_ID@"
CTR_ARM64_SHA="@CTR_ARM64_SHA@"
CTR_ARM64_ID="@CTR_ARM64_ID@"
NAME=openwises-node
DOCKER_VERSION=4.99.0
DOCKER_TEAM=9BNSXJN65R
DMG_ARM64_URL="https://desktop.docker.com/mac/main/arm64/245822/Docker.dmg"
DMG_ARM64_SHA=0ede7f9917b55c396a17b03c069cadf457a7d21904bc264c6d398fe132da7fb9
DMG_AMD64_URL="https://desktop.docker.com/mac/main/amd64/245822/Docker.dmg"
DMG_AMD64_SHA=0584a21e7503a4e12e25c7c829ef9439ceca6f453842e47ade9d1961c2fbd2af
LICENCE_URL="https://www.docker.com/legal/docker-subscription-service-agreement/"
JOB=com.openwises.node-update
STATE_DIR="/Library/Application Support/OpenWises"
POWER_FILE="$STATE_DIR/power-before"
# Previous values this script changed (key=value), put back by --uninstall.
CHANGES="$STATE_DIR/changes"
LA_LABEL=com.openwises.docker-desktop
SELF_COPY="$STATE_DIR/node-mac.sh"
APP=/Applications/Docker.app

# Machine mode (OPENWISES_MACHINE=1, OpenWises Desktop): check rows are only
#   OWCHECK <id> <status> <english detail><TAB><chinese detail>
# and a two-language line "english / 中文" becomes  OWSAY <中文><TAB><english>
# so the app shows one language.
say() {
  local zh en
  if [[ "${OPENWISES_MACHINE:-}" == 1 ]]; then
    zh="$(printf '%s' "$*" | LC_ALL=C sed -nE 's#^.* / ([^ -~].*)$#\1#p')"
    en="$(printf '%s' "$*" | LC_ALL=C sed -nE 's#^(.*) / [^ -~].*$#\1#p')"
    if [[ -n "$zh" && -n "$en" ]]; then printf 'OWSAY %s\t%s\n' "$zh" "$en"; return 0; fi
  fi
  printf '%s\n' "$*"
}
die() {
  printf 'OpenWises: %s\n' "$*" >&2
  [[ "${OPENWISES_MACHINE:-}" == 1 ]] && printf 'OWCHECK setup failed %s\n' "$(printf '%s' "$*" | LC_ALL=C sed -E 's# / [^ -~].*$##' | cut -c1-300)"
  exit 1
}
# One line of real error text for an OWCHECK detail (no codes, tokens, keys).
scrub() {
  printf '%s' "$*" | tr '\r\n\t' '   ' | sed -E 's/owi_[0-9a-f]{32}/owi_(hidden)/g; s/([Tt]oken|[Pp]assword|[Ss]ecret|[Bb]earer|[Kk]ey)[=: ]+[^ ]+/\1=(hidden)/g' | cut -c1-300
}
chg_get() { [[ -f "$CHANGES" ]] && sed -n "s/^$1=//p" "$CHANGES" | tail -n 1; }
chg_set() { # keeps the first saved value (the one from before OpenWises)
  [[ -n "$(chg_get "$1")" ]] && return 0
  $SUDO mkdir -p "$STATE_DIR"; printf '%s=%s\n' "$1" "$2" | $SUDO tee -a "$CHANGES" >/dev/null
}
FAILED=0
step() {
  local mark
  case "$2" in
    ok) mark="✓" ;; repaired) mark="已修复 / repaired" ;; skipped) mark="跳过 / skipped" ;;
    warn) mark="提示 / note" ;; *) mark="✗" ;;
  esac
  if [[ "${OPENWISES_MACHINE:-}" == 1 ]]; then printf 'OWCHECK %s %s %s\t%s\n' "$1" "$2" "$3" "$4"
  else printf '%s\n' "[$mark] $4 / $3"; fi
  return 0
}
fail() {
  step "$1" failed "$2" "$3"
  [[ "$MODE" == check ]] && { FAILED=1; return 0; }
  exit 1
}

YES=0; MODE=install; CODE=""; ALLOW_POWER=0
for a in "$@"; do
  case "$a" in
    --yes|-y) YES=1 ;;
    --check-only) MODE=check ;;
    --allow-power) ALLOW_POWER=1 ;;
    --uninstall) MODE=uninstall ;;
    --update) MODE=update ;;
    owi_*) [[ "$a" =~ ^owi_[0-9a-f]{32}$ ]] || die "invalid install code. Copy the full command from your OpenWises user center again. / 安装码无效，请回到 OpenWises 用户中心重新复制完整命令。"; CODE="$a" ;;
    *) [[ "$a" =~ ^[0-9a-f]{64}$ ]] || die "unknown argument. Copy the full command from your user center again. / 参数无法识别，请回到用户中心重新复制完整命令。" ;;
  esac
done
[[ "$(uname -s)" == Darwin ]] || die "this command is for macOS. / 此命令仅用于 macOS。"

# The person at the Mac (Docker Desktop is theirs; this script may run as
# root through sudo, the Desktop administrator prompt or the update job).
U="${SUDO_USER:-}"
[[ -z "$U" || "$U" == root ]] && U="$(stat -f %Su /dev/console 2>/dev/null || true)"
[[ -z "$U" || "$U" == root ]] && U="$(id -un)"
UID_U="$(id -u "$U" 2>/dev/null || echo 0)"
SUDO=""; [[ "$(id -u)" == 0 ]] || SUDO=sudo
as_user() { if [[ "$(id -un)" == "$U" ]]; then "$@"; else sudo -u "$U" -H "$@"; fi; }
DOCKER=""
for d in "$APP/Contents/Resources/bin/docker" /usr/local/bin/docker; do [[ -x "$d" ]] && { DOCKER="$d"; break; }; done
dk() { as_user "$DOCKER" "$@"; }
engine() { [[ -n "$DOCKER" ]] && dk info --format '{{.ServerVersion}}' >/dev/null 2>&1; }
# The engine counts as ready after three good answers in a row (right after
# Docker Desktop's first start it answers before it has settled).
engine_ready() {
  local n
  for n in 1 2 3; do engine || return 1; [[ $n -lt 3 ]] && sleep 2; done
  return 0
}
# fetch <id> <url> <sha256> <file>: resumable download into a stable cache
# (a re-run continues), progress about every 10 %, sha256 checked.
CACHE_DIR="/Library/Application Support/OpenWises/cache"
[[ "$(id -u)" == 0 ]] || CACHE_DIR="$HOME/Library/Caches/OpenWises"
fetch() {
  local id="$1" url="$2" sha="$3" f="$CACHE_DIR/$4" total pid rc size pct last=-10 try
  mkdir -p "$CACHE_DIR" && chmod 700 "$CACHE_DIR"
  if [[ -f "$f" ]] && echo "$sha  $f" | shasum -a 256 -c - >/dev/null 2>&1; then return 0; fi
  for try in 1 2; do
    total="$(curl -sIL --max-time 20 "$url" 2>/dev/null | awk 'tolower($1)=="content-length:"{v=$2} END{gsub(/\r/,"",v); print v+0}')"
    curl -fL --proto '=https' --tlsv1.2 --retry 5 --retry-all-errors --retry-delay 3 -C - -s -o "$f.part" "$url" 2>"$f.err" &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      size="$(stat -f %z "$f.part" 2>/dev/null || echo 0)"
      if (( total > 0 )); then
        pct=$(( size * 100 / total ))
        if (( pct >= last + 10 )); then last=$(( pct / 10 * 10 )); step "$id-download" warn "downloading: $last % of $(( total / 1048576 )) MB" "正在下载：$last%（共 $(( total / 1048576 )) MB）"; fi
      fi
      sleep 3
    done
    wait "$pid"; rc=$?
    # 33: the cached part was already complete (no range left)
    if [[ $rc == 0 || $rc == 33 ]] && echo "$sha  $f.part" | shasum -a 256 -c - >/dev/null 2>&1; then
      mv -f "$f.part" "$f"; rm -f "$f.err"; return 0
    fi
    [[ $rc == 0 || $rc == 33 ]] && rm -f "$f.part"   # complete but wrong: start over once
    [[ $try == 1 && ( $rc == 0 || $rc == 33 ) ]] && continue
    FETCH_ERR="curl exit $rc: $(scrub "$(cat "$f.err" 2>/dev/null)")"
    rm -f "$f.err"
    [[ $rc == 0 || $rc == 33 ]] && FETCH_ERR="sha256 check failed"
    return 1
  done
}
need_sudo() {
  [[ -z "$SUDO" ]] && return 0
  sudo -n true 2>/dev/null && return 0
  say "Some steps need your Mac password (sudo). / 部分步骤需要输入 Mac 登录密码（sudo）。"
  sudo -v || die "sudo is needed. Use an administrator account. / 需要 sudo，请用管理员账号运行。"
}
case "$(uname -m)" in
  arm64) ARCH=arm64; CTR_SHA="$CTR_ARM64_SHA"; CTR_ID="$CTR_ARM64_ID"; DMG_URL="$DMG_ARM64_URL"; DMG_SHA="$DMG_ARM64_SHA" ;;
  x86_64) ARCH=amd64; CTR_SHA="$CTR_AMD64_SHA"; CTR_ID="$CTR_AMD64_ID"; DMG_URL="$DMG_AMD64_URL"; DMG_SHA="$DMG_AMD64_SHA" ;;
  *) ARCH="" ;;
esac
# Owner API (node 1.0.15): OpenWises Desktop on this Mac reads this key
# (OW_OWNER_KEY_FILE, 0600, never printed) and reaches the node on the Mac's
# own loopback only (127.0.0.1:18768).
OWNER_KEY="${OW_OWNER_KEY_FILE:-$HOME/.openwises/owner-api.key}"
owner_key() {
  if [[ -s "$OWNER_KEY" && ! -L "$OWNER_KEY" ]]; then chmod 0600 "$OWNER_KEY"; return 0; fi
  mkdir -p "$(dirname "$OWNER_KEY")" || return 1
  local t; t="$(mktemp "$(dirname "$OWNER_KEY")/.owner-key.XXXXXX")" || return 1
  (umask 077; head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > "$t") || { rm -f "$t"; return 1; }
  chmod 0600 "$t"
  if [[ "$(id -u)" == 0 && -n "${OW_OWNER_USER:-}" ]]; then chown "$OW_OWNER_USER" "$t" 2>/dev/null || true; fi
  mv -f "$t" "$OWNER_KEY"
}
# One node per machine (node 1.0.18): only this hash enters the container, never the raw ids.
# sha256 hex of "openwises-node-machine:<machine-id>:<uuid>" (the Linux node.sh formula); a Mac
# has no separate machine-id, so IOPlatformUUID (lowercase) is both parts.
host_machine_hash() { # machine-id uuid
  [[ -n "$1$2" ]] || return 0
  if command -v shasum >/dev/null 2>&1; then printf 'openwises-node-machine:%s:%s' "$1" "$2" | shasum -a 256 | cut -d' ' -f1
  else printf 'openwises-node-machine:%s:%s' "$1" "$2" | sha256sum | cut -d' ' -f1; fi
}
host_machine() {
  local u
  u="$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'"' '/"IOPlatformUUID"/ {print $4; exit}' | tr 'A-F' 'a-f')"
  host_machine_hash "$u" "$u"
}
run_ctr() { # [install code]
  local args=(run -d --name "$NAME" --hostname "$NAME" --restart unless-stopped --privileged --cgroupns=private
    --tmpfs /run --tmpfs /run/lock -v "$NAME:/state")
  local hm; hm="$(host_machine)"
  [[ "$hm" =~ ^[0-9a-f]{64}$ ]] && args+=(-e "OPENWISES_HOST_MACHINE=$hm")
  if owner_key; then args+=(-v "$OWNER_KEY:/run/openwises-host/owner-api.key:ro" -p 127.0.0.1:18768:8768); OWNER_ON=1; fi
  [[ -n "${1:-}" ]] && args+=(-e "OPENWISES_INSTALL_CODE=$1")
  [[ "${OPENWISES_MACHINE:-}" == 1 ]] && args+=(-e OPENWISES_MACHINE=1)
  dk volume create "$NAME" >/dev/null 2>&1
  dk "${args[@]}" "$NAME:$VERSION"
}
image_id() { dk image inspect --format '{{.Id}}' "$1" 2>/dev/null | sed 's/^sha256://'; }

# ---- Uninstall -------------------------------------------------------------
if [[ "$MODE" == uninstall ]]; then
  if [[ "$YES" != 1 ]]; then
    say "First remove this node under My nodes in your user center (it stops selling and its seats are settled), then run this again with --yes. This deletes the node container, its data and its image from this Mac. / 请先在用户中心「我的节点」中删除这个节点（停止销售并结清席位），再加 --yes 重新运行。这会从本机删除节点容器、数据和镜像。"
    exit 4
  fi
  need_sudo
  if [[ -e "/Library/LaunchDaemons/$JOB.plist" ]]; then
    $SUDO launchctl bootout "system/$JOB" >/dev/null 2>&1 || true
    $SUDO rm -f "/Library/LaunchDaemons/$JOB.plist"
    step updates repaired "daily update job removed" "已删除每日更新任务"
  fi
  if engine; then
    if dk container inspect "$NAME" >/dev/null 2>&1; then dk rm -f "$NAME" >/dev/null; step container repaired "node container removed" "已删除节点容器"; else step container skipped "no node container" "没有节点容器"; fi
    if dk volume inspect "$NAME" >/dev/null 2>&1; then dk volume rm "$NAME" >/dev/null; step data repaired "data volume $NAME deleted" "已删除数据卷 $NAME"; else step data skipped "no data volume" "没有数据卷"; fi
    n=0; for i in $(dk image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep "^$NAME:"); do dk image rm "$i" >/dev/null 2>&1 && n=$((n+1)); done
    step image "$([[ $n -gt 0 ]] && echo repaired || echo skipped)" "$n node image(s) removed" "已删除 $n 个节点镜像"
    rm -f "$OWNER_KEY"
  elif [[ -n "$DOCKER" ]]; then
    step container failed "Docker Desktop is not running: open it, then run this again to remove the container and its data" "Docker Desktop 未运行：请打开它后重新运行，以删除容器和数据"
  else
    step container skipped "Docker Desktop is not installed" "未安装 Docker Desktop"
  fi
  LA="/Users/$U/Library/LaunchAgents/$LA_LABEL.plist"
  if [[ -f "$LA" ]]; then
    launchctl bootout "gui/$UID_U/$LA_LABEL" >/dev/null 2>&1 || true
    rm -f "$LA"; step autostart repaired "OpenWises' login item for Docker Desktop removed" "已删除 OpenWises 为 Docker Desktop 添加的登录启动项"
  fi
  PREV="$(chg_get docker_autostart)"
  if [[ -n "$PREV" ]]; then
    GC="/Users/$U/Library/Group Containers/group.com.docker"
    STORE="$GC/settings-store.json"; KEY=AutoStart
    if [[ ! -f "$STORE" && -f "$GC/settings.json" ]]; then STORE="$GC/settings.json"; KEY=autoStart; fi
    # shellcheck disable=SC2016 # JavaScript for osascript
    JXA='ObjC.import("Foundation"); function run(a) { var p = a[0], k = a[1], v = a[2], s = $.NSString.stringWithContentsOfFileEncodingError(p, 4, null), o = {};
      if (s.isNil()) return "none"; try { o = JSON.parse(s.js) } catch (e) { return "bad" }
      if (v === "none") delete o[k]; else o[k] = (v === "true");
      var t = $.NSString.alloc.initWithUTF8String(JSON.stringify(o, null, 2));
      return t.writeToFileAtomicallyEncodingError(p, true, 4, null) ? "ok" : "bad" }'
    if [[ "$(as_user /usr/bin/osascript -l JavaScript -e "$JXA" "$STORE" "$KEY" "$PREV" 2>/dev/null)" == ok ]]; then
      step docker-autostart repaired "Docker Desktop's own start-at-login setting put back" "已恢复 Docker Desktop 自身的登录启动设置"
    else step docker-autostart warn "Docker Desktop's start-at-login setting was left on; change it in Docker Desktop > Settings > General" "Docker Desktop 的登录启动设置保持开启，可在 Docker Desktop「设置 > General」中修改"; fi
  fi
  PREV="$(chg_get autorestart)"
  [[ -n "$PREV" ]] && { $SUDO pmset -a autorestart "$PREV" >/dev/null 2>&1 && step autorestart repaired "power-on after a power cut put back ($PREV)" "已恢复断电后自动开机设置（$PREV）"; }
  PREV="$(chg_get pmset_repeat)"
  if [[ -n "$PREV" ]]; then
    # shellcheck disable=SC2086 # the saved words are pmset repeat arguments
    if $SUDO pmset repeat $PREV >/dev/null 2>&1; then step schedule repaired "the scheduled power events put back" "已恢复定时开关机设置"
    else step schedule warn "the scheduled power events could not be put back ($PREV); set them in System Settings > Energy > Schedule" "未能恢复定时开关机设置（$PREV），请在「系统设置 > 能耗 > 定时」中设置"; fi
  fi
  if [[ -s "$POWER_FILE" ]]; then
    old="$(tr -cd '0-9' < "$POWER_FILE")"
    if $SUDO pmset -c sleep "${old:-1}" >/dev/null 2>&1; then $SUDO rm -f "$POWER_FILE"; step power repaired "sleep setting put back (sleep after ${old:-1} min on the power adapter)" "已恢复睡眠设置（接电源 ${old:-1} 分钟后睡眠）"
    else step power warn "sleep setting not put back; set it in System Settings > Energy" "睡眠设置未能恢复，请在「系统设置 > 能耗」中调整"; fi
  else
    step power skipped "sleep setting was not changed by OpenWises" "睡眠设置未被 OpenWises 改动"
  fi
  $SUDO rm -f "$SELF_COPY" "$CHANGES"
  say "The node is removed from this Mac. Docker Desktop stays installed (other apps may use it; to remove it, use Docker Desktop > Troubleshoot > Uninstall). / 节点已从本机移除。Docker Desktop 保留（其他软件可能在用；如需卸载，请在 Docker Desktop 的 Troubleshoot 中选 Uninstall）。"
  exit 0
fi

# ---- Daily update (the launchd job runs the saved copy of this file) -------
if [[ "$MODE" == update ]]; then
  engine || { say "update: Docker is not running; next time."; exit 0; }
  J="$(dk exec "$NAME" /usr/local/lib/openwises/node-update/fetch-image --arch "$ARCH" 2>/dev/null | tail -n 1)"
  case "$J" in \{*) ;; *) say "update: no image check"; exit 0 ;; esac
  NV="$(printf '%s' "$J" | sed -n 's/.*"version":"\([0-9]*\.[0-9]*\.[0-9]*\)".*/\1/p')"
  [[ -n "$NV" ]] || { say "update: up to date"; exit 0; }
  NID="$(printf '%s' "$J" | sed -n 's/.*"image_id":"\([0-9a-f]\{64\}\)".*/\1/p')"
  NMD="$(printf '%s' "$J" | sed -n 's/.*"manifest_digest":"\([0-9a-f]\{64\}\)".*/\1/p')"
  printf '%s' "$J" | grep -q '"file":"/state/cache/next-image.tar.gz"' && [[ -n "$NID" ]] || { say "update: unexpected answer"; exit 1; }
  dk exec "$NAME" cat /state/cache/next-image.tar.gz | dk load >/dev/null
  GOT="$(image_id "$NAME:$NV")"
  [[ -n "$GOT" && ( "$GOT" == "$NID" || "$GOT" == "$NMD" ) ]] || { say "update: image check failed; the running node is kept"; exit 1; }
  dk rename "$NAME" "$NAME-previous" && dk stop "$NAME-previous" >/dev/null
  VERSION="$NV"
  if run_ctr "" >/dev/null && sleep 60 && [[ "$(dk container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" == true ]]; then
    dk rm "$NAME-previous" >/dev/null; say "update: now $NAME:$NV"; exit 0
  fi
  dk rm -f "$NAME" >/dev/null 2>&1; dk rename "$NAME-previous" "$NAME"; dk start "$NAME" >/dev/null
  say "update: the new container did not start; the previous one is kept"; exit 1
fi

# ---- What happens (shown before anything changes) --------------------------
say "OpenWises node $VERSION for this Mac. Every OpenWises node runs as a Docker container. This installs, only where missing: Docker Desktop $DOCKER_VERSION (about 600 MB download, 2 GB on disk) and the OpenWises node container (about 1 GB download; it uses up to 4 GB memory and can grow to 40 GB on disk). Nothing is opened on your router or firewall. The Mac no longer sleeps on the power adapter, and Docker Desktop starts when you log in."
say "在这台 Mac 上部署 OpenWises 节点 $VERSION。所有 OpenWises 节点都以 Docker 容器运行。只补装缺少的部分：Docker Desktop $DOCKER_VERSION（下载约 600 MB，占用约 2 GB）和 OpenWises 节点容器（下载约 1 GB，运行时最多 4 GB 内存，最多占用 40 GB 磁盘）。不需要改路由器或防火墙。接电源时 Mac 不再睡眠，登录时 Docker Desktop 自动启动。"
say "Docker Desktop licence: free for personal use, education and small businesses; companies with 250 or more employees or more than USD 10 million yearly revenue need a paid Docker subscription: $LICENCE_URL"
say "Docker Desktop 许可：个人、教育和小企业免费；员工 250 人及以上或年收入超过 1000 万美元的公司需购买 Docker 付费订阅：$LICENCE_URL"
say ""

# ---- 1. This Mac -----------------------------------------------------------
OSV="$(sw_vers -productVersion)"
MAJ="${OSV%%.*}"
if (( MAJ < 13 )); then
  fail os "macOS 13 or later is needed for Docker Desktop (this Mac has $OSV). Update macOS, or use a Linux server." "Docker Desktop 需要 macOS 13 及以上（当前 $OSV）。请升级 macOS，或改用 Linux 服务器。"
else
  step os ok "macOS $OSV" "macOS $OSV"
fi
case "$ARCH" in
  arm64) step arch ok "Apple Silicon (arm64)" "Apple 芯片（arm64）" ;;
  amd64) step arch ok "Intel (x86_64)" "Intel（x86_64）" ;;
  *) fail arch "unsupported CPU $(uname -m)." "不支持的 CPU $(uname -m)。" ;;
esac
[[ -n "$ARCH" && "${CTR_SHA:-}" =~ ^[0-9a-f]{64}$ ]] || fail arch "this release has no ${ARCH:-$(uname -m)} node image." "此版本没有该架构的节点镜像。"
if [[ "$(sysctl -n kern.hv_support 2>/dev/null || echo 0)" == 1 ]]; then
  step virtualization ok "virtualization available" "支持虚拟化"
else
  fail virtualization "this Mac does not offer virtualization (kern.hv_support=0), so Docker Desktop cannot run. Use a Linux server." "这台 Mac 不支持虚拟化，无法运行 Docker Desktop；请改用 Linux 服务器。"
fi
MEM_GB=$(( $(sysctl -n hw.memsize) / 1073741824 ))
if (( MEM_GB < 8 )); then step memory warn "$MEM_GB GB memory; Docker Desktop and the node use about 5 GB, so the Mac may get slow" "内存 $MEM_GB GB，Docker Desktop 和节点约占 5 GB，可能变慢"
else step memory ok "$MEM_GB GB memory" "内存 $MEM_GB GB"; fi
FREE_GB=$(( $(df -k / | awk 'NR==2{print $4}') / 1048576 ))
HAVE_CTR=0
engine && dk container inspect "$NAME" >/dev/null 2>&1 && HAVE_CTR=1
if [[ "$HAVE_CTR" == 1 ]]; then step disk ok "$FREE_GB GB free" "磁盘剩余 $FREE_GB GB"
elif (( FREE_GB < 20 )); then fail disk "only $FREE_GB GB free; free at least 20 GB (Docker Desktop and the node can grow to 45 GB)." "磁盘仅剩 $FREE_GB GB，请至少腾出 20 GB（Docker Desktop 和节点最多占用 45 GB）。"
elif (( FREE_GB < 50 )); then step disk warn "$FREE_GB GB free; Docker Desktop and the node can grow to 45 GB" "磁盘剩余 $FREE_GB GB，Docker Desktop 和节点最多占用 45 GB"
else step disk ok "$FREE_GB GB free" "磁盘剩余 $FREE_GB GB"; fi

skew() {
  local d t
  d="$(curl -sSI --max-time 10 "$ORIGIN/" 2>/dev/null | awk 'tolower($1)=="date:"{sub(/^[^:]*: */,""); sub(/\r$/,""); print; exit}')"
  [[ -n "$d" ]] || return 1
  t="$(LC_ALL=C date -j -u -f '%a, %d %b %Y %T GMT' "$d" +%s 2>/dev/null)" || return 1
  echo $(( t - $(date -u +%s) ))
}
if ! S="$(skew)"; then
  fail network "cannot reach $ORIGIN. Check the network (and any proxy), then run the command again." "无法访问 $ORIGIN，请检查网络（及代理）后重新运行命令。"
elif (( ${S#-} <= 120 )); then
  step clock ok "clock within ${S#-} s" "时钟误差 ${S#-} 秒"
elif [[ "$MODE" == check ]]; then
  step clock warn "the clock is off by $S s; the install will set it" "时钟偏差 $S 秒，安装时会自动校准"
else
  need_sudo
  $SUDO sntp -sS time.apple.com >/dev/null 2>&1 || true
  S2="$(skew || echo 9999)"
  if (( ${S2#-} <= 120 )); then step clock repaired "clock was off by $S s; synchronised" "时钟偏差 $S 秒，已校准"
  else fail clock "the clock is off by $S2 s and could not be set. Open System Settings > General > Date & Time, turn on Set time and date automatically, then run the command again." "时钟偏差 $S2 秒且无法自动校准。请打开「系统设置 > 通用 > 日期与时间」，开启「自动设置日期与时间」，再重新运行命令。"; fi
fi
if nc -z -G 6 region1.v2.argotunnel.com 7844 >/dev/null 2>&1; then
  step tunnel ok "Cloudflare tunnel reachable (outbound port 7844)" "可连接 Cloudflare 隧道（出站端口 7844）"
else
  fail tunnel "cannot reach Cloudflare's tunnel (region1.v2.argotunnel.com, outbound port 7844). Allow outbound TCP and UDP 7844, then run the command again." "无法连接 Cloudflare 隧道（出站端口 7844）。请放行出站 TCP/UDP 7844 后重新运行命令。"
fi

# ---- 2. Docker Desktop -----------------------------------------------------
if [[ -d "$APP" ]]; then
  step docker ok "Docker Desktop $(defaults read "$APP/Contents/Info" CFBundleShortVersionString 2>/dev/null) installed" "已安装 Docker Desktop"
elif [[ "$MODE" == check ]]; then
  step docker warn "Docker Desktop $DOCKER_VERSION will be installed" "将安装 Docker Desktop $DOCKER_VERSION"
else
  need_sudo
  T="$(mktemp -d)"
  say "Downloading Docker Desktop $DOCKER_VERSION (about 600 MB) … / 正在下载 Docker Desktop $DOCKER_VERSION（约 600 MB）…"
  DMG="Docker-$DOCKER_VERSION-$ARCH.dmg"
  fetch docker "$DMG_URL" "$DMG_SHA" "$DMG" || fail download "Docker Desktop could not be downloaded ($FETCH_ERR). Run the same command again: the download continues where it stopped." "Docker Desktop 下载失败（$FETCH_ERR）。重新运行同一条命令即可从中断处继续下载。"
  hdiutil attach -nobrowse -readonly -mountpoint "$T/mnt" "$CACHE_DIR/$DMG" >/dev/null || fail docker "the Docker Desktop disk image could not be opened." "无法打开 Docker Desktop 磁盘映像。"
  if ! codesign --verify --deep --strict "$T/mnt/Docker.app" 2>/dev/null || ! codesign -dv "$T/mnt/Docker.app" 2>&1 | grep -q "^TeamIdentifier=$DOCKER_TEAM$"; then
    hdiutil detach "$T/mnt" >/dev/null 2>&1; rm -rf "$T"
    fail docker "Docker Desktop signature check failed. Nothing was installed." "Docker Desktop 签名校验失败，未安装任何内容。"
  fi
  $SUDO "$T/mnt/Docker.app/Contents/MacOS/install" --accept-license --user="$U" >/dev/null 2>&1; rc=$?
  hdiutil detach "$T/mnt" >/dev/null 2>&1; rm -rf "$T"
  [[ "$rc" == 0 ]] && rm -f "$CACHE_DIR/$DMG"
  [[ "$rc" == 0 && -d "$APP" ]] || fail docker "the Docker Desktop installer ended with code $rc. Restart the Mac and run the command again." "Docker Desktop 安装程序返回代码 $rc，请重启 Mac 后重新运行命令。"
  DOCKER="$APP/Contents/Resources/bin/docker"
  step docker repaired "Docker Desktop $DOCKER_VERSION installed" "已安装 Docker Desktop $DOCKER_VERSION"
fi
# Docker Desktop never started on this Mac yet (read before the settings
# below create its folder): its first start shows the licence screens.
FIRST=0
[[ -d "/Users/$U/Library/Group Containers/group.com.docker" ]] || FIRST=1
if [[ "$MODE" != check ]]; then
  # Start at login (Kris 2026-11-22: the default, never a manual step), in two
  # independent ways: Docker Desktop's own setting, and a LaunchAgent of this
  # user that opens it in the background at every login (no automation
  # permission needed).
  GC="/Users/$U/Library/Group Containers/group.com.docker"
  STORE="$GC/settings-store.json"; KEY=AutoStart
  if [[ ! -f "$STORE" && -f "$GC/settings.json" ]]; then STORE="$GC/settings.json"; KEY=autoStart; fi
  # shellcheck disable=SC2016 # JavaScript for osascript
  JXA='ObjC.import("Foundation"); function run(a) { var p = a[0], k = a[1], s = $.NSString.stringWithContentsOfFileEncodingError(p, 4, null), o = {};
    if (!s.isNil()) { try { o = JSON.parse(s.js) } catch (e) { return "bad" } }
    var prev = (k in o) ? String(o[k]) : "none";
    if (o[k] === true && o.OpenUIOnStartupDisabled === true) return "same:" + prev;
    o[k] = true; o.OpenUIOnStartupDisabled = true;
    var t = $.NSString.alloc.initWithUTF8String(JSON.stringify(o, null, 2));
    return t.writeToFileAtomicallyEncodingError(p, true, 4, null) ? "changed:" + prev : "bad" }'
  R="$(as_user /bin/mkdir -p "$GC" && as_user /usr/bin/osascript -l JavaScript -e "$JXA" "$STORE" "$KEY" 2>/dev/null)"
  case "$R" in changed:*) chg_set docker_autostart "${R#changed:}" ;; esac
  LA="/Users/$U/Library/LaunchAgents/$LA_LABEL.plist"
  LA_BODY="<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\"><dict>
<key>Label</key><string>$LA_LABEL</string>
<key>ProgramArguments</key><array><string>/usr/bin/open</string><string>-g</string><string>-a</string><string>Docker</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>"
  LA_HAD=0; [[ -f "$LA" ]] && [[ "$(cat "$LA")" == "$LA_BODY" ]] && launchctl print "gui/$UID_U/$LA_LABEL" >/dev/null 2>&1 && LA_HAD=1
  if [[ "$LA_HAD" == 1 ]]; then
    step autostart skipped "Docker Desktop starts by itself when you log in" "登录时 Docker Desktop 自动启动"
  elif as_user /bin/mkdir -p "/Users/$U/Library/LaunchAgents" && printf '%s\n' "$LA_BODY" | as_user /usr/bin/tee "$LA" >/dev/null && as_user /bin/chmod 644 "$LA"; then
    launchctl bootout "gui/$UID_U/$LA_LABEL" >/dev/null 2>&1 || true
    if launchctl bootstrap "gui/$UID_U" "$LA" >/dev/null 2>&1 || launchctl print "gui/$UID_U/$LA_LABEL" >/dev/null 2>&1; then
      step autostart repaired "Docker Desktop now starts by itself when you log in" "已设置登录时 Docker Desktop 自动启动"
    else
      step autostart repaired "Docker Desktop starts by itself from the next login" "下次登录起 Docker Desktop 自动启动"
    fi
  else
    step autostart warn "Docker Desktop could not be set to start at login; turn on Docker Desktop > Settings > General > Start Docker Desktop when you sign in" "未能设置 Docker Desktop 登录时启动；请在 Docker Desktop「设置 > General」中开启「登录时启动」"
  fi
  # Automatic login cannot be turned on for the person (password, FileVault).
  if [[ -n "$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null)" ]]; then
    step autologin ok "automatic login is on: after a restart the node comes back by itself" "已开启自动登录：Mac 重启后节点会自动恢复"
  else
    step autologin warn "after a restart the node comes back only when someone logs in. To make it automatic: System Settings > Users & Groups > Automatically log in as (not available while FileVault is on)" "Mac 重启后要有人登录，节点才会恢复。如需自动恢复：系统设置 > 用户与群组 > 自动以此身份登录（开启 FileVault 时不可用）"
  fi
fi
if engine_ready; then
  step engine ok "Docker engine running" "Docker 引擎运行中"
elif [[ "$MODE" == check ]]; then
  step engine warn "Docker engine not running; the install starts it" "Docker 引擎未运行，安装时会启动"
else
  # First start ever: Docker Desktop shows its licence / helper screens,
  # so it opens in the foreground; later starts stay in the background.
  OPENARGS="-g"; [[ "$FIRST" == 1 ]] && OPENARGS=""
  if [[ "$FIRST" == 1 ]]; then
    step docker warn "When the Docker Desktop window appears, click Accept; you can skip sign-in" "Docker Desktop 窗口出现时请点 Accept，可以跳过登录"
  else
    say "Starting Docker Desktop … / 正在启动 Docker Desktop…"
  fi
  # shellcheck disable=SC2086 # OPENARGS is empty or -g
  if [[ "$(id -u)" == 0 ]]; then launchctl asuser "$UID_U" sudo -u "$U" open $OPENARGS -a "$APP" >/dev/null 2>&1; else open $OPENARGS -a "$APP"; fi
  # Up to 10 minutes; one progress line about every 30 s (same id: Desktop
  # updates that row in place).
  for n in $(seq 1 150); do
    engine_ready && break
    (( n % 8 == 0 )) && step docker-wait warn "Waiting for Docker to start ($(( n * 4 / 60 )) min)" "正在等待 Docker 启动（已 $(( n * 4 / 60 )) 分钟）"
    sleep 4
  done
  if engine_ready; then step engine repaired "Docker engine started" "已启动 Docker 引擎"
  else
    # Nothing used the install code yet: the same command (or Desktop's
    # 「Docker 已就绪，继续部署」) continues from here.
    step docker failed "Docker did not finish starting. Open Docker Desktop, click Accept if asked, wait until it says Engine running, then run the same command again (the install code stays valid for 1 hour)" "Docker 没有启动完成。请打开 Docker Desktop，如有提示请点 Accept，等显示 Engine running 后重新运行同一条命令（安装码 1 小时内有效）"
    [[ "${OPENWISES_MACHINE:-}" == 1 ]] && say "OWRESUME docker"
    exit 6
  fi
fi
if engine; then
  DMEM=$(( $(dk info --format '{{.MemTotal}}' 2>/dev/null || echo 0) / 1048576 ))
  if (( DMEM < 3500 )); then step docker-memory warn "Docker may use only $DMEM MB memory; the node needs 4 GB (Docker Desktop > Settings > Resources)" "Docker 可用内存仅 $DMEM MB，节点需要 4 GB（Docker Desktop「设置 > Resources」）"
  else step docker-memory ok "Docker may use $DMEM MB memory" "Docker 可用内存 $DMEM MB"; fi
fi

if [[ "$MODE" == check ]]; then
  say ""
  if [[ "$FAILED" == 1 ]]; then say "Fix the items marked ✗, then check again. / 请先处理标 ✗ 的项目，再重新检查。"; exit 1; fi
  say "This Mac can run a node. / 这台 Mac 可以运行节点。"
  exit 0
fi

# ---- 3. The node image -----------------------------------------------------
if [[ -z "$CODE" ]] && ! dk container inspect "$NAME" >/dev/null 2>&1; then
  fail code "this Mac is ready, but no node is installed yet: create the install command in your user center (安装节点) and run it here." "这台 Mac 已准备就绪，但还没有安装节点：请在用户中心「安装节点」生成安装命令，在这里运行。"
fi
GOT="$(image_id "$NAME:$VERSION")"
if [[ -n "$GOT" && " $CTR_ID " == *" $GOT "* ]]; then
  step image skipped "node image $VERSION already loaded" "节点镜像 $VERSION 已就绪"
else
  F="openwises-node-$VERSION-container-$ARCH.tar.gz"
  say "Downloading the node image $VERSION (about 1 GB) … / 正在下载节点镜像 $VERSION（约 1 GB）…"
  fetch image "$ORIGIN/install/$F" "$CTR_SHA" "$F" || fail download "the node image could not be downloaded ($FETCH_ERR). Run the same command again: the download continues where it stopped." "节点镜像下载失败（$FETCH_ERR）。重新运行同一条命令即可从中断处继续下载。"
  # once more after 15 s: right after Docker's first start a load can fail
  if ! LOUT="$(dk load < "$CACHE_DIR/$F" 2>&1)"; then
    sleep 15; engine_ready || true
    LOUT="$(dk load < "$CACHE_DIR/$F" 2>&1)" || fail load "the node image could not be loaded into Docker: $(scrub "$LOUT")" "节点镜像无法载入 Docker：$(scrub "$LOUT")"
  fi
  GOT="$(image_id "$NAME:$VERSION")"
  [[ -n "$GOT" && " $CTR_ID " == *" $GOT "* ]] || fail load "the node image failed its check (image id ${GOT:0:12}). Nothing was started." "节点镜像校验失败（镜像 ID），未启动任何内容。"
  rm -f "$CACHE_DIR/$F"
  step image repaired "node image $VERSION loaded (sha256 and id checked)" "已载入节点镜像 $VERSION（已校验 sha256 和镜像 ID）"
fi

# ---- 4. The container (no published port: nothing opened on the router) ----
CUR="$(dk container inspect -f '{{.Image}}' "$NAME" 2>/dev/null | sed 's/^sha256://')"
if [[ -n "$CUR" && "$CUR" == "$GOT" ]]; then
  if [[ "$(dk container inspect -f '{{.State.Running}}' "$NAME")" != true ]]; then dk start "$NAME" >/dev/null; step container repaired "node container started" "已启动节点容器"
  else step container skipped "node container already running" "节点容器已在运行"; fi
  [[ -n "$CODE" ]] && step code warn "the node is already installed; the new install code was not needed" "节点已安装，新的安装码未被使用"
else
  [[ -n "$CUR" ]] && dk rm -f "$NAME" >/dev/null
  if ! OUT="$(run_ctr "$CODE" 2>&1)"; then
    dk rm -f "$NAME" >/dev/null 2>&1; sleep 15; engine_ready || true
    OUT="$(run_ctr "$CODE" 2>&1)" || fail container "the node container did not start: $(scrub "$OUT")" "节点容器未能启动：$(scrub "$OUT")"
  fi
  step container repaired "node container started (data volume $NAME, restarts by itself)" "已启动节点容器（数据卷 $NAME，会自动重启）"
fi

# ---- 5. No system sleep on the power adapter; daily update job -------------
need_sudo
if [[ "$ALLOW_POWER" != 1 ]]; then
  step power warn "power settings not changed: with your consent in the app (or --allow-power) the Mac stays awake on the power adapter and powers back on after a power cut, so buyers are not cut off" "未修改电源设置：在桌面端勾选同意（或加 --allow-power）后，接电源时 Mac 不再睡眠、断电恢复后自动开机，使用者不会被中断"
else
  OLD_SLEEP="$(pmset -g custom 2>/dev/null | awk '/^AC Power/{ac=1} /^Battery Power/{ac=0} ac&&$1=="sleep"{print $2; exit}')"
  OLD_AR="$(pmset -g 2>/dev/null | awk '$1=="autorestart"{print $2; exit}')"
  # repeating schedule (System Settings > Energy > Schedule): kept as a
  # pmset repeat command line for --uninstall
  REP="$(pmset -g sched 2>/dev/null | awk '
    /Repeating power events:/ {on=1; next} /Scheduled power events:/ {on=0}
    on && $2=="at" { t=$3; ap=substr(t,length(t)-1); split(substr(t,1,length(t)-2),hm,":"); h=hm[1]+0;
      if (ap=="PM" && h<12) h+=12; if (ap=="AM" && h==12) h=0;
      d=$4" "$5; days=(d=="every day")?"MTWRFSU":(d=="weekdays only")?"MTWRF":(d=="weekends only")?"SU":$4;
      printf "%s %s %02d:%02d:00 ", $1, days, h, hm[2] }')"
  CH=0
  if [[ "$OLD_SLEEP" != 0 ]] && $SUDO pmset -c sleep 0 >/dev/null 2>&1; then
    [[ -s "$POWER_FILE" ]] || { $SUDO mkdir -p "$STATE_DIR"; printf '%s\n' "${OLD_SLEEP:-1}" | $SUDO tee "$POWER_FILE" >/dev/null; }
    CH=1
  fi
  if [[ "$OLD_AR" != 1 ]] && $SUDO pmset -a autorestart 1 >/dev/null 2>&1; then chg_set autorestart "${OLD_AR:-0}"; CH=1; fi
  if printf '%s' "$REP" | grep -q -E '(^| )(shutdown|sleep) '; then
    chg_set pmset_repeat "$REP"
    $SUDO pmset repeat cancel >/dev/null 2>&1 && CH=1
  fi
  if [[ "$CH" == 1 ]]; then
    step power repaired "on the power adapter the Mac no longer sleeps, powers back on after a power cut and has no scheduled shutdown (the display may still sleep; uninstall puts everything back)" "接电源时 Mac 不再睡眠、断电恢复后自动开机、取消定时关机（显示器仍可关闭；卸载时全部恢复）"
  elif [[ "$OLD_SLEEP" == 0 ]]; then
    step power skipped "the Mac already stays awake on the power adapter and powers back on after a power cut" "接电源时 Mac 已不会睡眠，断电恢复后会自动开机"
  else
    step power warn "the power settings could not be changed; keep the Mac awake yourself" "未能修改电源设置，请自行保持 Mac 不睡眠"
  fi
fi
$SUDO mkdir -p "$STATE_DIR"
if $SUDO install -m 0755 -o root -g wheel "$0" "$SELF_COPY" 2>/dev/null; then
  HAD=0; [[ -e "/Library/LaunchDaemons/$JOB.plist" ]] && HAD=1
  T="$(mktemp)"
  cat > "$T" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$JOB</string>
<key>ProgramArguments</key><array><string>/bin/bash</string><string>$SELF_COPY</string><string>--update</string></array>
<key>StartCalendarInterval</key><dict><key>Hour</key><integer>$(( 3 + RANDOM % 2 ))</integer><key>Minute</key><integer>$(( RANDOM % 60 ))</integer></dict>
<key>StandardOutPath</key><string>/var/log/openwises-node-update.log</string>
<key>StandardErrorPath</key><string>/var/log/openwises-node-update.log</string>
</dict></plist>
PLIST
  $SUDO install -m 0644 -o root -g wheel "$T" "/Library/LaunchDaemons/$JOB.plist"; rm -f "$T"
  $SUDO launchctl bootout "system/$JOB" >/dev/null 2>&1 || true
  if $SUDO launchctl bootstrap system "/Library/LaunchDaemons/$JOB.plist" 2>/dev/null; then
    step updates "$([[ $HAD == 1 ]] && echo skipped || echo repaired)" "daily check for a newer node image (03:00-05:00; only signed images are used)" "每天检查更新的节点镜像（03:00–05:00，只使用签名镜像）"
  else step updates warn "the daily update check could not be set up; run this command again to update" "未能设置每日更新检查；重新运行本命令即可更新"; fi
else
  step updates warn "the daily update check could not be set up; run this command again to update" "未能设置每日更新检查；重新运行本命令即可更新"
fi

# ---- 6. node.sh inside the container (its own checks and the link) --------
say ""
say "Installing the node inside the container (node.sh; its own checks follow) … / 正在容器内安装节点（node.sh，以下是它自己的检查）…"
SHOWN=0; RC=1; FINISHED=0
END=$(( $(date +%s) + 2400 ))
while (( $(date +%s) < END )); do
  OUT="$(dk exec "$NAME" journalctl -b -u openwises-node-setup.service -o cat --no-pager 2>/dev/null)"
  N="$(printf '%s\n' "$OUT" | grep -c '' || true)"
  if (( N > SHOWN )); then
    printf '%s\n' "$OUT" | tail -n +"$((SHOWN + 1))" | { PEND=""; while IFS= read -r l; do
      # sudo / pam / package-tool noise from inside the container
      case "$l" in *" : PWD="*" ; USER="*|"pam_unix("*|"debconf: "*|"sudo: "*) continue ;; esac
      if [[ "${OPENWISES_MACHINE:-}" == 1 ]]; then
        # node.sh's human check rows: its OWCHECK lines carry them
        case "$l" in "[✓]"*|"[已修复"*|"[跳过"*|"[提示"*|"[✗]"*|"[修复"*) continue ;; esac
      fi
      case "$l" in
        "    https://"*) if [[ "${OPENWISES_MACHINE:-}" == 1 ]]; then printf 'OWLINK %s\n' "${l#    }"; else printf '%s\n' "$l"; fi ;;
        OWLINK\ *) [[ "${OPENWISES_MACHINE:-}" == 1 ]] && printf '%s\n' "$l" ;;
        OWCHECK\ *|OWDONE\ *|OWSAY\ *) printf '%s\n' "$l" ;;
        *)
          if [[ "${OPENWISES_MACHINE:-}" == 1 && "$l" != *" / "* ]]; then
            # node.sh prints some messages as an English line followed by a
            # Chinese line: one OWSAY; a Chinese line alone is dropped
            if printf '%s' "$l" | LC_ALL=C grep -q '^[ -~]*$'; then
              [[ -n "$PEND" ]] && say "$PEND"; PEND="$l"
            elif [[ -n "$PEND" ]]; then printf 'OWSAY %s\t%s\n' "$l" "$PEND"; PEND=""
            fi
          else
            [[ -n "$PEND" ]] && { say "$PEND"; PEND=""; }
            say "$l"
          fi ;;
      esac
    done; [[ -n "$PEND" ]] && say "$PEND"; true; }
    SHOWN="$N"
  fi
  # node.sh 1.0.13+ ends with OWDONE; older images: the unit state below
  D="$(printf '%s\n' "$OUT" | sed -nE 's/^OWDONE (connected|pending|failed).*/\1/p' | tail -n 1)"
  if [[ -n "$D" ]]; then [[ "$D" == connected ]] && RC=0; FINISHED=1; break; fi
  # images before 1.0.14 print no OWDONE: node.sh's own last lines
  if printf '%s\n' "$OUT" | grep -q -E '^Connected\. Your node appears|The node is already connected'; then RC=0; FINISHED=1; break; fi
  if printf '%s\n' "$OUT" | grep -q -E '^Not confirmed in time|could not start its confirmation'; then FINISHED=1; break; fi
  ST="$(dk exec "$NAME" systemctl show -p ActiveState --value openwises-node-setup.service 2>/dev/null)"
  SUB="$(dk exec "$NAME" systemctl show -p SubState --value openwises-node-setup.service 2>/dev/null)"
  if [[ "$ST" == active || ( "$ST" == inactive && "$SUB" == dead && "$SHOWN" -gt 0 ) ]]; then RC=0; FINISHED=1; break; fi
  [[ "$ST" == failed ]] && { FINISHED=1; break; }
  if [[ "$(dk container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null)" != true ]]; then
    dk logs --tail 20 "$NAME" 2>&1
    fail container "the node container stopped; open Docker Desktop, then run the command again." "节点容器已停止；请打开 Docker Desktop 后重新运行命令。"
  fi
  sleep 2
done
if [[ "$FINISHED" != 1 ]]; then
  step setup warn "the node setup is still running inside the container after 40 minutes; it goes on by itself: check My nodes later, or run the same command again" "容器内的节点安装 40 分钟后仍在进行，会自己继续：稍后查看「我的节点」，或重新运行同一条命令"
elif [[ "$RC" != 0 ]]; then
  step setup failed "the node setup inside the container did not finish: $(scrub "$(printf '%s\n' "$OUT" | grep -v '^OWCHECK' | tail -n 2)")" "容器内的节点安装未完成：$(scrub "$(printf '%s\n' "$OUT" | grep -v '^OWCHECK' | tail -n 2)")"
fi
# The node's number and id for OpenWises Desktop (images with
# openwises-node-status, 1.0.14+): OWNODE <node_no> <node_id>
if [[ "${OPENWISES_MACHINE:-}" == 1 && "$RC" == 0 ]]; then
  NS="$(dk exec "$NAME" openwises-node-status --json 2>/dev/null | tail -n 1)"
  NNO="$(printf '%s' "$NS" | sed -nE 's/.*"node_no": *([0-9]+).*/\1/p')"
  NID="$(printf '%s' "$NS" | sed -nE 's/.*"node_id": *"([A-Za-z0-9-]{1,64})".*/\1/p')"
  [[ -n "$NID" ]] && say "OWNODE ${NNO:-0} $NID"
  dk port "$NAME" 8768/tcp >/dev/null 2>&1 && say "OWOWNER port=18768"
fi
[[ "${OPENWISES_MACHINE:-}" == 1 ]] && say "OWEXIT $RC"

say ""
say "Container: $NAME · data volume: $NAME · logs: docker logs $NAME / 容器：$NAME · 数据卷：$NAME · 日志：docker logs $NAME"
say "Docker Desktop runs only while you are logged in: after a restart, log in (or turn on automatic login) and the node starts by itself. / Docker Desktop 只在登录后运行：Mac 重启后请登录（或开启自动登录），节点会自动启动。"
if pmset -g batt 2>/dev/null | grep -q InternalBattery; then
  say "This is a laptop: closing the lid or running on battery puts it to sleep, and buyers cannot use the node then. / 这是笔记本：合盖或用电池时会睡眠，此时使用者无法使用节点。"
fi
say "Keep this Mac on, plugged in and online: buyers cannot use the node while it sleeps or is off. For long-term seat sales an always-on Linux server is better. / 请让这台 Mac 保持开机、接通电源并联网：睡眠或关机时使用者无法使用节点。长期卖席位建议用一直开机的 Linux 服务器。"
exit "$RC"
