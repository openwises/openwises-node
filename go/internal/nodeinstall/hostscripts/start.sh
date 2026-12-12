#!/bin/sh
# OpenWises node: one start command for Linux and macOS (owner 2026-11-13,
# 「也做容器版，需要加上自动检测用户的环境」). The user center shows:
#
#   curl -fsSLo ow-start.sh <origin>/install/start.sh && <sha256 check> && sh ow-start.sh owi_<32 hex>
#
# It looks at this computer, prints what it found and the way it will
# install, asks once (y/N; --yes skips the question), then runs the
# installer for that way. Every sharer node runs the container edition
# (owner 2026-11-21):
#   1. Linux with systemd    -> node.sh: installs Docker Engine when missing
#                               and runs the signed container edition
#   2. macOS                 -> node-mac.sh: Docker Desktop and the same
#                               container
# (Windows has start.ps1 -> node-windows.ps1, Docker Desktop.) Every file it downloads is checked against the
# sha256 written into this script when the release was built, so the
# chain stays: user center page -> this script's hash -> each file.
#
# Options: --yes (no question), --container (use the container edition),
# --check (only print what was found and the chosen way; changes nothing),
# --remove (owner 2026-11-22 「彻底清除」: delete the container edition from
# this machine: refuses while the node is still connected, then removes
# the Linux host update files, the openwises-node container, its data
# volume and every openwises-node image; prints each step.)
# POSIX sh: runs with dash, busybox ash and the macOS /bin/sh.
set -u
umask 022

ORIGIN="${OPENWISES_ORIGIN:-@ORIGIN@}"
VERSION="@VERSION@"
NODE_SHA="@NODE_SHA@"
MAC_SHA="@MAC_SHA@"
CTR_AMD64_SHA="@CTR_AMD64_SHA@"
CTR_AMD64_ID="@CTR_AMD64_ID@" # config and manifest digest
CTR_ARM64_SHA="@CTR_ARM64_SHA@"
CTR_ARM64_ID="@CTR_ARM64_ID@"

NAME=openwises-node
MIN_CPU=2
MIN_RAM_MB=3800 # 4 GB as the system reports it (some is reserved by firmware)
MIN_DISK_GB=40

say() { printf '%s\n' "$*"; }
both() { printf '%s\n%s\n' "$1" "$2"; }
die() { printf 'OpenWises: %s\n' "$1" >&2; [ -n "${2:-}" ] && printf 'OpenWises：%s\n' "$2" >&2; exit 1; }

YES=0; FORCE_CTR=0; CHECK=0; REMOVE=0; CODE=""
for a in "$@"; do
  case "$a" in
    --yes|-y) YES=1 ;;
    --container) FORCE_CTR=1 ;;
    --check) CHECK=1 ;;
    --remove) REMOVE=1 ;;
    owi_*) CODE="$a" ;;
    *) die "unknown option: $a" "未知参数：$a" ;;
  esac
done
if [ "$CHECK" = 0 ] && [ "$REMOVE" = 0 ]; then
  case "$CODE" in
    owi_????????????????????????????????) ;;
    *) die "missing or invalid install code. Copy the full command from your OpenWises user center again." "安装码缺失或无效，请回到 OpenWises 用户中心重新复制完整命令。" ;;
  esac
  case "$CODE" in *[!a-z0-9_]*|owi_*[!0-9a-f]*) die "invalid install code." "安装码无效。" ;; esac
fi

TMPD="$(mktemp -d 2>/dev/null || mktemp -d -t openwises)" || die "cannot create a temporary folder." "无法创建临时目录。"
trap 'rm -rf "$TMPD"' EXIT INT TERM

have() { command -v "$1" >/dev/null 2>&1; }

fetch() { # url file
  if have curl; then curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"
  elif have wget; then wget -q -O "$2" "$1"
  else return 1; fi
}
sha256_of() {
  if have sha256sum; then sha256sum "$1" | cut -d' ' -f1
  elif have shasum; then shasum -a 256 "$1" | cut -d' ' -f1
  elif have openssl; then openssl dgst -sha256 "$1" | sed 's/.*= *//'
  else echo none; fi
}
get_checked() { # name sha256 dest
  [ -n "$2" ] || die "this release has no $1." "此版本没有 $1。"
  fetch "$ORIGIN/install/$1" "$3" || die "cannot download $1. Check the network and run the command again." "无法下载 $1，请检查网络后重新运行。"
  [ "$(sha256_of "$3")" = "$2" ] || die "download check failed for $1 (sha256). Nothing was changed." "$1 校验失败，未做任何更改。"
}

# ---------------------------------------------------------------- detect
OS="$(uname -s 2>/dev/null)"; MACH="$(uname -m 2>/dev/null)"
case "$MACH" in x86_64|amd64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) ARCH="" ;; esac
OS_NAME=""; IN_WSL=0; IN_VM=""; IN_CTR=""; SYSTEMD=0; APT=0; VIRT=unknown
CPU=0; RAM_MB=0; DISK_GB=0; DISK_AT=""; BATTERY=0; SLEEP=unknown; DESKTOP=0
RT=""; RT_SUDO=""; RT_NOTE=""

case "$OS" in
  Linux)
    if [ -r /etc/os-release ]; then
      # shellcheck disable=SC1091 # the system's own file
      OS_NAME="$(. /etc/os-release 2>/dev/null; printf '%s' "${PRETTY_NAME:-${NAME:-Linux}}")"
    else OS_NAME="Linux"; fi
    if grep -qi -e microsoft -e wsl /proc/version 2>/dev/null || [ -n "${WSL_DISTRO_NAME:-}" ]; then IN_WSL=1; fi
    if [ -f /.dockerenv ]; then IN_CTR=docker
    elif [ -f /run/.containerenv ]; then IN_CTR=podman
    elif grep -qa 'container=' /proc/1/environ 2>/dev/null; then IN_CTR="$(tr '\0' '\n' < /proc/1/environ | sed -n 's/^container=//p' | head -1)"
    elif grep -qE '/(docker|kubepods|lxc|libpod)' /proc/1/cgroup 2>/dev/null; then IN_CTR=yes
    fi
    if have systemd-detect-virt; then
      v="$(systemd-detect-virt --vm 2>/dev/null)"; [ -n "$v" ] && [ "$v" != none ] && IN_VM="$v"
      if [ -z "$IN_CTR" ]; then v="$(systemd-detect-virt --container 2>/dev/null)"; [ -n "$v" ] && [ "$v" != none ] && [ "$v" != wsl ] && IN_CTR="$v"; fi
    fi
    if [ -z "$IN_VM" ] && [ "$IN_WSL" = 0 ]; then
      prod="$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null | tr '\n' ' ')"
      case "$prod" in
        *QEMU*|*KVM*|*VMware*|*VirtualBox*|*Xen*|*"Virtual Machine"*|*Parallels*|*Amazon\ EC2*|*Google\ Compute*|*DigitalOcean*|*Hetzner*|*OpenStack*) IN_VM="$prod" ;;
        *) grep -qw hypervisor /proc/cpuinfo 2>/dev/null && IN_VM=yes ;;
      esac
    fi
    if [ -d /run/systemd/system ] && have systemctl && [ "$(cat /proc/1/comm 2>/dev/null)" = systemd ]; then SYSTEMD=1; fi
    have apt-get && have dpkg-query && APT=1
    if grep -qwE 'vmx|svm' /proc/cpuinfo 2>/dev/null || [ -e /dev/kvm ]; then VIRT=yes; else VIRT=no; fi
    CPU="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 0)"
    RAM_MB="$(awk '/^MemTotal:/{printf "%d", $2/1024}' /proc/meminfo 2>/dev/null)"
    for b in /sys/class/power_supply/*; do
      [ -r "$b/type" ] && [ "$(cat "$b/type")" = Battery ] && BATTERY=1
    done
    case "$(cat /sys/class/dmi/id/chassis_type 2>/dev/null)" in 8|9|10|14|30|31|32) BATTERY=1 ;; esac
    if [ "$SYSTEMD" = 1 ]; then
      st="$(systemctl is-enabled sleep.target suspend.target 2>/dev/null | sort -u | tr '\n' ' ')"
      case "$st" in "masked ") SLEEP=off ;; *) SLEEP=on ;; esac
      # a desktop: graphical boot with a desktop session installed
      if [ "$(systemctl get-default 2>/dev/null)" = graphical.target ] && \
         ls /usr/share/xsessions/*.desktop /usr/share/wayland-sessions/*.desktop >/dev/null 2>&1; then DESKTOP=1; fi
    fi
    [ -n "${XDG_CURRENT_DESKTOP:-}" ] && DESKTOP=1
    ;;
  Darwin)
    OS_NAME="macOS $(sw_vers -productVersion 2>/dev/null)"
    [ "$(sysctl -n kern.hv_support 2>/dev/null)" = 1 ] && VIRT=yes || VIRT=no
    [ "$(sysctl -n kern.hv_vmm_present 2>/dev/null)" = 1 ] && IN_VM=yes
    CPU="$(sysctl -n hw.ncpu 2>/dev/null || echo 0)"
    RAM_MB="$(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1048576 ))"
    pmset -g batt 2>/dev/null | grep -q InternalBattery && BATTERY=1
    s="$(pmset -g custom 2>/dev/null | awk '/^AC Power/{ac=1} /^Battery Power/{ac=0} ac&&$1=="sleep"{print $2; exit}')"
    if [ "$s" = 0 ]; then SLEEP=off; elif [ -n "$s" ]; then SLEEP=on; fi
    DESKTOP=1
    ;;
  MINGW*|MSYS*|CYGWIN*)
    die "on Windows, open PowerShell and use the Windows command from your user center." "Windows 请打开 PowerShell，使用用户中心里的 Windows 命令。" ;;
  *) OS_NAME="$OS" ;;
esac

# Docker or Podman, and whether it answers (directly or with sudo).
for r in docker podman; do
  have "$r" || continue
  if "$r" info >/dev/null 2>&1; then RT="$r"; break; fi
  if [ "$(id -u)" != 0 ] && have sudo && sudo -n "$r" info >/dev/null 2>&1; then RT="$r"; RT_SUDO=sudo; break; fi
  [ -z "$RT_NOTE" ] && RT_NOTE="$r is installed but not running or not allowed for this user"
done
if [ -n "$RT" ]; then
  rtinfo="$($RT_SUDO "$RT" info 2>/dev/null)"
  case "$rtinfo" in
    *rootless*) RT_NOTE="rootless: systemd may not start; a rootful daemon is safer" ;;
  esac
fi
if [ -z "$RT" ] && [ -z "$RT_NOTE" ] && [ "$OS" = Darwin ] && [ -d /Applications/Docker.app ]; then
  RT_NOTE="Docker Desktop is installed but not running: open it first"
fi

# ---------------------------------------------------------------- remove
# --remove (owner 2026-11-22, fixed after a029's Debian 12 test): refuses
# while the node is still connected; removes the OpenWises host files on
# Linux (update units, /usr/local/lib/openwises, caches: through the saved
# node.sh --uninstall when present, else directly); then the container,
# its volume and every node image. OPENWISES_TEST_ROOT prefixes the host
# paths in tests only.
HR="${OPENWISES_TEST_ROOT:-}"
ctr_still_connected() { # prints live / gone / unknown
  if ! $RT_SUDO "$RT" container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null | grep -q true; then echo unknown; return; fi
  $RT_SUDO "$RT" exec "$NAME" sh -c 'B=/opt/openwises/current/bin; A=/var/lib/openwises/agent
    [ -x "$B/openwises-agent" ] && [ -s "$A/config.json" ] || { echo gone; exit 0; }
    st="$(sudo -u openwises -H "$B/openwises-agent" status --config "$A/config.json" --state-dir "$A" 2>/dev/null)"
    case "$st" in *"\"state\":\"ready\""*) ;; *) echo gone; exit 0 ;; esac
    systemctl --user -M openwises@ stop openwises-agent.service >/dev/null 2>&1
    out="$(timeout 90 sudo -u openwises -H "$B/openwises-agent" tick --config "$A/config.json" --state-dir "$A" --apply 2>/dev/null)"
    systemctl --user -M openwises@ start openwises-agent.service >/dev/null 2>&1
    case "$out" in *"\"state\":\"accepted\""*) echo live ;; *) echo gone ;; esac' 2>/dev/null || echo unknown
}
host_cleanup() { # Linux host files the node puts outside the container
  [ "$OS" = Linux ] || return 0
  items=""
  for f in "$HR"/etc/systemd/system/openwises-node-update* "$HR"/etc/systemd/system/*.wants/openwises-node-update* \
           "$HR/usr/local/lib/openwises" "$HR/var/cache/openwises-node" "$HR/var/lib/openwises-node-update"; do
    { [ -e "$f" ] || [ -L "$f" ]; } && items="$items $f"
  done
  if [ -z "$items" ]; then say "- no OpenWises files on this machine / 本机没有 OpenWises 文件"; return 0; fi
  saved="$HR/usr/local/lib/openwises/node-update/node.sh"
  if [ -z "$HR" ] && [ -f "$saved" ] && have bash; then
    say "Removing the OpenWises files on this machine with node.sh --uninstall / 正在用 node.sh --uninstall 删除本机上的 OpenWises 文件…"
    DELEGATED=1
    bash "$saved" --uninstall --yes || die "the host clean-up stopped (see above); the container and its data were not removed." "本机清理未完成（见上方提示）；容器和数据未删除。"
  else
    have systemctl && systemctl disable --now openwises-node-update.timer openwises-node-update-now.path openwises-node-update.service openwises-node-update-now.service >/dev/null 2>&1
    # shellcheck disable=SC2086 # items are separate paths without spaces
    rm -rf $items || die "cannot delete the OpenWises files on this machine." "无法删除本机上的 OpenWises 文件。"
    have systemctl && systemctl daemon-reload >/dev/null 2>&1
  fi
  left=0
  for f in $items; do
    if [ -e "$f" ] || [ -L "$f" ]; then say "✗ still there: ${f#"$HR"} / 仍然存在"; left=1
    else say "✓ removed ${f#"$HR"} / 已删除"; fi
  done
  [ "$left" = 0 ] || die "some OpenWises files could not be removed (listed above); the container and its data were not removed." "部分 OpenWises 文件没能删除（见上方）；容器和数据未删除。"
}
if [ "$REMOVE" = 1 ]; then
  [ -n "$RT" ] || die "Docker (or Podman) is not running or not allowed for this user${RT_NOTE:+ ($RT_NOTE)}; start it, or run this with sudo, and try again." \
    "Docker（或 Podman）没有运行或当前用户无权使用；请启动它或用 sudo 运行后重试。"
  [ "$OS" != Linux ] || [ "$(id -u)" = 0 ] || [ -n "$HR" ] || die "run this with sudo." "请用 sudo 运行。"
  both "This deletes the OpenWises node from this machine: the container $NAME, its data volume $NAME (all data on the node, cannot be undone), every $NAME image and the OpenWises update files. Remove the node under My nodes in your user center first." \
       "这会从本机删除 OpenWises 节点：容器 $NAME、数据卷 $NAME（节点上的全部数据，无法恢复）、所有 $NAME 镜像和 OpenWises 自动更新文件。请先在用户中心「我的节点」里删除这个节点。"
  if [ "$YES" = 0 ]; then
    if (exec </dev/tty) 2>/dev/null; then
      printf "Delete? / 确认删除？ [y/N] " > /dev/tty
      read -r ans < /dev/tty || ans=""
    else die "no terminal to confirm in; run it again with --remove --yes to delete without asking. Nothing was changed." "没有可确认的终端；如确定要删除，请加 --remove --yes 重新运行。没有任何改动。"; fi
    case "$ans" in y|Y|yes|YES) ;; *) say "Cancelled; nothing was changed. / 已取消，没有任何改动。"; exit 0 ;; esac
  fi
  if $RT_SUDO "$RT" container inspect "$NAME" >/dev/null 2>&1; then
    case "$(ctr_still_connected)" in
      live) die "this node is still connected. Remove it under My nodes on OpenWises first, then run this again. Nothing was removed." \
                "节点仍处于连接状态。请先在 OpenWises「我的节点」中删除它，再重新运行。没有删除任何内容。" ;;
      unknown) say "- the container is not running, so the connection could not be checked; going on as you confirmed / 容器未运行，无法检查连接状态；按你的确认继续" ;;
    esac
  fi
  host_cleanup
  if $RT_SUDO "$RT" container inspect "$NAME" >/dev/null 2>&1; then
    $RT_SUDO "$RT" rm -f "$NAME" >/dev/null && say "✓ container $NAME removed / 已删除容器" || die "cannot remove the container $NAME." "无法删除容器 $NAME。"
  elif [ "${DELEGATED:-0}" = 1 ]; then say "✓ container $NAME already removed by the node's own uninstall / 节点自带的卸载已删除容器"
  else say "- no container $NAME / 没有节点容器"; fi
  if $RT_SUDO "$RT" volume inspect "$NAME" >/dev/null 2>&1; then
    $RT_SUDO "$RT" volume rm "$NAME" >/dev/null && say "✓ data volume $NAME deleted / 已删除数据卷" || die "cannot delete the volume $NAME." "无法删除数据卷 $NAME。"
  elif [ "${DELEGATED:-0}" = 1 ]; then say "✓ data volume $NAME already removed by the node's own uninstall / 节点自带的卸载已删除数据卷"
  else say "- no data volume $NAME / 没有数据卷"; fi
  n=0
  for i in $($RT_SUDO "$RT" image ls --format "{{.Repository}}:{{.Tag}}" 2>/dev/null | grep "^\(localhost/\)\{0,1\}$NAME:"); do
    $RT_SUDO "$RT" image rm "$i" >/dev/null 2>&1 && n=$((n + 1))
  done
  if [ "$n" = 0 ] && [ "${DELEGATED:-0}" = 1 ]; then say "✓ node images already removed by the node's own uninstall / 节点自带的卸载已删除节点镜像"
  else say "✓ $n node image(s) removed / 已删除 $n 个节点镜像"; fi
  both "Done. The OpenWises node is gone from this machine. $RT itself stays (other software may use it)." \
       "完成。OpenWises 节点已从本机彻底删除；$RT 本身保留（其他软件可能在用）。"
  exit 0
fi

# Free disk where the node will live.
disk_free_gb() { df -Pk "$1" 2>/dev/null | awk 'NR==2{printf "%d", $4/1048576}'; }
if [ "$OS" = Linux ]; then DISK_AT=/var; [ -d /var/lib/docker ] && [ -n "$RT" ] && [ "$SYSTEMD" = 0 ] && DISK_AT=/var/lib/docker; [ -d "$DISK_AT" ] || DISK_AT=/
else DISK_AT="${HOME:-/}"; fi
DISK_GB="$(disk_free_gb "$DISK_AT")"; DISK_GB="${DISK_GB:-0}"

# Outbound connections: the platform, and Cloudflare's tunnel edge (the
# connector uses TCP/UDP 7844).
NET_OW=no; NET_CF=no
if have curl; then
  curl -fsS -m 15 -o /dev/null "$ORIGIN/install/latest.json" 2>/dev/null && NET_OW=yes
  ip="$(curl -sS -o /dev/null --connect-timeout 6 -m 8 -w '%{remote_ip}' http://region1.v2.argotunnel.com:7844/ 2>/dev/null)"
  [ -n "$ip" ] && NET_CF=yes
elif have wget; then
  wget -q -T 15 -O /dev/null "$ORIGIN/install/latest.json" 2>/dev/null && NET_OW=yes
  NET_CF=unknown
fi

# ---------------------------------------------------------------- choose
WAY=""; WHY=""; PROBLEMS=""
problem() { PROBLEMS="$PROBLEMS
  - $1
    $2"; }
ctr_ok() { [ -n "$RT" ] && [ -n "$ARCH" ]; }
if [ -z "$ARCH" ]; then
  problem "CPU $MACH is not supported (x86_64 or ARM64 needed)." "不支持 CPU $MACH（需要 x86_64 或 ARM64）。"
elif [ "$OS" = Linux ] && [ "$SYSTEMD" = 1 ]; then
  WAY=native; WHY="Linux: Docker Engine + the container edition / Linux：Docker Engine + 容器版"
elif [ "$OS" = Darwin ]; then
  if [ -n "$MAC_SHA" ]; then
    WAY=mac-vm; WHY="macOS: Docker Desktop + the container edition / macOS：Docker Desktop + 容器版"
  else
    problem "This release has no Mac installer." "此版本没有 Mac 安装程序。"
  fi
elif [ "$OS" = Linux ]; then
  if ctr_ok; then
    WAY=container
    if [ "$SYSTEMD" = 1 ]; then WHY="Linux without apt (not Debian/Ubuntu): container / 非 Debian/Ubuntu：容器版"
    else WHY="Linux without systemd: container / 没有 systemd：容器版"; fi
  elif [ "$SYSTEMD" = 0 ]; then
    if [ "$IN_WSL" = 1 ]; then
      problem "This WSL distribution runs without systemd." "这个 WSL 发行版没有启用 systemd。"
      problem "Fix: use the Windows command from your user center in PowerShell (it sets up its own WSL), or add [boot] systemd=true to /etc/wsl.conf, run wsl --shutdown in Windows, and run this command again." "解决：在 PowerShell 中使用用户中心的 Windows 命令（会自动配置 WSL）；或在 /etc/wsl.conf 加入 [boot] systemd=true，在 Windows 运行 wsl --shutdown 后重新运行。"
    elif [ -n "$IN_CTR" ]; then
      problem "This is a container ($IN_CTR) without systemd, Docker or Podman." "当前在容器（$IN_CTR）中，没有 systemd、Docker 或 Podman。"
      problem "Fix: run the command on the host machine instead." "解决：请在宿主机上运行这条命令。"
    else
      problem "systemd is not running and neither Docker nor Podman is available${RT_NOTE:+ ($RT_NOTE)}." "没有运行 systemd，也没有可用的 Docker 或 Podman。"
      problem "Fix: install Docker (https://docs.docker.com/engine/install/) or Podman, start it, and run the same command again; or use Debian 12+ / Ubuntu 22.04+ with systemd." "解决：安装并启动 Docker 或 Podman 后重新运行；或改用带 systemd 的 Debian 12+ / Ubuntu 22.04+。"
    fi
  else
    problem "This Linux has systemd but no apt (the native install needs Debian 12+ or Ubuntu 22.04+), and no Docker or Podman${RT_NOTE:+ ($RT_NOTE)}." "此 Linux 没有 apt（原生安装需要 Debian 12+ 或 Ubuntu 22.04+），也没有 Docker 或 Podman。"
    problem "Fix: install Docker or Podman and run the same command again, or use Debian/Ubuntu." "解决：安装 Docker 或 Podman 后重新运行，或改用 Debian/Ubuntu。"
  fi
else
  problem "$OS is not supported." "不支持 $OS。"
fi
if [ "$WAY" = container ]; then
  if [ -z "$RT" ]; then
    problem "The container edition needs Docker or Podman${RT_NOTE:+ ($RT_NOTE)}." "容器版需要 Docker 或 Podman。"
    problem "Fix: install Docker (Docker Desktop on a Mac) or Podman, start it, and run the same command again." "解决：安装并启动 Docker（Mac 上为 Docker Desktop）或 Podman 后重新运行。"
  else
    case "$ARCH" in amd64) CSHA="$CTR_AMD64_SHA"; CID="$CTR_AMD64_ID" ;; *) CSHA="$CTR_ARM64_SHA"; CID="$CTR_ARM64_ID" ;; esac
    [ -n "$CSHA" ] || problem "This release has no $ARCH container image." "此版本没有 $ARCH 容器镜像。"
  fi
fi
# Minimum: 2 CPU cores, 4 GB RAM, 40 GB free disk.
[ "${CPU:-0}" -ge "$MIN_CPU" ] 2>/dev/null || problem "Only ${CPU} CPU core(s); the node needs at least $MIN_CPU." "只有 ${CPU} 个 CPU 核心，节点至少需要 $MIN_CPU 个。"
[ "${RAM_MB:-0}" -ge "$MIN_RAM_MB" ] 2>/dev/null || problem "Only $(( ${RAM_MB:-0} / 1024 )) GB RAM; the node needs at least 4 GB." "内存只有 $(( ${RAM_MB:-0} / 1024 )) GB，节点至少需要 4 GB。"
if [ "$WAY" != mac-vm ]; then
  [ "${DISK_GB:-0}" -ge "$MIN_DISK_GB" ] 2>/dev/null || problem "Only ${DISK_GB} GB free on $DISK_AT; the node needs at least $MIN_DISK_GB GB. Free up space or use a bigger disk." "$DISK_AT 只剩 ${DISK_GB} GB，节点至少需要 $MIN_DISK_GB GB；请清理空间或换更大的硬盘。"
else
  [ "${DISK_GB:-0}" -ge "$MIN_DISK_GB" ] 2>/dev/null || problem "Only ${DISK_GB} GB free; the node needs $MIN_DISK_GB GB." "只剩 ${DISK_GB} GB，节点需要 $MIN_DISK_GB GB。"
fi
[ "$NET_OW" = yes ] || problem "Cannot reach $ORIGIN. Check the internet connection, proxy or firewall." "无法访问 $ORIGIN，请检查网络、代理或防火墙。"
[ "$NET_CF" = no ] && problem "Cannot reach Cloudflare's tunnel (region1.v2.argotunnel.com, port 7844). Allow outbound TCP and UDP 7844 in the firewall." "无法连接 Cloudflare 隧道（region1.v2.argotunnel.com 端口 7844），请在防火墙放行出站 TCP/UDP 7844。"

# ---------------------------------------------------------------- summary
yn() { case "$1" in 1|yes) printf 'yes / 是' ;; 0|no) printf 'no / 否' ;; *) printf '%s' "$1" ;; esac; }
say ""
say "OpenWises node $VERSION — this computer / 本机检测结果"
say "  System / 系统:            $OS_NAME ($MACH)"
[ "$OS" = Linux ] && say "  WSL:                      $(yn $IN_WSL)"
say "  Virtual machine / 虚拟机:  ${IN_VM:-no / 否}"
[ "$OS" = Linux ] && say "  Container / 容器:          ${IN_CTR:-no / 否}"
say "  Virtualization / 虚拟化:   $(yn "$VIRT")"
[ "$OS" = Linux ] && say "  systemd:                  $(yn $SYSTEMD)    apt: $(yn $APT)"
say "  Docker/Podman:            ${RT:-none / 无}${RT_SUDO:+ (sudo)}${RT_NOTE:+ — $RT_NOTE}"
say "  CPU / RAM / free disk:    $CPU cores · $(( ${RAM_MB:-0} / 1024 )) GB · $DISK_GB GB ($DISK_AT)"
say "  openwises.com:            $(yn $NET_OW)    Cloudflare tunnel / 隧道: $(yn $NET_CF)"
say "  Battery / 电池:            $(yn $BATTERY)    sleep / 睡眠: $SLEEP"
say ""
if [ -n "$PROBLEMS" ]; then
  say "Cannot install: / 无法安装："
  say "$PROBLEMS" | sed '1d'
  say ""
  exit 1
fi
case "$WAY" in
  native) say "Way / 安装方式: Docker Engine and the node container (node.sh) / Docker Engine 和节点容器" ;;
  mac-vm) say "Way / 安装方式: Docker Desktop and the node container / Docker Desktop 和节点容器" ;;
  container) say "Way / 安装方式: container edition with $RT (image openwises-node:$VERSION, volume $NAME) / 容器版" ;;
esac
say "  ($WHY)"
[ "$IN_WSL" = 1 ] && [ "$WAY" = native ] && both \
  "  Note: inside WSL the node stops when Windows shuts WSL down; on Windows use the Windows command from your user center." \
  "  注意：在 WSL 内安装时，Windows 关闭 WSL 节点就会停止；Windows 请使用用户中心的 Windows 命令。"
[ "$WAY" = container ] && both \
  "  The container runs privileged (it needs systemd, users and its own firewall rules); see the user center for details." \
  "  容器以特权模式运行（需要 systemd、多用户和防火墙规则），详情见用户中心。"

always_on() {
  if [ "$OS" = Darwin ] || [ "$BATTERY" = 1 ] || [ "$DESKTOP" = 1 ] || [ "$IN_WSL" = 1 ]; then
    say ""
    both "Keep this computer on, plugged in and online all the time: buyers cannot use the node while it sleeps or is off.${SLEEP:+ (sleep: $SLEEP)}" \
         "请让这台电脑一直开机、接通电源并联网：电脑睡眠或关机时，使用者无法使用节点。"
  fi
}

if [ "$CHECK" = 1 ]; then say "CHOSEN=$WAY"; always_on; exit 0; fi
if [ "$YES" = 0 ]; then
  if (exec </dev/tty) 2>/dev/null; then
    printf 'Continue? / 继续吗？ [y/N] ' > /dev/tty
    read -r ans < /dev/tty || ans=""
    case "$ans" in y|Y|yes|YES|Yes) ;; *) say "Nothing was changed. / 未做任何更改。"; exit 1 ;; esac
  else
    die "no terminal to ask; run again with --yes." "无法提问；请加 --yes 重新运行。"
  fi
fi

# ---------------------------------------------------------------- run
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else have sudo || die "sudo is needed." "需要 sudo。"; sudo "$@"; fi; }

run_native() {
  get_checked node.sh "$NODE_SHA" "$TMPD/ow-node.sh"
  as_root bash "$TMPD/ow-node.sh" "$CODE"; rc=$?
  always_on; exit "$rc"
}

run_mac() {
  get_checked node-mac.sh "$MAC_SHA" "$TMPD/ow-node-mac.sh"
  bash "$TMPD/ow-node-mac.sh" --yes "$CODE" "$NODE_SHA"; rc=$?
  always_on; exit "$rc"
}

rt() { $RT_SUDO "$RT" "$@"; }

host_ip() {
  if [ "$OS" = Darwin ]; then
    for i in en0 en1 en2; do a="$(ipconfig getifaddr "$i" 2>/dev/null)" && [ -n "$a" ] && { echo "$a"; return; }; done
  else
    hostname -I 2>/dev/null | awk '{print $1}'
  fi
}

run_container() {
  file="openwises-node-$VERSION-container-$ARCH.tar.gz"
  say "Downloading the image / 正在下载镜像 ($file)…"
  get_checked "$file" "$CSHA" "$TMPD/$file"
  rt load -i "$TMPD/$file" >/dev/null || die "the image could not be loaded." "镜像导入失败。"
  rm -f "$TMPD/$file"
  got="$(rt image inspect --format '{{.Id}}' "$NAME:$VERSION" 2>/dev/null)"; got="${got#sha256:}"
  case " $CID " in *" $got "*) [ -n "$got" ] ;; *) false ;; esac || die "image check failed (id $got). Nothing was started." "镜像校验失败，未启动任何内容。"
  if rt container inspect "$NAME" >/dev/null 2>&1; then
    say "Replacing the existing container (the volume $NAME keeps all data) / 替换现有容器（数据卷 $NAME 保留全部数据）…"
    rt rm -f "$NAME" >/dev/null || die "cannot remove the old container $NAME." "无法删除旧容器 $NAME。"
  fi
  rt volume create "$NAME" >/dev/null 2>&1 || true
  if [ "$RT" = podman ]; then flags="--systemd=always --privileged"
  else flags="--privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock"; fi
  ip="$(host_ip)"
  port=2222; started=0
  while [ "$port" -le 2231 ]; do
    # shellcheck disable=SC2086 # flags are separate words
    if rt run -d --name "$NAME" --hostname "$NAME" --restart unless-stopped $flags \
        -v "$NAME:/state" -p "$port:22" \
        -e "OPENWISES_INSTALL_CODE=$CODE" ${ip:+-e "OPENWISES_SSH_HOST=$ip"} -e "OPENWISES_SSH_PORT=$port" \
        "$NAME:$VERSION" >/dev/null 2>"$TMPD/run.err"; then started=1; break; fi
    rt rm -f "$NAME" >/dev/null 2>&1
    grep -qiE 'port is already allocated|address already in use' "$TMPD/run.err" || break
    port=$((port + 1))
  done
  [ "$started" = 1 ] || die "the container did not start: $(head -c 400 "$TMPD/run.err")" "容器未能启动。"
  say "Started; workspace SSH on port $port. Installing inside the container / 已启动，工作区 SSH 端口 $port；正在容器内安装…"
  # Follow the installer's output (the confirmation link) until it ends.
  shown=0; i=0
  while [ "$i" -lt 900 ]; do
    out="$(rt exec "$NAME" journalctl -u openwises-node-setup.service -t setup -o cat --no-pager 2>/dev/null)"
    n=0; [ -n "$out" ] && n="$(printf '%s\n' "$out" | grep -c '')"
    if [ "$n" -gt "$shown" ]; then printf '%s\n' "$out" | sed -n "$((shown + 1)),\$p"; shown="$n"; fi
    st="$(rt exec "$NAME" systemctl show -p ActiveState --value openwises-node-setup.service 2>/dev/null)"
    case "$st" in active) rc=0; break ;; failed) rc=1; break ;; esac
    if ! rt container inspect -f '{{.State.Running}}' "$NAME" 2>/dev/null | grep -q true; then
      say "$(rt logs --tail 30 "$NAME" 2>&1)"
      die "the container stopped. Docker must allow privileged containers with systemd." "容器已停止；Docker 必须允许运行带 systemd 的特权容器。"
    fi
    sleep 2; i=$((i + 2))
  done
  [ -n "${rc:-}" ] || rc=1
  say ""
  both "Container: $NAME · data volume: $NAME · logs: $RT logs $NAME · status: $RT exec $NAME /usr/local/lib/openwises-container/health" \
       "容器：$NAME · 数据卷：$NAME · 日志：$RT logs $NAME"
  [ "$RT" = podman ] && both "Podman: to start the node after a reboot, enable podman-restart.service (sudo systemctl enable podman-restart)." \
       "Podman：要开机自动启动节点，请启用 podman-restart.service。"
  always_on; exit "$rc"
}

case "$WAY" in
  native) run_native ;;
  mac-vm) run_mac ;;
  container) run_container ;;
esac
