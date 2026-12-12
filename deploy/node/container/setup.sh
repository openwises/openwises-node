#!/bin/bash
# OpenWises node container: install or refresh the node with the image's
# node.sh (openwises-node-setup.service, at every container start until it
# has succeeded once in this container). The first start trades the install
# code; a new container on an existing volume (an upgrade) refreshes the
# release, units, jobs and sudoers and keeps the binding, data and keys.
set -uo pipefail
umask 077

SYS=/state/system
SHARE=/usr/local/share/openwises-container
DONE=/etc/openwises-container/installed
VERSION="$(cat "$SHARE/VERSION")"

say() { printf '%s\n' "$*"; }

if [[ "$(cat "$DONE" 2>/dev/null)" == "$VERSION" ]]; then
  exit 0
fi

# code_spent: the node has its configuration and was not removed under My
# nodes (a removed node keeps the new code: node.sh re-enrols it).
code_spent() {
  local a=/var/lib/openwises/agent
  [[ -s $a/config.json && ! -e $a/node-removed.json && ! -e $a/credentials.removed.json ]]
}
CODE=""
# A node that has its configuration needs no code (upgrade or retry).
code_spent && rm -f "$SYS/install-code"
[[ -s "$SYS/install-code" ]] && CODE="$(tr -cd 'a-z0-9_' < "$SYS/install-code")"
if [[ -z "$CODE" && ! -s /var/lib/openwises/agent/config.json ]]; then
  say "OpenWises: no install code. Create a command in your user center and start the container with -e OPENWISES_INSTALL_CODE=<code>."
  say "OpenWises：缺少安装码。请在用户中心生成命令，并用 -e OPENWISES_INSTALL_CODE=<安装码> 启动容器。"
  exit 1
fi

ENVS=(OPENWISES_BUNDLE_DIR=/state/cache/bundles)
if [[ -s "$SYS/env" ]]; then
  while IFS= read -r line; do
    [[ "$line" =~ ^OPENWISES_SSH_(HOST|PORT)=[A-Za-z0-9.:-]+$ || "$line" == OPENWISES_MACHINE=1 || "$line" =~ ^OPENWISES_HOST_MACHINE=[0-9a-f]{64}$ ]] && ENVS+=("$line")
  done < "$SYS/env"
fi

say "OpenWises node $VERSION (container) — installing / 正在安装…"
env "${ENVS[@]}" bash "$SHARE/node.sh" ${CODE:+"$CODE"}
rc=$?
# The code is single-use: once the node has its configuration it is gone.
code_spent && rm -f "$SYS/install-code"
/usr/local/lib/openwises-container/entry save || true
if [[ $rc == 0 ]]; then
  install -d -m 0755 "$(dirname "$DONE")"
  printf '%s\n' "$VERSION" > "$DONE"
  exit 0
fi
say ""
say "OpenWises: not finished. Restart the container to try again (a new confirmation link is printed): docker restart openwises-node"
say "OpenWises：未完成。重启容器即可重试（会显示新的确认链接）：docker restart openwises-node"
exit "$rc"
