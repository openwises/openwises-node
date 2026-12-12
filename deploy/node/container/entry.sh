#!/bin/bash
# OpenWises node container: the entry point (runs as PID 1, then becomes
# systemd) and the state saver ("entry save", run by
# openwises-node-state-save.service).
#
# Everything a node must keep lives on the volume mounted at /state:
#   /state/openwises        the service account's home = /var/lib/openwises
#                           (data, config, keys, agent state, user units)
#   /state/home             buyer homes = /home (cloud workspaces)
#   /state/cache            Claude Code and the node bundle (re-downloadable)
#   /state/system  (0700)   root-only: the accounts the node added (passwd,
#                           shadow, group, gshadow lines whose names are not
#                           in the image), SSH host keys, machine id, the
#                           enabled code-server@ units, the install code
#                           until it has been used
# The service account never gets write access to /state/system, so it
# cannot change what root restores at the next start.
set -euo pipefail
umask 022

STATE=/state
SYS=$STATE/system
IMAGE_ETC=/usr/local/share/openwises-container/etc
ACCOUNT_FILES="passwd shadow group gshadow"
UNITS=/etc/systemd/system
OW_UID=990

log() { printf 'openwises-container: %s\n' "$*" >&2; }

save() {
  install -d -m 0700 "$SYS" "$SYS/accounts" "$SYS/ssh"
  local f
  for f in $ACCOUNT_FILES; do
    # lines whose name the image does not have (the node's own accounts)
    awk -F: 'NR==FNR { seen[$1] = 1; next } !($1 in seen)' "$IMAGE_ETC/$f" "/etc/$f" > "$SYS/accounts/$f.new"
    chmod 0600 "$SYS/accounts/$f.new"
    mv -f "$SYS/accounts/$f.new" "$SYS/accounts/$f"
  done
  for f in /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; do
    [[ -f "$f" ]] && cp -p "$f" "$SYS/ssh/"
  done
  (cd "$UNITS" && find . -mindepth 2 -maxdepth 2 -path './*.wants/code-server@*.service' -printf '%P\n' 2>/dev/null) | sort > "$SYS/code-server-units.new" || true
  mv -f "$SYS/code-server-units.new" "$SYS/code-server-units"
}

restore() {
  install -d -m 0755 "$STATE" "$STATE/home" "$STATE/cache" "$STATE/cache/claude-code"
  install -d -m 0700 "$SYS" "$STATE/cache/bundles"
  install -d -m 0700 -o "$OW_UID" -g "$OW_UID" "$STATE/openwises"
  chown root:root "$STATE" "$STATE/home" "$STATE/cache" "$SYS"
  chmod 0755 "$STATE" "$STATE/home"
  chmod 0700 "$SYS"

  # The volume's directories at the node's usual paths (bind mounts, not
  # symlinks: the agent and sshd check the real path).
  local m
  for m in "openwises:/var/lib/openwises" "home:/home" "cache/claude-code:/opt/openwises/claude-code"; do
    install -d "${m#*:}"
    mountpoint -q "${m#*:}" || mount --bind "$STATE/${m%%:*}" "${m#*:}" \
      || { log "cannot mount the state volume (the container must run privileged). / 无法挂载数据卷（容器需要特权模式）。"; exit 1; }
  done

  # Accounts the node created (buyers): appended unless the name exists.
  local f
  for f in $ACCOUNT_FILES; do
    [[ -s "$SYS/accounts/$f" ]] || continue
    awk -F: 'NR==FNR { seen[$1] = 1; next } !($1 in seen)' "/etc/$f" "$SYS/accounts/$f" > "/run/openwises-$f.add"
    cat "/run/openwises-$f.add" >> "/etc/$f"; rm -f "/run/openwises-$f.add"
  done

  # Machine id: kept on the volume. A new node derives it from the
  # hardware id when the container can read one (so containers on one
  # machine share the Free tier's one-node-per-machine identity), else a
  # random one.
  local mid=""
  [[ -s "$SYS/machine-id" ]] && mid="$(tr -cd '0-9a-f' < "$SYS/machine-id")"
  if [[ ! "$mid" =~ ^[0-9a-f]{32}$ ]]; then
    local hw=""
    hw="$(tr -cd '0-9a-fA-F-' 2>/dev/null < /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f' || true)"
    if [[ ${#hw} -ge 32 ]]; then
      mid="$(printf 'openwises-container-machine:%s' "$hw" | sha256sum | cut -c1-32)"
    else
      mid="$(tr -cd '0-9a-f' < /proc/sys/kernel/random/uuid)"
    fi
    printf '%s\n' "$mid" > "$SYS/machine-id"; chmod 0600 "$SYS/machine-id"
  fi
  printf '%s\n' "$mid" > /etc/machine-id; chmod 0444 /etc/machine-id

  # SSH host keys: the node's own, made once.
  if compgen -G "$SYS/ssh/ssh_host_*_key" >/dev/null; then
    cp -p "$SYS"/ssh/ssh_host_* /etc/ssh/
  else
    ssh-keygen -A >/dev/null
  fi

  # Cloud workspaces that were switched on keep starting at boot.
  if [[ -s "$SYS/code-server-units" ]]; then
    local u
    while IFS= read -r u; do
      [[ "$u" =~ ^[a-z.-]+\.target\.wants/code-server@[a-z_][a-z0-9_-]*\.service$ ]] || continue
      install -d -m 0755 "$UNITS/${u%%/*}"
      ln -sfn /lib/systemd/system/code-server@.service "$UNITS/$u"
    done < "$SYS/code-server-units"
  fi

  # The install code (docker run -e OPENWISES_INSTALL_CODE=...): kept
  # root-only until node.sh has traded it for the node's configuration.
  local code="${OPENWISES_INSTALL_CODE:-}"
  if [[ -n "$code" ]]; then
    if [[ ! "$code" =~ ^owi_[0-9a-f]{32}$ ]]; then
      log "OPENWISES_INSTALL_CODE is not a valid install code; ignored. / 安装码无效，已忽略。"
    # kept too for a node removed under My nodes: node.sh re-enrols it
    elif [[ ! -s "$STATE/openwises/agent/config.json" || -e "$STATE/openwises/agent/node-removed.json" || -e "$STATE/openwises/agent/credentials.removed.json" ]]; then
      printf '%s\n' "$code" > "$SYS/install-code"; chmod 0600 "$SYS/install-code"
    fi
  fi
  # Where buyers reach the workspace SSH (the host's address and the
  # published port), passed on to node.sh.
  {
    [[ "${OPENWISES_SSH_HOST:-}" =~ ^[A-Za-z0-9.:-]{1,253}$ ]] && printf 'OPENWISES_SSH_HOST=%s\n' "$OPENWISES_SSH_HOST"
    [[ "${OPENWISES_SSH_PORT:-}" =~ ^[0-9]{1,5}$ ]] && printf 'OPENWISES_SSH_PORT=%s\n' "$OPENWISES_SSH_PORT"
    [[ "${OPENWISES_MACHINE:-}" == 1 ]] && printf 'OPENWISES_MACHINE=1\n'
    # 1.0.18: the host's machine hash (start.sh / the desktop app make it
    # on the host from machine-id + DMI uuid; one node per machine)
    [[ "${OPENWISES_HOST_MACHINE:-}" =~ ^[0-9a-f]{64}$ ]] && printf 'OPENWISES_HOST_MACHINE=%s\n' "$OPENWISES_HOST_MACHINE"
    true
  } > "$SYS/env.new"
  if [[ -s "$SYS/env.new" ]]; then mv -f "$SYS/env.new" "$SYS/env"; else rm -f "$SYS/env.new"; fi

  save
}

case "${1:-boot}" in
  save) save ;;
  boot)
    [[ $$ == 1 ]] || { log "start the container with its default command. / 请用默认命令启动容器。"; exit 1; }
    restore
    # systemd as PID 1; the install code does not stay in its environment.
    exec env -u OPENWISES_INSTALL_CODE /sbin/init
    ;;
  *) log "usage: entry [save]"; exit 2 ;;
esac
