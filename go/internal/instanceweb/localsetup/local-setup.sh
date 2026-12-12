#!/bin/sh
# OpenWises local setup (Mac / Linux / Git Bash).
# Usage: sh local-setup.sh <ssh-user> <ssh-host> [port]
# Writes the SSH connection to your cloud workspace into ~/.ssh/config
# (Host openwises; a re-run replaces the block, a backup is kept in
# ~/.ssh/config.openwises-bak). If VS Code's `code` command exists, also
# installs OpenWises Sync (folder sync) and points it at that host.
set -eu

ALIAS=openwises
PKG_URL='@PKG_URL@'
PKG_SHA256='@PKG_SHA256@'

SSH_USER=${1:-}
SSH_HOST=${2:-}
SSH_PORT=${3:-22}
case "$SSH_USER" in ''|*[!a-z0-9_-]*) echo "usage: local-setup.sh <ssh-user> <ssh-host> [port]" >&2; exit 2 ;; esac
case "$SSH_HOST" in ''|*[!A-Za-z0-9.:-]*) echo "invalid ssh host" >&2; exit 2 ;; esac
case "$SSH_PORT" in ''|*[!0-9]*) echo "invalid port" >&2; exit 2 ;; esac

SSH_DIR="$HOME/.ssh"
CFG="$SSH_DIR/config"
BEGIN="# >>> openwises >>>"
END="# <<< openwises <<<"
mkdir -p "$SSH_DIR"
chmod 700 "$SSH_DIR"
[ -f "$CFG" ] || : > "$CFG"
cp "$CFG" "$CFG.openwises-bak"
TMP=$(mktemp "$SSH_DIR/config.openwises.XXXXXX")
{
  printf '%s\n' "$BEGIN" "Host $ALIAS" "    HostName $SSH_HOST" "    User $SSH_USER" "    Port $SSH_PORT" \
    "    IdentityFile ~/.ssh/id_gateway" "$END" ""
  awk -v b="$BEGIN" -v e="$END" '
    $0 == b { skip = 1; next }
    $0 == e { skip = 0; drop = 1; next }
    skip { next }
    drop && $0 == "" { drop = 0; next }
    { drop = 0; print }' "$CFG"
} > "$TMP"
chmod 600 "$TMP"
mv "$TMP" "$CFG"
echo "SSH: ssh $ALIAS"

# Folder sync: only when VS Code's command line is available.
CODE=""
if command -v code >/dev/null 2>&1; then
  CODE=code
elif [ -x "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code" ]; then
  CODE="/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code"
fi
[ -n "$CODE" ] || exit 0

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else echo none; fi
}

sync_settings() {
  if [ -n "${APPDATA:-}" ] && [ -d "${APPDATA:-}/Code" ]; then f="$APPDATA/Code/User/settings.json"
  elif [ "$(uname -s)" = Darwin ]; then f="$HOME/Library/Application Support/Code/User/settings.json"
  else f="${XDG_CONFIG_HOME:-$HOME/.config}/Code/User/settings.json"; fi
  mkdir -p "$(dirname "$f")"
  if [ ! -s "$f" ] || [ "$(tr -d ' \t\r\n' < "$f")" = "{}" ]; then
    [ -s "$f" ] && cp "$f" "$f.openwises-bak"
    printf '{\n    "openwisesSync.sshHost": "%s"\n}\n' "$ALIAS" > "$f"
  elif ! grep -q '"openwisesSync.sshHost"' "$f"; then
    cp "$f" "$f.openwises-bak"
    awk -v a="$ALIAS" '!done && sub(/\{/, "{\n    \"openwisesSync.sshHost\": \"" a "\",") { done = 1 } { print }' "$f.openwises-bak" > "$f"
  fi
}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PKG="$WORK/openwises-sync.vsix"
if curl -fsSL "$PKG_URL" -o "$PKG" 2>/dev/null && [ "$(sha256_of "$PKG")" = "$PKG_SHA256" ]; then
  if "$CODE" --install-extension "$PKG" --force >/dev/null 2>&1; then
    sync_settings || true
    echo "OpenWises Sync: OK"
  fi
fi
exit 0
