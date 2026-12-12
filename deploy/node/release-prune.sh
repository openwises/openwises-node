#!/bin/bash
# release-prune.sh (node 1.0.18, coordinator 11-23): the only way release
# trees under /opt/openwises/releases may ever be removed. A release is kept
# while it is current, among the newest KEEP, or referenced by any unit file
# or running process (pilot node ran its connector from 1.0.13 under 1.0.16).
#   . release-prune.sh; prune_releases <root> <keep> [unit dirs...]
# PROC_ROOT (default /proc) is a test seam.

# release_in_use <root> <version> [unit dirs...]: 0 when referenced.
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
