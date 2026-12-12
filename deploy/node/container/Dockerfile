# OpenWises node, container edition (owner 2026-11-13). Built per release by
# scripts/build_node_container.py; see deploy/node/container/README.md for
# the run requirements and the security trade-off.
#
# The image is Debian 12 with systemd as PID 1 and the node.sh of its
# release. At first start the node installs itself with exactly that
# node.sh (same install code, same layout as a native node); the bundle is
# downloaded once, checked against the sha256 inside node.sh, and cached on
# the state volume. Everything the node must keep lives on one volume at
# /state, so pulling a new image and recreating the container upgrades the
# node without losing its identity, credentials, users or workspaces.
#
# Reproducible: base image pinned by digest, packages from one
# snapshot.debian.org date, timestamps clamped to SOURCE_DATE_EPOCH, no
# logs or caches left in the layers.
ARG BASE=debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587
FROM ${BASE}
ARG SNAPSHOT=20261105T000000Z
ARG VERSION=0.0.0
ARG SOURCE_DATE_EPOCH=0
ENV container=docker LANG=C.UTF-8

RUN set -eu; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    printf '%s\n' \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm-updates main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${SNAPSHOT} bookworm-security main" \
      > /etc/apt/sources.list; \
    apt-get -o Acquire::Retries=5 update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd \
      curl ca-certificates sqlite3 sudo openssh-server procps iproute2 less nftables >/dev/null; \
    printf '%s\n' "Types: deb" "URIs: http://deb.debian.org/debian" "Suites: bookworm bookworm-updates" "Components: main" \
      "Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg" "" \
      "Types: deb" "URIs: http://deb.debian.org/debian-security" "Suites: bookworm-security" "Components: main" \
      "Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg" > /etc/apt/sources.list.d/debian.sources; \
    rm -f /etc/apt/sources.list; \
    # node.sh runs the account's commands with sudo: no session/syslog lines
    # for those in the setup journal
    printf '%s\n' 'Defaults:root !syslog, !pam_session' > /etc/sudoers.d/00-openwises-quiet; \
    chmod 0440 /etc/sudoers.d/00-openwises-quiet; visudo -cqf /etc/sudoers.d/00-openwises-quiet; \
    # each node makes its own host keys and machine id (entry, first start)
    rm -f /etc/ssh/ssh_host_*; : > /etc/machine-id; rm -f /var/lib/dbus/machine-id; \
    # units that have no job inside a container
    systemctl mask systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
      getty.target console-getty.service systemd-firstboot.service systemd-modules-load.service \
      sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount dev-hugepages.mount \
      systemd-remount-fs.service apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1; \
    # the service account, fixed id so the volume's files keep their owner
    # across image versions (node.sh keeps an existing account)
    if getent passwd 990 >/dev/null || getent group 990 >/dev/null; then echo 'id 990 taken' >&2; exit 1; fi; \
    groupadd --system --gid 990 openwises; \
    useradd --system --uid 990 --gid 990 --home-dir /var/lib/openwises --no-create-home --shell /usr/sbin/nologin openwises; \
    # mount points for the state on the volume (entry bind-mounts them:
    # the agent refuses a home reached through a symlink)
    install -d -m 0700 -o 990 -g 990 /var/lib/openwises; \
    install -d -m 0755 /home /opt/openwises /opt/openwises/claude-code; \
    # the image's own account entries (entry keeps the rest on /state)
    install -d -m 0755 /usr/local/share/openwises-container/etc; \
    for f in passwd shadow group gshadow; do cp -p /etc/$f /usr/local/share/openwises-container/etc/$f; done; \
    chmod 0600 /usr/local/share/openwises-container/etc/shadow /usr/local/share/openwises-container/etc/gshadow; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/cache/ldconfig/aux-cache \
      /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log /var/lib/dpkg/*-old /tmp/* /var/tmp/*

COPY --chmod=0755 entry.sh /usr/local/lib/openwises-container/entry
COPY --chmod=0755 setup.sh /usr/local/lib/openwises-container/setup
COPY --chmod=0755 health.sh /usr/local/lib/openwises-container/health
# read-only status line for OpenWises Desktop and the host scripts (1.0.14)
COPY --chmod=0755 node-status /usr/local/bin/openwises-node-status
# the host-side update (Windows / Mac host scripts, Linux node.sh) asks the
# image for the next one: verified and downloaded inside (1.0.14)
COPY --chmod=0755 fetch-image /usr/local/lib/openwises-container/fetch-image
RUN install -d -m 0755 /usr/local/lib/openwises/node-update && \
    ln -s /usr/local/lib/openwises-container/fetch-image /usr/local/lib/openwises/node-update/fetch-image
COPY --chmod=0644 units/ /etc/systemd/system/
COPY --chmod=0644 node.sh /usr/local/share/openwises-container/node.sh
RUN set -eu; \
    printf '%s\n' "${VERSION}" > /usr/local/share/openwises-container/VERSION; \
    systemctl enable openwises-node-setup.service openwises-node-state-save.path openwises-node-state-save.timer >/dev/null 2>&1

LABEL org.opencontainers.image.title="openwises-node" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.url="https://openwises.com/" \
      org.opencontainers.image.description="OpenWises node (systemd; run with the flags in the install command)"
VOLUME ["/state"]
EXPOSE 22
STOPSIGNAL SIGRTMIN+3
HEALTHCHECK --interval=60s --timeout=20s --start-period=15m --retries=3 CMD ["/usr/local/lib/openwises-container/health"]
ENTRYPOINT ["/usr/local/lib/openwises-container/entry"]
