# pam_owseat_netns.so (node 1.0.43, deploy/node/seat/pam_owseat_netns.c),
# built per release and architecture by scripts/build_node_release.py with
# docker buildx --platform linux/<arch> --output type=local. Reproducible:
# the container edition's base image digest, packages from one
# snapshot.debian.org date (Debian 12 glibc: the module loads on every
# supported host), no build id, no paths, stripped.
ARG BASE=debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587
FROM ${BASE} AS build
ARG SNAPSHOT=20261105T000000Z
RUN set -eu; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    printf '%s\n' \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${SNAPSHOT} bookworm main" \
      "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${SNAPSHOT} bookworm-security main" \
      > /etc/apt/sources.list; \
    apt-get -o Acquire::Retries=5 update -qq; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends gcc libc6-dev binutils >/dev/null
COPY pam_owseat_netns.c /src/pam_owseat_netns.c
RUN set -eu; mkdir /out; cd /src; \
    cc -std=gnu11 -O2 -Wall -Wextra -Werror -fPIC -shared -fno-ident -U_FORTIFY_SOURCE -ffile-prefix-map=/src=. \
      -Wl,--build-id=none -Wl,-z,relro,-z,now -Wl,--hash-style=gnu -o /out/pam_owseat_netns.so pam_owseat_netns.c; \
    strip --strip-unneeded -R .comment /out/pam_owseat_netns.so; \
    chmod 0644 /out/pam_owseat_netns.so
FROM scratch
COPY --from=build /out/pam_owseat_netns.so /pam_owseat_netns.so
