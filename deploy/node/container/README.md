# OpenWises node — container edition

Same node as the native install (Go instance web, agent, modproxy,
OpenWises 网关, cloudflared connector, cloud workspaces with code-server and
SSH), installed by the same `node.sh` with the same install code, inside a
Debian 12 container that runs systemd. Built per release by
`scripts/build_node_container.py`; started by `start.sh` / `start.ps1`
(`--container` / `-Container`, or automatically when the native way is not
possible).

## Run

```
docker volume create openwises-node
docker run -d --name openwises-node --hostname openwises-node --restart unless-stopped \
  --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
  -v openwises-node:/state -p 2222:22 \
  -e OPENWISES_INSTALL_CODE=owi_<code> -e OPENWISES_SSH_HOST=<this machine's address> -e OPENWISES_SSH_PORT=2222 \
  openwises-node:<version>
docker exec openwises-node journalctl -fu openwises-node-setup   # confirmation link
```

Podman: `podman run -d --systemd=always --privileged ...` (same volume,
port and variables); enable `podman-restart.service` for start at boot.

The image is distributed as `openwises-node-<ver>-container-<arch>.tar.gz`
under `/install/` (the Gitea registry needs sign-in, so it cannot serve
anonymous pulls); `docker load -i` it. latest.json pins the tarball sha256
and the image id (config digest); start.sh/start.ps1 refuse anything else.
There is no separate signature: trust comes from the HTTPS user-center
page -> start script sha256 -> tarball sha256 -> image id, as for node.sh.

## Upgrade

Load the new image, then remove and recreate the container with the same
volume (start.sh does this). No install code is needed: the setup unit
reruns `node.sh` as an upgrade (release, units, jobs, sudoers refreshed;
binding, data, keys kept).

## State (one volume, /state)

- `openwises/` bind-mounted at `/var/lib/openwises` (data, config, keys, agent state, user units)
- `home/` bind-mounted at `/home` (buyer workspaces)
- `cache/` Claude Code and the node bundle (sha256-checked before use)
- `system/` (root 0700): added account lines (passwd/shadow/group/gshadow),
  SSH host keys, machine id, enabled `code-server@` units, the install code
  until used. Saved on every account change (path unit), every 5 minutes
  and after setup; restored by the entry point before systemd starts. The
  service account cannot write there.

## Why privileged, and what that means

systemd as PID 1 needs a writable cgroup tree and mounts; the node also
creates Linux users, starts per-user services (user@.service, linger),
runs root jobs through sudo and sets firewall rules in its network
namespace. `--privileged` is the one setting that works the same on Docker
Engine, Docker Desktop and Podman. A smaller set that also works on Docker
Engine with cgroup v2 is
`--cap-add SYS_ADMIN --cap-add NET_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined --cgroupns=private -v /sys/fs/cgroup:/sys/fs/cgroup:rw`
— it still lets root in the container mount filesystems and change the
host's cgroups, so it is not meaningfully safer.

Trade-off, plainly: root inside a privileged container is close to root on
the host (devices, kernel modules, host cgroups). The isolation the
container gives is packaging and a separate filesystem/network namespace,
not a security boundary. Buyers run code as their own unprivileged Linux
users inside it, as on a native node; a buyer who escalated to root in the
container could reach the host. Use a machine (or VM) dedicated to the
node, exactly as for the native install. On Docker Desktop the "host" is
Docker's own Linux VM, which limits the reach to that VM.

## Known gaps

- Free tier "one node per machine": the container's machine id is derived
  from the hardware UUID when readable, so containers on one machine share
  it, but a native node and a container on the same machine look different.
- Not tested on real Windows/macOS Docker Desktop or on Podman.
