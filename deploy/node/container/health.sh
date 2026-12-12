#!/bin/bash
# OpenWises node container health (HEALTHCHECK): installed, the node's
# services running, the gateway and the instance web answering.
set -uo pipefail
[[ -s /etc/openwises-container/installed ]] || { echo "not installed yet"; exit 1; }
for u in openwises-gateway openwises-modproxy openwises-instance-web openwises-agent; do
  systemctl --user -M openwises@ is-active --quiet "$u.service" || { echo "$u not running"; exit 1; }
done
curl -fsS -m 5 -o /dev/null http://127.0.0.1:3425/healthz || { echo "gateway not answering"; exit 1; }
curl -fsS -m 5 -o /dev/null http://127.0.0.1:8765/healthz || { echo "instance web not answering"; exit 1; }
echo ok
