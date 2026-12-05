#!/bin/sh
# Multi-host control plane (Tier-1, ssh + the per-host scripts).
# Hosts run the node from /opt/turn-dag/deploy (Compose + systemd
# unit). Every operation is staged host-by-host and stops at the
# first failure — there is no parallel blast radius.
#   ./control.sh status                 # per-host health + signer pin
#   ./control.sh pins                   # live signer pins (for inventory)
#   ./control.sh rollout IMAGE[@digest]# staged rollout, health-gated
# Inventory: deploy/fleet.inventory (see fleet.inventory.example).
set -eu
cd "$(dirname "$0")"
INV="${FLEET_INVENTORY:-fleet.inventory}"
REMOTE_DIR="${FLEET_REMOTE_DIR:-/opt/turn-dag/deploy}"
[ -f "$INV" ] || { echo "control: no inventory $INV (copy fleet.inventory.example)" >&2; exit 1; }

hosts() {
  grep -v '^[[:space:]]*#' "$INV" | grep -v '^[[:space:]]*$' || true
}

cmd_status() {
  hosts | while read -r name target pin; do
    echo "== $name ($target)"
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
      "cd $REMOTE_DIR && docker compose ps --format '{{.Status}}' && \
       python3 -c \"import json; d=json.load(open('state/descriptor/descriptor.json')); print('signer=' + d.get('checkpointSigner','missing'))\"" \
      || { echo "control: $name unreachable/failed" >&2; exit 1; }
  done
}

cmd_pins() {
  hosts | while read -r name target pin; do
    live="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
      "python3 -c \"import json; print(json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json')).get('checkpointSigner',''))\"")"
    echo "$name $target $live"
  done
}

cmd_rollout() {
  image="${1:?usage: ./control.sh rollout IMAGE[@sha256:digest]}"
  hosts | while read -r name target pin; do
    echo "== rollout $name ($target) -> $image"
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
      "cd $REMOTE_DIR && ./rollout.sh '$image'" \
      || { echo "control: rollout failed on $name; stopping (later hosts untouched)" >&2; exit 1; }
    echo "== $name healthy, continuing"
  done
  echo "control: fleet rollout complete: $image"
}

case "${1:-}" in
  status) cmd_status ;;
  pins) cmd_pins ;;
  rollout) shift; cmd_rollout "$@" ;;
  *) echo "usage: ./control.sh status|pins|rollout IMAGE" >&2; exit 2 ;;
esac
