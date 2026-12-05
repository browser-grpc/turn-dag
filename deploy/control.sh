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
  if [ "${1:-}" = "--write" ]; then
    # Sync the inventory's signer column from live descriptors.
    tmp="$(mktemp)"
    hosts | while read -r name target pin; do
      live="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
        "python3 -c \"import json; print(json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json')).get('checkpointSigner',''))\"" 2>/dev/null || echo "-")"
      echo "$name $target ${live:--}" >> "$tmp"
      echo "$name $target ${live:--}"
    done
    grep -v '^[[:space:]]*#' "$INV" | grep -v '^[[:space:]]*$' > /dev/null || true
    cp "$INV" "$INV.bak"
    # Preserve comments/blank lines is overkill: rewrite data lines.
    { grep '^[[:space:]]*#' "$INV" || true; cat "$tmp"; } > "$INV.new"
    mv "$INV.new" "$INV"; rm -f "$tmp"
    echo "control: inventory signer pins synced (backup in $INV.bak)"
    return
  fi
  hosts | while read -r name target pin; do
    live="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
      "python3 -c \"import json; print(json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json')).get('checkpointSigner',''))\"")"
    echo "$name $target $live"
  done
}

cmd_index() {
  out="${1:-fleet-index.json}"
  tmpdir="$(mktemp -d)"
  hosts | while read -r name target pin; do
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
      "cat $REMOTE_DIR/state/descriptor/descriptor.json" > "$tmpdir/$name-descriptor.json" 2>/dev/null \
      || echo "control: index: $name descriptor unreachable, beacon marked null" >&2
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$target" \
      "cd $REMOTE_DIR && docker compose run --rm -T turn-dag-node beacon-show --file /var/lib/turn-dag/descriptor/beacon.cbor" \
      > "$tmpdir/$name-beacon.json" 2>/dev/null \
      || echo "null" > "$tmpdir/$name-beacon.json"
    echo "$name" >> "$tmpdir/names.txt"
  done
  python3 - "$tmpdir" "$out" <<'PYEOF'
import json, pathlib, sys, time
tmp, out = pathlib.Path(sys.argv[1]), sys.argv[2]
nodes = []
for name in (tmp / "names.txt").read_text().split():
    try:
        descriptor = json.loads((tmp / f"{name}-descriptor.json").read_text())
    except Exception:
        descriptor = None
    try:
        beacon = json.loads((tmp / f"{name}-beacon.json").read_text())
    except Exception:
        beacon = None
    nodes.append({"name": name, "descriptor": descriptor, "beacon": beacon})
pathlib.Path(out).write_text(json.dumps({"generatedAt": int(time.time()), "nodes": nodes}, indent=2) + "\n")
print(f"control: wrote {out} with {len(nodes)} node(s)")
PYEOF
  rm -rf "$tmpdir"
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
  index) shift; cmd_index "$@" ;;
  rollout) shift; cmd_rollout "$@" ;;
  *) echo "usage: ./control.sh status|pins|index [OUT]|rollout IMAGE" >&2; exit 2 ;;
esac
