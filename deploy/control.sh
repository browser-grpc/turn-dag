#!/bin/sh
# Multi-host control plane (Tier-1, ssh + the per-host scripts).
# Hosts run the node from /opt/turn-dag/deploy (Compose + systemd
# unit). Every operation is staged host-by-host and stops at the
# first failure — there is no parallel blast radius.
#   ./control.sh status                 # per-host health + signer pin
#   ./control.sh pins [--write]         # show or sync live signer pins
#   ./control.sh rollout IMAGE[@digest]# staged rollout, health-gated
# Inventory: deploy/fleet.inventory (see fleet.inventory.example).
set -eu
cd "$(dirname "$0")"
INV="${FLEET_INVENTORY:-fleet.inventory}"
REMOTE_DIR="${FLEET_REMOTE_DIR:-/opt/turn-dag/deploy}"
[ -f "$INV" ] || { echo "control: no inventory $INV (copy fleet.inventory.example)" >&2; exit 1; }

hosts() {
  awk 'NF && $1 !~ /^#/' "$INV"
}

# Keep SSH from reading subsequent hosts off the inventory pipeline.
remote() {
  ssh -n -o BatchMode=yes -o ConnectTimeout=10 "$@"
}

check_pin() {
  [ "$pin" != "-" ] && [ -n "$pin" ] || return 0
  live="$(remote "$target" \
    "python3 -c \"import json; print(json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json'))['checkpointSigner'])\"")" || return 1
  if [ "$pin" != "$live" ]; then
    echo "control: $name checkpoint signer mismatch: inventory=$pin live=$live" >&2
    return 1
  fi
}

cmd_status() {
  hosts | while read -r name target pin; do
    echo "== $name ($target)"
    remote "$target" \
      "cd $REMOTE_DIR && docker compose ps --format '{{.Status}}' && \
       python3 -c \"import json; d=json.load(open('state/descriptor/descriptor.json')); print('signer=' + d.get('checkpointSigner','missing')); print('beaconSigner=' + d.get('beaconSigner','missing'))\"" \
      || { echo "control: $name unreachable/failed" >&2; exit 1; }
    check_pin || exit 1
    # Flag (do not fail the fleet report) when the live beacon is
    # signed by a key the descriptor does not pin.
    desc_signer="$(remote "$target" \
      "python3 -c \"import json; d=json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json')); print(d.get('beaconSigner') or d.get('checkpointSigner',''))\"" 2>/dev/null || echo "")"
    beacon_signer="$(remote "$target" \
      "cd $REMOTE_DIR && docker compose exec -T turn-dag-node turn-dag-node beacon-show --file /var/lib/turn-dag/descriptor/beacon.cbor" 2>/dev/null \
      | python3 -c "import json,sys; print(json.load(sys.stdin).get('signer',''))" 2>/dev/null || echo "")"
    if [ -n "$desc_signer" ] && [ -n "$beacon_signer" ] && [ "$desc_signer" != "$beacon_signer" ]; then
      echo "control: WARNING $name BEACON MISMATCH descriptor-pin=$desc_signer beacon=$beacon_signer (will be quarantined in index)" >&2
    fi
  done
}

cmd_pins() {
  if [ "${1:-}" = "--write" ]; then
    # Sync the inventory's signer column from live descriptors.
    tmp="$(mktemp "$INV.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    while IFS= read -r line || [ -n "$line" ]; do
      read -r name target pin <<EOF
$line
EOF
      case "$name" in
        ''|'#'*) printf '%s\n' "$line" >> "$tmp"; continue ;;
      esac
      live="$(remote "$target" \
        "python3 -c \"import json; print(json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json'))['checkpointSigner'])\"")"
      if ! printf '%s\n' "$live" | grep -Eq '^[[:xdigit:]]{40}$' || [ "${#live}" -ne 40 ]; then
        echo "control: invalid checkpoint signer for $name" >&2
        exit 1
      fi
      echo "$name $target $live" >> "$tmp"
      echo "$name $target $live"
    done < "$INV"
    cp "$INV" "$INV.bak"
    mv "$tmp" "$INV"
    trap - EXIT
    echo "control: inventory signer pins synced (backup in $INV.bak)"
    return
  fi
  hosts | while read -r name target pin; do
    live="$(remote "$target" \
      "python3 -c \"import json; print(json.load(open('$REMOTE_DIR/state/descriptor/descriptor.json')).get('checkpointSigner',''))\"")"
    echo "$name $target $live"
  done
}

cmd_index() {
  out="${1:-fleet-index.json}"
  outdir="$(cd "$(dirname "$out")" && pwd)"
  tmpdir="$(mktemp -d "$outdir/.index.XXXXXX")"
  trap 'rm -r "$tmpdir"' EXIT
  : > "$tmpdir/names.txt"
  hosts | while read -r name target pin; do
    remote "$target" \
      "cat $REMOTE_DIR/state/descriptor/descriptor.json" > "$tmpdir/$name-descriptor.json" 2>/dev/null \
      || echo "control: index: $name descriptor unreachable, beacon marked null" >&2
    remote "$target" \
      "cd $REMOTE_DIR && docker compose exec -T turn-dag-node turn-dag-node beacon-show --file /var/lib/turn-dag/descriptor/beacon.cbor" \
      > "$tmpdir/$name-beacon.json" 2>/dev/null \
      || echo "null" > "$tmpdir/$name-beacon.json"
    remote "$target" \
      "grep -E '^TURNDAG_TURN_(IP|PORT)=' $REMOTE_DIR/.env" > "$tmpdir/$name-turn.txt" 2>/dev/null || true
    printf '%s %s\n' "$name" "${pin:--}" >> "$tmpdir/names.txt"
  done
  python3 - "$tmpdir" "$tmpdir/index.json" <<'PYEOF'
import json, pathlib, sys, time
tmp, out = pathlib.Path(sys.argv[1]), sys.argv[2]
nodes = []
for row in (tmp / "names.txt").read_text().splitlines():
    name, expected = row.split(maxsplit=1)
    try:
        descriptor = json.loads((tmp / f"{name}-descriptor.json").read_text())
    except Exception:
        descriptor = None
    try:
        beacon = json.loads((tmp / f"{name}-beacon.json").read_text())
    except Exception:
        beacon = None
    turn = {}
    try:
        for line in (tmp / f"{name}-turn.txt").read_text().splitlines():
            k, _, v = line.partition("=")
            turn[k.strip()] = v.strip()
    except Exception:
        pass
    turn_url = None
    if turn.get("TURNDAG_TURN_IP"):
        turn_url = f"turn:{turn['TURNDAG_TURN_IP']}:{turn.get('TURNDAG_TURN_PORT', '3478')}?transport=tcp"
    node = {"name": name, "descriptor": descriptor, "beacon": beacon, "turnUrl": turn_url}
    if expected != "-" and (descriptor or {}).get("checkpointSigner") != expected:
        print(f"control: {name} checkpoint pin missing or mismatched; quarantined", file=sys.stderr)
        node["quarantined"] = True
    # Quarantine: a verified beacon signed by a key the descriptor
    # does not pin means the node (or its index data) is lying.
    pin = (descriptor or {}).get("beaconSigner") or (descriptor or {}).get("checkpointSigner")
    if beacon and pin and beacon.get("signer") != pin:
        node["quarantined"] = True
    nodes.append(node)
if not nodes:
    raise SystemExit("control: empty inventory")
pathlib.Path(out).write_text(json.dumps({"generatedAt": int(time.time()), "nodes": nodes}, indent=2) + "\n")

PYEOF
  if [ -n "${INDEX_SIGN_IMAGE:-}${INDEX_SIGN_SEED_FILE:-}" ]; then
    : "${INDEX_SIGN_IMAGE:?missing signing image}" "${INDEX_SIGN_SEED_FILE:?missing signing seed}"
    [ -f "$INDEX_SIGN_SEED_FILE" ] || { echo "missing signing seed" >&2; exit 1; }
    docker run --rm --network none -v "$tmpdir:/out" -v "$INDEX_SIGN_SEED_FILE:/seed:ro" \
      "$INDEX_SIGN_IMAGE" index-sign --index /out/index.json --seed-file /seed --out /out/index.cbor
    test -s "$tmpdir/index.cbor"
    mv "$tmpdir/index.cbor" "$out.cbor"
  fi
  mv "$tmpdir/index.json" "$out"
  echo "control: published $out"
}

cmd_rollout() {
  image="${1:?usage: ./control.sh rollout IMAGE[@sha256:digest]}"
  hosts | while read -r name target pin; do
    check_pin || exit 1
    echo "== rollout $name ($target) -> $image"
    remote "$target" \
      "cd $REMOTE_DIR && ./rollout.sh '$image'" \
      || { echo "control: rollout failed on $name; stopping (later hosts untouched)" >&2; exit 1; }
    check_pin || exit 1
    echo "== $name healthy, continuing"
  done
  echo "control: fleet rollout complete: $image"
}

case "${1:-}" in
  status) cmd_status ;;
  pins) shift; cmd_pins "$@" ;;
  index) shift; cmd_index "$@" ;;
  rollout) shift; cmd_rollout "$@" ;;
  *) echo "usage: ./control.sh status|pins|index [OUT]|rollout IMAGE" >&2; exit 2 ;;
esac
