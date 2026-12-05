#!/bin/sh
# In-container only (fleet/Compose path): configure the TUN host
# address, then exec the embedded grpc-dc server behind TURN/TCP.
# All state lives under /var/lib/turn-dag (bind-mounted by Compose):
#   event-log/     git-branch pub/sub log (the persistent ledger)
#   checkpoints/   checkpoint-seed.hex (operator signer seed, 0600)
#                  + checkpoint.cbor (signed branch-head checkpoint)
#   descriptor/    grpc-rendezvous descriptor JSON for browsers
#   secrets/       node-seed.hex (node wallet seed, 0600)
set -eu
STATE="${TURNDAG_STATE:-/var/lib/turn-dag}"
TUN="${TURNDAG_TUN:-turndag1}"
TURN_IP="${TURNDAG_TURN_IP:-10.99.1.1}"
HOST_IP="${TURNDAG_HOST_IP:-10.99.1.2}"
mkdir -p "$STATE/ledger" "$STATE/event-log" "$STATE/checkpoints" "$STATE/descriptor" "$STATE/secrets"
# Host address on the TUN device: serve-grpc binds the TUN itself, but
# the embedded rendezvous listener is advertised at HOST_IP, so the
# kernel needs that address on the interface (idempotent).
ip addr add "$HOST_IP/24" dev "$TUN" 2>/dev/null || true
ip link set "$TUN" up 2>/dev/null || true
exec turn-dag-node serve-grpc \
  --tun "$TUN" --ip "$TURN_IP" --host-ip "$HOST_IP" \
  --turn-port "${TURNDAG_TURN_PORT:-3478}" \
  --grpc-port "${TURNDAG_GRPC_PORT:-50051}" \
  --event-log "$STATE/event-log" \
  --descriptor-out "$STATE/descriptor/descriptor.json" \
  --checkpoint-seed-file "$STATE/checkpoints/checkpoint-seed.hex" \
  --checkpoint-out "$STATE/checkpoints/checkpoint.cbor" \
  --checkpoint-interval-secs "${TURNDAG_CHECKPOINT_INTERVAL_SECS:-5}" \
  --state-file "$STATE/ledger/wire-state.cbor" \
  --beacon-seed-file "$STATE/checkpoints/beacon-seed.hex" \
  --beacon-out "$STATE/descriptor/beacon.cbor" \
  --user "${TURN_USER:-turn-dag}" --pass "${TURN_PASS:?set TURN_PASS in deploy/.env}"
