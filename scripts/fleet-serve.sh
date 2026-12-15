#!/bin/sh
# In-container only (fleet/Compose path): start the embedded grpc-dc
# server with automatic TUN configuration.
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
# Compare persisted output against this container's startup in the healthcheck.
touch /tmp/fleet-start
exec turn-dag-node serve-grpc --configure-tun \
  --tun "$TUN" --ip "$TURN_IP" --host-ip "$HOST_IP" \
  --turn-port "${TURNDAG_TURN_PORT:-3478}" \
  --total-quota "${TURNDAG_TOTAL_QUOTA:-200}" \
  --grpc-port "${TURNDAG_GRPC_PORT:-50051}" \
  --event-log "$STATE/event-log" \
  --descriptor-out "$STATE/descriptor/descriptor.json" \
  --checkpoint-seed-file "$STATE/checkpoints/checkpoint-seed.hex" \
  --checkpoint-out "$STATE/checkpoints/checkpoint.cbor" \
  --checkpoint-interval-secs "${TURNDAG_CHECKPOINT_INTERVAL_SECS:-5}" \
  --state-file "$STATE/ledger/paid-wire.cbor" \
  --beacon-seed-file "$STATE/checkpoints/beacon-seed.hex" \
  --beacon-out "$STATE/descriptor/beacon.cbor" \
  --fleet-state "$STATE"
