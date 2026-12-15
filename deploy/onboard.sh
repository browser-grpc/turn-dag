#!/bin/sh
# Host-side onboarding for ONE turn-dag fleet node. Idempotent:
# existing seeds and .env are kept, never overwritten. Run once per
# host, from this directory, BEFORE the first rollout:
#   ./onboard.sh [IMAGE]     # IMAGE default: turn-dag-node:<git-short-sha>
# Creates, under ./state (bind-mounted into the container):
#   secrets/node-seed.hex        node wallet seed (0600, via keygen)
#   checkpoints/checkpoint-seed.hex  checkpoint signer seed (0600)
#   event-log/ descriptor/       empty dirs the server fills
# and ./.env (0600) with the pinned image. TURN credentials are issued per burn.
# Origin identity: after first start, the checkpoint signer address
# in the container log IS this node's pinned origin for subscribers
# (`docker compose logs | grep 'checkpoint signer='`); record it in
# your fleet inventory. The rate bond is recorded as operator intent
# (TURNDAG_RATE_BOND_ELEMENTS in .env): quota = 1 + bonded elements,
# locked with the ledger's bond_lock on this node's origin ledger.
set -eu
cd "$(dirname "$0")"
IMAGE="${1:-turn-dag-node:$(git -C .. rev-parse --short HEAD 2>/dev/null || echo dev)}"
if [ -e state/ledger/.paid ]; then
  for file in ledger/fleet-state.cbor secrets/node-seed.hex secrets/issuer.hex secrets/operator-wallet.hex checkpoints/checkpoint-seed.hex checkpoints/beacon-seed.hex; do
    [ -s "state/$file" ] || { echo "onboard: missing $file, restore backup" >&2; exit 1; }
  done
fi
mkdir -p state/ledger state/event-log state/checkpoints state/descriptor state/secrets
chmod 700 state/secrets state/checkpoints
run_node() { docker run --rm -v "$PWD/state:/var/lib/turn-dag" "$IMAGE" "$@"; }
if [ ! -s state/secrets/node-seed.hex ]; then
  run_node keygen --out /var/lib/turn-dag/secrets/node-seed.hex
  echo "onboard: node seed created (state/secrets/node-seed.hex, 0600)"
else
  echo "onboard: node seed exists, kept"
fi
if [ ! -s state/checkpoints/checkpoint-seed.hex ]; then
  run_node keygen --out /var/lib/turn-dag/checkpoints/checkpoint-seed.hex
  echo "onboard: checkpoint signer seed created (0600)"
else
  echo "onboard: checkpoint signer seed exists, kept"
fi
if [ ! -s state/checkpoints/beacon-seed.hex ]; then
  run_node keygen --out /var/lib/turn-dag/checkpoints/beacon-seed.hex
  echo "onboard: beacon signer seed created (0600, separate from checkpoint seed)"
else
  echo "onboard: beacon signer seed exists, kept"
fi
for key in issuer operator-wallet; do
  if [ ! -s "state/secrets/$key.hex" ]; then
    run_node keygen --out "/var/lib/turn-dag/secrets/$key.hex"
  fi
done
run_node fleet init
touch state/ledger/.paid
if [ ! -f .env ]; then
  sed "s|turn-dag-node:REPLACE_WITH_GIT_SHA_OR_DIGEST|$IMAGE|" .env.example > .env
  chmod 600 .env
  echo "onboard: .env created (0600) image=$IMAGE"
else
  echo "onboard: .env exists, kept (edit TURNDAG_IMAGE only via rollout.sh)"
fi
echo "onboard: next: ./rollout.sh $IMAGE   then: docker compose logs | grep 'checkpoint signer='"
