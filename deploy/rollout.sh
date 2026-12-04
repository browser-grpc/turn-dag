#!/bin/sh
# Pinned-image rollout for this host's turn-dag node:
#   ./rollout.sh ghcr.io/browser-grpc/turn-dag-node@sha256:<digest>
#   ./rollout.sh turn-dag-node:<git-short-sha>   # built locally
# Records the pin in .env (previous pin kept in .env.bak for rollback:
# `./rollout.sh $(grep -h TURNDAG_IMAGE .env.bak | cut -d= -f2)`),
# pulls or builds, recreates the container, and waits for the
# descriptor + checkpoint to (re)appear before printing the pinned
# checkpoint signer address subscribers should trust.
set -eu
cd "$(dirname "$0")"
[ -n "${1:-}" ] || { echo "usage: ./rollout.sh IMAGE[@sha256:digest]" >&2; exit 2; }
IMAGE="$1"
[ -f .env ] || { echo "rollout: no .env - run ./onboard.sh first" >&2; exit 1; }
cp .env .env.bak
if grep -q '^TURNDAG_IMAGE=' .env; then
  sed -i "s|^TURNDAG_IMAGE=.*|TURNDAG_IMAGE=$IMAGE|" .env
else
  echo "TURNDAG_IMAGE=$IMAGE" >> .env
fi
case "$IMAGE" in
  *@sha256:*|*/*) echo "rollout: pulling $IMAGE"; docker pull "$IMAGE" ;;
  *) echo "rollout: building $IMAGE (target run)"; docker build -t "$IMAGE" --target run .. ;;
esac
docker compose up -d --no-build --force-recreate
for i in $(seq 1 30); do
  if [ -s state/descriptor/descriptor.json ] && [ -s state/checkpoints/checkpoint.cbor ]; then
    break
  fi
  [ "$i" = 30 ] && { echo "rollout: descriptor/checkpoint not ready in 60s" >&2; docker compose logs --tail 50; exit 1; }
  sleep 2
done
echo "rollout: running image: $(docker compose images -q turn-dag-node 2>/dev/null || docker inspect --format '{{.Image}}' "$(docker compose ps -q turn-dag-node)")"
docker compose logs 2>/dev/null | grep 'checkpoint signer=' | tail -1 || true
cat state/descriptor/descriptor.json; echo
echo "rollout: OK image=$IMAGE (rollback pin in .env.bak)"
