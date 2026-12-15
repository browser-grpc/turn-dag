#!/bin/sh
# Replace one host, preserving the exact running image for recovery.
set -eu
cd "$(dirname "$0")"
umask 077
IMAGE="${1:?usage: ./rollout.sh IMAGE [--local]}"
[ -f .env ] || { echo "rollout: run onboard.sh first" >&2; exit 1; }
exec 9>.maintenance.lock
flock -n 9 || { echo "maintenance already in progress" >&2; exit 1; }
unset TURNDAG_IMAGE
old="$(docker compose ps -q turn-dag-node)"
previous=""
if [ -n "$old" ]; then
  previous="$(docker inspect --format '{{.Image}}' "$old")"
fi
# Fetch/build before changing any on-disk pin.
if [ "${2:-}" = --local ]; then
  docker image inspect "$IMAGE" >/dev/null
else
  case "$IMAGE" in
    *@sha256:*|*/*) docker pull "$IMAGE" ;;
    *) docker build -t "$IMAGE" --target run .. ;;
  esac
fi
pin_image() {
  awk -v image="$1" 'BEGIN { print "TURNDAG_IMAGE=" image } !/^TURNDAG_IMAGE=/' .env.bak > .env.new
  mv .env.new .env
}
start_node() {
  docker compose up -d --no-build --pull never --force-recreate --wait --wait-timeout 60
}
cp .env .env.bak
pin_image "$IMAGE"
if ! start_node; then
  echo "rollout: replacement failed, restoring previous configuration" >&2
  cp .env.bak .env
  if [ -n "$previous" ]; then
    # A mutable tag may have been rebuilt in place.
    pin="$(sed -n 's/^TURNDAG_IMAGE=//p' .env)"
    if [ "$(docker image inspect --format '{{.Id}}' "$pin" 2>/dev/null || true)" != "$previous" ]; then
      pin="turn-dag-rollback:${previous#sha256:}"
      docker tag "$previous" "$pin"
      pin_image "$pin"
    fi
    if start_node; then
      echo "rollout: rollback healthy ($previous)" >&2
    else
      echo "rollout: rollback failed, inspect docker compose logs" >&2
      exit 2
    fi
  else
    echo "rollout: no previous running container" >&2
  fi
  exit 1
fi
echo "rollout: healthy image=$IMAGE"
