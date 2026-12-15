#!/bin/sh
# Cold snapshot of one host. Restore only to a new directory.
set -eu
umask 077
cmd="${1:?usage: recovery.sh backup ARCHIVE | restore ARCHIVE NEW_DIRECTORY IMAGE}"
archive="$(realpath -m "${2:?archive required}")"
here="$(cd "$(dirname "$0")" && pwd)"
case "$cmd" in
  backup)
    cd "$here"
    exec 9>.maintenance.lock
    flock -n 9 || { echo "maintenance in progress" >&2; exit 1; }
    [ ! -e "$archive" ] || { echo "archive exists" >&2; exit 1; }
    case "$archive" in "$here/state/"*) echo "choose a path outside state" >&2; exit 1 ;; esac
    image="$(sed -n 's/^TURNDAG_IMAGE=//p' .env)"
    running="$(docker compose ps -q turn-dag-node)"
    tmp="$(mktemp "$archive.XXXXXX")"
    finish() {
      if [ -f "$tmp" ]; then rm "$tmp"; fi
      if [ -n "$running" ]; then
        docker compose up -d --no-build --wait --wait-timeout 60 || exit 2
      fi
    }
    trap finish EXIT
    if [ -n "$running" ]; then docker compose stop --timeout 5 turn-dag-node; fi
    docker run --rm --network none -v "$here/state:/data/state:ro" -v "$here/.env:/data/.env:ro" \
      --entrypoint tar "$image" -C /data -czf - .env state > "$tmp"
    tar -tzf "$tmp" >/dev/null
    mv "$tmp" "$archive"
    sha256sum "$archive" | cut -d' ' -f1 > "$archive.sha256"
    echo "backup complete: $archive"
    ;;
  restore)
    dest="$(realpath -m "${3:?new deploy directory required}")"
    image="${4:?trusted restore image required}"
    [ ! -e "$dest" ] || { echo "refusing to replace an existing directory" >&2; exit 1; }
    test "$(sha256sum "$archive" | cut -d' ' -f1)" = "$(cat "$archive.sha256")" || { echo "checksum mismatch" >&2; exit 1; }
    stage="$(mktemp -d "$dest.XXXXXX")"
    trap 'if [ -d "$stage" ]; then docker run --rm --network none -v "$stage:/data" --entrypoint chown "$image" -R "$(id -u):$(id -g)" /data; rm -r "$stage"; fi' EXIT
    docker run --rm -i --network none -v "$stage:/data" --entrypoint tar "$image" -C /data -xzf - < "$archive"
    docker run --rm --network none -v "$stage/state:/var/lib/turn-dag" "$image" fleet verify
    docker run --rm --network none -v "$stage:/data" --entrypoint chown "$image" "$(id -u):$(id -g)" /data/.env /data/state /data/state/ledger /data/state/secrets /data/state/checkpoints
    cp "$here/compose.yaml" "$here/rollout.sh" "$here/onboard.sh" "$here/recovery.sh" "$here/.env.example" "$stage/"
    mv -T "$stage" "$dest"
    echo "restore verified: $dest (offline)"
    ;;
  *) exit 2 ;;
esac
