#!/bin/sh
# Run only against a disposable rehearsal node. No external network access.
set -eu
client="$(cd "$(dirname "$0")" && pwd)/paid-load.py"
cd "$1"
name="${2:?compose project required}"
seconds="${3:-0}"
clients="${4:-1}"
[ "$clients" -ge 1 ] && [ "$clients" -le 8 ] || exit 2
cid="$(docker compose -p "$name" ps -q turn-dag-node)"
[ "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$cid")" = none ] || exit 2
node() { docker exec "$cid" turn-dag-node "$@"; }
docker image inspect python:3.12-slim >/dev/null 2>&1 || docker pull python:3.12-slim
pairs='['
for i in $(seq 1 "$clients"); do
  key="/tmp/test-wallet-$$-$i"
  node keygen --out "$key" >/dev/null
  mint="$(node fleet mint --wallet-file "$key")"
  element="${mint#element=}"
  issued="$(node fleet issue --wallet-file "$key" --element "$element" --client-ip 10.99.1.2)"
  [ "$(node fleet show --wallet-file "$key" --element "$element")" = "$issued" ]
  if node fleet issue --wallet-file "$key" --element "$element" --client-ip 10.99.1.2 >/dev/null 2>&1; then exit 1; fi
  user="${issued%% *}"
  pairs="$pairs[\"${user#username=}\",\"${issued##*credential=}\"]"
  if [ "$i" != "$clients" ]; then pairs="$pairs,"; fi
done
pid="$(docker inspect --format '{{.State.Pid}}' "$cid")"
stats() { awk '{print $14+$15}' "/proc/$pid/stat"; }
cpu="$(stats)"
start="$(date +%s%N)"
printf '%s]\n' "$pairs" | docker run --rm -i --network "container:$cid" -v "$client:/client.py:ro" python:3.12-slim python /client.py "$seconds"
end="$(date +%s%N)"
awk -v ticks="$(($(stats) - cpu))" -v hz="$(getconf CLK_TCK)" -v ns="$((end - start))" 'BEGIN {printf "relay CPU %.2f%% of one core\n", 100*ticks/hz/(ns/1e9)}'
grep -E '^(VmRSS|VmHWM):' "/proc/$pid/status"
