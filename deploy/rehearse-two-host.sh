#!/bin/sh
# Two-host rehearsal on one machine: two independent fleet nodes
# (separate state, TUN turndag1/turndag2 on 10.99.1/24 and
# 10.99.2/24, different TURN/gRPC ports). Verifies what a real
# multi-host run promises: both nodes healthy, *different*
# checkpoint signers, descriptor-bundled pins, verified signed
# load beacons, and a node-index selection between them.
#   ./rehearse-two-host.sh [IMAGE]     # default turn-dag-node:<git-sha>
# Cleans up containers, TUNs, and temp state at the end (or on error).
set -eu
cd "$(dirname "$0")"
IMAGE="${1:-turn-dag-node:$(git -C .. rev-parse --short HEAD 2>/dev/null || echo dev)}"
export NODE_INDEX_JS="file://$(cd .. && pwd)/web/node-index.js"
WORK="$(mktemp -d /tmp/turndag-rehearse-XXXXXX)"
cleanup() {
  for p in turn-dag-a turn-dag-b; do
    d="$WORK/$p"
    [ -f "$d/compose.yaml" ] && (cd "$d" && docker compose -p "$p" down >/dev/null 2>&1 || true)
  done
  docker run --rm --entrypoint /bin/bash --network host --cap-add NET_ADMIN "$IMAGE" -c \
    'for t in turndag1 turndag2; do ip addr del 10.99.1.2/24 dev $t 2>/dev/null; ip addr del 10.99.2.2/24 dev $t 2>/dev/null; ip link del $t 2>/dev/null; done' \
    >/dev/null 2>&1 || true
  docker run --rm --entrypoint /bin/sh -v "$WORK:/w" "$IMAGE" -c 'rm -rf /w' >/dev/null 2>&1 || true
  echo "rehearsal: cleaned up"
}
trap cleanup EXIT

setup_host() {
  name="$1"; tun="$2"; net="$3"; turn_port="$4"; grpc_port="$5"
  d="$WORK/$name"
  mkdir -p "$d"
  cp compose.yaml onboard.sh rollout.sh .env.example "$d/"
  cd "$d"
  # Per-host addressing overrides land in .env after onboarding.
  ./onboard.sh "$IMAGE" >/dev/null
  sed -i \
    -e "s|^TURNDAG_TUN=.*|TURNDAG_TUN=$tun|" \
    -e "s|^TURNDAG_TURN_IP=.*|TURNDAG_TURN_IP=$net.1|" \
    -e "s|^TURNDAG_HOST_IP=.*|TURNDAG_HOST_IP=$net.2|" \
    -e "s|^TURNDAG_TURN_PORT=.*|TURNDAG_TURN_PORT=$turn_port|" \
    -e "s|^TURNDAG_GRPC_PORT=.*|TURNDAG_GRPC_PORT=$grpc_port|" .env
  docker compose -p "$name" up -d --no-build >/dev/null
  cd - >/dev/null
  echo "rehearsal: $name up (tun=$tun turn=$net.1:$turn_port grpc-port=$grpc_port)"
}
setup_host turn-dag-a turndag1 10.99.1 3478 50051
setup_host turn-dag-b turndag2 10.99.2 3488 50052

check_host() {
  name="$1"; d="$WORK/$1"
  for i in $(seq 1 30); do
    [ -s "$d/state/descriptor/descriptor.json" ] && [ -s "$d/state/descriptor/beacon.cbor" ] && break
    sleep 2
    [ "$i" = 30 ] && { echo "rehearsal: $name not ready" >&2; exit 1; }
  done
  signer="$(python3 -c "import json;d=json.load(open('$d/state/descriptor/descriptor.json'));print(d.get('beaconSigner') or d['checkpointSigner'])")"
  beacon="$(cd "$d" && docker compose -p "$name" run --rm -T turn-dag-node beacon-show --file /var/lib/turn-dag/descriptor/beacon.cbor 2>/dev/null | tail -1)"
  echo "$beacon" | grep -q "\"signer\":\"$signer\"" \
    || { echo "rehearsal: $name beacon signer != descriptor pin: $beacon" >&2; exit 1; }
  echo "rehearsal: $name healthy signer=$signer beacon verified"
  echo "$signer"
}
A_SIGNER="$(check_host turn-dag-a | tail -1 | sed 's/.*signer=//')"
B_SIGNER="$(check_host turn-dag-b | tail -1 | sed 's/.*signer=//')"
[ "$A_SIGNER" != "$B_SIGNER" ] || { echo "rehearsal: signers must differ per host" >&2; exit 1; }
echo "rehearsal: two independent origins confirmed (a=$A_SIGNER b=$B_SIGNER)"
python3 - "$WORK" <<'PYEOF'
import json, os, pathlib, subprocess, sys, time
work = pathlib.Path(sys.argv[1])
nodes = []
for name in ("turn-dag-a", "turn-dag-b"):
    d = work / name
    descriptor = json.loads((d / "state/descriptor/descriptor.json").read_text())
    out = subprocess.run(
        ["docker", "compose", "-p", name, "run", "--rm", "-T", "turn-dag-node",
         "beacon-show", "--file", "/var/lib/turn-dag/descriptor/beacon.cbor"],
        cwd=d, capture_output=True, text=True)
    beacon = json.loads(out.stdout.strip().splitlines()[-1])
    nodes.append({"name": name, "descriptor": descriptor, "beacon": beacon})
index = {"generatedAt": int(time.time()), "nodes": nodes}
(work / "fleet-index.json").write_text(json.dumps(index, indent=2))
module = os.environ["NODE_INDEX_JS"]
subprocess.run(["node", "-e", """
const fs = require('fs');
import(process.argv[2]).then(m => {
  const idx = JSON.parse(fs.readFileSync(process.argv[1], 'utf8'));
  const picked = m.selectNode(idx, Math.floor(Date.now() / 1000));
  if (!picked) { console.error('rehearsal: no node selected'); process.exit(1); }
  console.log('rehearsal: node-index selected', picked.name);
});
""", str(work / "fleet-index.json"), module], check=True)
PYEOF
echo "rehearsal: PASS (two hosts, distinct signers, verified beacons, index selection)"
