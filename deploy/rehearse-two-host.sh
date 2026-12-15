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
A="turn-dag-a-$$"
B="turn-dag-b-$$"
cleanup() {
  for p in "$A" "$B"; do
    d="$WORK/$p"
    [ -f "$d/compose.yaml" ] && (cd "$d" && docker compose -p "$p" down --timeout 1 >/dev/null 2>&1 || true)
  done
  # Only touch the temporary bind mounts created for this rehearsal.
  docker run --rm --network none --entrypoint chown -v "$WORK:/w" "$IMAGE" -R "$(id -u):$(id -g)" /w
  rm -r "$WORK"
}
trap cleanup EXIT

setup_host() (
  name="$1"; tun="$2"; net="$3"; turn_port="$4"; grpc_port="$5"
  d="$WORK/$name"
  mkdir -p "$d"
  cp onboard.sh rollout.sh recovery.sh .env.example "$d/"
  # Keep test interfaces and listeners inside each node's own namespace.
  sed 's/network_mode: host/network_mode: none/' compose.yaml > "$d/compose.yaml"
  cd "$d"
  # Per-host addressing overrides land in .env after onboarding.
  ./onboard.sh "$IMAGE" >/dev/null
  sed -i \
    -e "s|^TURNDAG_TOTAL_QUOTA=.*|TURNDAG_TOTAL_QUOTA=7|" \
    -e "s|^TURNDAG_TUN=.*|TURNDAG_TUN=$tun|" \
    -e "s|^TURNDAG_TURN_IP=.*|TURNDAG_TURN_IP=$net.1|" \
    -e "s|^TURNDAG_HOST_IP=.*|TURNDAG_HOST_IP=$net.2|" \
    -e "s|^TURNDAG_TURN_PORT=.*|TURNDAG_TURN_PORT=$turn_port|" \
    -e "s|^TURNDAG_GRPC_PORT=.*|TURNDAG_GRPC_PORT=$grpc_port|" .env
  docker compose -p "$name" up -d --no-build --wait --wait-timeout 60
)
setup_host "$A" turndag1 10.99.1 3478 50051
setup_host "$B" turndag2 10.99.2 3488 50052

# Abrupt restart with the same volumes must retain both identity keys.
(
  cd "$WORK/$A"
  cp state/descriptor/descriptor.json before.json
  test -s state/ledger/paid-wire.cbor
  docker compose -p "$A" kill -s SIGKILL turn-dag-node
  docker compose -p "$A" up -d --force-recreate --no-build --wait --wait-timeout 60
)
python3 - "$WORK" "$A" "$B" <<'PYEOF'
import json, os, pathlib, subprocess, sys, time
work = pathlib.Path(sys.argv[1])
nodes = []
for name in sys.argv[2:]:
    d = work / name
    descriptor = json.loads((d / "state/descriptor/descriptor.json").read_text())
    if name == sys.argv[2]:
        before = json.loads((d / "before.json").read_text())
        for key in ("checkpointSigner", "beaconSigner"):
            assert before[key] == descriptor[key], f"{name}: changed {key} after restart"
    subprocess.run(
        ["docker", "compose", "-p", name, "exec", "-T", "turn-dag-node",
         "bash", "-ec", 'exec 3<>/dev/tcp/$TURNDAG_TURN_IP/$TURNDAG_TURN_PORT'],
        cwd=d, check=True, timeout=10)
    out = subprocess.run(
        ["docker", "compose", "-p", name, "exec", "-T", "turn-dag-node",
         "turn-dag-node", "beacon-show", "--file", "/var/lib/turn-dag/descriptor/beacon.cbor"],
        cwd=d, check=True, stdout=subprocess.PIPE, text=True)
    beacon = json.loads(out.stdout)
    assert beacon["verified"] and beacon["signer"] == descriptor["beaconSigner"]
    assert beacon["totalQuota"] == 7 and beacon["activeAllocations"] == 0
    assert abs(time.time() - beacon["ts"]) <= 60
    nodes.append({"name": name, "descriptor": descriptor, "beacon": beacon})
for key in ("checkpointSigner", "beaconSigner"):
    assert nodes[0]["descriptor"][key] != nodes[1]["descriptor"][key], f"identical {key}"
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
# Exercise a real burn and allocation on the isolated, running node.
sh ../tests/paid-load.sh "$WORK/$A" "$A" "${LOAD_SECONDS:-0}" "${LOAD_CLIENTS:-1}"
(
  cd "$WORK/$A"
  export COMPOSE_PROJECT_NAME="$A"
  ./recovery.sh backup "$WORK/backup.tar.gz"
  ./recovery.sh restore "$WORK/backup.tar.gz" "$WORK/restored" "$IMAGE"
  cmp .env "$WORK/restored/.env"
  docker run --rm --network none -v "$WORK:/w:ro" --entrypoint cmp "$IMAGE" \
    "/w/$A/state/ledger/fleet-state.cbor" /w/restored/state/ledger/fleet-state.cbor
  printf x >> "$WORK/backup.tar.gz"
  if ./recovery.sh restore "$WORK/backup.tar.gz" "$WORK/bad" "$IMAGE"; then exit 1; fi
  test ! -e "$WORK/bad"
)
echo "rehearsal: PASS (two nodes, restart, quotas, paid allocation and disaster recovery)"
