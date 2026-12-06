# turn-dag fleet — Tier-1 per-host packaging

One node per host. Browsers reach only the embedded grpc-dc server,
and only over TURN/TCP (dedicated-upstream `serve-grpc`); every other
relay destination is refused. Pub/sub is the git-branch log.

## Layout (per host)

| Path | What persists |
| --- | --- |
| `state/ledger/node-state.cbor` | Serial ledger + redeemed-burn registry + live pass expiries (CBOR; CLI `mint|transfer|burn|relaypass --state-file`, `status --state-file`) |
| `state/event-log/` | Git-branch pub/sub log — the persistent ledger (branch head, seq) |
| `state/checkpoints/checkpoint-seed.hex` | Operator checkpoint signer seed (0600) |
| `state/checkpoints/checkpoint.cbor` | Latest signed branch-head checkpoint |
| `state/descriptor/descriptor.json` | Rendezvous descriptor handed to browsers |
| `state/secrets/node-seed.hex` | Node wallet seed (0600, from `keygen`) |
| `.env` (0600) | Pinned image, TURN credential, TUN/IP config, bond intent |

## Onboard a host (once)

```sh
cd deploy
./onboard.sh                 # seeds + .env, idempotent, never overwrites
./rollout.sh turn-dag-node:$(git -C .. rev-parse --short HEAD)
sudo cp turn-dag-node.service /etc/systemd/system/
sudo systemctl enable --now turn-dag-node
docker compose logs | grep 'checkpoint signer='   # record as this node's origin pin
```

Onboarding covers **seed** (node + checkpoint seeds above), **origin**
(the checkpoint signer address from the first log line — distribute it
to subscribers out of band; browser checkpoint verification requires
exactly this pin), and **bond** (`TURNDAG_RATE_BOND_ELEMENTS` in `.env`:
concurrent session quota is `1 + bonded elements`, locked via the
ledger's `bond_lock`/`bond_balance` on this node's origin ledger; it
prices quota only and is not double-spend insurance).

## Roll out / roll back

```sh
./rollout.sh ghcr.io/browser-grpc/turn-dag-node@sha256:<digest>  # pinned pull
./rollout.sh turn-dag-node:<git-short-sha>                        # local build
./rollout.sh "$(cut -d= -f2 .env.bak)"                            # rollback
```

Rollout waits for descriptor + checkpoint, then prints the signer.
State volumes are untouched by rollout, so signer, branch head, and
sequence survive an image change.

## Real two-host run (the remaining manual drill)

`rehearse-two-host.sh` is a same-machine stand-in. On two real
hosts: onboard each (`onboard.sh`, record each descriptor's
`checkpointSigner` + `beaconSigner`), stage the GHCR digest with
`control.sh rollout …@sha256:…`, sync pins (`control.sh pins
--write`), publish the index (`control.sh index`, optionally
signed via `INDEX_SIGN_IMAGE`/`INDEX_SIGN_SEED_FILE`), and dial
from a browser with `__grpcEchoViaIndex` — it must land on the
least-loaded node and fall back when the first node is down.
This drill needs a second machine and has not been run here.

## Operate

- Logs: `docker compose logs -f` (log rotation is capped in Compose).
- Firewall: the rendezvous listener binds `0.0.0.0:<grpc-port>` on the
  host network; allow browsers only the TURN/TCP port and restrict the
  gRPC port to the TUN subnet at the host firewall.
- Health: Compose healthcheck reads the descriptor file; `systemctl
  status turn-dag-node` reflects the Compose stack.

## Multi-host control plane

`deploy/control.sh` with `deploy/fleet.inventory` (copy
`fleet.inventory.example`): `status` (per-host health + signer
pin, read from the descriptor's bundled `checkpointSigner`),
`pins` (live pins; `--write` syncs the inventory, backup kept),
`index [OUT]` (aggregate descriptors + *verified* signed load
beacons into `fleet-index.json` for browser selection), and
staged `rollout IMAGE[@digest]` — host-by-host, health-gated,
stops at the first failure (`status` also flags BEACON MISMATCH
when a live beacon is not signed by the descriptor-pinned key).
Images are published to GHCR by the `publish-image` workflow:
native per-arch runners push by digest and a merge job emits
one multi-arch manifest list with the digest printed for
pinning. Serve the index (`fleet-index.json` + signed `.cbor`)
to wallets with `web/server.mjs` (`TURNDAG_INDEX_DIR`); the
browser verifies the envelope, shows index age, and dials via
the index by default (`__grpcEchoAuto`), including
issuance-with-reselection (`__grpcIssueAndEchoViaIndex`). A signed load beacon
(`state/descriptor/beacon.cbor`, written every 5 s by
`serve-grpc --beacon-out`) attests the live allocation count
under the checkpoint signer key; check it with
`turn-dag-node beacon-show --file …`. `web/node-index.js`
`selectNode()` picks the least-loaded fresh, verified,
non-full node; the caller still probes before burning.
`deploy/rehearse-two-host.sh` rehearses two independent nodes
locally (separate TUN subnets, distinct signers, verified
beacons, index selection).

## Production follow-ups

- Nothing structural remains from the Tier-1 list. Known limits:
  browser clients cannot present session-chain links (the
  browser ICE stack owns Refresh and cannot add attributes), so
  chain enforcement applies to ticketed native sessions while
  browser sessions rely on 120 s expiry + restartIce re-allocation;
  checkpoint history keeps the newest 100 heads by default
  (`--checkpoint-history-max`), and the two-host rehearsal is a
  same-machine stand-in, not a cross-machine run.
