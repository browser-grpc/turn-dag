# turn-dag fleet — Tier-1 per-host packaging

One node per host. Browsers reach only the embedded grpc-dc server,
and only over TURN/TCP (dedicated-upstream `serve-grpc`); every other
relay destination is refused. Pub/sub is the git-branch log.

## Layout (per host)

| Path | What persists |
| --- | --- |
| `state/ledger/fleet-state.cbor` | Origin ledger, redeemed burns, wallet quotas and issued tickets |
| `state/ledger/paid-wire.cbor` | TURN allocations, ticket registry, session chains and byte counters |
| `state/event-log/` | Git-branch pub/sub log — the persistent ledger (branch head, seq) |
| `state/checkpoints/checkpoint-seed.hex` | Operator checkpoint signer seed (0600) |
| `state/checkpoints/checkpoint.cbor` | Latest signed branch-head checkpoint |
| `state/descriptor/descriptor.json` | Rendezvous descriptor handed to browsers |
| `state/secrets/node-seed.hex` | Node wallet seed (0600, from `keygen`) |
| `state/secrets/issuer.hex` | Per-node TURN issuer secret |
| `state/secrets/operator-wallet.hex` | Default local wallet for paid passes |
| `.env` (0600) | Pinned image, allocation limit and TUN addresses |

## Onboard a host (once)

```sh
image="turn-dag-node:$(git rev-parse --short HEAD)"
docker build --target run -t "$image" .
cd deploy
./onboard.sh "$image"
./rollout.sh "$image" --local
sudo cp turn-dag-node.service /etc/systemd/system/
sudo systemctl enable --now turn-dag-node
docker compose logs | grep 'checkpoint signer='   # record as this node's origin pin
```

Record the checkpoint signer from the first log and distribute it to
subscribers out of band. Keep the separate beacon key in
`state/checkpoints/beacon-seed.hex`.

## Issue a paid pass

For an existing host, retain a copy of the previous deployment and
state. Install the updated scripts and Compose file, run onboarding
with the new image, and roll it out. Existing node and signer seeds
are kept. Old shared credentials stop working. The paid ledger and
wire state use separate files from old demos. Allow existing sessions
to finish and issue new passes after the upgrade.

The following commands run inside a trusted operator session. The
operator's wallet signs the burn. For a different locally managed
wallet, pass the same `--wallet-file /var/lib/turn-dag/secrets/NAME.hex`
to each command. Never send seed files to a client.

```sh
fleet() { docker compose exec -T turn-dag-node turn-dag-node fleet "$@"; }
fleet status
mint=$(fleet mint)
element=${mint#element=}
fleet issue --element "$element" --client-ip "$CLIENT_IP"
```

Set `CLIENT_IP` to the client's IP before issuing. Mint runs Argon2id
with 64 MiB, three iterations and four lanes at difficulty one. Issuance
solves the 20-bit TURN challenge locally. The CLI commits the element
burn, redemption, expiry and ticket together before returning
`username=… credential=…`. Deliver only these fields privately to the
client. If the response was lost, use `fleet show --element "$element"`
to retrieve the same unexpired pass without paying again.

The browser's `__grpcIssueAndEchoViaIndex` callback must redeem at the
selected node. Connect it to a trusted transport that returns
`{ username, credential }`. The CLI is local and custodial. There is
no public wallet or redemption endpoint. Demo commands retain their
test keys and use separate state.

## Capacity and recovery

- `TURNDAG_TOTAL_QUOTA` sets the global pass and allocation limit
  (default 200). Beacons report actual allocations. Unused issued passes
  also reserve issuance capacity until expiry.
- One wallet can hold one active pass plus one per locked element.
  Use `fleet bond --element "$element"` with an unspent element to
  increase that quota. `TURNDAG_RATE_BOND_ELEMENTS` records intent only.
- A ticket allows one live allocation. Allocate and Refresh lifetimes
  are capped at the pass expiry. A new burn is required after 120 seconds.
- On Linux each writer holds an exclusive lock on the adjacent `.lock`
  file. Leave it in place. A process exit releases the lock. The server
  commits allocations and refreshes before replying and saves traffic
  counters every five seconds. A crash can lose the most recent counter
  increments. Clients must reconnect and recreate permissions and channels.
- If loading or saving state fails, check the error, available disk space,
  file permissions and any other writer before restarting. Preserve the
  original snapshots so redeemed burns remain recorded.

## Back up and restore

```sh
./recovery.sh backup /secure/node.tar.gz
./recovery.sh restore /secure/node.tar.gz /srv/restored-deploy "$image"
```

Backup briefly stops a running node and starts it again on exit. The
archive includes private seeds, `.env` and all node state. Store it
encrypted outside the checkout with its `.sha256` file. The checksum
detects corruption. Use a trusted archive and restore image. Back up
the control host's signing seed and inventory separately.

Restore checks the checksum, ledger, wire snapshot, checkpoint and
beacon keys before creating the requested offline directory. Compare
the recovered origin, signer pins and redeemed count with independent
records. A backup cannot recover later transactions. Reconcile missing
burns before serving and retire the old writer before starting a
recovered node with the same keys.

## Roll out / roll back

```sh
./rollout.sh ghcr.io/browser-grpc/turn-dag-node@sha256:<digest>  # pinned pull
./rollout.sh turn-dag-node:<git-short-sha>                        # local build
./rollout.sh "$(sed -n 's/^TURNDAG_IMAGE=//p' .env.bak)"                            # rollback
```

Rollout uses Docker Compose `up --wait --wait-timeout 60`. The replacement
must write a fresh descriptor and checkpoint before rollout continues.
Use the updated Compose file and node image together. The fleet image
enables `serve-grpc --configure-tun` to assign the host address and bring
up the interface after opening it.
On failed readiness the script restores the previous environment and
starts the previous running image by its local image ID, even if the
tag moved. It exits 1 after a successful rollback to stop the staged
rollout, or 2 if the rollback health check fails. A first install has
no running image to restore. Rollback leaves persistent data intact.
Keep a backup for incompatible state migrations.

## Scheduled signed index

On the control host, configure `deploy/fleet.inventory`, check the
pins, and place these settings in `/opt/turn-dag/deploy/index.env` using a local signing image.

```sh
INDEX_SIGN_IMAGE=turn-dag-node:YOUR_LOCAL_TAG
INDEX_SIGN_SEED_FILE=/secure/index-seed.hex
```

Generate a separate 32-byte hex key with `keygen` and keep it outside
the web root. The service account needs Docker access and batch SSH
access to each inventory host. Install the units on the control host.

```sh
sudo cp turn-dag-index.service turn-dag-index.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now turn-dag-index.timer
sudo systemctl start turn-dag-index.service
```

The timer runs every 20 seconds. Each signed output is replaced
atomically after signing succeeds. Serve `/opt/turn-dag/fleet-index`
and pin the index signer out of band in the browser. Monitor the service
log and index age. Nodes with beacons older than 60 seconds drop out.

## Local recovery and load rehearsal

```sh
LOAD_SECONDS=60 LOAD_CLIENTS=6 ./rehearse-two-host.sh "$image"
```

This creates two temporary nodes with isolated network namespaces.
The test issues one pass per wallet and cycles authenticated TURN/TCP
allocations and deletes. It measures control requests, excluding mint
and issuance time. It reports the rate, allocation latency, CPU time
as a percentage of one core, and process RSS. It also restarts one
node, restores a backup and checks that a damaged copy is rejected.
The default CI run uses one allocation. The rehearsal quota is seven.

## Real two-host run (the remaining manual drill)

`rehearse-two-host.sh` is a same-machine stand-in. On two real
hosts: onboard each (`onboard.sh`, record each descriptor's
`checkpointSigner` + `beaconSigner`), stage the GHCR digest with
`control.sh rollout …@sha256:…`, sync pins (`control.sh pins
--write`), publish the index (`control.sh index`, optionally
signed via `INDEX_SIGN_IMAGE`/`INDEX_SIGN_SEED_FILE`), and dial
from a browser with `__grpcIssueAndEchoViaIndex`. Select the issuer
before paying. A pass belongs to one origin, so a failed dial after
payment must not trigger a second redemption.
This drill needs a second machine and has not been run here.

## Operate

- Logs: `docker compose logs -f` (log rotation is capped in Compose).
- Firewall: the rendezvous listener binds `0.0.0.0:<grpc-port>` on the
  host network; allow browsers only the TURN/TCP port and restrict the
  gRPC port to the TUN subnet at the host firewall.
- Health: Compose checks both files against the container startup time. `systemctl
  status turn-dag-node` reflects the Compose stack.

## Multi-host control plane

`deploy/control.sh` with `deploy/fleet.inventory` (copy
`fleet.inventory.example`): `status` (per-host health + signer
pin, read from the descriptor's bundled `checkpointSigner`),
`pins` (live pins; `--write` syncs the inventory, backup kept, original left intact if any lookup fails),
`index [OUT]` (aggregate descriptors + *verified* signed load
beacons into `fleet-index.json` for browser selection), and
staged `rollout IMAGE[@digest]` — host-by-host, health-gated,
stops at the first failure (`status` also flags BEACON MISMATCH
when a live beacon is not signed by the descriptor-pinned key).
A recorded checkpoint pin must match the live descriptor before and
after each rollout. A mismatch fails status and quarantines the node
in the index. A dash means the host is unpinned. Check the live signer
out of band before using `pins --write` to accept a key rotation.

Images are published to GHCR by the `publish-image` workflow:
native per-arch runners push by digest and a merge job emits
one multi-arch manifest list with the digest printed for
pinning. Serve the index (`fleet-index.json` + signed `.cbor`)
to wallets with `web/server.mjs` (`TURNDAG_INDEX_DIR`); the
browser verifies the envelope, shows index age, and dials via
the index by default (`__grpcEchoAuto`), including
issuance with `__grpcIssueAndEchoViaIndex`. The redeem callback can
signal a definite refusal with `UserQuotaExceeded`, `TotalQuotaExceeded`,
or `BpsCapacityExceeded` as its error code or message. For other refusals
set `error.safeToRetry = true` only when no pass was consumed. Ambiguous
failures and errors after issuance stop the attempt.

A signed load beacon
(`state/descriptor/beacon.cbor`, written every 5 s by
`serve-grpc --beacon-out`) attests the live allocation count
under the beacon signer key. Check it with
`turn-dag-node beacon-show --file …`. `web/node-index.js`
`selectNode()` picks the least-loaded fresh, verified,
non-full node; the caller still probes before burning.
`deploy/rehearse-two-host.sh` rehearses two independent nodes
locally in isolated network namespaces. CI checks TURN reachability,
signer continuity after an abrupt restart, beacon quotas and index selection.

## Production follow-ups

- Nothing structural remains from the Tier-1 list. Known limits:
  browser clients cannot present session-chain links (the
  browser ICE stack owns Refresh and cannot add attributes), so
  chain enforcement applies to ticketed native sessions while
  browser sessions rely on 120 s expiry + restartIce re-allocation;
  checkpoint history keeps the newest 100 heads by default
  (`--checkpoint-history-max`), and the two-host rehearsal is a
  same-machine stand-in, not a cross-machine run.
