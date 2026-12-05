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

## Operate

- Logs: `docker compose logs -f` (log rotation is capped in Compose).
- Firewall: the rendezvous listener binds `0.0.0.0:<grpc-port>` on the
  host network; allow browsers only the TURN/TCP port and restrict the
  gRPC port to the TUN subnet at the host firewall.
- Health: Compose healthcheck reads the descriptor file; `systemctl
  status turn-dag-node` reflects the Compose stack.

## Production follow-ups (not in Tier-1)

- Issuer persistence in the long-lived wire servers: `TurnIssuer`
  now exports/restores its ticket registry as CBOR
  (`export_state`/`restore_state`, file helpers included) and the
  ledger/Node state persists as above, but the `serve-*` wire
  processes do not yet save/restore issuer state on a timer.
- Checkpoint persistence beyond the latest file (history/audit trail).
- `SessionChainKeeper` wired into the live renewal path, a published
  registry image with digest provenance, and a multi-host control
  plane (inventory of signer pins, staged rollout).
