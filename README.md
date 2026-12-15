# turn-dag

PoW pay-per-use TURN relay passes with post-quantum wallets. (The name is historical: the distributed DAG was replaced by per-node serial ledgers in 2026-11 - see TODO.md.)

Small DataChannel relay only, not media. 1 indivisible mined element = 1 relay pass (a 120s credential; called "rendezvous" in the spec PDF - not grpc-dc's rendezvous endpoint), 16 kB/s. Elements cannot be subdivided, ownership can be transferred. Coins are bound to their originating node: that node's serial ledger is the single writer, so a double spend is rejected atomically at burn time; burns are origin-signed receipts anyone can verify.

## Spec

- `docs/bond-contract-fraud-proof-spec.pdf` — Bond Contract and Fraud-Proof Spec, 16 pages
  (historical: describes the superseded DAG/bond design; TODO.md records the reversal)
  - Minting: inflationary PoW supply, Argon2id / RandomX, epoch-anchored difficulty retarget
  - PQ wallets: ML-DSA-65 hot, SLH-DSA-128s cold
  - All TCP via a user-space stack, e.g. smoltcp, no kernel TCP. UDP relay for DataChannel stays UDP.

## Docker — all build/test/tool/run/ci in one file

No host tooling beyond Docker. All concerns live in `Dockerfile`:

```
docker build -t turn-dag .
docker run --rm turn-dag test
docker run --rm turn-dag build
docker run --rm -it turn-dag tool
docker run --rm turn-dag run
docker run --rm turn-dag ci
```

CI should only checkout, `docker build`, and `docker run`. Build, test, tool, run, and CI logic lives in `Dockerfile` + `scripts/`.

Fleet (one node per host): see [deploy/README.md](deploy/README.md) — Compose + systemd unit, persisted event-log/checkpoint/descriptor/seed volumes, `onboard.sh` (seed/origin/bond), and pinned-image `rollout.sh`.

## Status

Implemented in Rust (workspace of 6 crates, no longer spec-only):

- `turn-dag-element` / `turn-dag-wallet`: indivisible elements; all PQ is real — hot ML-DSA-65 (`ml-dsa`), cold SLH-DSA-SHA2-128s (`slh-dsa`, 32B/7856B), ML-KEM-768 seed backup (`ml-kem`, blob = KEM ct || masked seed || tag).
- `turn-dag-snapshot` provides atomic file replacement and Unix writer locks for durable state.
- `turn-dag-ledger`: per-node serial ledger - append-only hash-chained log, coins bound to the originating node, atomic double-spend rejection, origin-signed burn receipts. Origin-local rate bonds set per-wallet session quotas. Durable CBOR snapshots (`to_cbor`/`from_cbor`, `save_file`/`load_or_new`) replay the chain on restart, and the TURN issuer's ticket registry (`TurnIssuer::export_state`/`restore_state`) plus `Node::save_state` persist spent burns, live credentials, and pass expiries — see fleet `--state-file` in [deploy/README.md](deploy/README.md).
- `turn-dag-minter`: Argon2id mint PoW, epoch-bound challenges, difficulty retarget.
- `turn-dag-turn`: TURN issuer logic (120s credentials, quotas, SSRF denied-peer list), a smoltcp user-space stack on a virtual device, and a TURN wire server (`wire`: STUN framing + Allocate/Refresh/CreatePermission/ChannelBind/Send-Data, 120s cap, denied peers 403). No kernel TCP. Live servers: UDP relay (`serve-udp`) and `turns:` TLS 5349 (`serve-tls`, rustls over smoltcp TCP on a non-blocking TUN device).
- `turn-dag-node`: CLI binary (`--help`, `init`, `status`, `mint`, `transfer`, `burn`, `relaypass`, `demo`, `stack`) wiring all crates in-process.

Browser wallet (`web/`): passkey-derived PQ keys (WebAuthn register/auth + PRF → ML-DSA-65) with all proof-of-work solved in the browser and verified by the Rust CLI oracles. Run it with `node web/server.mjs`, then open http://localhost:8471 (WebAuthn requires the localhost origin).

Verify: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all -- --check`, or `docker build -t turn-dag . && docker run --rm turn-dag test`.

## License

Apache License 2.0, see LICENSE.
