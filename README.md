# turn-dag

A TURN relay for small WebRTC DataChannel messages. One mined element
buys one relay pass, valid for up to **120 seconds** at **16 KiB/s**.
Elements are indivisible and transferable. Each node keeps a serial,
hash-chained ledger and accepts only elements it originated.

[Run a fleet node](deploy/README.md) · [Change history](CHANGELOG.md) · [Open work](TODO.md)

## Try the demo

From the repository root, build the node and run the in-process demo.

```sh
docker build --target run -t turn-dag:local .
docker run --rm turn-dag:local demo
docker run --rm turn-dag:local --help
```

The demo uses test wallets and a test issuer secret. Real fleet passes
use per-node keys and a separate ledger. Follow the [onboarding and
issuance guide](deploy/README.md#issue-a-paid-pass) before serving clients.

## How a paid pass works

1. An operator runs `fleet mint` to mine an element for a local wallet.
2. At the same node, `fleet issue` checks quota and commits the burn,
   redemption and ticket before printing a short-lived TURN credential.
3. The browser connects through TURN/TCP to the embedded gRPC endpoint.
   The relay checks the credential against the committed ticket registry.
4. If the issuance response is lost, `fleet show` retrieves the active
   credential for that element. A second burn would cost another element.

The fleet CLI is custodial. The browser wallet demo exercises passkeys,
signatures and proof of work separately. A public redemption service
would need its own authenticated transport.

## Browser wallet and gRPC demo

Install the browser dependencies and serve the pages locally with Node.js 22.

```sh
npm ci --prefix tests/browser
node web/server.mjs
```

Open [the wallet](http://localhost:8471/) or [the gRPC page](http://localhost:8471/grpc.html).
For fleet selection, configure the [signed index](deploy/README.md#scheduled-signed-index)
and supply the trusted index signer to the browser.

## Verification

| Check | Command |
| --- | --- |
| Formatting, Clippy, Rust tests and fleet script regressions | `docker build --target ci -t turn-dag:ci .` |
| Rust tests with a local toolchain | `cargo test --locked --workspace` |
| Two isolated nodes, paid allocation, restart and restore | `./deploy/rehearse-two-host.sh turn-dag:local` |
| Sustained allocation test | [Load rehearsal](deploy/README.md#local-recovery-and-load-rehearsal) |

The two-node rehearsal needs Linux, Docker Compose, TUN support, Python 3
and Node.js 22. The [browser workflow](.github/workflows/browser-test.yml)
runs Playwright against live TURN servers with host networking and TUN access.

## Rust workspace

| Crate | Responsibility |
| --- | --- |
| [element](crates/turn-dag-element) | Element identifiers and ownership |
| [wallet](crates/turn-dag-wallet) | ML-DSA-65 hot wallets, SLH-DSA cold wallets and ML-KEM seed backup |
| [minter](crates/turn-dag-minter) | Argon2id challenges, verification and difficulty adjustment |
| [ledger](crates/turn-dag-ledger) | Transfers, signed burn receipts, redemption tracking and rate bonds |
| [snapshot](crates/turn-dag-snapshot) | Atomic writes and Unix writer locks |
| [turn](crates/turn-dag-turn) | Credential issuance, quotas, UDP relay and user-space TCP/TLS |
| [node](crates/turn-dag-node) | Operator CLI, fleet service, gRPC and signed Git event history |

The project name comes from an earlier distributed design. The
[original spec](docs/bond-contract-fraud-proof-spec.pdf) and
[implementation notes](docs/implementation-history.md) document that history.

Licensed under [Apache 2.0](LICENSE).
