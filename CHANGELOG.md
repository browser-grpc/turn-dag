# Change history

## 2026-12-15 · Paid fleet passes and recovery

Implementation [9300a54](https://github.com/browser-grpc/turn-dag/commit/9300a546ac3bc2c591b338f2de84ba55bee0acb8)

### Upgrade impact

**Shared TURN credentials stop working on fleet nodes.** Back up the
existing deployment, update the deployment files, and run onboarding
with the new image before rollout. Keep the existing node and signer
seeds. The paid ledger and wire snapshot have separate paths from the
old demo state. See the [migration instructions](deploy/README.md#issue-a-paid-pass).

### Changes

- The operator can mint, bond, issue, recover an active credential and
  verify restored state. Issuance commits the burn and pass together.
- The relay enforces the ticket registry and expiry. Wallet bonds set
  per-user quotas. Signed beacons report the configured allocation limit.
- The browser retries issuance only after a definite refusal. A lost
  response or failed dial stops automatic redemption.
- Fleet operations check pinned signers. The index quarantines mismatches
  and a systemd timer can refresh signed output every 20 seconds.
- Rollouts wait for fresh readiness files and restore the previous running
  image on failure. Backup and restore tooling checks the archive checksum,
  ledger, wire state and signed checkpoint and beacon.
- Startup configures TUN after opening the interface. The listener pool
  handles eight simultaneous handshakes. Checkpoint history uses the
  sequence captured during signing.

### Verification for 9300a54

[Docker CI](https://github.com/browser-grpc/turn-dag/actions/runs/49535132260)
passed 167 Rust tests and the two-node recovery rehearsal.
[Browser CI](https://github.com/browser-grpc/turn-dag/actions/runs/49535132412)
reported 73 passes, three skips and zero failures.
[Image publication](https://github.com/browser-grpc/turn-dag/actions/runs/49535132463)
succeeded for AMD64 and ARM64.

A local six-client run completed 6,054 authenticated allocation and
deletion cycles in 60.04 seconds. Allocation latency was 3.77 ms at
the median and 9.53 ms at p95. The relay averaged 3.79% of one CPU
core and peaked at 5,680 KiB resident memory. This paced test excluded
minting, issuance and application payload transfer.
