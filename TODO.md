# turn-dag work plan

Start with the [project overview](README.md), [fleet guide](deploy/README.md)
and [change history](CHANGELOG.md). The [archived notes](docs/implementation-history.md)
preserve the earlier DAG design and development record.

## Open work

- [ ] Run the [two-host drill](deploy/README.md#two-host-drill)
  on separate machines. Verify connectivity from a third client, signer
  continuity, fresh index publication and failover before payment.
- [ ] Exercise a synced passkey on two physical devices. The virtual
  authenticator cannot transfer the PRF material needed for wallet recovery.
- [ ] Evaluate a noncustodial redemption transport. Keep wallet seeds on
  the client and make an ambiguous issuance recoverable without another burn.
- [ ] Measure application payload throughput and latency across hosts.
  The local load test measures allocation and deletion cycles only.

## Constraints to preserve

- Each origin is the sole writer for its own indivisible elements.
  Rate bonds affect concurrent session quota. No distributed voting is involved.
- TCP stays in the user-space stack. The fleet relay targets its dedicated
  upstream and issues only short-lived passes backed by committed burns.
- Keep the historical spec PDF unchanged unless John explicitly requests
  a revision or republication.

Run the [verification checks](README.md#verification) for changes and
record user-visible behavior and migration steps in the change history.
