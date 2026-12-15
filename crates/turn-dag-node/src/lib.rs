//! In-process node wiring: per-node serial ledger + minter + TURN
//! issuer + PQ wallet.
//!
//! No kernel TCP anywhere: the CLI uses `std::env::args` only (no
//! listener/stream types), and the user-space transport demo uses
//! the smoltcp `VirtualDevice`/`UserSpaceStack` from `turn-dag-turn`.
//!
//! There is no distributed DAG and there are no bonds: each node is
//! the single writer for the coins it originated (turn-dag-ledger),
//! a relay pass is issued only against a burn recorded in that
//! node's own ledger, and a foreign node's coins are simply absent.

pub mod git_event_bus;

use turn_dag_element::ElementId;
use turn_dag_ledger::{BurnReceipt, Ledger};
use turn_dag_turn::{AllocationPolicy, BurnConfirmation, TurnIssuer};
pub use turn_dag_wallet::PqAddress;
use turn_dag_wallet::{HotWallet, PqWallet};

pub fn wallet(seed: u8) -> HotWallet {
    HotWallet::generate(&[seed; 32]).expect("wallet")
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    turn_dag_ledger::hex_decode(s)
}

/// One node: its own serial ledger (as origin) and its origin key.
pub struct Node {
    pub name: String,
    pub ledger: Ledger,
    pub wallet: HotWallet,
    /// Active relay-pass expiry times per user (bond-priced quota).
    tickets: Vec<PaidTicket>,
    active_passes: std::collections::HashMap<PqAddress, Vec<u64>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct NodeStateWire {
    #[serde(default)]
    tickets: Vec<PaidTicket>,
    ledger: serde_bytes::ByteBuf,
    active_passes: Vec<(serde_bytes::ByteArray<20>, Vec<u64>)>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PaidTicket {
    burn: [u8; 32],
    username: String,
    expires_at: u64,
}

pub struct FleetPolicy {
    pub secret: [u8; 32],
    pub upstream: std::net::IpAddr,
    pub capacity: usize,
}

impl Node {
    pub fn new(name: &str, seed: u8) -> Self {
        Self::from_wallet(name, wallet(seed))
    }

    /// A node around an existing origin wallet (e.g. restored
    /// from a seed file); the ledger is bound to its address.
    pub fn from_wallet(name: &str, wallet: HotWallet) -> Self {
        let ledger = Ledger::new(wallet.address());
        Self {
            name: name.into(),
            ledger,
            wallet,
            tickets: Vec::new(),
            active_passes: Default::default(),
        }
    }

    /// Persist the node's durable state (serial ledger incl. the
    /// redeemed-burn registry, plus live relay-pass expiries) as
    /// one CBOR file, written atomically (tmp + rename).
    pub fn save_state(&self, path: &std::path::Path) -> Result<(), String> {
        let mut active: Vec<(PqAddress, Vec<u64>)> = self
            .active_passes
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        active.sort_by_key(|(a, _)| a.0);
        let wire = NodeStateWire {
            tickets: self.tickets.clone(),
            ledger: serde_bytes::ByteBuf::from(self.ledger.to_cbor()),
            active_passes: active
                .into_iter()
                .map(|(a, exps)| (serde_bytes::ByteArray::from(a.0), exps))
                .collect(),
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&wire, &mut bytes).map_err(|e| e.to_string())?;
        turn_dag_snapshot::replace(path, &bytes).map_err(|e| e.to_string())
    }

    /// Restore a node saved by `save_state`. The snapshot's ledger
    /// origin must match this wallet's address — a state file from
    /// another node is rejected, never merged.
    pub fn load_state(
        name: &str,
        wallet: HotWallet,
        path: &std::path::Path,
    ) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let wire: NodeStateWire = ciborium::from_reader(&bytes[..]).map_err(|e| e.to_string())?;
        let ledger = Ledger::from_cbor(&wire.ledger).map_err(|e| format!("{e:?}"))?;
        if ledger.origin() != wallet.address() {
            return Err(format!(
                "{:?}",
                turn_dag_ledger::SnapshotError::OriginMismatch
            ));
        }
        let mut node = Self::from_wallet(name, wallet);
        if wire.tickets.iter().any(|t| !ledger.is_redeemed(&t.burn)) {
            return Err("ticket without redeemed burn".into());
        }
        node.tickets = wire.tickets;
        node.ledger = ledger;
        node.active_passes = wire
            .active_passes
            .into_iter()
            .map(|(a, exps)| (PqAddress(a.into_array()), exps))
            .collect();
        Ok(node)
    }

    /// Restore from `path` when it exists, else a fresh node.
    pub fn load_or_new_state(
        name: &str,
        wallet: HotWallet,
        path: &std::path::Path,
    ) -> Result<Self, String> {
        if path.try_exists().map_err(|e| e.to_string())? {
            Self::load_state(name, wallet, path)
        } else {
            Ok(Self::from_wallet(name, wallet))
        }
    }
    pub fn address(&self) -> PqAddress {
        self.wallet.address()
    }
    /// Mint one element for `miner` at this node (real Argon2id,
    /// cheap params) and record it serially. Returns (id, entry hash).
    pub fn mint_for(
        &mut self,
        miner: &HotWallet,
        epoch: u64,
        now: u64,
    ) -> Result<(ElementId, [u8; 32]), String> {
        self.ledger_mint(miner, epoch, now)
    }
    pub fn transfer(
        &mut self,
        element_id: ElementId,
        from: &HotWallet,
        to: PqAddress,
    ) -> Result<[u8; 32], String> {
        self.ledger
            .transfer(element_id, from, to, &self.wallet)
            .map(|e| e.hash)
            .map_err(|e| format!("transfer: {e:?}"))
    }
    pub fn burn(
        &mut self,
        element_id: ElementId,
        owner: &HotWallet,
    ) -> Result<BurnReceipt, String> {
        self.ledger
            .burn(element_id, owner, &self.wallet)
            .map_err(|e| format!("burn: {e:?}"))
    }
    fn ledger_mint(
        &mut self,
        miner: &HotWallet,
        epoch: u64,
        now: u64,
    ) -> Result<(ElementId, [u8; 32]), String> {
        mint_one(&mut self.ledger, &self.wallet, miner, epoch, now)
    }
    pub fn balance(&self, owner: &PqAddress) -> usize {
        self.ledger.balance(owner)
    }
    /// Issue a relay pass for `receipt`'s burn, consuming it at this
    /// origin: a second issuance for the same burn fails with
    /// `BurnAlreadyRedeemed`, across calls and issuer sessions.
    pub fn relay_pass(
        &mut self,
        receipt: &turn_dag_ledger::BurnReceipt,
        user: &HotWallet,
        client_ip: std::net::IpAddr,
        peer_ip: std::net::IpAddr,
        now: u64,
    ) -> Result<turn_dag_turn::TurnCredential, String> {
        self.redeem(receipt, user, client_ip, peer_ip, now, None)
    }

    pub fn paid_pass(
        mut self,
        element: ElementId,
        owner: &HotWallet,
        client: std::net::IpAddr,
        now: u64,
        policy: &FleetPolicy,
    ) -> Result<(Self, turn_dag_turn::TurnCredential), String> {
        self.tickets.retain(|t| t.expires_at > now);
        if self.tickets.len() >= policy.capacity {
            return Err("TotalQuotaExceeded".into());
        }
        // Stage both operations in memory. The caller commits only on success.
        let receipt = self.burn(element, owner)?;
        let cred = self.redeem(&receipt, owner, client, policy.upstream, now, Some(policy))?;
        self.tickets.push(PaidTicket {
            burn: receipt.entry_hash,
            username: cred.username.clone(),
            expires_at: cred.expires_at,
        });
        Ok((self, cred))
    }

    pub fn active_usernames(&self, now: u64) -> impl Iterator<Item = &str> {
        self.tickets
            .iter()
            .filter(move |t| t.expires_at > now)
            .map(|t| t.username.as_str())
    }

    pub fn paid_username(&self, element: ElementId, owner: PqAddress, now: u64) -> Option<&str> {
        let entry =
            self.ledger.entries().iter().find(|e| {
                e.element_id == element && self.ledger.burn_owner(&e.hash) == Some(owner)
            })?;
        self.tickets
            .iter()
            .find(|t| t.burn == entry.hash && t.expires_at > now)
            .map(|t| t.username.as_str())
    }

    fn redeem(
        &mut self,
        receipt: &BurnReceipt,
        user: &HotWallet,
        client_ip: std::net::IpAddr,
        peer_ip: std::net::IpAddr,
        now: u64,
        fleet: Option<&FleetPolicy>,
    ) -> Result<turn_dag_turn::TurnCredential, String> {
        if !self.ledger.verify_receipt(receipt) {
            return Err("invalid burn receipt".to_string());
        }
        if self.ledger.is_redeemed(&receipt.entry_hash) {
            return Err(format!(
                "{:?}",
                turn_dag_turn::RedeemError::BurnAlreadyRedeemed
            ));
        }
        if self.ledger.burn_owner(&receipt.entry_hash) != Some(user.address()) {
            return Err(format!(
                "{:?}",
                turn_dag_turn::RedeemError::BurnOwnerMismatch
            ));
        }
        // Bond-priced concurrent-session quota: 1 free, +1 per
        // element locked as rate bond at this origin. Session
        // count costs locked elements, not hash power.
        let quota = self.ledger.session_quota(&user.address());
        let active = self.active_passes.entry(user.address()).or_default();
        active.retain(|exp| *exp > now);
        if active.len() >= quota {
            return Err(format!(
                "{:?}",
                turn_dag_turn::RedeemError::UserQuotaExceeded
            ));
        }
        let user_label = hex(&user.address().0);
        let checker = LedgerBurnConfirmation(&self.ledger);
        let issuer = match fleet {
            Some(policy) => TurnIssuer::new(
                policy.secret.to_vec(),
                AllocationPolicy::default(),
                &checker,
            )
            .for_dedicated_peer(policy.upstream),
            None => TurnIssuer::new(b"demo-secret".to_vec(), demo_policy(), &checker),
        };
        let cred = solve_and_redeem(
            issuer,
            receipt.entry_hash,
            &user_label,
            client_ip,
            peer_ip,
            now,
        )
        .map_err(|e| format!("{e:?}"))?;
        self.ledger
            .mark_redeemed(&receipt.entry_hash)
            .map_err(|e| format!("mark redeemed: {e:?}"))?;
        self.active_passes
            .entry(user.address())
            .or_default()
            .push(cred.expires_at);
        Ok(cred)
    }

    /// Lock one of `owner`'s elements as rate bond at this node.
    pub fn bond_lock(
        &mut self,
        element_id: ElementId,
        owner: &HotWallet,
    ) -> Result<[u8; 32], String> {
        self.ledger
            .bond_lock(element_id, owner, &self.wallet)
            .map(|e| e.hash)
            .map_err(|e| format!("bond_lock: {e:?}"))
    }
}

/// Signed load beacon: a node's attributable statement of its
/// current allocation load, for node-index aggregation. It is a
/// hint, not an admission input — the signer can lie, but then it
/// is attributable and de-listable; clients still probe before
/// committing a burn. Signed with the node's checkpoint/operator
/// key (same trust anchor as branch checkpoints).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadBeacon {
    pub signer: PqAddress,
    pub signer_pubkey: Vec<u8>,
    pub active_allocations: u64,
    pub total_quota: u64,
    pub ts: u64,
    pub sig: Vec<u8>,
}

fn beacon_sign_bytes(signer: &PqAddress, active: u64, total: u64, ts: u64) -> Vec<u8> {
    let mut b = b"turn-load-beacon-v1|".to_vec();
    b.extend_from_slice(&signer.0);
    b.extend_from_slice(format!("|{active}|{total}|{ts}").as_bytes());
    b
}

#[derive(serde::Serialize, serde::Deserialize)]
struct LoadBeaconWire {
    signer: serde_bytes::ByteArray<20>,
    signer_pubkey: serde_bytes::ByteBuf,
    active_allocations: u64,
    total_quota: u64,
    ts: u64,
    sig: serde_bytes::ByteBuf,
}

impl LoadBeacon {
    /// Sign a fresh beacon with the operator wallet.
    pub fn sign(
        signer_wallet: &HotWallet,
        active_allocations: u64,
        total_quota: u64,
        ts: u64,
    ) -> Self {
        let signer = signer_wallet.address();
        let sig = signer_wallet.sign(&beacon_sign_bytes(
            &signer,
            active_allocations,
            total_quota,
            ts,
        ));
        Self {
            signer,
            signer_pubkey: signer_wallet.public_key().to_vec(),
            active_allocations,
            total_quota,
            ts,
            sig,
        }
    }

    /// Verify the signature and that the pubkey derives the
    /// claimed signer address.
    pub fn verify(&self) -> bool {
        PqAddress::from_pubkey(&self.signer_pubkey) == self.signer
            && HotWallet::verify(
                &self.signer_pubkey,
                &beacon_sign_bytes(
                    &self.signer,
                    self.active_allocations,
                    self.total_quota,
                    self.ts,
                ),
                &self.sig,
            )
    }

    /// Fresh enough to use as a selection hint at time `now`.
    pub fn is_fresh(&self, now: u64, max_age_secs: u64) -> bool {
        now.saturating_sub(self.ts) <= max_age_secs && self.ts <= now.saturating_add(300)
    }

    /// Canonical CBOR encoding (byte strings).
    pub fn to_cbor(&self) -> Vec<u8> {
        let wire = LoadBeaconWire {
            signer: serde_bytes::ByteArray::from(self.signer.0),
            signer_pubkey: serde_bytes::ByteBuf::from(self.signer_pubkey.clone()),
            active_allocations: self.active_allocations,
            total_quota: self.total_quota,
            ts: self.ts,
            sig: serde_bytes::ByteBuf::from(self.sig.clone()),
        };
        let mut out = Vec::new();
        ciborium::into_writer(&wire, &mut out).expect("CBOR encoding of a beacon cannot fail");
        out
    }

    /// Decode a CBOR beacon; errors on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let w: LoadBeaconWire = ciborium::from_reader(bytes).map_err(|e| e.to_string())?;
        Ok(Self {
            signer: PqAddress(w.signer.into_array()),
            signer_pubkey: w.signer_pubkey.into_vec(),
            active_allocations: w.active_allocations,
            total_quota: w.total_quota,
            ts: w.ts,
            sig: w.sig.into_vec(),
        })
    }
}

/// Operator-signed fleet index: a CBOR envelope whose core
/// carries the index JSON verbatim. A compromised index *host*
/// can withhold or misorder entries, but cannot forge nodes —
/// each node entry still carries its own descriptor pins and
/// signed beacon, and this envelope pins the list itself to the
/// control-plane operator key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedIndex {
    pub signer: PqAddress,
    pub signer_pubkey: Vec<u8>,
    pub index_json: Vec<u8>,
    pub sig: Vec<u8>,
    core_bytes: Vec<u8>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SignedIndexCoreWire {
    v: u8,
    signer: serde_bytes::ByteArray<20>,
    signer_pubkey: serde_bytes::ByteBuf,
    index_json: serde_bytes::ByteBuf,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SignedIndexEnvelopeWire {
    core: serde_bytes::ByteBuf,
    signature: serde_bytes::ByteBuf,
}

impl SignedIndex {
    /// Sign index JSON bytes with the control-plane wallet.
    pub fn sign(signer_wallet: &HotWallet, index_json: &[u8]) -> Self {
        let core = SignedIndexCoreWire {
            v: 1,
            signer: serde_bytes::ByteArray::from(signer_wallet.address().0),
            signer_pubkey: serde_bytes::ByteBuf::from(signer_wallet.public_key().to_vec()),
            index_json: serde_bytes::ByteBuf::from(index_json.to_vec()),
        };
        let mut core_bytes = Vec::new();
        ciborium::into_writer(&core, &mut core_bytes).expect("CBOR core cannot fail");
        let sig = signer_wallet.sign(&core_bytes);
        Self {
            signer: signer_wallet.address(),
            signer_pubkey: signer_wallet.public_key().to_vec(),
            index_json: index_json.to_vec(),
            sig,
            core_bytes,
        }
    }

    /// Verify the envelope signature and pubkey→address binding.
    pub fn verify(&self) -> bool {
        PqAddress::from_pubkey(&self.signer_pubkey) == self.signer
            && HotWallet::verify(&self.signer_pubkey, &self.core_bytes, &self.sig)
    }

    /// Canonical CBOR envelope ({core, signature}).
    pub fn to_cbor(&self) -> Vec<u8> {
        let envelope = SignedIndexEnvelopeWire {
            core: serde_bytes::ByteBuf::from(self.core_bytes.clone()),
            signature: serde_bytes::ByteBuf::from(self.sig.clone()),
        };
        let mut out = Vec::new();
        ciborium::into_writer(&envelope, &mut out).expect("CBOR envelope cannot fail");
        out
    }

    /// Decode a CBOR signed index; errors on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        let envelope: SignedIndexEnvelopeWire =
            ciborium::from_reader(bytes).map_err(|e| e.to_string())?;
        let core_bytes = envelope.core.into_vec();
        let core: SignedIndexCoreWire =
            ciborium::from_reader(&core_bytes[..]).map_err(|e| e.to_string())?;
        if core.v != 1 {
            return Err("unsupported signed-index version".to_string());
        }
        Ok(Self {
            signer: PqAddress(core.signer.into_array()),
            signer_pubkey: core.signer_pubkey.into_vec(),
            index_json: core.index_json.into_vec(),
            sig: envelope.signature.into_vec(),
            core_bytes,
        })
    }
}

/// Burn checker backed by this node's own ledger (the origin's
/// serial record is the confirmation; there is no voting weight).
pub struct LedgerBurnConfirmation<'a>(pub &'a Ledger);
impl BurnConfirmation for LedgerBurnConfirmation<'_> {
    fn is_burn_confirmed(&self, burn_id: &[u8; 32]) -> bool {
        self.0.is_burned(burn_id)
    }

    fn burn_owner(&self, burn_id: &[u8; 32]) -> Option<String> {
        self.0.burn_owner(burn_id).map(|addr| hex(&addr.0))
    }
}

/// Fast-PoW policy for in-process demos/tests (production default is 20 bits).
pub fn demo_policy() -> AllocationPolicy {
    AllocationPolicy {
        pow_bits: 8,
        ..AllocationPolicy::default()
    }
}

/// Full burn-for-relay-pass flow against one node's ledger: a burn
/// recorded at the origin redeemed (issuer challenge/PoW/redeem)
/// for a 120s TURN credential. This is turn-dag's "relay pass" -
/// not grpc-dc's rendezvous (a pre-published fixed server endpoint).
pub fn issue_relay_pass(
    ledger: &Ledger,
    secret: Vec<u8>,
    burn_hash: [u8; 32],
    user: &str,
    client_ip: std::net::IpAddr,
    peer_ip: std::net::IpAddr,
    now: u64,
) -> Result<turn_dag_turn::TurnCredential, turn_dag_turn::RedeemError> {
    let checker = LedgerBurnConfirmation(ledger);
    let issuer = TurnIssuer::new(secret, demo_policy(), &checker);
    solve_and_redeem(issuer, burn_hash, user, client_ip, peer_ip, now)
}

fn solve_and_redeem(
    mut issuer: TurnIssuer<'_>,
    burn_hash: [u8; 32],
    user: &str,
    client_ip: std::net::IpAddr,
    peer_ip: std::net::IpAddr,
    now: u64,
) -> Result<turn_dag_turn::TurnCredential, turn_dag_turn::RedeemError> {
    let ch = issuer.handle_get_challenge(client_ip, now).body?;
    let challenge = turn_dag_turn::TurnPowChallenge {
        challenge_id: ch.challenge_id,
        challenge: ch.challenge,
        client_ip,
        issued_at: now,
        expires_at: ch.expires_at,
        bits: ch.bits,
    };
    let pow = turn_dag_turn::solve_turn_pow(&challenge);
    let req = turn_dag_turn::RedeemRequest {
        user_id: user.into(),
        client_ip,
        peer_ip,
        transport: turn_dag_turn::Transport::Udp,
        both_symmetric_nat: false,
        burn_id: burn_hash,
        pow,
    };
    let resp = issuer.handle_post_redeem(&req, now);
    let creds = resp.body?;
    Ok(creds.into_iter().next().expect("one credential"))
}

/// Mint one element via real Argon2id (cheap params) and record it
/// in the origin node's serial ledger.
pub fn mint_one(
    ledger: &mut Ledger,
    origin_key: &HotWallet,
    miner: &HotWallet,
    epoch: u64,
    now: u64,
) -> Result<(ElementId, [u8; 32]), String> {
    use turn_dag_minter::{mint_element_id, solve_mint, ChallengeStore, MinterConfig};
    let cfg = MinterConfig::cheap_for_tests();
    let mut store = ChallengeStore::new();
    // The ledger tip is the challenge frontier: every mint moves it,
    // so consecutive mints never derive the same element.
    let frontier = ledger
        .entries()
        .last()
        .map(|e| e.hash)
        .unwrap_or(turn_dag_minter::ZERO_FRONTIER);
    let ch = store.issue(&cfg, epoch, miner.address(), frontier, 1, now);
    let sol = solve_mint(&cfg, &ch).map_err(|e| format!("solve: {e:?}"))?;
    store
        .redeem(&cfg, &sol, epoch, now)
        .map_err(|e| format!("redeem challenge: {e:?}"))?;
    let eid = mint_element_id(&ch, &sol);
    let entry = ledger
        .mint(eid, miner, origin_key)
        .map_err(|e| format!("ledger mint: {e:?}"))?;
    Ok((eid, entry.hash))
}

#[cfg(test)]
mod tests {
    use super::*;
    use turn_dag_turn::Transport;

    #[test]
    fn signed_index_signs_verifies_and_detects_tamper() {
        let operator = wallet(41);
        let signed = SignedIndex::sign(&operator, br#"{"nodes":[]}"#);
        assert!(signed.verify());
        let back = SignedIndex::from_cbor(&signed.to_cbor()).unwrap();
        assert_eq!(back, signed);
        assert_eq!(back.index_json, br#"{"nodes":[]}"#);
        // A swapped payload cannot survive encode/decode: the
        // signed core is the canonical payload carrier.
        let mut decoded = SignedIndex::from_cbor(&signed.to_cbor()).unwrap();
        decoded.sig[0] ^= 1;
        assert!(!decoded.verify());
        assert!(SignedIndex::from_cbor(b"junk").is_err());
    }

    #[test]
    fn load_beacon_signs_verifies_and_detects_tamper() {
        let operator = wallet(31);
        let beacon = LoadBeacon::sign(&operator, 7, 200, 1_700_000_000);
        assert!(beacon.verify());
        assert_eq!(beacon.signer, operator.address());
        let back = LoadBeacon::from_cbor(&beacon.to_cbor()).unwrap();
        assert_eq!(back, beacon);
        assert!(back.is_fresh(1_700_000_030, 60));
        assert!(!back.is_fresh(1_700_000_300, 60));
        // Lying about load breaks the signature (attributable hint).
        let mut lying = beacon.clone();
        lying.active_allocations = 0;
        assert!(!lying.verify());
        // Another wallet's beacon does not verify under this signer.
        let mut swapped = beacon.clone();
        swapped.signer_pubkey = wallet(32).public_key().to_vec();
        assert!(!swapped.verify());
        assert!(LoadBeacon::from_cbor(b"junk").is_err());
    }

    #[test]
    fn helpers_are_deterministic() {
        assert_eq!(hex(&[0xAB, 0x01]), "ab01");
        assert_eq!(wallet(3).address(), wallet(3).address());
        assert_ne!(wallet(3).address(), wallet(4).address());
        assert_eq!(hex_decode("ff00"), Some(vec![0xFF, 0x00]));
        let p = demo_policy();
        assert_eq!(p.pow_bits, 8);
        assert_eq!(p.max_bps, 16_384);
        assert_eq!(p.byte_cap(), 1_966_080);
    }

    #[test]
    fn fresh_node_has_empty_ledger() {
        let n = Node::new("fresh", 42);
        assert!(n.ledger.is_empty());
        assert_eq!(n.balance(&n.address()), 0);
        assert_eq!(n.address(), wallet(42).address());
        assert_eq!(n.ledger.origin(), n.address());
    }

    #[test]
    fn burn_gate_defaults_false_and_foreign_burn_rejected() {
        let mut a = Node::new("a", 43);
        let mut b = Node::new("b", 44);
        let alice = wallet(7);
        let (eid, _) = a.mint_for(&alice, 1, 1_000).unwrap();
        // B never originated Alice's coin: not burned there, not present.
        assert!(b.burn(eid, &alice).is_err());
        let checker = LedgerBurnConfirmation(&b.ledger);
        use turn_dag_turn::BurnConfirmation as _;
        assert!(!checker.is_burn_confirmed(&[1u8; 32]));
        let receipt = a.burn(eid, &alice).unwrap();
        assert!(a.ledger.verify_receipt(&receipt));
        assert!(!checker.is_burn_confirmed(&receipt.entry_hash));
        let checker_a = LedgerBurnConfirmation(&a.ledger);
        assert!(checker_a.is_burn_confirmed(&receipt.entry_hash));
    }

    #[test]
    fn relay_pass_rejects_unburned_and_denied_peer() {
        let n = Node::new("r", 45);
        let client: std::net::IpAddr = "203.0.113.1".parse().unwrap();
        let err = issue_relay_pass(
            &n.ledger,
            b"s3cret".to_vec(),
            [2u8; 32],
            "u",
            client,
            "8.8.8.8".parse().unwrap(),
            1_000,
        )
        .unwrap_err();
        assert_eq!(err, turn_dag_turn::RedeemError::UnconfirmedBurn);
        assert!(turn_dag_turn::is_denied_peer_ip(
            "169.254.169.254".parse().unwrap()
        ));
        let _ = Transport::Udp;
    }

    #[test]
    fn node_state_restart_replay_preserves_ledger_and_passes() {
        let dir = std::env::temp_dir().join(format!("turndag-node-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node-state.cbor");
        let alice = wallet(7);
        let bob = wallet(8);
        let client: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        let peer: std::net::IpAddr = "203.0.113.20".parse().unwrap();
        let receipt;
        {
            let mut n = Node::new("relay-1", 9);
            let (e1, _) = n.mint_for(&alice, 1, 1_000).unwrap();
            let (e2, _) = n.mint_for(&alice, 1, 1_010).unwrap();
            n.transfer(e1, &alice, bob.address()).unwrap();
            receipt = n.burn(e2, &alice).unwrap();
            let cred = n.relay_pass(&receipt, &alice, client, peer, 2_000).unwrap();
            assert_eq!(cred.expires_at, 2_120);
            n.save_state(&path).unwrap();
        }
        // Restart from the file only: ledger, redemption, quota live.
        let mut back = Node::load_state("relay-1", wallet(9), &path).unwrap();
        assert_eq!(back.ledger.len(), 4);
        assert!(back.ledger.verify_chain());
        assert_eq!(back.balance(&bob.address()), 1);
        assert!(back.ledger.is_redeemed(&receipt.entry_hash));
        assert_eq!(back.ledger.redeemed_count(), 1);
        // Burn replay and double spend still fail after restart.
        assert!(back
            .relay_pass(&receipt, &alice, client, peer, 2_010)
            .is_err());
        // Alice's live pass still counts against her session quota.
        let (e3, _) = back.mint_for(&alice, 1, 1_020).unwrap();
        let receipt3 = back.burn(e3, &alice).unwrap();
        assert!(back
            .relay_pass(&receipt3, &alice, client, peer, 2_010)
            .is_err());
        // A different origin wallet cannot load this state file.
        assert!(Node::load_state("relay-1", wallet(10), &path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mint_transfer_burn_flow_and_double_spend_rejected() {
        let mut n = Node::new("m", 47);
        let alice = wallet(47);
        let bob = wallet(48);
        let (eid, _) = n.mint_for(&alice, 1, 1_000).unwrap();
        assert_eq!(n.balance(&alice.address()), 1);
        // Wrong owner cannot transfer.
        assert!(n.transfer(eid, &bob, alice.address()).is_err());
        n.transfer(eid, &alice, bob.address()).unwrap();
        let receipt = n.burn(eid, &bob).unwrap();
        assert!(n.ledger.is_burned(&receipt.entry_hash));
        // Second spends fail atomically.
        assert!(n.burn(eid, &bob).is_err());
        assert!(n.transfer(eid, &bob, alice.address()).is_err());
    }
}
