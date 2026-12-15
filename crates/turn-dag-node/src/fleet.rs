//! Local operator interface. No wallet material travels over the network.
use super::{arg_val, now_secs, read_seed_file};
use std::path::{Path, PathBuf};
use turn_dag_element::ElementId;
use turn_dag_minter::{ChallengeStore, MinterConfig};
use turn_dag_node::{hex, hex_decode, FleetPolicy, Node};
use turn_dag_wallet::{HotWallet, PqWallet};

fn seed(path: &Path) -> Result<[u8; 32], String> {
    read_seed_file(path.to_str().ok_or("invalid seed path")?)
}
fn wallet(path: &Path) -> Result<HotWallet, String> {
    HotWallet::generate(&seed(path)?).map_err(|e| format!("wallet: {e:?}"))
}

fn ledger(root: &Path) -> PathBuf {
    root.join("ledger/fleet-state.cbor")
}

fn load(root: &Path) -> Result<Node, String> {
    Node::load_state(
        "fleet",
        wallet(&root.join("secrets/node-seed.hex"))?,
        &ledger(root),
    )
}

pub fn configure(
    server: turn_dag_turn::wire::TurnServer,
    root: PathBuf,
) -> Result<turn_dag_turn::wire::TurnServer, String> {
    let secret = seed(&root.join("secrets/issuer.hex"))?;
    let origin = load(&root)?.address();
    // Each commit atomically replaces the file. Keep only usernames in
    // memory and reload when the file changes, never replay per packet.
    let cache = std::sync::Mutex::new((None, std::collections::HashSet::<String>::new()));
    Ok(server.with_paid_auth(secret, move |username| {
        let Ok(meta) = std::fs::metadata(ledger(&root)) else {
            return false;
        };
        let Ok(modified) = meta.modified() else {
            return false;
        };
        let version = (modified, meta.len());
        let Ok(mut guard) = cache.lock() else {
            return false;
        };
        if guard.0 != Some(version) {
            match load(&root) {
                Ok(node) if node.address() == origin => {
                    guard.1 = node
                        .active_usernames(now_secs())
                        .map(str::to_owned)
                        .collect();
                    guard.0 = Some(version);
                }
                _ => {
                    eprintln!("fleet ticket lookup: unreadable ledger or origin mismatch");
                    return false;
                }
            }
        }
        guard.1.contains(username)
    }))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let root = PathBuf::from(
        std::env::var("TURNDAG_STATE").unwrap_or_else(|_| "/var/lib/turn-dag".into()),
    );
    let path = ledger(&root);
    let (action, options) = args.split_first().ok_or("expected a fleet command")?;
    let action = action.as_str();
    let mut seen = std::collections::HashSet::new();
    for pair in options.chunks(2) {
        let flag = pair[0].as_str();
        let allowed = match flag {
            "--wallet-file" => matches!(action, "mint" | "issue" | "bond" | "show" | "status"),
            "--element" => matches!(action, "issue" | "bond" | "show"),
            "--client-ip" => action == "issue",
            _ => false,
        };
        if !allowed
            || !seen.insert(flag)
            || pair
                .get(1)
                .is_none_or(|v| v.is_empty() || v.starts_with("--"))
        {
            return Err(format!(
                "invalid, repeated or incomplete fleet option: {flag}"
            ));
        }
    }
    let _lock = turn_dag_snapshot::writer_lock(&path).map_err(|e| format!("ledger lock: {e}"))?;
    if action == "init" {
        let node =
            Node::load_or_new_state("fleet", wallet(&root.join("secrets/node-seed.hex"))?, &path)?;
        if !path.try_exists().map_err(|e| e.to_string())? {
            node.save_state(&path)?;
        }
        println!("origin={}", hex(&node.address().0));
        return Ok(());
    }
    let mut node = load(&root)?;
    let owner_path = arg_val(args, "--wallet-file")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("secrets/operator-wallet.hex"));
    let owner = wallet(&owner_path)?;
    let now = now_secs();
    if action == "verify" {
        let read = |file: &str| std::fs::read(root.join(file)).map_err(|e| format!("{file}: {e}"));
        seed(&root.join("secrets/issuer.hex"))?;
        let checkpoint = wallet(&root.join("checkpoints/checkpoint-seed.hex"))?;
        turn_dag_node::git_event_bus::verify_branch_checkpoint(
            &read("checkpoints/checkpoint.cbor")?,
            Some(checkpoint.address()),
        )?;
        let beacon = turn_dag_node::LoadBeacon::from_cbor(&read("descriptor/beacon.cbor")?)?;
        if !beacon.verify()
            || beacon.signer != wallet(&root.join("checkpoints/beacon-seed.hex"))?.address()
        {
            return Err("invalid beacon or signer".into());
        }
        turn_dag_turn::wire::WireServerState::load_file(&root.join("ledger/paid-wire.cbor"))?;
    }
    if matches!(action, "status" | "verify") {
        println!(
            "origin={} wallet={} balance={} quota={} redeemed={} active={}",
            hex(&node.address().0),
            hex(&owner.address().0),
            node.balance(&owner.address()),
            node.ledger.session_quota(&owner.address()),
            node.ledger.redeemed_count(),
            node.active_usernames(now).count()
        );
        return Ok(());
    }
    if action == "mint" {
        let cfg = MinterConfig::default();
        let frontier = node.ledger.entries().last().map_or([0; 32], |e| e.hash);
        let mut store = ChallengeStore::new();
        let ch = store.issue(
            &cfg,
            now / cfg.epoch_secs,
            owner.address(),
            frontier,
            1,
            now,
        );
        let solution =
            turn_dag_minter::solve_mint(&cfg, &ch).map_err(|e| format!("mint: {e:?}"))?;
        let end = now_secs();
        store
            .redeem(&cfg, &solution, end / cfg.epoch_secs, end)
            .map_err(|e| format!("work: {e:?}"))?;
        let id = turn_dag_minter::mint_element_id(&ch, &solution);
        node.ledger
            .mint(id, &owner, &node.wallet)
            .map_err(|e| format!("mint: {e:?}"))?;
        node.save_state(&path)?;
        println!("element={}", hex(&id.0));
        return Ok(());
    }
    let id = ElementId(
        arg_val(args, "--element")
            .and_then(|s| hex_decode(&s))
            .and_then(|b| b.try_into().ok())
            .ok_or("expected --element HEX32")?,
    );
    if action == "bond" {
        node.bond_lock(id, &owner)?;
        node.save_state(&path)?;
        println!("quota={}", node.ledger.session_quota(&owner.address()));
        return Ok(());
    }
    let secret = seed(&root.join("secrets/issuer.hex"))?;
    let username = match action {
        "issue" => {
            let client = arg_val(args, "--client-ip")
                .and_then(|v| v.parse().ok())
                .ok_or("expected --client-ip IP")?;
            let upstream = std::env::var("TURNDAG_HOST_IP")
                .map_err(|_| "missing TURNDAG_HOST_IP")?
                .parse()
                .map_err(|_| "invalid upstream")?;
            let capacity = std::env::var("TURNDAG_TOTAL_QUOTA")
                .unwrap_or_else(|_| "200".into())
                .parse()
                .map_err(|_| "invalid quota")?;
            let (committed, cred) = node.paid_pass(
                id,
                &owner,
                client,
                now,
                &FleetPolicy {
                    secret,
                    upstream,
                    capacity,
                },
            )?;
            committed.save_state(&path)?;
            cred.username
        }
        "show" => node
            .paid_username(id, owner.address(), now)
            .ok_or("no active pass")?
            .to_owned(),
        _ => return Err("expected mint, status, bond, issue or show".into()),
    };
    println!(
        "username={} credential={}",
        username,
        turn_dag_turn::credential_password(&secret, &username)
    );
    Ok(())
}
