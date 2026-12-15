//! turn-dag-node CLI (std args only, no kernel TCP).
use std::net::IpAddr;
use turn_dag_node::*;
use turn_dag_wallet::PqWallet;

mod fleet;
mod grpc_echo;
pub use grpc_echo::pb;

const HELP: &str = "\
turn-dag-node - ledger node + minter + TURN issuer (in-process, smoltcp virtual device, no kernel TCP)
USAGE:
  turn-dag-node [--help|help]
  turn-dag-node init
  turn-dag-node fleet init|verify
  turn-dag-node fleet mint|status [--wallet-file PATH]
  turn-dag-node fleet issue --element HEX32 --client-ip IP [--wallet-file PATH]
  turn-dag-node fleet show|bond --element HEX32 [--wallet-file PATH]
  turn-dag-node beacon-show --file FILE
  turn-dag-node index-sign --index FILE --seed-file FILE [--out FILE]
  turn-dag-node index-verify --file FILE [--signer HEX20]
  turn-dag-node status [--state-file FILE] [--seed-byte N]
  turn-dag-node mint|transfer|burn|relaypass [--state-file FILE]  (persist ledger + ticket registry as CBOR)
  turn-dag-node demo
  turn-dag-node stack
  turn-dag-node serve-udp [--addr 127.0.0.1:3478] [--relay-ip IP] [--user USER --pass PASS] [--rest-secret HEX --ticket ID] [--total-quota N]
  turn-dag-node serve-tls --cert CERT.pem --key KEY.pem [--tun turndag0] [--ip 10.99.0.1] [--port 5349] [--user USER --pass PASS]
  turn-dag-node serve-tcp [--tun turndag1] [--ip 10.99.1.1] [--port 3478] [--user USER --pass PASS] [--rest-secret HEX --ticket ID] [--allow-peer IP]
  turn-dag-node serve-grpc [--fleet-state DIR | --user USER --pass PASS] [--state-file FILE] [--total-quota N] [--configure-tun] [--tun turndag1] [--ip 10.99.1.1] [--host-ip 10.99.1.2] [--turn-port 3478] [--grpc-port 50051] [--descriptor-out FILE] [--event-log DIR] [--event-branch BRANCH] [--checkpoint-seed-file FILE] [--checkpoint-out FILE] [--beacon-seed-file FILE] [--beacon-out FILE]
  turn-dag-node keygen [--out FILE] [--backup FILE]
  turn-dag-node backup --seed-file FILE [--out FILE]
  turn-dag-node recover --backup FILE [--seed-file FILE]
Use fleet commands on an onboarded host for paid passes. The standalone
burn-for-relay-pass demo uses test keys and separate state. The serve-*
commands open listeners. See deploy/README.md for setup and recovery.";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("demo");
    // Never silently fall back to a stateless demo when a path was omitted.
    if args.iter().enumerate().any(|(i, arg)| {
        arg == "--state-file"
            && args
                .get(i + 1)
                .is_none_or(|v| v.is_empty() || v.starts_with("--"))
    }) {
        eprintln!("--state-file requires a file path");
        std::process::exit(2);
    }
    if cmd == "fleet" {
        if let Err(e) = fleet::run(&args[2..]) {
            eprintln!("fleet: {e}");
            std::process::exit(1);
        }
        return;
    }
    if cmd == "serve-udp" {
        std::process::exit(serve_udp(&args[2..]));
    }
    if cmd == "serve-tls" {
        std::process::exit(serve_tls(&args[2..]));
    }
    if cmd == "serve-tcp" {
        std::process::exit(serve_tcp(&args[2..]));
    }
    if cmd == "serve-grpc" {
        std::process::exit(serve_grpc(&args[2..]));
    }
    if cmd == "keygen" {
        std::process::exit(keygen(&args[2..]));
    }
    if cmd == "beacon-show" {
        std::process::exit(beacon_show(&args[2..]));
    }
    if cmd == "index-sign" {
        std::process::exit(index_sign(&args[2..]));
    }
    if cmd == "index-verify" {
        std::process::exit(index_verify(&args[2..]));
    }
    if cmd == "backup" {
        std::process::exit(backup(&args[2..]));
    }
    if cmd == "recover" {
        std::process::exit(recover(&args[2..]));
    }
    if cmd == "pow-challenge" {
        std::process::exit(pow_challenge(&args[2..]));
    }
    if cmd == "pow-verify" {
        std::process::exit(pow_verify(&args[2..]));
    }
    if cmd == "mint-challenge" {
        std::process::exit(mint_challenge_cmd(&args[2..]));
    }
    if cmd == "mint-verify" {
        std::process::exit(mint_verify_cmd(&args[2..]));
    }
    if cmd == "sig-verify" {
        std::process::exit(sig_verify_cmd(&args[2..]));
    }
    if cmd == "issuer-stdio" {
        std::process::exit(issuer_stdio());
    }
    if cmd == "status" {
        std::process::exit(status_cmd(&args[2..]));
    }
    if matches!(cmd, "mint" | "transfer" | "burn" | "relaypass" | "demo") {
        std::process::exit(flow_stateful(cmd, &args[2..]));
    }
    std::process::exit(run(cmd));
}

/// Stateful issuer oracle over stdin/stdout (line protocol), used by
/// the Playwright suite to prove cross-request issuer behavior
/// (notably burn-replay rejection) through the real TurnIssuer.
/// Burns are treated as confirmed (checker stub): the ledger-level
/// burn gate is proven in the Rust/node tests; this oracle proves
/// the issuer's own spent-burn registry across sequential requests.
///   challenge <ip>                          -> challenge_id=.. challenge=.. bits=..
///   redeem <burnhex> <user> <id> <nonce>    -> credential ticket=.. | error=<Kind>
fn issuer_stdio() -> i32 {
    use std::io::BufRead;
    struct Confirmed;
    impl turn_dag_turn::BurnConfirmation for Confirmed {
        fn is_burn_confirmed(&self, _burn_id: &[u8; 32]) -> bool {
            true
        }
    }
    let checker = Confirmed;
    let mut issuer =
        turn_dag_turn::TurnIssuer::new(b"demo-secret".to_vec(), demo_policy(), &checker);
    let mut challenges: std::collections::HashMap<
        String,
        (turn_dag_turn::TurnPowChallenge, String),
    > = Default::default();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    use std::io::Write;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let parts: Vec<&str> = line.split_whitespace().collect();
        let resp = match parts.as_slice() {
            ["challenge", ip] => {
                let Ok(client_ip) = ip.parse::<IpAddr>() else {
                    println!("error=BadIp");
                    let _ = out.flush();
                    continue;
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match issuer.handle_get_challenge(client_ip, now).body {
                    Ok(ch) => {
                        let full = turn_dag_turn::TurnPowChallenge {
                            challenge_id: ch.challenge_id,
                            challenge: ch.challenge,
                            client_ip,
                            issued_at: now,
                            expires_at: ch.expires_at,
                            bits: ch.bits,
                        };
                        challenges.insert(hex(&ch.challenge_id), (full, ip.to_string()));
                        format!(
                            "challenge_id={} challenge={} bits={}",
                            hex(&ch.challenge_id),
                            hex(&ch.challenge),
                            ch.bits
                        )
                    }
                    Err(e) => format!("error={e:?}"),
                }
            }
            ["redeem", burn_hex, user, id_hex, nonce_str] => {
                let parsed = (|| {
                    let burn = hex_decode(burn_hex)?;
                    if burn.len() != 32 {
                        return None;
                    }
                    let (ch, ip) = challenges.get(*id_hex)?;
                    let nonce: u64 = nonce_str.parse().ok()?;
                    Some((burn, ch.clone(), ip.clone(), nonce))
                })();
                match parsed {
                    Some((burn, ch, ip, nonce)) => {
                        let req = turn_dag_turn::RedeemRequest {
                            user_id: user.to_string(),
                            client_ip: ip.parse().unwrap(),
                            peer_ip: "203.0.113.20".parse().unwrap(),
                            transport: turn_dag_turn::Transport::Udp,
                            both_symmetric_nat: false,
                            burn_id: burn.try_into().unwrap(),
                            pow: turn_dag_turn::TurnPowSolution {
                                challenge_id: ch.challenge_id,
                                nonce,
                            },
                        };
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        match issuer.handle_post_redeem(&req, now).body {
                            Ok(creds) => format!(
                                "credential ticket={} username={}",
                                creds[0].ticket_id, creds[0].username
                            ),
                            Err(e) => format!("error={e:?}"),
                        }
                    }
                    None => "error=BadRedeemArgs".to_string(),
                }
            }
            _ => "error=UnknownCommand".to_string(),
        };
        println!("{resp}");
        let _ = out.flush();
    }
    0
}

fn arg_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn pow_challenge(args: &[String]) -> i32 {
    let bits: u32 = arg_val(args, "--bits")
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let ip: IpAddr = arg_val(args, "--ip")
        .and_then(|v| v.parse().ok())
        .unwrap_or("203.0.113.10".parse().unwrap());
    let checker = turn_dag_turn::NeverConfirmed;
    let policy = turn_dag_turn::AllocationPolicy {
        pow_bits: bits,
        ..demo_policy()
    };
    let mut issuer = turn_dag_turn::TurnIssuer::new(b"demo-secret".to_vec(), policy, &checker);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match issuer.handle_get_challenge(ip, now).body {
        Ok(ch) => {
            println!("challenge_id={}", hex(&ch.challenge_id));
            println!("challenge={}", hex(&ch.challenge));
            println!("bits={}", ch.bits);
            println!("expires_at={}", ch.expires_at);
            0
        }
        Err(e) => {
            eprintln!("pow-challenge failed: {e:?}");
            1
        }
    }
}

fn pow_verify(args: &[String]) -> i32 {
    let Some(id) = arg_val(args, "--id").and_then(|v| hex_decode(&v)) else {
        eprintln!("pow-verify needs --id HEX16");
        return 2;
    };
    let Some(challenge) = arg_val(args, "--challenge").and_then(|v| hex_decode(&v)) else {
        eprintln!("pow-verify needs --challenge HEX32");
        return 2;
    };
    let bits: u32 = arg_val(args, "--bits")
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let Some(nonce) = arg_val(args, "--nonce").and_then(|v| v.parse::<u64>().ok()) else {
        eprintln!("pow-verify needs --nonce N");
        return 2;
    };
    if id.len() != 16 || challenge.len() != 32 {
        eprintln!("bad challenge lengths");
        return 2;
    }
    let ch = turn_dag_turn::TurnPowChallenge {
        challenge_id: id.try_into().unwrap(),
        challenge: challenge.try_into().unwrap(),
        client_ip: "127.0.0.1".parse().unwrap(),
        issued_at: 0,
        expires_at: u64::MAX,
        bits,
    };
    let sol = turn_dag_turn::TurnPowSolution {
        challenge_id: ch.challenge_id,
        nonce,
    };
    if turn_dag_turn::verify_turn_pow(&ch, &sol) {
        println!("pow-verify: PASS");
        0
    } else {
        println!("pow-verify: FAIL");
        1
    }
}

fn parse_addr(hex20: &str) -> Option<turn_dag_wallet::PqAddress> {
    let b = hex_decode(hex20)?;
    if b.len() != 20 {
        return None;
    }
    Some(turn_dag_wallet::PqAddress(b.try_into().unwrap()))
}

fn mint_challenge_cmd(args: &[String]) -> i32 {
    let epoch: u64 = arg_val(args, "--epoch")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let difficulty: u64 = arg_val(args, "--difficulty")
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    let miner = arg_val(args, "--miner")
        .and_then(|v| parse_addr(&v))
        .unwrap_or_else(|| wallet(1).address());
    let frontier: [u8; 32] = arg_val(args, "--frontier")
        .and_then(|v| hex_decode(&v))
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .unwrap_or([0u8; 32]);
    if args.iter().any(|a| a == "--production") {
        println!("params=production");
    }
    let ch = turn_dag_minter::derive_challenge(epoch, &miner, &frontier);
    println!("miner={}", hex(&miner.0));
    println!("challenge={}", hex(&ch));
    println!("difficulty={difficulty}");
    println!("epoch={epoch}");
    0
}

fn mint_verify_cmd(args: &[String]) -> i32 {
    let epoch: u64 = arg_val(args, "--epoch")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let difficulty: u64 = arg_val(args, "--difficulty")
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    let Some(miner) = arg_val(args, "--miner").and_then(|v| parse_addr(&v)) else {
        eprintln!("mint-verify needs --miner HEX20");
        return 2;
    };
    let frontier: [u8; 32] = arg_val(args, "--frontier")
        .and_then(|v| hex_decode(&v))
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .unwrap_or([0u8; 32]);
    let Some(nonce) = arg_val(args, "--nonce").and_then(|v| v.parse::<u64>().ok()) else {
        eprintln!("mint-verify needs --nonce N");
        return 2;
    };
    let Some(hash) = arg_val(args, "--hash")
        .and_then(|v| hex_decode(&v))
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
    else {
        eprintln!("mint-verify needs --hash HEX64");
        return 2;
    };
    let cfg = if args.iter().any(|a| a == "--production") {
        turn_dag_minter::MinterConfig::default()
    } else {
        turn_dag_minter::MinterConfig::cheap_for_tests()
    };
    let challenge_bytes = turn_dag_minter::derive_challenge(epoch, &miner, &frontier);
    let challenge = turn_dag_minter::MintChallenge {
        epoch,
        miner,
        dag_frontier_hash: frontier,
        challenge: challenge_bytes,
        issued_at: 0,
        expires_at: u64::MAX,
        difficulty,
    };
    let solution = turn_dag_minter::MintSolution {
        challenge: challenge_bytes,
        nonce,
        hash,
    };
    match turn_dag_minter::verify_mint_once(&cfg, &challenge, &solution) {
        Ok(()) => {
            println!(
                "element_id={}",
                hex(&turn_dag_minter::mint_element_id(&challenge, &solution).0)
            );
            println!("mint-verify: PASS");
            0
        }
        Err(e) => {
            println!("mint-verify: FAIL {e:?}");
            1
        }
    }
}

fn sig_verify_cmd(args: &[String]) -> i32 {
    let Some(sig) = arg_val(args, "--sig").and_then(|v| hex_decode(&v)) else {
        eprintln!("sig-verify needs --sig HEX");
        return 2;
    };
    // Browser PQ wallets are passkey-derived (WebAuthn PRF), so the
    // key is not reproducible from a seed here: verify against the
    // presented pubkey and derive the address from it. --seed-byte
    // remains for checking locally generated wallets.
    if let Some(pubkey) = arg_val(args, "--pubkey").and_then(|v| hex_decode(&v)) {
        let addr = turn_dag_wallet::PqAddress::from_pubkey(&pubkey);
        println!("address={}", hex(&addr.0));
        if turn_dag_wallet::HotWallet::verify(&pubkey, b"turn-dag-browser-wallet-v1", &sig) {
            println!("sig-verify: PASS");
            return 0;
        }
        println!("sig-verify: FAIL");
        return 1;
    }
    let seed_byte: u8 = arg_val(args, "--seed-byte")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let w = wallet(seed_byte);
    println!("address={}", hex(&w.address().0));
    if turn_dag_wallet::HotWallet::verify(w.public_key(), b"turn-dag-browser-wallet-v1", &sig) {
        println!("sig-verify: PASS");
        0
    } else {
        println!("sig-verify: FAIL");
        1
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(2_000)
}

/// Restore a wire server's durable state (live allocations,
/// burn-ticket registry, chain sessions) from `--state-file`
/// when the file exists; a fresh server state otherwise.
fn restore_wire_state(
    server: turn_dag_turn::wire::TurnServer,
    state_file: &Option<String>,
    label: &str,
) -> Result<turn_dag_turn::wire::TurnServer, i32> {
    let Some(path) = state_file else {
        return Ok(server);
    };
    server
        .with_snapshot(std::path::Path::new(path), now_secs())
        .map_err(|e| {
            eprintln!("{label}: open wire state {path}: {e}");
            1
        })
}

fn serve_udp(args: &[String]) -> i32 {
    let mut addr = "127.0.0.1:3478".to_string();
    let mut relay_ip: Option<String> = None;
    let mut user: Option<String> = None;
    let mut pass: Option<String> = None;
    let mut rest_secret: Option<String> = None;
    let mut burn_tickets: Vec<String> = Vec::new();
    let mut total_quota: Option<usize> = None;
    let mut state_file: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--addr" => addr = it.next().cloned().unwrap_or_default(),
            "--relay-ip" => relay_ip = it.next().cloned(),
            "--user" => user = it.next().cloned(),
            "--pass" => pass = it.next().cloned(),
            "--rest-secret" => rest_secret = it.next().cloned(),
            "--ticket" => burn_tickets.push(it.next().cloned().unwrap_or_default()),
            "--total-quota" => total_quota = it.next().and_then(|v| v.parse().ok()),
            "--state-file" => state_file = it.next().cloned(),
            _ => {
                eprintln!("unknown serve-udp arg: {a}");
                return 2;
            }
        }
    }
    let Ok(sock_addr) = addr.parse::<std::net::SocketAddr>() else {
        eprintln!("bad --addr: {addr}");
        return 2;
    };
    let relay: std::net::IpAddr = relay_ip
        .and_then(|r| r.parse().ok())
        .unwrap_or(sock_addr.ip());
    let mut server = turn_dag_turn::wire::TurnServer::new(relay);
    if let Some(q) = total_quota {
        server = server.with_max_allocations(q);
    }
    if let Some(hex_secret) = rest_secret {
        let secret = hex_decode(&hex_secret).unwrap_or_default();
        // Issuer REST credentials (username=expiry:pow:<ticket>): the
        // long-term key derives from the issuer HMAC, as TurnIssuer
        // issues them. With --ticket, only tickets minted after a
        // confirmed burn (TurnIssuer::handle_post_redeem) are accepted:
        // the burn gate is the ticket registry.
        server = server.with_rest_auth(secret);
        if !burn_tickets.is_empty() {
            server = server.with_burn_tickets(burn_tickets);
        }
    } else if let (Some(u), Some(p)) = (user, pass) {
        let mut creds = std::collections::HashMap::new();
        creds.insert(u, p);
        server = server.with_auth("turn-dag", creds);
    }
    let server = match restore_wire_state(server, &state_file, "serve-udp") {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let mut live = match turn_dag_turn::live::LiveUdpTurnServer::bind(sock_addr, server) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr} failed: {e}");
            return 1;
        }
    };
    println!(
        "turn-udp listening addr={} auth={}",
        live.local_addr().map(|a| a.to_string()).unwrap_or_default(),
        live.allocation_count()
    );
    // Serve until killed (Ctrl-C / SIGTERM). UDP only; no kernel TCP.
    loop {
        if let Err(e) = live.serve_once() {
            eprintln!("serve error: {e}");
            return 1;
        }
    }
}

fn serve_tls(args: &[String]) -> i32 {
    serve_tcp_inner(args, false)
}

fn serve_tcp(args: &[String]) -> i32 {
    serve_tcp_inner(args, true)
}

fn serve_tcp_inner(args: &[String], plain: bool) -> i32 {
    let label = if plain { "serve-tcp" } else { "serve-tls" };
    let mut tun = if plain {
        "turndag1".to_string()
    } else {
        "turndag0".to_string()
    };
    let mut ip = if plain {
        "10.99.1.1".to_string()
    } else {
        "10.99.0.1".to_string()
    };
    let mut port: u16 = if plain { 3478 } else { 5349 };
    let mut cert_path: Option<String> = None;
    let mut key_path: Option<String> = None;
    let mut user: Option<String> = None;
    let mut pass: Option<String> = None;
    let mut rest_secret: Option<String> = None;
    let mut burn_tickets: Vec<String> = Vec::new();
    let mut allow_peers: Vec<String> = Vec::new();
    let mut state_file: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--allow-peer" => allow_peers.push(it.next().cloned().unwrap_or_default()),
            "--tun" => tun = it.next().cloned().unwrap_or_default(),
            "--ip" => ip = it.next().cloned().unwrap_or_default(),
            "--port" => port = it.next().and_then(|v| v.parse().ok()).unwrap_or(port),
            "--cert" => cert_path = it.next().cloned(),
            "--key" => key_path = it.next().cloned(),
            "--user" => user = it.next().cloned(),
            "--pass" => pass = it.next().cloned(),
            "--rest-secret" => rest_secret = it.next().cloned(),
            "--ticket" => burn_tickets.push(it.next().cloned().unwrap_or_default()),
            "--state-file" => state_file = it.next().cloned(),
            _ => {
                eprintln!("unknown {label} arg: {a}");
                return 2;
            }
        }
    }
    let config = if plain {
        None
    } else {
        let (Some(cert_path), Some(key_path)) = (cert_path, key_path) else {
            eprintln!("serve-tls requires --cert CERT.pem --key KEY.pem");
            return 2;
        };
        let cert_pem = match std::fs::read(&cert_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("read cert: {e}");
                return 1;
            }
        };
        let key_pem = match std::fs::read(&key_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("read key: {e}");
                return 1;
            }
        };
        match turn_dag_turn::tls::server_config(&cert_pem, &key_pem) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("tls config: {e}");
                return 1;
            }
        }
    };
    let Ok(relay_ip) = ip.parse::<IpAddr>() else {
        eprintln!("bad --ip: {ip}");
        return 2;
    };
    let smol_ip = match relay_ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            smoltcp::wire::IpAddress::v4(o[0], o[1], o[2], o[3])
        }
        IpAddr::V6(_) => {
            eprintln!("{label} currently requires an IPv4 --ip");
            return 2;
        }
    };
    let mut server = turn_dag_turn::wire::TurnServer::new(relay_ip);
    if let Some(hex_secret) = rest_secret {
        let secret = hex_decode(&hex_secret).unwrap_or_default();
        server = server.with_rest_auth(secret);
        if !burn_tickets.is_empty() {
            server = server.with_burn_tickets(burn_tickets);
        }
    } else if let (Some(u), Some(p)) = (user, pass) {
        let mut creds = std::collections::HashMap::new();
        creds.insert(u, p);
        server = server.with_auth("turn-dag", creds);
    }
    if !allow_peers.is_empty() {
        let ips: Vec<IpAddr> = allow_peers.iter().filter_map(|v| v.parse().ok()).collect();
        server = server.with_allowed_peers(ips);
    }
    let server = match restore_wire_state(server, &state_file, label) {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let bound = match config {
        Some(cfg) => {
            turn_dag_turn::live::LiveTlsTurnServer::bind_tun(&tun, smol_ip, 24, cfg, server, port)
        }
        None => {
            turn_dag_turn::live::LiveTlsTurnServer::bind_tun_plain(&tun, smol_ip, 24, server, port)
        }
    };
    let mut live = match bound {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "{label} bind tun '{tun}' failed: {e} (needs /dev/net/tun access; \
                 operator must also run: ip addr add <host-ip>/24 dev {tun} && ip link set {tun} up)"
            );
            return 1;
        }
    };
    println!(
        "turn-{} listening tun={tun} ip={ip} port={port}",
        if plain { "tcp" } else { "tls" }
    );
    loop {
        if let Err(e) = live.serve_once() {
            eprintln!("{label} error: {e}");
            return 1;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// Insert `checkpointSigner` (and `beaconSigner` when distinct)
/// into a rendezvous descriptor JSON object (the vendored
/// descriptor is a flat JSON object; browsers ignore unknown
/// fields when dialing).
fn descriptor_with_signer(
    descriptor_json: &str,
    signer_hex: &str,
    beacon_hex: &str,
) -> Result<String, String> {
    let trimmed = descriptor_json.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| "descriptor is not a JSON object".to_string())?;
    let pins = format!("\"checkpointSigner\":\"{signer_hex}\",\"beaconSigner\":\"{beacon_hex}\"");
    if inner.trim().is_empty() {
        Ok(format!("{{{pins}}}"))
    } else {
        Ok(format!("{{{pins},{inner}}}"))
    }
}

/// `index-sign --index F --seed-file F [--out F]`: sign a fleet
/// index JSON with the control-plane operator seed.
fn index_sign(args: &[String]) -> i32 {
    let (Some(index_path), Some(seed_path)) =
        (arg_val(args, "--index"), arg_val(args, "--seed-file"))
    else {
        eprintln!("index-sign needs --index F --seed-file F");
        return 2;
    };
    let json = match std::fs::read(&index_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("index-sign read {index_path}: {e}");
            return 1;
        }
    };
    let seed = match read_seed_file(&seed_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("index-sign seed: {e}");
            return 1;
        }
    };
    let wallet = match turn_dag_wallet::HotWallet::generate(&seed) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("index-sign wallet: {e:?}");
            return 1;
        }
    };
    let signed = turn_dag_node::SignedIndex::sign(&wallet, &json);
    let out = arg_val(args, "--out").unwrap_or_else(|| format!("{index_path}.cbor"));
    if let Err(e) = std::fs::write(&out, signed.to_cbor()) {
        eprintln!("index-sign write {out}: {e}");
        return 1;
    }
    println!("index signed signer={} out={out}", hex(&wallet.address().0));
    0
}

/// `index-verify --file F [--signer HEX]`: verify a signed fleet
/// index and print the index JSON to stdout.
fn index_verify(args: &[String]) -> i32 {
    let Some(path) = arg_val(args, "--file") else {
        eprintln!("index-verify needs --file F");
        return 2;
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("index-verify read {path}: {e}");
            return 1;
        }
    };
    let signed = match turn_dag_node::SignedIndex::from_cbor(&bytes) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("index-verify decode: {e}");
            return 1;
        }
    };
    if !signed.verify() {
        eprintln!(
            "index-verify: signature INVALID signer={}",
            hex(&signed.signer.0)
        );
        return 1;
    }
    if let Some(expected) = arg_val(args, "--signer") {
        if hex(&signed.signer.0) != expected.to_lowercase() {
            eprintln!(
                "index-verify: signer {} != pinned {expected}",
                hex(&signed.signer.0)
            );
            return 1;
        }
    }
    match String::from_utf8(signed.index_json.clone()) {
        Ok(json) => println!("{json}"),
        Err(_) => {
            eprintln!("index-verify: index payload is not UTF-8 JSON");
            return 1;
        }
    }
    0
}

/// `beacon-show --file F`: verify a signed load beacon and print
/// it as JSON (used by deploy/control.sh index aggregation).
fn beacon_show(args: &[String]) -> i32 {
    let Some(path) = arg_val(args, "--file") else {
        eprintln!("beacon-show needs --file F");
        return 2;
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("beacon-show read {path}: {e}");
            return 1;
        }
    };
    let beacon = match turn_dag_node::LoadBeacon::from_cbor(&bytes) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("beacon-show decode: {e}");
            return 1;
        }
    };
    if !beacon.verify() {
        eprintln!("beacon-show: signature INVALID");
        return 1;
    }
    println!(
        "{{\"signer\":\"{}\",\"activeAllocations\":{},\"totalQuota\":{},\"ts\":{},\"verified\":true}}",
        hex(&beacon.signer.0),
        beacon.active_allocations,
        beacon.total_quota,
        beacon.ts
    );
    0
}

fn serve_grpc(args: &[String]) -> i32 {
    let mut fleet_state = None;
    let mut configure_tun = false;
    let mut total_quota = None;
    let mut tun = "turndag1".to_string();
    let mut ip = "10.99.1.1".to_string();
    let mut host_ip = "10.99.1.2".to_string();
    let mut turn_port: u16 = 3478;
    let mut grpc_port: u16 = 50051;
    let mut user: Option<String> = None;
    let mut pass: Option<String> = None;
    let mut rest_secret: Option<String> = None;
    let mut burn_tickets: Vec<String> = Vec::new();
    let mut descriptor_out: Option<String> = None;
    let mut event_log = "turndag-event-log".to_string();
    let mut event_branch = grpc_dc::eventbus_git::EVENT_LOG_BRANCH.to_string();
    let mut checkpoint_seed_file: Option<String> = None;
    let mut checkpoint_out: Option<String> = None;
    let mut checkpoint_interval_secs: u64 = 5;
    let mut state_file: Option<String> = None;
    let mut beacon_out: Option<String> = None;
    let mut beacon_seed_file: Option<String> = None;
    let mut beacon_interval_secs: u64 = 5;
    let mut checkpoint_history_max: u64 = 100;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--fleet-state" => fleet_state = Some(it.next().cloned().unwrap_or_default()),
            "--configure-tun" => configure_tun = true,
            "--total-quota" => match it.next().and_then(|v| v.parse::<usize>().ok()) {
                Some(n) if n > 0 => total_quota = Some(n),
                _ => {
                    eprintln!("--total-quota requires a positive integer");
                    return 2;
                }
            },
            "--tun" => tun = it.next().cloned().unwrap_or_default(),
            "--ip" => ip = it.next().cloned().unwrap_or_default(),
            "--host-ip" => host_ip = it.next().cloned().unwrap_or_default(),
            "--turn-port" => turn_port = it.next().and_then(|v| v.parse().ok()).unwrap_or(3478),
            "--grpc-port" => grpc_port = it.next().and_then(|v| v.parse().ok()).unwrap_or(50051),
            "--descriptor-out" => descriptor_out = it.next().cloned(),
            "--event-log" => event_log = it.next().cloned().unwrap_or_default(),
            "--event-branch" => event_branch = it.next().cloned().unwrap_or_default(),
            "--checkpoint-seed-file" => checkpoint_seed_file = it.next().cloned(),
            "--checkpoint-out" => checkpoint_out = it.next().cloned(),
            "--checkpoint-interval-secs" => {
                checkpoint_interval_secs = it.next().and_then(|v| v.parse().ok()).unwrap_or(5)
            }
            "--checkpoint-history-max" => {
                checkpoint_history_max = it.next().and_then(|v| v.parse().ok()).unwrap_or(100)
            }
            "--beacon-seed-file" => beacon_seed_file = it.next().cloned(),
            "--beacon-out" => beacon_out = it.next().cloned(),
            "--beacon-interval-secs" => {
                beacon_interval_secs = it.next().and_then(|v| v.parse().ok()).unwrap_or(5)
            }
            "--user" => user = it.next().cloned(),
            "--pass" => pass = it.next().cloned(),
            "--rest-secret" => rest_secret = it.next().cloned(),
            "--ticket" => burn_tickets.push(it.next().cloned().unwrap_or_default()),
            "--state-file" => state_file = it.next().cloned(),
            _ => {
                eprintln!("unknown serve-grpc arg: {a}");
                return 2;
            }
        }
    }
    let Ok(relay_ip) = ip.parse::<IpAddr>() else {
        eprintln!("bad --ip: {ip}");
        return 2;
    };
    let Ok(host_addr) = host_ip.parse::<IpAddr>() else {
        eprintln!("bad --host-ip: {host_ip}");
        return 2;
    };
    let smol_ip = match relay_ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            smoltcp::wire::IpAddress::v4(o[0], o[1], o[2], o[3])
        }
        IpAddr::V6(_) => {
            eprintln!("serve-grpc currently requires an IPv4 --ip");
            return 2;
        }
    };
    // Embedded grpc-dc rendezvous Echo server. It binds all
    // interfaces (so startup order vs `ip addr add` does not
    // matter) but is only *advertised* at the TUN host address,
    // and the TURN server is in dedicated-upstream mode for
    // exactly that socket address: browsers reach it by allocating
    // on TURN/TCP, while every other relay destination is refused.
    let event_broker = match turn_dag_node::git_event_bus::GitEventBusBroker::open_branch(
        &event_log,
        &event_branch,
    ) {
        Ok(broker) => broker,
        Err(e) => {
            eprintln!("git event log open failed: {e}");
            return 1;
        }
    };
    // Branch-head checkpoint signer: a dedicated operator wallet,
    // persisted via --checkpoint-seed-file so the pinned signer
    // address survives restarts. Without a file it is ephemeral.
    let checkpoint_seed = match &checkpoint_seed_file {
        Some(path) => match read_seed_file(path) {
            Ok(seed) => seed,
            Err(e) => {
                eprintln!("checkpoint seed: {e}");
                return 1;
            }
        },
        None => {
            let mut seed = [0u8; 32];
            if getrandom::fill(&mut seed).is_err() {
                eprintln!("checkpoint seed: OS entropy unavailable");
                return 1;
            }
            seed
        }
    };
    let checkpoint_signer = std::sync::Arc::new(
        match turn_dag_wallet::HotWallet::generate(&checkpoint_seed) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("checkpoint signer: {e:?}");
                return 1;
            }
        },
    );
    println!(
        "checkpoint signer={} branch={event_branch}",
        hex(&checkpoint_signer.address().0)
    );
    // Beacon signer: a separate operator key for load beacons,
    // so load attestations can rotate without touching the
    // checkpoint trust anchor. Falls back to the checkpoint seed.
    let beacon_seed = match &beacon_seed_file {
        Some(path) => match read_seed_file(path) {
            Ok(seed) => seed,
            Err(e) => {
                eprintln!("beacon seed: {e}");
                return 1;
            }
        },
        None => checkpoint_seed,
    };
    let beacon_signer =
        std::sync::Arc::new(match turn_dag_wallet::HotWallet::generate(&beacon_seed) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("beacon signer: {e:?}");
                return 1;
            }
        });
    println!("beacon signer={}", hex(&beacon_signer.address().0));
    if let Some(out_path) = checkpoint_out.clone() {
        let broker_for_checkpoint = event_broker.clone();
        let signer_for_checkpoint = checkpoint_signer.clone();
        std::thread::spawn(move || {
            let mut history_seq: Option<u64> = None;
            loop {
                match broker_for_checkpoint.signed_checkpoint_with_seq(&signer_for_checkpoint) {
                    Ok((seq, bytes)) => {
                        if let Err(e) =
                            turn_dag_snapshot::publish(std::path::Path::new(&out_path), &bytes)
                        {
                            eprintln!("checkpoint {out_path}: {e}");
                        }
                        // Audit history: one immutable file per new
                        // branch-head sequence, next to the latest file.
                        if history_seq != Some(seq) {
                            let dir = std::path::Path::new(&out_path)
                                .parent()
                                .map(|p| p.join("history"))
                                .unwrap_or_else(|| std::path::PathBuf::from("history"));
                            if let Err(e) = std::fs::create_dir_all(&dir) {
                                eprintln!("create history {}: {e}", dir.display());
                            } else {
                                let file = dir.join(format!("checkpoint-{seq:020}.cbor"));
                                match file.try_exists().and_then(|exists| {
                                    if exists {
                                        Ok(())
                                    } else {
                                        turn_dag_snapshot::publish(&file, &bytes)
                                    }
                                }) {
                                    Ok(()) => history_seq = Some(seq),
                                    Err(e) => {
                                        eprintln!("checkpoint history {}: {e}", file.display())
                                    }
                                }
                                // Prune: keep the newest N history files.
                                if checkpoint_history_max > 0 {
                                    if let Ok(rd) = std::fs::read_dir(&dir) {
                                        let mut files: Vec<std::path::PathBuf> = rd
                                            .filter_map(|e| e.ok().map(|e| e.path()))
                                            .filter(|p| {
                                                p.file_name()
                                                    .map(|n| {
                                                        n.to_string_lossy()
                                                            .starts_with("checkpoint-")
                                                    })
                                                    .unwrap_or(false)
                                            })
                                            .collect();
                                        files.sort();
                                        while files.len() > checkpoint_history_max as usize {
                                            if let Err(e) = std::fs::remove_file(files.remove(0)) {
                                                eprintln!("prune checkpoint history: {e}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => eprintln!("checkpoint write failed: {e}"),
                }
                std::thread::sleep(std::time::Duration::from_secs(
                    checkpoint_interval_secs.max(1),
                ));
            }
        });
    }
    let event_stats = event_broker.stats();
    println!(
        "eventbus: git repo={event_log} branch={event_branch} replayed_seq={}",
        event_stats.last_seq
    );
    let mut grpc_services = grpc_echo::echo_services();
    grpc_services.push(event_broker.service());
    let grpc_listener = match grpc_dc::rendezvous::serve_rendezvous_with(
        &format!("0.0.0.0:{grpc_port}"),
        grpc_services,
        dc_webrtc::rendezvous::RendezvousOptions::default,
    ) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("grpc rendezvous bind failed: {e:?}");
            return 1;
        }
    };
    // Bundle the checkpoint signer pin into the descriptor so
    // browser subscribers get their trust anchor from the same
    // file as the rendezvous endpoint (no log scraping).
    let signer_hex = hex(&checkpoint_signer.address().0);
    let beacon_hex = hex(&beacon_signer.address().0);
    let descriptor = match descriptor_with_signer(
        &grpc_listener.descriptor(&host_ip).to_json(),
        &signer_hex,
        &beacon_hex,
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("descriptor signer pin: {e}");
            return 1;
        }
    };
    println!("grpc-rendezvous descriptor={descriptor}");
    println!("grpc-turn url=turn:{ip}:{turn_port}?transport=tcp");
    let mut server = turn_dag_turn::wire::TurnServer::new(relay_ip)
        .with_dedicated_upstream(std::net::SocketAddr::new(host_addr, grpc_port))
        .with_session_chain(&turn_dag_turn::AllocationPolicy::default());
    if let Some(root) = fleet_state {
        if root.is_empty()
            || user.is_some()
            || pass.is_some()
            || rest_secret.is_some()
            || !burn_tickets.is_empty()
        {
            eprintln!("--fleet-state needs a directory and exclusive authentication");
            return 2;
        }
        server = match fleet::configure(server, root.into()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("paid relay: {e}");
                return 1;
            }
        };
    } else if let Some(hex_secret) = &rest_secret {
        server = server.with_rest_auth(hex_decode(hex_secret).unwrap_or_default());
        if !burn_tickets.is_empty() {
            server = server.with_burn_tickets(burn_tickets.clone());
        }
    } else if let (Some(u), Some(p)) = (&user, &pass) {
        let mut creds = std::collections::HashMap::new();
        creds.insert(u.clone(), p.clone());
        server = server.with_auth("turn-dag", creds);
    }
    if let Some(limit) = total_quota {
        server = server.with_max_allocations(limit);
    }
    let total_quota = server.max_allocations() as u64;
    let server = match restore_wire_state(server, &state_file, "serve-grpc") {
        Ok(s) => s,
        Err(rc) => return rc,
    };
    let mut live = match turn_dag_turn::live::LiveTlsTurnServer::bind_tun_plain(
        &tun, smol_ip, 24, server, turn_port,
    ) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "serve-grpc bind tun '{tun}' failed: {e} (needs /dev/net/tun; operator must also run: ip addr add {host_ip}/24 dev {tun} && ip link set {tun} up)"
            );
            return 1;
        }
    };
    // The TUN device exists only once bind_tun_plain has opened it.
    if configure_tun {
        let cidr = format!("{host_addr}/24");
        for args in [
            &["addr", "replace", &cidr, "dev", &tun][..],
            &["link", "set", &tun, "up"][..],
        ] {
            match std::process::Command::new("ip").args(args).status() {
                Ok(status) if status.success() => {}
                result => {
                    eprintln!("serve-grpc ip {args:?} failed: {result:?}");
                    return 1;
                }
            }
        }
    }
    if let Some(path) = &descriptor_out {
        if let Err(e) =
            turn_dag_snapshot::publish(std::path::Path::new(path), descriptor.as_bytes())
        {
            eprintln!("descriptor-out write failed: {e}");
            return 1;
        }
    }
    // Signed load beacon: the operator/checkpoint signer attests
    // the live allocation count for node-index aggregation.
    if let Some(beacon_path) = beacon_out.clone() {
        let counter = live.allocation_counter();
        let signer_for_beacon = beacon_signer.clone();
        std::thread::spawn(move || loop {
            let beacon = turn_dag_node::LoadBeacon::sign(
                &signer_for_beacon,
                counter.load(std::sync::atomic::Ordering::Relaxed) as u64,
                total_quota,
                now_secs(),
            );
            if let Err(e) =
                turn_dag_snapshot::publish(std::path::Path::new(&beacon_path), &beacon.to_cbor())
            {
                eprintln!("load beacon {beacon_path}: {e}");
            }
            std::thread::sleep(std::time::Duration::from_secs(beacon_interval_secs.max(1)));
        });
        println!("load beacon: writing signed beacon every {beacon_interval_secs}s");
    }
    // Keep the gRPC listener and its git-backed broker alive for
    // the process lifetime (service handlers also hold broker Arcs).
    let _grpc_listener = grpc_listener;
    let _event_broker = event_broker;
    println!(
        "serve-grpc listening turn-tcp {ip}:{turn_port} dedicated-upstream {host_ip}:{grpc_port}"
    );
    loop {
        if let Err(e) = live.serve_once() {
            eprintln!("serve-grpc turn error: {e}");
            return 1;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

fn run(cmd: &str) -> i32 {
    match cmd {
        "--help" | "-h" | "help" => {
            println!("{HELP}");
            0
        }
        "init" => {
            let n = Node::new("node-1", 1);
            println!("node init: ok");
            println!(
                "name={} address={} bech32={}",
                n.name,
                hex(&n.address().0),
                n.address().to_bech32()
            );
            println!(
                "origin={} ledger_entries={}",
                hex(&n.address().0),
                n.ledger.len()
            );
            0
        }
        "status" => {
            let n = Node::new("node-1", 1);
            println!(
                "node status: ok address={} origin={} ledger_entries={}",
                hex(&n.address().0),
                hex(&n.ledger.origin().0),
                n.ledger.len()
            );
            0
        }
        "stack" => {
            use turn_dag_turn::stack::UserSpaceStack;
            use turn_dag_turn::TURN_PORT;
            let s = UserSpaceStack::new(smoltcp::wire::IpAddress::v4(10, 0, 0, 1), 24, TURN_PORT);
            println!(
                "smoltcp virtual stack: ok udp_port={} tcp_via_smoltcp=true kernel_tcp=false",
                TURN_PORT
            );
            println!(
                "udp_handle={:?} tcp_handle={:?} tx_queue={}",
                s.udp_handle,
                s.tcp_handle,
                s.device.tx_queue.len()
            );
            0
        }
        "mint" | "transfer" | "burn" | "relaypass" | "demo" => flow(cmd),
        _ => {
            eprintln!("unknown command: {cmd}\n{HELP}");
            2
        }
    }
}

/// `status [--state-file FILE] [--seed-byte N]`: with a state
/// file, report the persisted ledger (entries + redeemed burns)
/// instead of a fresh in-process node.
fn status_cmd(args: &[String]) -> i32 {
    let Some(path) = arg_val(args, "--state-file") else {
        return run("status");
    };
    let seed_byte: u8 = arg_val(args, "--seed-byte")
        .and_then(|v| v.parse().ok())
        .unwrap_or(9);
    let node = match Node::load_or_new_state(
        "node-1",
        turn_dag_node::wallet(seed_byte),
        std::path::Path::new(&path),
    ) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("status: load state: {e}");
            return 1;
        }
    };
    println!(
        "node status: ok address={} origin={} ledger_entries={} redeemed_burns={} state_file={}",
        hex(&node.address().0),
        hex(&node.ledger.origin().0),
        node.ledger.len(),
        node.ledger.redeemed_count(),
        path
    );
    0
}

/// Flow commands with durable state: load the node from
/// `--state-file` (fresh when absent), run the flow, and save the
/// ledger + ticket registry back on success. Without the flag the
/// historical in-process demo behavior is kept.
fn flow_stateful(cmd: &str, args: &[String]) -> i32 {
    let Some(path) = arg_val(args, "--state-file") else {
        return flow(cmd);
    };
    let _lock = match turn_dag_snapshot::writer_lock(std::path::Path::new(&path)) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("{cmd}: lock state {path}: {e}");
            return 1;
        }
    };
    let mut node = match Node::load_or_new_state(
        "relay-1",
        turn_dag_node::wallet(9),
        std::path::Path::new(&path),
    ) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("{cmd}: load state: {e}");
            return 1;
        }
    };
    let mut output = String::new();
    let rc = flow_with(cmd, &mut node, &mut output);
    if rc == 0 {
        if let Err(e) = node.save_state(std::path::Path::new(&path)) {
            eprintln!("{cmd}: save state: {e}");
            return 1;
        }
        print!("{output}");
        println!(
            "state saved: file={path} ledger_entries={}",
            node.ledger.len()
        );
    }
    rc
}

fn flow(cmd: &str) -> i32 {
    let mut node = Node::new("relay-1", 9);
    let mut output = String::new();
    let rc = flow_with(cmd, &mut node, &mut output);
    print!("{output}");
    rc
}

fn flow_with(cmd: &str, node: &mut Node, output: &mut String) -> i32 {
    use std::fmt::Write;
    // One origin node (relay-1) plus two user wallets. Coins are
    // bound to relay-1's ledger: minted, transferred, and burned
    // there serially - no bond, no voting, no DAG.
    let alice_wallet = wallet(1);
    let bob = wallet(2);
    writeln!(
        output,
        "node: origin={} ledger_entries={}",
        hex(&node.address().0),
        node.ledger.len()
    )
    .unwrap();
    let (eid, mint_h) = match node.mint_for(&alice_wallet, 1, 1_000) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mint failed: {e}");
            return 1;
        }
    };
    writeln!(
        output,
        "mint: element={} entry={} owner={}",
        hex(&eid.0),
        hex(&mint_h),
        hex(&alice_wallet.address().0)
    )
    .unwrap();
    if cmd == "mint" {
        return 0;
    }
    let (eid_t, _) = match node.mint_for(&alice_wallet, 1, 1_010) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mint2: {e}");
            return 1;
        }
    };
    let (eid_b, _) = match node.mint_for(&alice_wallet, 1, 1_020) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mint3: {e}");
            return 1;
        }
    };
    let send_h = match node.transfer(eid_t, &alice_wallet, bob.address()) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("transfer: {e}");
            return 1;
        }
    };
    writeln!(
        output,
        "transfer: element={} entry={} owner_now={}",
        hex(&eid_t.0),
        hex(&send_h),
        hex(&node
            .ledger
            .record(&eid_t)
            .map(|r| r.owner.0)
            .unwrap_or([0; 20]))
    )
    .unwrap();
    if cmd == "transfer" {
        return 0;
    }
    let receipt = match node.burn(eid_b, &alice_wallet) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("burn: {e}");
            return 1;
        }
    };
    writeln!(
        output,
        "burn: element={} receipt={} seq={} origin_signed={}",
        hex(&eid_b.0),
        hex(&receipt.entry_hash),
        receipt.seq,
        receipt.verify_signature()
    )
    .unwrap();
    if cmd == "burn" {
        return 0;
    }
    let client: IpAddr = "203.0.113.10".parse().unwrap();
    let peer: IpAddr = "203.0.113.20".parse().unwrap();
    // Real wall-clock expiry: the printed credential must be usable
    // against a live serve-udp relay for its full 120s lifetime.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(2_000);
    match node.relay_pass(&receipt, &alice_wallet, client, peer, now) {
        Ok(c) => {
            writeln!(
                output,
                "relaypass: ticket={} username={} expires_at={} max_bps={} byte_cap={}",
                c.ticket_id, c.username, c.expires_at, c.max_bps, c.byte_cap
            )
            .unwrap();
            writeln!(output,
                "serve-udp: pass --rest-secret <issuer-secret-hex> --ticket {} to relay for this burn (ticket is valid only because the burn is recorded at this origin node)",
                c.ticket_id
            ).unwrap();
            0
        }
        Err(e) => {
            eprintln!("relaypass failed: {e:?}");
            1
        }
    }
}

fn read_seed_file(path: &str) -> Result<[u8; 32], String> {
    let data = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let hex = String::from_utf8(data).map_err(|e| format!("seed file not UTF-8: {e}"))?;
    let hex = hex.trim();
    let bytes = hex_decode(hex).ok_or_else(|| "seed file is not hex".to_string())?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("seed must be 32 bytes, got {len}"))
}

fn keygen(args: &[String]) -> i32 {
    let mut out = "seed.hex".to_string();
    let mut backup_path: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out = it.next().cloned().unwrap_or_default(),
            "--backup" => backup_path = it.next().cloned(),
            _ => {
                eprintln!("unknown keygen arg: {a}");
                return 2;
            }
        }
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy");
    // Owner-only file: 0600 on Unix.
    {
        use std::os::unix::fs::PermissionsExt;
        let hex = hex(&seed);
        std::fs::write(&out, format!("{hex}\n")).unwrap_or_else(|e| {
            eprintln!("write seed file: {e}");
            std::process::exit(1)
        });
        #[cfg(unix)]
        let _ = std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600));
    }
    let wallet = turn_dag_node::wallet(0);
    let _ = wallet;
    println!("seed written (0600) to {out}");
    if let Some(bp) = backup_path {
        let kem = turn_dag_wallet::KemKeypair::generate(&seed);
        let blob = turn_dag_wallet::seed_backup_encrypt(kem.encapsulation_key(), &seed)
            .unwrap_or_else(|e| {
                eprintln!("encrypt backup: {e:?}");
                std::process::exit(1)
            });
        std::fs::write(&bp, hex(&blob)).unwrap_or_else(|e| {
            eprintln!("write backup: {e}");
            std::process::exit(1)
        });
        println!("kem backup written to {bp} (store your decapsulation seed separately)");
    }
    0
}

fn backup(args: &[String]) -> i32 {
    let mut seed_file = String::new();
    let mut out = "backup.hex".to_string();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--seed-file" => seed_file = it.next().cloned().unwrap_or_default(),
            "--out" => out = it.next().cloned().unwrap_or_default(),
            _ => {
                eprintln!("unknown backup arg: {a}");
                return 2;
            }
        }
    }
    let Ok(seed) = read_seed_file(&seed_file) else {
        eprintln!("cannot read seed file");
        return 1;
    };
    let kem = turn_dag_wallet::KemKeypair::generate(&seed);
    let blob = match turn_dag_wallet::seed_backup_encrypt(kem.encapsulation_key(), &seed) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("encrypt: {e:?}");
            return 1;
        }
    };
    if let Err(e) = std::fs::write(&out, hex(&blob)) {
        eprintln!("write backup: {e}");
        return 1;
    }
    println!("backup written to {out}");
    0
}

fn recover(args: &[String]) -> i32 {
    let mut backup_path = String::new();
    let mut seed_file = "recovered-seed.hex".to_string();
    let mut kem_seed_file = String::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--backup" => backup_path = it.next().cloned().unwrap_or_default(),
            "--seed-file" => seed_file = it.next().cloned().unwrap_or_default(),
            "--kem-seed-file" => kem_seed_file = it.next().cloned().unwrap_or_default(),
            _ => {
                eprintln!("unknown recover arg: {a}");
                return 2;
            }
        }
    }
    let hexs = match std::fs::read_to_string(&backup_path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("read backup: {e}");
            return 1;
        }
    };
    let blob = hex_decode(hexs.trim()).unwrap_or_default();
    // Recovery needs the same decapsulation key (derived from the seed
    // file or stored separately); use the seed file if present, else
    // attempt with the default demo seed and report failure honestly.
    let kem_seed_file = if kem_seed_file.is_empty() {
        // Default: the keygen seed file next to this command's cwd.
        "seed.hex".to_string()
    } else {
        kem_seed_file
    };
    let kem_seed_file = kem_seed_file.as_str();
    match read_seed_file(kem_seed_file) {
        Ok(s) => {
            let kem = turn_dag_wallet::KemKeypair::generate(&s);
            match kem.decrypt_seed(&blob) {
                Ok(seed) => {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &seed_file,
                        std::fs::Permissions::from_mode(0o600),
                    );
                    if let Err(e) = std::fs::write(&seed_file, format!("{}\n", hex(&seed))) {
                        eprintln!("write recovered seed: {e}");
                        return 1;
                    }
                    println!("recovered seed to {seed_file} (0600)");
                    0
                }
                Err(e) => {
                    eprintln!("decrypt failed: {e:?}");
                    1
                }
            }
        }
        Err(_) => {
            eprintln!("need decapsulation seed file '{kem_seed_file}' to recover");
            1
        }
    }
}
