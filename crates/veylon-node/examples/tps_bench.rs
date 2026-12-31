//! Transfers per second on a running local test network (never on mainnet).
//!
//!   tps_bench keygen <key.json>                     a throwaway test account and its address
//!   tps_bench run <send-node> <count-node> <key.json> <chain id> <count>
//!
//! `run` signs `count` transfers ahead of time, hands them to one node and reads the blocks of
//! another one, so the number includes passing them on between nodes. It counts only what is
//! inside blocks. scripts/measure-numbers.py starts the network and calls it.

use std::time::{Duration, Instant};
use veylon_crypto::hash::{from_hex32, random32, to_hex};
use veylon_crypto::keys::{AddrNet, WalletKeys};
use veylon_types::{transfer_msg, Tx};

fn die(text: String) -> ! {
    eprintln!("tps_bench: {text}");
    std::process::exit(1)
}

fn call(node: &str, method: &str, path: &str, body: Option<&[u8]>) -> (u16, serde_json::Value) {
    let (status, data) = veylon_net::request(node, method, path, body, Duration::from_secs(60)).unwrap_or_else(|e| die(format!("{node}{path}: {e}")));
    let value = serde_json::from_slice(&data).unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&data).into_owned()));
    (status, value)
}

fn get(node: &str, path: &str) -> serde_json::Value {
    let (status, v) = call(node, "GET", path, None);
    if status != 200 {
        die(format!("{path}: HTTP {status} {v}"));
    }
    v
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") if args.len() == 2 => {
            let seed = random32();
            let address = WalletKeys::from_seed(seed).address().encode_for(AddrNet::Testnet);
            let out = serde_json::json!({"seed": to_hex(&seed), "address": address});
            std::fs::write(&args[1], out.to_string()).unwrap_or_else(|e| die(e.to_string()));
            println!("{address}");
        }
        Some("run") if args.len() == 6 => run(&args[1], &args[2], &args[3], &args[4], args[5].parse().unwrap_or_else(|_| die("bad count".into()))),
        _ => die("usage: keygen <key.json> | run <send-node> <count-node> <key.json> <chain id> <count>".into()),
    }
}

fn run(send: &str, count_at: &str, key_file: &str, chain_id: &str, count: u64) {
    if chain_id == "veylon-mainnet" {
        die("this is a load test, it never runs on mainnet".into());
    }
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(key_file).unwrap_or_else(|e| die(e.to_string()))).unwrap_or_else(|e| die(e.to_string()));
    let seed = from_hex32(file["seed"].as_str().unwrap_or("")).unwrap_or_else(|_| die("bad key file".into()));
    let wallet = WalletKeys::from_seed(seed);
    let account = get(send, &format!("/api/account/{}", to_hex(&wallet.account_id())));
    let balance = account["available"].as_u64().unwrap_or(0);
    let nonce = account["nonce"].as_u64().unwrap_or(0);
    let fee_floor = get(send, "/api/status")["congestion"]["min_fee_now"].as_u64().unwrap_or(1).max(1);
    // the queue asks up to 16 times the minimum fee once it is long, so offer that from the start
    let (amount, fee) = (1u64, fee_floor.saturating_mul(16));
    if balance < count.saturating_mul(amount + fee) {
        die(format!("not enough test coins: {balance}, need {}; mine longer", count * (amount + fee)));
    }

    let key = &wallet.account;
    let from_pk = key.public_key().to_vec();
    let to = random32();
    let t = Instant::now();
    let txs: Vec<Vec<u8>> = (0..count)
        .map(|i| {
            let sig = key.sign(&transfer_msg(chain_id, &from_pk, &to, amount, fee, nonce + i));
            serde_json::to_vec(&Tx::Transfer { from_pk: from_pk.clone(), to, amount, fee, nonce: nonce + i, sig }).unwrap()
        })
        .collect();
    let sign_ms = t.elapsed().as_secs_f64() * 1e3 / count as f64;

    let start_height = get(count_at, "/api/status")["height"].as_u64().unwrap_or(0);
    let t = Instant::now();
    let mut refused = 0u64;
    for body in &txs {
        let (status, v) = call(send, "POST", "/api/submit", Some(body));
        if status != 200 {
            refused += 1;
            if refused <= 3 {
                eprintln!("refused: HTTP {status} {v}");
            }
        }
    }
    let submit_s = t.elapsed().as_secs_f64();
    let want = count - refused;

    // count what arrives in the blocks of the other node
    let deadline = Instant::now() + Duration::from_secs(60 + count / 10);
    let (mut next, mut seen, mut full_blocks) = (start_height + 1, 0u64, 0u64);
    let mut times: Vec<(u64, u64)> = vec![]; // (block time in ms, transfers in it)
    let mut before = None;
    while seen < want && Instant::now() < deadline {
        let height = get(count_at, "/api/status")["height"].as_u64().unwrap_or(0);
        if next > height {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        let block = get(count_at, &format!("/api/block/{next}"));
        let n = block["txs"].as_array().map(|a| a.iter().filter(|t| t["kind"] == "transfer").count() as u64).unwrap_or(0);
        let ts = block["timestamp_ms"].as_u64().unwrap_or(0);
        if n > 0 {
            if times.is_empty() {
                before = get(count_at, &format!("/api/block/{}", next - 1))["timestamp_ms"].as_u64();
            }
            times.push((ts, n));
            seen += n;
            if n >= 500 {
                full_blocks += 1;
            }
        }
        next += 1;
    }
    if times.is_empty() {
        die("no transfer reached a block".into());
    }
    // the time the blocks cover: from the block before the first one to the last one
    let first = before.unwrap_or(times[0].0);
    let span_s = (times.last().unwrap().0.saturating_sub(first)) as f64 / 1000.0;
    let out = serde_json::json!({
        "sent": count, "refused": refused, "in_blocks": seen, "blocks": times.len(), "full_blocks": full_blocks,
        "most_in_a_block": times.iter().map(|b| b.1).max().unwrap_or(0),
        "seconds": span_s, "tps": if span_s > 0.0 { seen as f64 / span_s } else { 0.0 },
        "sign_ms_each": sign_ms, "submit_seconds": submit_s,
    });
    println!("{out}");
}
