//! Sizes and CPU time of the binary peer encoding (`wire=1`) against plain JSON, on real blocks.
//!
//! cargo run --release -p veylon-node --example wire_bench -- http://127.0.0.1:9546 --blocks 48724,29804 --range 100000:1000
//!
//! Read only: it asks a node for blocks with plain GET requests and measures them here.

use std::io::Write;
use std::time::{Duration, Instant};
use veylon_crypto::mldsa::SigningKey;
use veylon_net::wire::{self, KeyCache};
use veylon_types::{transfer_msg, PowBlock, Tx};

#[derive(Default, Clone, Copy)]
struct Row {
    json: usize,
    json_gz: usize,
    wire: usize,
    wire_gz: usize,
    gzip_us: f64,
    encode_us: f64,
    wire_gzip_us: f64,
    decode_us: f64,
}

impl Row {
    fn add(&mut self, r: &Row) {
        self.json += r.json;
        self.json_gz += r.json_gz;
        self.wire += r.wire;
        self.wire_gz += r.wire_gz;
        self.gzip_us += r.gzip_us;
        self.encode_us += r.encode_us;
        self.wire_gzip_us += r.wire_gzip_us;
        self.decode_us += r.decode_us;
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Mean time of `f` over `n` runs, in microseconds.
fn timed<T>(n: u32, mut f: impl FnMut() -> T) -> (T, f64) {
    let t = Instant::now();
    let mut out = f();
    for _ in 1..n {
        out = std::hint::black_box(f());
    }
    (out, t.elapsed().as_secs_f64() * 1e6 / n as f64)
}

fn measure(json: &[u8], keys: Option<&KeyCache>, n: u32) -> Row {
    let k = keys.map(|c| (c, Duration::ZERO));
    let (json_gz, gzip_us) = timed(n, || gzip(json));
    let ((packed, _), encode_us) = timed(n, || wire::encode(json, k).expect("encode"));
    let (packed_gz, wire_gzip_us) = timed(n, || gzip(&packed));
    let ((back, _), decode_us) = timed(n, || wire::decode(&packed, 64 << 20, keys).expect("decode"));
    assert!(back == json, "the message did not come back byte for byte");
    Row { json: json.len(), json_gz: json_gz.len(), wire: packed.len(), wire_gz: packed_gz.len(), gzip_us, encode_us, wire_gzip_us, decode_us }
}

fn print(name: &str, r: &Row) {
    println!(
        "| {name} | {} | {} | {} | {} | {:.0} | {:.0} | {:.0} | {:.0} |",
        r.json, r.json_gz, r.wire, r.wire_gz, r.gzip_us, r.encode_us, r.wire_gzip_us, r.decode_us
    );
}

fn header(title: &str) {
    println!("\n{title}");
    println!("| message | JSON B | JSON gzip B | binary B | binary gzip B | gzip JSON µs | encode µs | gzip binary µs | decode µs |");
    println!("|---|---|---|---|---|---|---|---|---|");
}

fn blocks(node: &str, from: u64, limit: u64) -> Vec<PowBlock> {
    let (st, body) = veylon_net::request(node, "GET", &format!("/p2p/pow/blocks?from={from}&limit={limit}"), None, Duration::from_secs(120)).expect("node");
    assert_eq!(st, 200, "HTTP {st}");
    serde_json::from_slice(&body).expect("blocks")
}

/// A transfer signed with a real ML-DSA-65 key, as it travels between nodes.
fn transfer() -> (Vec<u8>, Vec<u8>) {
    let key = SigningKey::from_seed(&[7u8; 32]);
    let (to, amount, fee, nonce) = ([9u8; 32], 125_000_000u64, 10_000u64, 3u64);
    let from_pk = key.public_key().to_vec();
    let sig = key.sign(&transfer_msg("veylon-mainnet", &from_pk, &to, amount, fee, nonce));
    let tx = Tx::Transfer { from_pk: from_pk.clone(), to, amount, fee, nonce, sig };
    let msg = serde_json::json!({"from": "http://203.0.113.10:9546", "tx": tx});
    (serde_json::to_vec(&msg).unwrap(), from_pk)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let node = args.first().expect("usage: wire_bench <node url> [--blocks h,h] [--range from:count]").clone();
    let option = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();

    header("Transfer (gossip message, real ML-DSA-65 key and signature)");
    let (msg, pk) = transfer();
    print("first time, full key", &measure(&msg, None, 200));
    let mut known = KeyCache::default();
    known.remember(&pk);
    print("key already known (32-byte reference)", &measure(&msg, Some(&known), 200));
    let alone = serde_json::to_vec(&serde_json::from_slice::<serde_json::Value>(&msg).unwrap()["tx"]).unwrap();
    print("the transaction alone, key already known", &measure(&alone, Some(&known), 200));

    if let Some(list) = option("--blocks") {
        header("Real blocks and transactions");
        for h in list.split(',').filter_map(|x| x.trim().parse::<u64>().ok()) {
            let got = blocks(&node, h, 1);
            let block = &got[0];
            print(&format!("block {h} ({} tx)", block.txs.len()), &measure(&serde_json::to_vec(&got).unwrap(), None, 20));
            let mut seen = vec![];
            for tx in &block.txs {
                let name = tx.kind();
                if matches!(tx, Tx::Coinbase { .. }) || seen.contains(&name) {
                    continue;
                }
                print(&format!("block {h}: one {name}"), &measure(&serde_json::to_vec(tx).unwrap(), None, 20));
                seen.push(name);
            }
        }
    }

    for range in args.windows(2).filter(|w| w[0] == "--range").map(|w| w[1].clone()) {
        let (from, count) = range.split_once(':').map(|(a, b)| (a.parse::<u64>().unwrap(), b.parse::<u64>().unwrap())).expect("from:count");
        let mut total = Row::default();
        let (mut at, mut got, mut shielded) = (from, 0u64, 0usize);
        while got < count {
            // the same batches a syncing node asks for
            let batch = blocks(&node, at, (count - got).min(100));
            if batch.is_empty() {
                break;
            }
            at = batch.last().unwrap().header.height + 1;
            got += batch.len() as u64;
            shielded += batch.iter().flat_map(|b| &b.txs).filter(|t| matches!(t, Tx::Shielded { .. })).count();
            total.add(&measure(&serde_json::to_vec(&batch).unwrap(), None, 3));
        }
        header(&format!("{got} blocks from height {from} ({shielded} shielded transactions)"));
        print("all", &total);
    }
}
