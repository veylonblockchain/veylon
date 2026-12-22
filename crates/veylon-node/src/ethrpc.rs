//! E1: read-only Ethereum-compatible JSON-RPC (eth_* / net_* / web3_*) over the Veylon PoW chain.
//!
//! Isolated adapter: it only READS the chain (no consensus change, no signing, no keys). Mapping
//! rules (documented for wallet/tool authors):
//! * Quantities are 0x-prefixed minimal hex (JSON-RPC / Ethereum spec), data is 0x + 64 hex.
//! * Veylon accounts are 32-byte ids (0x + 64 hex), not 20-byte Ethereum addresses; a 20-byte
//!   address is rejected with -32602 (there is no mapping, so returning 0 would be a lie).
//! * VEY has 9 decimals; balances / values are scaled by 10^9 to 18-decimal base units so
//!   Ethereum tools display the correct VEY amount.
//! * Veylon L1 has no gas: gasLimit/gasUsed are 0x0 and eth_gasPrice returns the minimum flat
//!   transaction fee (18-decimal units).
//! * Only the current state is kept, so eth_getBalance supports latest/pending/safe/finalized or
//!   the current height; older heights return -32602.
//! * Privileged namespaces (admin_, debug_, personal_, miner_, txpool_, engine_, clique_) and
//!   any state-changing eth_ method are rejected with -32601.
use serde_json::{json, Value};
use veylon_chain::PowChain;
use veylon_crypto::hash::{from_hex32, to_hex, H256};
use veylon_types::Tx;

pub const ETH_METHODS: &[&str] = &["eth_chainId", "net_version", "web3_clientVersion", "eth_blockNumber", "eth_getBalance", "eth_getBlockByNumber", "eth_getBlockByHash", "eth_getTransactionByHash", "eth_gasPrice", "eth_syncing", "eth_call", "eth_getCode", "eth_getLogs", "eth_getTransactionReceipt"];
/// Explicit post-quantum caveat for ECDSA-signed submission methods.
pub const PQ_CAVEAT: &str = "Veylon accepts only post-quantum (ML-DSA-65) signed transactions: ECDSA/secp256k1 raw transactions are rejected by design. Deploy/call EVM contracts with 'veylon-wallet evm-deploy / evm-call' (submitted via veylon_submitTx)";
const PRIVILEGED: &[&str] = &["admin_", "debug_", "personal_", "miner_", "txpool_", "engine_", "clique_"];
/// 10^9: nano-VEY (9 decimals) -> 18-decimal base units.
const SCALE: u128 = 1_000_000_000;

pub type RpcErr = (i64, String);

pub fn is_eth_method(m: &str) -> bool {
    m.starts_with("eth_") || m.starts_with("net_") || m.starts_with("web3_") || PRIVILEGED.iter().any(|p| m.starts_with(p))
}

pub fn qty(v: u128) -> String {
    format!("0x{v:x}")
}
fn data32(h: &H256) -> String {
    format!("0x{}", to_hex(h))
}

/// Numeric EIP-155 chain id: fixed for the public networks, hash-derived (31 bits) otherwise.
pub fn eth_chain_id(chain_id: &str) -> u64 {
    debug_assert_eq!(veylon_types::evm_chain_id(chain_id), eth_chain_id_inner(chain_id));
    veylon_types::evm_chain_id(chain_id)
}
fn eth_chain_id_inner(chain_id: &str) -> u64 {
    match chain_id {
        c if c.contains("mainnet") => 0x5645_0001,
        c if c.contains("testnet-v2") => 0x5645_0002,
        c => {
            let h = veylon_crypto::hash::hash("veylon.eth.chainid.v1", &[c.as_bytes()]);
            0x4000_0000 | (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as u64 & 0x3fff_ffff)
        }
    }
}

fn parse_qty(s: &str) -> Result<u64, RpcErr> {
    let h = s.strip_prefix("0x").ok_or((-32602, format!("invalid quantity '{s}' (expected 0x-hex)")))?;
    if h.is_empty() || h.len() > 16 {
        return Err((-32602, format!("invalid quantity '{s}'")));
    }
    u64::from_str_radix(h, 16).map_err(|_| (-32602, format!("invalid quantity '{s}'")))
}

fn block_tag(c: &PowChain, v: Option<&Value>) -> Result<u64, RpcErr> {
    match v.and_then(|x| x.as_str()).unwrap_or("latest") {
        "latest" | "pending" | "safe" | "finalized" => Ok(c.height()),
        "earliest" => Ok(0),
        s => parse_qty(s),
    }
}

fn parse_hash(v: Option<&Value>) -> Result<H256, RpcErr> {
    let s = v.and_then(|x| x.as_str()).ok_or((-32602, "missing 32-byte hash param".to_string()))?;
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.len() != 64 {
        return Err((-32602, "hash must be 0x + 64 hex chars".into()));
    }
    from_hex32(h).map_err(|_| (-32602, "invalid hex hash".to_string()))
}

fn tx_obj(tx: &Tx, block: Option<(&H256, u64, usize)>) -> Value {
    let (from, to, value, nonce) = match tx {
        Tx::Transfer { from_pk, to, amount, nonce, .. } => (Some(veylon_crypto::keys::account_id(from_pk)), Some(*to), *amount as u128 * SCALE, *nonce),
        Tx::DomainRegister { owner_pk, price, nonce, .. } => (Some(veylon_crypto::keys::account_id(owner_pk)), None, *price as u128 * SCALE, *nonce),
        Tx::DomainSubdomain { owner_pk, nonce, .. } => (Some(veylon_crypto::keys::account_id(owner_pk)), None, 0, *nonce),
        Tx::Unshield { bundle, to } => (None, Some(*to), bundle.public_out as u128 * SCALE, 0),
        _ => (None, None, 0, 0),
    };
    let fee = match tx {
        Tx::Transfer { fee, .. } | Tx::DomainRegister { fee, .. } | Tx::DomainSubdomain { fee, .. } => *fee,
        t => t.bundle().map(|b| b.fee).unwrap_or(0),
    };
    json!({
        "hash": data32(&tx.hash()),
        "blockHash": block.map(|b| data32(b.0)),
        "blockNumber": block.map(|b| qty(b.1 as u128)),
        "transactionIndex": block.map(|b| qty(b.2 as u128)),
        "from": from.map(|f| data32(&f)),
        "to": to.map(|t| data32(&t)),
        "value": qty(value),
        "nonce": qty(nonce as u128),
        "gas": "0x0",
        "gasPrice": qty(fee as u128 * SCALE),
        "input": "0x",
        "type": "0x0",
        "veylonKind": tx.kind(),
    })
}

fn block_obj(c: &PowChain, b: &veylon_types::PowBlock, full: bool) -> Value {
    let h = b.hash();
    let txs: Vec<Value> = if full {
        b.txs.iter().enumerate().map(|(i, t)| tx_obj(t, Some((&h, b.header.height, i)))).collect()
    } else {
        b.txs.iter().map(|t| json!(data32(&t.hash()))).collect()
    };
    let _ = c;
    json!({
        "number": qty(b.header.height as u128),
        "hash": data32(&h),
        "parentHash": data32(&b.header.parent),
        "nonce": format!("0x{:016x}", b.header.nonce),
        "timestamp": qty((b.header.timestamp_ms / 1000) as u128),
        "difficulty": qty(b.header.difficulty as u128),
        "size": qty(serde_json::to_vec(b).map(|x| x.len()).unwrap_or(0) as u128),
        "gasLimit": "0x0",
        "gasUsed": "0x0",
        "miner": Value::Null,
        "extraData": "0x",
        "uncles": [],
        "transactions": txs,
    })
}

fn parse_addr20(v: Option<&Value>) -> Result<[u8; 20], String> {
    let s = v.and_then(|x| x.as_str()).ok_or("missing 20-byte address")?;
    let b = hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "invalid hex address")?;
    b.try_into().map_err(|_| "EVM contract address must be 0x + 40 hex chars".to_string())
}
fn parse_data(v: Option<&Value>) -> Result<Vec<u8>, String> {
    match v.and_then(|x| x.as_str()) {
        None => Ok(vec![]),
        Some(s) => hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "invalid hex data".into()),
    }
}
fn log_obj(c: &PowChain, l: &veylon_state::EvmLog) -> Value {
    json!({
        "address": l.address,
        "topics": l.topics,
        "data": l.data,
        "blockNumber": qty(l.block_height as u128),
        "blockHash": c.block_at(l.block_height).map(|b| data32(&b.hash())),
        "transactionHash": l.tx_hash,
        "logIndex": qty(l.log_index as u128),
        "removed": false,
    })
}

/// Dispatch one eth-namespace method. Ok(result) or Err((code, message)).
pub fn handle(c: &PowChain, mempool: &[Tx], method: &str, params: &Value) -> Result<Value, RpcErr> {
    if PRIVILEGED.iter().any(|p| method.starts_with(p)) {
        return Err((-32601, format!("method not found: {method} (privileged namespaces are disabled on Veylon RPC: read-only + signed-tx submission only)")));
    }
    let p = |i: usize| params.get(i);
    match method {
        "eth_chainId" => Ok(json!(qty(eth_chain_id(&c.genesis.chain_id) as u128))),
        "net_version" => Ok(json!(eth_chain_id(&c.genesis.chain_id).to_string())),
        "web3_clientVersion" => Ok(json!(format!("Veylon/v{}/rust", env!("CARGO_PKG_VERSION")))),
        "eth_blockNumber" => Ok(json!(qty(c.height() as u128))),
        "eth_syncing" => Ok(json!(false)),
        "eth_gasPrice" => Ok(json!(qty(c.state.params.min_fee as u128 * SCALE))),
        "eth_getBalance" => {
            let a = p(0).and_then(|x| x.as_str()).ok_or((-32602, "missing account param".to_string()))?;
            let hex = a.strip_prefix("0x").unwrap_or(a);
            if hex.len() == 40 {
                return Err((-32602, "20-byte Ethereum addresses do not exist on Veylon: use the 32-byte account id (0x + 64 hex)".into()));
            }
            if hex.len() != 64 {
                return Err((-32602, "account must be 0x + 64 hex chars".into()));
            }
            let id = from_hex32(hex).map_err(|_| (-32602, "invalid hex account".to_string()))?;
            let h = block_tag(c, p(1))?;
            if h != c.height() {
                return Err((-32602, format!("historical state is not kept: only the current height {} is supported", c.height())));
            }
            let bal = c.state.accounts.get(&c.state.resolve_account(&id)).map(|x| x.available).unwrap_or(0);
            Ok(json!(qty(bal as u128 * SCALE)))
        }
        "eth_getBlockByNumber" => {
            let h = block_tag(c, p(0))?;
            let full = p(1).and_then(|x| x.as_bool()).unwrap_or(false);
            Ok(c.block_at(h).map(|b| block_obj(c, b, full)).unwrap_or(Value::Null))
        }
        "eth_getBlockByHash" => {
            let h = parse_hash(p(0))?;
            let full = p(1).and_then(|x| x.as_bool()).unwrap_or(false);
            // only blocks on the best chain are returned (side-branch blocks are not "canonical")
            Ok(c.get(&h).map(|e| &e.block).filter(|b| c.block_at(b.header.height).map(|x| x.hash()) == Some(h)).map(|b| block_obj(c, b, full)).unwrap_or(Value::Null))
        }
        "eth_getTransactionByHash" => {
            let h = parse_hash(p(0))?;
            if let Some(t) = mempool.iter().find(|t| t.hash() == h) {
                return Ok(tx_obj(t, None));
            }
            let tip = c.height();
            for height in (tip.saturating_sub(5_000).max(1)..=tip).rev() {
                if let Some(b) = c.block_at(height) {
                    if let Some(i) = b.txs.iter().position(|t| t.hash() == h) {
                        return Ok(tx_obj(&b.txs[i], Some((&b.hash(), height, i))));
                    }
                }
            }
            Ok(Value::Null)
        }
        "eth_sendRawTransaction" | "eth_sendTransaction" | "eth_sign" | "eth_signTransaction" => Err((-32601, format!("method not found: {method}. {PQ_CAVEAT}"))),
        "eth_call" => {
            let o = p(0).ok_or((-32602, "missing call object".to_string()))?;
            let to = parse_addr20(o.get("to")).map_err(|e| (-32602, e))?;
            let from = match o.get("from") {
                Some(f) if !f.is_null() => parse_addr20(Some(f)).map_err(|e| (-32602, e))?,
                _ => [0u8; 20],
            };
            let data = parse_data(o.get("data").or(o.get("input"))).map_err(|e| (-32602, e))?;
            let gas = match o.get("gas").and_then(|g| g.as_str()) {
                Some(g) => parse_qty(g)?,
                None => 10_000_000,
            };
            let h = block_tag(c, p(1))?;
            if h != c.height() {
                return Err((-32602, format!("historical state is not kept: only the current height {} is supported", c.height())));
            }
            let r = c.state.evm_view_call(from, to, data, gas).map_err(|e| (-32000, e))?;
            if !r.success {
                return Err((3, format!("execution reverted ({}) 0x{}", r.status_detail, hex::encode(&r.output))));
            }
            Ok(json!(format!("0x{}", hex::encode(&r.output))))
        }
        "eth_getCode" => {
            let a = parse_addr20(p(0)).map_err(|e| (-32602, e))?;
            let code = c.state.evm.accounts.get(&a).map(|x| x.code.clone()).unwrap_or_default();
            Ok(json!(format!("0x{}", hex::encode(code))))
        }
        "eth_getLogs" => {
            let f = p(0).cloned().unwrap_or(json!({}));
            let from = block_tag(c, f.get("fromBlock").or(Some(&json!("earliest"))))?;
            let to = block_tag(c, f.get("toBlock"))?;
            if to < from || to - from > 100_000 {
                return Err((-32602, "invalid or too large block range (max 100000)".into()));
            }
            let addr = f.get("address").and_then(|a| a.as_str()).map(|s| s.to_ascii_lowercase());
            let t0 = f.get("topics").and_then(|t| t.get(0)).and_then(|t| t.as_str()).map(|s| s.to_ascii_lowercase());
            let logs = c.state.evm_logs(from, to, addr.as_deref(), t0.as_deref());
            Ok(json!(logs.iter().map(|l| log_obj(c, l)).collect::<Vec<_>>()))
        }
        "eth_getTransactionReceipt" => {
            let h = parse_hash(p(0))?;
            let Some(r) = c.state.evm_receipts.get(&h) else { return Ok(Value::Null) };
            Ok(json!({
                "transactionHash": r.tx_hash,
                "blockNumber": qty(r.block_height as u128),
                "blockHash": c.block_at(r.block_height).map(|b| data32(&b.hash())),
                "from": r.from,
                "to": r.to,
                "contractAddress": r.contract_address,
                "status": qty(r.status as u128),
                "gasUsed": qty(r.gas_used as u128),
                "cumulativeGasUsed": qty(r.gas_used as u128),
                "effectiveGasPrice": qty(veylon_types::EVM_GAS_PRICE_VEILS as u128 * SCALE),
                "logs": r.logs.iter().map(|l| log_obj(c, l)).collect::<Vec<_>>(),
                "type": "0x0",
                "veylonFeeVeils": r.fee,
                "veylonStatusDetail": r.status_detail,
                "signature": "ML-DSA-65 (post-quantum)",
            }))
        }
        m => Err((-32601, format!("method not found: {m} (supported read-only eth methods: {}; Veylon transactions are post-quantum signed, submit them with veylon_submitTx)", ETH_METHODS.join(", ")))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_chain::{pow_genesis, solve, Added};
    use veylon_crypto::keys::Address;
    use veylon_pow::{Algo, PowParams};
    use veylon_types::UNIT;
    use veylon_wallet_core::Wallet;

    fn chain_with_blocks(n: u64) -> (PowChain, Wallet) {
        let pp = PowParams { target_block_ms: 1_000, lwma_window: 10, initial_difficulty: [2, 2], cpu_mem_kib: 8, cpu_passes: 1, gpu_mem_kib: 8, gpu_passes: 1, emission_divisor: 1_000_000, slow_start_blocks: 0, max_future_ms: 3_600_000, ..PowParams::mainnet_default() };
        let mut c = PowChain::new(pow_genesis("veylon-devnet-ethrpc", 1_000_000, pp)).unwrap();
        let w = Wallet::generate();
        let a = Address::decode(&w.address().unwrap()).unwrap();
        let mut now = 1_000_000;
        for _ in 0..n {
            now += 1_000;
            let algo = if c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
            let t = c.template(&[(a.clone(), 1)], algo, &[], now, 0).unwrap();
            let b = solve(&c.pp, t, 0, 1_000_000).unwrap();
            assert_eq!(c.add_block(b, now, true).unwrap(), Added::Tip);
        }
        (c, w)
    }
    fn call(c: &PowChain, m: &str, p: Value) -> Result<Value, RpcErr> {
        handle(c, &[], m, &p)
    }
    fn is_qty(v: &Value) -> bool {
        let s = v.as_str().unwrap();
        s.starts_with("0x") && s.len() > 2 && (s == "0x0" || !s[2..].starts_with('0')) && s[2..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    }

    #[test]
    fn every_read_method_answers_with_spec_encoding() {
        let (c, _) = chain_with_blocks(3);
        let cid = call(&c, "eth_chainId", json!([])).unwrap();
        assert!(is_qty(&cid));
        assert_eq!(call(&c, "net_version", json!([])).unwrap(), json!(u64::from_str_radix(&cid.as_str().unwrap()[2..], 16).unwrap().to_string()));
        assert!(call(&c, "web3_clientVersion", json!([])).unwrap().as_str().unwrap().starts_with("Veylon/v"));
        assert_eq!(call(&c, "eth_blockNumber", json!([])).unwrap(), json!("0x3"));
        assert_eq!(call(&c, "eth_syncing", json!([])).unwrap(), json!(false));
        assert!(is_qty(&call(&c, "eth_gasPrice", json!([])).unwrap()));
        let b = call(&c, "eth_getBlockByNumber", json!(["0x2", false])).unwrap();
        assert_eq!(b["number"], json!("0x2"));
        assert_eq!(b["hash"].as_str().unwrap().len(), 66);
        assert!(is_qty(&b["timestamp"]) && is_qty(&b["difficulty"]) && is_qty(&b["size"]));
        let txh = b["transactions"][0].as_str().unwrap().to_string();
        let latest = call(&c, "eth_getBlockByNumber", json!(["latest", true])).unwrap();
        assert_eq!(latest["number"], json!("0x3"));
        assert_eq!(latest["transactions"][0]["veylonKind"], json!("coinbase"));
        let byhash = call(&c, "eth_getBlockByHash", json!([b["hash"], false])).unwrap();
        assert_eq!(byhash, b);
        assert_eq!(b["parentHash"], call(&c, "eth_getBlockByNumber", json!(["0x1"])).unwrap()["hash"]);
        let t = call(&c, "eth_getTransactionByHash", json!([txh])).unwrap();
        assert_eq!(t["blockNumber"], json!("0x2"));
        assert_eq!(t["transactionIndex"], json!("0x0"));
        assert_eq!(t["blockHash"], b["hash"]);
        // unknown block / tx -> null (spec), not an error
        assert_eq!(call(&c, "eth_getBlockByNumber", json!(["0x99"])).unwrap(), Value::Null);
        assert_eq!(call(&c, "eth_getBlockByHash", json!([format!("0x{}", "ab".repeat(32))])).unwrap(), Value::Null);
        assert_eq!(call(&c, "eth_getTransactionByHash", json!([format!("0x{}", "cd".repeat(32))])).unwrap(), Value::Null);
    }

    #[test]
    fn get_balance_scales_to_18_decimals_and_rejects_eth_addresses() {
        let (mut c, w) = chain_with_blocks(1);
        let id = veylon_crypto::hash::from_hex32(&w.account_id_hex()).unwrap();
        // test fixture: move 3.5 VEY from the reserve to the account (supply-neutral)
        let amt = 3 * UNIT + UNIT / 2;
        c.state.reward_reserve -= amt;
        c.state.accounts.entry(id).or_default().available += amt;
        c.state.check_supply().unwrap();
        let acc = format!("0x{}", to_hex(&id));
        assert_eq!(call(&c, "eth_getBalance", json!([acc, "latest"])).unwrap(), json!(qty(3_500_000_000_000_000_000u128)));
        assert_eq!(call(&c, "eth_getBalance", json!([format!("0x{}", "11".repeat(32)), "latest"])).unwrap(), json!("0x0"));
        assert_eq!(call(&c, "eth_getBalance", json!(["0x0000000000000000000000000000000000000001", "latest"])).unwrap_err().0, -32602);
        assert_eq!(call(&c, "eth_getBalance", json!([acc, "0x0"])).unwrap_err().0, -32602);
        assert_eq!(call(&c, "eth_getBlockByNumber", json!(["12"])).unwrap_err().0, -32602);
    }

    #[test]
    fn privileged_and_write_methods_are_method_not_found() {
        let (c, _) = chain_with_blocks(1);
        for m in ["admin_addPeer", "admin_nodeInfo", "debug_traceTransaction", "debug_setHead", "personal_unlockAccount", "personal_sign", "miner_start", "txpool_content", "engine_newPayloadV3", "eth_sendTransaction", "eth_sendRawTransaction", "eth_sign", "eth_accounts", "eth_unknownThing"] {
            let e = call(&c, m, json!([])).unwrap_err();
            assert_eq!(e.0, -32601, "{m}");
            assert!(is_eth_method(m), "{m} must be routed here, never to a fallback");
        }
        assert!(call(&c, "eth_sendRawTransaction", json!(["0x02"])).unwrap_err().1.contains("ML-DSA-65"));
        // this error reaches mainnet users: it must not point them at the testnet
        assert!(!PQ_CAVEAT.to_lowercase().contains("testnet"));
        // EVM methods on a chain with evm_enabled = false
        assert_eq!(call(&c, "eth_getCode", json!(["0x0000000000000000000000000000000000000001"])).unwrap(), json!("0x"));
        assert!(call(&c, "eth_call", json!([{"to": "0x0000000000000000000000000000000000000001", "data": "0x"}])).unwrap_err().1.contains("DISABLED"));
        assert_eq!(call(&c, "eth_getLogs", json!([{}])).unwrap(), json!([]));
        assert_eq!(call(&c, "eth_getTransactionReceipt", json!([format!("0x{}", "ab".repeat(32))])).unwrap(), Value::Null);
    }

    #[test]
    fn quantity_encoding() {
        assert_eq!(qty(0), "0x0");
        assert_eq!(qty(255), "0xff");
        assert_eq!(qty(1024), "0x400");
        assert_eq!(eth_chain_id("veylon-testnet-v2"), 0x5645_0002);
        assert_eq!(eth_chain_id("veylon-devnet-x"), eth_chain_id("veylon-devnet-x"));
    }
}
