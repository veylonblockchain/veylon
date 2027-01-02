//! Public JSON API (REST + JSON-RPC 2.0), testnet faucet and static website hosting.
//! Privacy: the API never exposes amounts or addresses of shielded transfers — only
//! nullifiers, note commitments, fees, proof metadata and (for transparent staking /
//! withdraw / governance operations) their public fields.
use crate::engine::Engine;
use crate::p2p::{flush, Net};
use veylon_crypto::hash::{from_hex32, to_hex};
use veylon_net::{serve, Request, Response};
use veylon_types::*;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub type Shared = Arc<Mutex<Engine>>;

/// Shown with every shielded transaction, on every network, so it must not name one.
const PROOF_NOTE: &str = "Winterfell STARK (in-circuit Merkle membership, nullifiers and ownership). Not zero-knowledge. Not externally audited.";
const PROOF_NOTE_ZK: &str = "Winterfell STARK, zero-knowledge form (QIP-0043): in-circuit Merkle membership, nullifiers and ownership. Experimental: not peer-reviewed and not externally audited.";

fn proof_note(system: &str) -> &'static str {
    if system == veylon_proof::STARK_ZK_ID || system == veylon_proof::STARK_ZK16_ID {
        PROOF_NOTE_ZK
    } else {
        PROOF_NOTE
    }
}

pub fn tx_summary(tx: &Tx) -> Value {
    let size = serde_json::to_vec(tx).map(|v| v.len()).unwrap_or(0);
    let mut v = json!({ "hash": to_hex(&tx.hash()), "kind": tx.kind(), "size_bytes": size });
    if let Some(b) = tx.bundle() {
        v["nullifiers"] = json!(b.nullifiers.iter().map(|n| to_hex(n)).collect::<Vec<_>>());
        v["commitments"] = json!(b.outputs.iter().map(|o| to_hex(&o.cm)).collect::<Vec<_>>());
        v["fee"] = json!(b.fee);
        v["anchor"] = json!(to_hex(&b.anchor));
        v["proof_system"] = json!(b.proof.system);
        v["proof_bytes"] = json!(b.proof.bytes.len());
        v["proof_verified"] = json!(true);
        v["proof_note"] = json!(proof_note(&b.proof.system));
        v["binding_sig_bytes"] = json!(b.binding_sig.len());
    }
    match tx {
        t @ (Tx::PoolCreate { .. } | Tx::PoolAdd { .. } | Tx::PoolRemove { .. } | Tx::PoolSwap { .. } | Tx::PoolLock { .. } | Tx::TokenLaunch { .. }) => {
            // Module DEX v1 (PQ account-signed): what was asked, in the open
            let launched: veylon_crypto::hash::H256;
            let (pk, token) = match t {
                Tx::PoolCreate { from_pk, token, vey_amount, token_amount, .. } => {
                    v["vey_amount"] = json!(vey_amount);
                    v["token_amount"] = json!(token_amount);
                    (from_pk, token)
                }
                Tx::PoolAdd { from_pk, token, vey_amount, token_max, min_shares, .. } => {
                    v["vey_amount"] = json!(vey_amount);
                    v["token_max"] = json!(token_max);
                    v["min_shares"] = json!(min_shares);
                    (from_pk, token)
                }
                Tx::PoolRemove { from_pk, token, shares, min_vey, min_token, .. } => {
                    v["shares"] = json!(shares);
                    v["min_vey"] = json!(min_vey);
                    v["min_token"] = json!(min_token);
                    (from_pk, token)
                }
                Tx::PoolSwap { from_pk, token, vey_in, amount_in, min_out, deadline, .. } => {
                    v["vey_in"] = json!(vey_in);
                    v["amount_in"] = json!(amount_in);
                    v["min_out"] = json!(min_out);
                    v["deadline"] = json!(deadline);
                    (from_pk, token)
                }
                Tx::PoolLock { from_pk, token, shares, until, .. } => {
                    v["shares"] = json!(shares);
                    v["locked_until"] = json!(until);
                    (from_pk, token)
                }
                Tx::TokenLaunch { from_pk, symbol, name, decimals, supply, vey_amount, token_amount, lock_until, nonce, .. } => {
                    launched = launch_token_id(from_pk, symbol, *nonce);
                    v["symbol"] = json!(symbol);
                    v["name"] = json!(name);
                    v["decimals"] = json!(decimals);
                    v["supply"] = json!(supply);
                    v["vey_amount"] = json!(vey_amount);
                    v["token_amount"] = json!(token_amount);
                    v["locked_until"] = json!(lock_until);
                    (from_pk, &launched)
                }
                _ => unreachable!(),
            };
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(pk)));
            v["token"] = json!(to_hex(token));
            v["fee"] = json!(t.account_fee());
            v["transparent"] = json!(true);
        }
        t @ (Tx::VaultLock { .. } | Tx::VaultClaim { .. } | Tx::VaultExit { .. }) => {
            // staking (test chains): what was asked, in the open
            let pk = match t {
                Tx::VaultLock { from_pk, amount, days, .. } => {
                    v["amount"] = json!(amount);
                    v["days"] = json!(days);
                    from_pk
                }
                Tx::VaultClaim { from_pk, position, .. } | Tx::VaultExit { from_pk, position, .. } => {
                    v["position"] = json!(to_hex(position));
                    from_pk
                }
                _ => unreachable!(),
            };
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(pk)));
            v["fee"] = json!(t.account_fee());
            v["transparent"] = json!(true);
        }
        t @ (Tx::EvmDeploy { .. } | Tx::EvmCall { .. } | Tx::BridgeDeposit { .. } | Tx::BridgeWithdraw { .. } | Tx::BridgeRelease { .. } | Tx::BridgeForcedExit { .. } | Tx::HtlcCreate { .. } | Tx::HtlcClaim { .. } | Tx::HtlcRefund { .. }) => {
            // T9 EVM / B1-B3 bridge / HTLC txs (PQ account-signed)
            v["fee"] = json!(t.account_fee());
            v["transparent"] = json!(true);
        }
        Tx::Shielded { .. } => {
            v["amounts"] = json!("hidden");
        }
        Tx::Transfer { from_pk, to, amount, fee, nonce, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(from_pk)));
            v["to_account"] = json!(to_hex(to));
            v["amount"] = json!(amount);
            v["fee"] = json!(fee);
            v["nonce"] = json!(nonce);
            v["transparent"] = json!(true);
        }
        Tx::Unshield { bundle, to } => {
            v["public_amount"] = json!(bundle.public_out);
            v["to_account"] = json!(to_hex(to));
            v["fee"] = json!(bundle.fee);
        }
        Tx::Stake { bundle, validator, .. } => {
            v["public_stake_amount"] = json!(bundle.public_out);
            v["validator"] = json!(validator);
        }
        Tx::Unstake { validator, amount, account_pk, .. } => {
            v["validator"] = json!(validator);
            v["public_amount"] = json!(amount);
            v["account_id"] = json!(to_hex(&veylon_crypto::keys::account_id(account_pk)));
        }
        Tx::Withdraw { amount, output, account_pk, .. } => {
            v["public_amount"] = json!(amount);
            v["commitments"] = json!([to_hex(&output.cm)]);
            v["account_id"] = json!(to_hex(&veylon_crypto::keys::account_id(account_pk)));
        }
        Tx::Evidence { a, .. } => {
            v["validator"] = json!(a.voter);
            v["view"] = json!(a.view);
        }
        Tx::RegisterValidator { name, commission_bps, pk, .. } => {
            v["name"] = json!(name);
            v["commission_bps"] = json!(commission_bps);
            v["account_id"] = json!(to_hex(&veylon_crypto::keys::account_id(pk)));
        }
        Tx::GovPropose { validator, target_version, activation_height, .. } => {
            v["validator"] = json!(validator);
            v["target_version"] = json!(target_version);
            v["activation_height"] = json!(activation_height);
        }
        Tx::GovVote { validator, proposal_id, .. } => {
            v["validator"] = json!(validator);
            v["proposal_id"] = json!(proposal_id);
        }
        Tx::Unjail { validator, .. } => {
            v["validator"] = json!(validator);
        }
        Tx::Coinbase { height, outputs, extra, payouts } => {
            v["height"] = json!(height);
            // the whole reward: hidden notes and public payouts (pool blocks pay public balances)
            v["public_amount"] = json!(outputs.iter().map(|o| o.amount).sum::<u64>() + payouts.iter().map(|p| p.amount).sum::<u64>());
            v["payouts"] = json!(payouts.iter().map(|p| json!({"account": to_hex(&p.account), "amount": p.amount})).collect::<Vec<_>>());
            v["outputs"] = json!(outputs.len());
            // coinbase amounts are public (only the recipients are hidden)
            v["output_amounts"] = json!(outputs.iter().map(|o| o.amount).collect::<Vec<_>>());
            v["commitments"] = json!(outputs.iter().map(|o| to_hex(&o.output.cm)).collect::<Vec<_>>());
            v["pool_share"] = json!(!extra.is_empty());
        }
        Tx::TokenCreate { symbol, name, decimals, supply, creator_pk, bundle, .. } => {
            v["symbol"] = json!(symbol);
            v["name"] = json!(name);
            v["decimals"] = json!(decimals);
            v["supply"] = json!(supply);
            v["creator"] = json!(to_hex(&veylon_crypto::keys::account_id(creator_pk)));
            v["token_id"] = json!(to_hex(&token_id(creator_pk, symbol, &bundle.nullifiers[0])));
        }
        Tx::TokenTransfer { token, to, amount, from_pk, .. } => {
            v["token"] = json!(to_hex(token));
            v["to"] = json!(to_hex(to));
            v["amount"] = json!(amount);
            v["from"] = json!(to_hex(&veylon_crypto::keys::account_id(from_pk)));
        }
        Tx::KeyMigrate { old_pk, new_pk, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(old_pk)));
            v["to_account"] = json!(to_hex(&veylon_crypto::keys::account_id(new_pk)));
            v["new_alg"] = json!(veylon_crypto::agility::key_alg(new_pk).map(|a| a.info().name));
        }
        Tx::DomainRegister { owner_pk, name, terms, price, fee, nonce, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(owner_pk)));
            v["domain"] = json!(format!("{name}{DOMAIN_SUFFIX}"));
            v["terms"] = json!(terms);
            v["price"] = json!(price);
            v["fee"] = json!(fee);
            v["nonce"] = json!(nonce);
            v["transparent"] = json!(true);
        }
        Tx::DomainSubdomain { owner_pk, parent, label, target, fee, nonce, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(owner_pk)));
            v["domain"] = json!(format!("{label}.{parent}{DOMAIN_SUFFIX}"));
            if *target != [0u8; 32] {
                v["to_account"] = json!(to_hex(target));
            }
            v["removed"] = json!(*target == [0u8; 32]);
            v["fee"] = json!(fee);
            v["nonce"] = json!(nonce);
            v["transparent"] = json!(true);
        }
        Tx::HandleClaim { owner_pk, name, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(owner_pk)));
            v["handle"] = json!(name);
            v["fee"] = json!(0);
            v["transparent"] = json!(true);
        }
        Tx::HandleUpdate { owner_pk, name, address, active, seq, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(owner_pk)));
            v["handle"] = json!(name);
            v["target"] = json!(veylon_types::handle::unpack_address(address).map(|a| to_hex(&a.account_id)).ok());
            v["active"] = json!(active);
            v["seq"] = json!(seq);
            v["fee"] = json!(0);
            v["transparent"] = json!(true);
        }
        Tx::PurseOpen { owner_pk, value, bond, members, expiry, redeem_until, fee, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(owner_pk)));
            v["value"] = json!(value);
            v["bond"] = json!(bond);
            v["members"] = json!(members.iter().map(|m| to_hex(m)).collect::<Vec<_>>());
            v["expiry"] = json!(expiry);
            v["redeem_until"] = json!(redeem_until);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::PurseRedeem { purse, payee, total, fee, .. } => {
            v["purse"] = json!(to_hex(purse));
            v["to"] = json!(to_hex(payee));
            v["total"] = json!(total);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::PurseClose { purse } => {
            v["purse"] = json!(to_hex(purse));
            v["fee"] = json!(0);
            v["transparent"] = json!(true);
        }
        Tx::TreasuryRelease { buyer, currency, paid_cents, receipt, fee, .. } => {
            v["to_account"] = json!(to_hex(buyer));
            v["currency"] = json!(currency);
            v["paid_cents"] = json!(paid_cents);
            v["receipt"] = json!(to_hex(receipt));
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::TreasuryFreeze { freeze, fee, .. } => {
            v["freeze"] = json!(freeze);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::TreasuryPropose { pk, action, title, evidence, fee, nonce, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(pk)));
            v["action"] = json!(action);
            v["title"] = json!(title);
            v["evidence"] = json!(to_hex(evidence));
            v["fee"] = json!(fee);
            v["nonce"] = json!(nonce);
            v["transparent"] = json!(true);
        }
        Tx::TreasuryVote { pk, proposal, approve, node, fee, nonce, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(pk)));
            v["proposal"] = json!(proposal);
            v["approve"] = json!(approve);
            v["circle"] = json!(if *node { "nodes" } else { "holders" });
            v["fee"] = json!(fee);
            v["nonce"] = json!(nonce);
            v["transparent"] = json!(true);
        }
        Tx::TreasuryNode { pk, op, fee, nonce, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(pk)));
            v["op"] = json!(match op {
                NodeOp::Join => "join",
                NodeOp::Beat { .. } => "heartbeat",
                NodeOp::Leave => "leave",
            });
            v["fee"] = json!(fee);
            v["nonce"] = json!(nonce);
            v["transparent"] = json!(true);
        }
        Tx::L2Commit { rollup, l2_height, state_root, data, .. } => {
            v["rollup"] = json!(rollup);
            v["l2_height"] = json!(l2_height);
            v["state_root"] = json!(to_hex(state_root));
            v["data_bytes"] = json!(data.len());
        }
        Tx::L2Deposit { from_pk, rollup, amount, fee, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(from_pk)));
            v["rollup"] = json!(rollup);
            v["amount"] = json!(amount);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::L2DepositRefund { from_pk, lock, fee, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(from_pk)));
            v["lock"] = json!(to_hex(lock));
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::L2ExitClaim { from_pk, lock, fee, withdraw_blob, .. } => {
            v["from_account"] = json!(to_hex(&veylon_crypto::keys::account_id(from_pk)));
            v["lock"] = json!(to_hex(lock));
            v["fee"] = json!(fee);
            v["withdraw_blob_bytes"] = json!(withdraw_blob.len());
            v["transparent"] = json!(true);
        }
        // Curve trades stay anonymous here: the token page must not learn who traded.
        Tx::CurveCreate { symbol, name, decimals, supply, fee, .. } => {
            v["symbol"] = json!(symbol);
            v["name"] = json!(name);
            v["decimals"] = json!(decimals);
            v["supply"] = json!(supply);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::CurveBuy { token, vey_in, min_out, deadline, fee, .. } => {
            v["token"] = json!(to_hex(token));
            v["vey_in"] = json!(vey_in);
            v["min_out"] = json!(min_out);
            v["deadline"] = json!(deadline);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        Tx::CurveSell { token, token_in, min_out, deadline, fee, .. } => {
            v["token"] = json!(to_hex(token));
            v["token_in"] = json!(token_in);
            v["min_out"] = json!(min_out);
            v["deadline"] = json!(deadline);
            v["fee"] = json!(fee);
            v["transparent"] = json!(true);
        }
        // the pool's own record; the member list is public, as the payouts are
        Tx::MiningPool { object } => {
            v["name"] = json!(object.pool.name);
            v["fee_bps"] = json!(object.pool.fee_bps);
            v["members"] = json!(object.pool.members.len());
            v["version"] = json!(object.pool.seq);
            v["transparent"] = json!(true);
        }
    }
    v
}

/// `tx_summary` plus what depends on the chain and height: where a ".vey" price went.
pub fn tx_summary_at(tx: &Tx, chain_id: &str, height: u64) -> Value {
    let mut v = tx_summary(tx);
    if let Tx::MiningPool { object } = tx {
        v["pool_id"] = json!(to_hex(&object.pool.id(chain_id)));
    }
    if let Tx::DomainRegister { price, .. } = tx {
        let (burned, treasury, reserve) = domain_split(chain_id, height, *price);
        v["burned"] = json!(burned);
        v["to_treasury"] = json!(treasury);
        v["to_reward_reserve"] = json!(reserve);
    }
    v
}

pub fn block_summary(b: &Block, with_txs: bool) -> Value {
    let size = serde_json::to_vec(b).map(|v| v.len()).unwrap_or(0);
    let mut v = json!({
        "height": b.header.height,
        "hash": to_hex(&b.hash()),
        "parent": to_hex(&b.header.parent),
        "view": b.header.view,
        "proposer": b.header.proposer,
        "protocol_version": b.header.protocol_version,
        "timestamp_ms": b.header.timestamp_ms,
        "tx_count": b.txs.len(),
        "size_bytes": size,
        "justify": { "view": b.header.justify.view, "block": to_hex(&b.header.justify.block_hash),
                     "signers": b.header.justify.votes.iter().map(|v| v.voter).collect::<Vec<_>>(),
                     "signature_scheme": "ML-DSA-65", "sig_bytes_total": b.header.justify.votes.iter().map(|v| v.sig.len()).sum::<usize>() },
        "proposer_sig_bytes": b.proposer_sig.len(),
    });
    if with_txs {
        v["txs"] = json!(b.txs.iter().map(tx_summary).collect::<Vec<_>>());
    } else {
        v["tx_kinds"] = json!(b.txs.iter().map(|t| t.kind()).collect::<Vec<_>>());
    }
    v
}

struct Limiter {
    hits: HashMap<String, VecDeque<Instant>>,
}

impl Limiter {
    fn allow(&mut self, key: &str, per_min: u32) -> bool {
        let q = self.hits.entry(key.to_string()).or_default();
        while q.front().map(|t| t.elapsed().as_secs() >= 60).unwrap_or(false) {
            q.pop_front();
        }
        if q.len() as u32 >= per_min {
            return false;
        }
        q.push_back(Instant::now());
        true
    }
}

fn content_type(p: &std::path::Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn static_file(root: &std::path::Path, path: &str) -> Response {
    let rel = path.trim_start_matches('/');
    if rel.contains("..") {
        return Response::error(400, "bad path");
    }
    let mut p = root.join(if rel.is_empty() { "index.html" } else { rel });
    if p.is_dir() {
        p = p.join("index.html");
    }
    match std::fs::read(&p) {
        Ok(b) => Response::bytes(200, content_type(&p), b),
        Err(_) => Response::error(404, "not found"),
    }
}

fn api(engine: &Shared, net: &Arc<Net>, lim: &Mutex<Limiter>, req: &Request) -> Response {
    let path = req.path.as_str();
    let seg: Vec<&str> = path.trim_start_matches("/api/").split('/').collect();
    match (req.method.as_str(), seg.as_slice()) {
        ("GET", ["status"]) => {
            let mut s = engine.lock().unwrap().status();
            s["peers"] = json!(net.peer_addrs().len());
            Response::json(&s)
        }
        ("GET", ["genesis"]) => Response::json(&engine.lock().unwrap().genesis),
        ("GET", ["network"]) => {
            let s = engine.lock().unwrap().status();
            let peers: Vec<_> = net.peers.lock().unwrap().values().cloned().collect();
            Response::json(&json!({ "self": { "name": s["node"], "role": s["role"], "height": s["height"], "view": s["view"],
                "protocol_version": s["protocol_version"], "p2p": net.me(), "peers": peers.iter().filter(|p| p.up).count() }, "peers": peers }))
        }
        ("GET", ["blocks"]) => {
            // full committed blocks (wallet sync)
            let from = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1u64);
            let limit = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(100usize).min(500);
            let e = engine.lock().unwrap();
            Response::json(&e.store.range(from, limit))
        }
        ("GET", ["scan"]) => {
            // compact wallet scan: only blocks touching the shielded pool, no signatures
            let from = req.q("from").and_then(|x| x.parse().ok()).unwrap_or(1u64);
            let limit = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(500usize).min(2000);
            let e = engine.lock().unwrap();
            let tip = e.state.height;
            let start = e.scan.partition_point(|c| c.height < from);
            let blocks: Vec<&CompactBlock> = e.scan[start..].iter().take(limit).collect();
            let to = if blocks.len() == limit { blocks.last().map(|c| c.height).unwrap_or(tip) } else { tip };
            Response::json(&json!({ "from": from, "to": to, "tip": tip, "blocks": blocks }))
        }
        ("GET", ["blocks", "latest"]) => {
            let limit = req.q("limit").and_then(|x| x.parse().ok()).unwrap_or(20usize).min(200);
            let e = engine.lock().unwrap();
            let v: Vec<Value> = e.store.latest(limit).iter().map(|b| block_summary(b, false)).collect();
            Response::json(&v)
        }
        ("GET", ["block", id]) => {
            let e = engine.lock().unwrap();
            let b = if let Ok(h) = id.parse::<u64>() {
                e.store.get(h)
            } else {
                from_hex32(id).ok().and_then(|h| e.store.get_by_hash(&h))
            };
            match b {
                Some(b) => Response::json(&block_summary(&b, true)),
                None => Response::error(404, "block not found (or not yet committed)"),
            }
        }
        ("GET", ["tx", h]) => {
            let Ok(h) = from_hex32(h) else { return Response::error(400, "bad hash") };
            let e = engine.lock().unwrap();
            if let Some((height, i)) = e.tx_index.get(&h) {
                let Some(blk) = e.store.get(*height) else { return Response::error(500, "block missing from store") };
                let mut v = tx_summary(&blk.txs[*i]);
                v["status"] = json!("committed");
                v["height"] = json!(height);
                v["index"] = json!(i);
                return Response::json(&v);
            }
            if let Some(tx) = e.mempool.iter().find(|t| t.hash() == h) {
                let mut v = tx_summary(tx);
                v["status"] = json!("pending");
                return Response::json(&v);
            }
            Response::error(404, "unknown tx")
        }
        ("GET", ["validators"]) => {
            let e = engine.lock().unwrap();
            let s = &e.state;
            let active: Vec<u32> = s.active_set_for_height(s.height + 1).iter().map(|x| x.0).collect();
            let vals: Vec<Value> = s
                .validators
                .iter()
                .map(|v| {
                    let mut j = serde_json::to_value(v).unwrap();
                    j["active"] = json!(active.contains(&v.index));
                    j["pk_bytes"] = json!(v.pk.len());
                    j
                })
                .collect();
            Response::json(&json!({ "epoch": s.epoch_of(s.height + 1), "epoch_length": s.params.epoch_length, "active": active, "validators": vals, "total_bonded": s.total_bonded() }))
        }
        ("GET", ["account", id]) => {
            let Ok(id) = from_hex32(id) else { return Response::error(400, "bad account id") };
            Response::json(&engine.lock().unwrap().state.account_view(&id))
        }
        ("GET", ["supply"]) => {
            let e = engine.lock().unwrap();
            let b = e.state.supply_breakdown();
            let total: u128 = b.iter().map(|x| x.1 as u128).sum();
            Response::json(&json!({ "breakdown": b, "total": total.to_string(), "total_qvl": fmt_qvl(total as u64), "invariant_ok": total == TOTAL_SUPPLY as u128,
                "genesis_allocation": e.genesis.allocation_summary }))
        }
        ("GET", ["governance"]) => {
            let e = engine.lock().unwrap();
            Response::json(&json!({ "protocol_version": e.state.protocol_version, "supported_by_this_node": e.max_version,
                "scheduled_upgrade": e.state.scheduled_upgrade, "proposals": e.state.proposals }))
        }
        ("POST", ["submit"]) => {
            let ip = req.client_ip();
            let rate = engine.lock().unwrap().cfg.submit_rate_per_min;
            if !lim.lock().unwrap().allow(&format!("submit:{ip}"), rate) {
                return Response::error(429, "rate limited");
            }
            let tx: Tx = match serde_json::from_slice(&req.body) {
                Ok(t) => t,
                Err(e) => return Response::error(400, &format!("bad tx json: {e}")),
            };
            let r = engine.lock().unwrap().submit_tx(tx, true);
            flush(engine, net);
            match r {
                Ok(h) => Response::json(&json!({ "tx_hash": to_hex(&h) })),
                Err(e) => Response::error(400, &e),
            }
        }
        ("POST", ["faucet"]) => {
            let ip = req.client_ip();
            if !lim.lock().unwrap().allow(&format!("faucet:{ip}"), 5) {
                return Response::error(429, "rate limited");
            }
            let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
            let Some(addr) = v["address"].as_str() else { return Response::error(400, "need {\"address\": \"vey1...\"}") };
            let r = engine.lock().unwrap().faucet_request(addr, &ip);
            flush(engine, net);
            match r {
                Ok(h) => {
                    let amt = engine.lock().unwrap().cfg.faucet_amount_qvl;
                    Response::json(&json!({ "tx_hash": to_hex(&h), "amount": format!("{amt} VEY") }))
                }
                Err(e) => Response::error(429, &e),
            }
        }
        _ => Response::error(404, "unknown endpoint"),
    }
}

fn jsonrpc(engine: &Shared, net: &Arc<Net>, lim: &Mutex<Limiter>, req: &Request) -> Response {
    let v: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(_) => return Response::json(&json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}})),
    };
    let id = v["id"].clone();
    let p = &v["params"];
    let arg = |i: usize| p.get(i).cloned().unwrap_or(Value::Null);
    let as_s = |x: Value| match x {
        Value::String(s) => s,
        other => other.to_string(),
    };
    let (method, path, body): (&str, String, Vec<u8>) = match v["method"].as_str().unwrap_or("") {
        "qv_status" => ("GET", "/api/status".into(), vec![]),
        "qv_getBlock" => ("GET", format!("/api/block/{}", as_s(arg(0))), vec![]),
        "qv_getTx" => ("GET", format!("/api/tx/{}", as_s(arg(0))), vec![]),
        "qv_getValidators" => ("GET", "/api/validators".into(), vec![]),
        "qv_getSupply" => ("GET", "/api/supply".into(), vec![]),
        "qv_getAccount" => ("GET", format!("/api/account/{}", as_s(arg(0))), vec![]),
        "qv_submitTx" => ("POST", "/api/submit".into(), serde_json::to_vec(&arg(0)).unwrap()),
        _ => return Response::json(&json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}})),
    };
    let inner = Request { method: method.into(), path, body, ..req.clone() };
    let r = api(engine, net, lim, &inner);
    let val: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    if r.status == 200 {
        Response::json(&json!({"jsonrpc":"2.0","id":id,"result":val}))
    } else {
        Response::json(&json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":val["error"]}}))
    }
}

pub fn start(engine: Shared, net: Arc<Net>, listen: &str, cors: bool, web_root: Option<PathBuf>, p2p: Option<veylon_net::Handler>) -> Result<(), String> {
    let lim = Arc::new(Mutex::new(Limiter { hits: HashMap::new() }));
    let handler = Arc::new(move |req: Request| -> Response {
        if let (true, Some(p)) = (req.path.starts_with("/p2p/"), p2p.as_ref()) {
            p(req)
        } else if req.path.starts_with("/api/") {
            api(&engine, &net, &lim, &req)
        } else if req.path == "/rpc" && req.method == "POST" {
            jsonrpc(&engine, &net, &lim, &req)
        } else if let Some(root) = &web_root {
            static_file(root, &req.path)
        } else {
            Response::json(&json!({"service":"Veylon node API","see":"/api/status"}))
        }
    });
    serve(listen, cors, handler).map_err(|e| format!("rpc listen {listen}: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod label_tests {
    use super::*;

    /// Transaction details reach mainnet users: no network name may be baked into them.
    #[test]
    fn tx_details_never_say_testnet() {
        assert!(!PROOF_NOTE.to_lowercase().contains("testnet"));
        let tx = Tx::EvmDeploy { from_pk: vec![1; 32], bytecode: vec![0x60, 0x00], gas_limit: 1_000, value: 0, fee: 10, nonce: 0, sig: vec![] };
        let v = tx_summary(&tx);
        assert!(v.get("testnet_only").is_none(), "{v}");
        assert!(!v.to_string().to_lowercase().contains("testnet"), "{v}");
    }
}
