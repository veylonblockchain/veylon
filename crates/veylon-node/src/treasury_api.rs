//! Read-only views of the Genesis Treasury (QIP-0028 and QIP-0029). Everything here is public chain
//! data; node identities are reported as counts only.
use serde_json::{json, Value};
use veylon_crypto::hash::to_hex;
use veylon_state::{snapshot_fragments, Proposal, State};
use veylon_types::*;

fn proposal(p: &Proposal) -> Value {
    json!({
        "id": p.id, "action": p.action, "title": p.title, "evidence": p.evidence, "status": p.status,
        "opened": p.opened, "closes": p.closes, "execute_at": p.execute_at, "miner_yes": p.miner_yes,
        "nodes_counted": p.roll.len(), "nodes_voted": p.node_votes.len(), "holders_voted": p.holder_votes.len(),
        "tally": p.tally, "receipt": p.receipt,
    })
}

pub fn info(st: &State) -> Value {
    let chain = st.chain_id.as_str();
    let t = &st.treasury;
    let lane = card_lane(chain);
    let rules = hrt_rules(chain);
    json!({
        "chain_id": chain,
        "height": st.height,
        "starts_at": treasury_from(chain),
        "active": treasury_active(chain, st.height),
        "can_spend": rules.is_some(),
        "address": to_hex(&treasury_id(chain)),
        "balance": st.treasury_balance(),
        "owed": t.owed(),
        "total_burned": st.total_burned,
        "domain_in": t.domain_in,
        "other_in": t.other_in,
        "domain_payments": t.domain_payments,
        "donated": t.donated,
        "released": t.released,
        "spent": t.spent,
        "fees_paid": t.fees_paid,
        "forfeited": t.forfeited,
        "spend_cap": rules.map(|r| st.spend_cap(&r)),
        "card": {
            "purchases": t.purchases,
            "paid_cents": t.paid_cents,
            "sold": t.sold,
            "price_millionths_eur": lane.map(|l| l.price_at(t.sold)),
            "frozen": t.frozen,
            "window_cents": t.window_cents,
            "buyer_limit_cents": lane.map(|l| l.buyer_window_cents),
            "pause_above_cents": lane.map(|l| l.anomaly_cents),
            "freeze_seq": t.freeze_seq,
            "queued": t.queue.len(),
            "recent": t.recent,
            "lane": t.lane.as_ref().filter(|g| g.until >= st.height),
        },
        "rules": rules.map(|r| json!({
            "window": r.window, "wait": r.wait, "epoch": r.epoch, "node_age": r.node_age, "min_nodes": r.min_nodes,
            "miner_pct": r.miner_bps / 100, "node_pct": r.node_bps / 100, "holder_pct": r.holder_bps / 100,
            "quorum_pct": r.quorum_bps / 100, "spend_cap_pct": r.max_spend_bps / 100,
            "node_bond": r.node_bond, "deposit": r.deposit, "max_open": r.max_open,
            "holder_cap_pct": r.holder_cap_bps / 100, "holder_min": r.holder_min,
        })),
        "nodes": {"registered": t.nodes.len(), "counted": st.node_roll().len()},
        "proposals": t.proposals.iter().rev().map(proposal).collect::<Vec<_>>(),
        "snapshot": t.snapshot.as_ref().map(|s| json!({"height": s.height, "root": t.snapshot_root, "fragments": 6, "needed": 4, "figures": s})),
    })
}

/// One of the six fragments of the latest snapshot, with the manifest that checks it.
pub fn fragment(st: &State, index: usize) -> Option<Value> {
    let snap = st.treasury.snapshot.as_ref()?;
    let (manifest, fragments) = snapshot_fragments(snap);
    let data = fragments.get(index)?;
    Some(json!({
        "height": snap.height, "root": st.treasury.snapshot_root, "index": index,
        "manifest": manifest, "data": data.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    }))
}

/// What `cents` would buy now.
pub fn quote(st: &State, cents: u64) -> Result<Value, String> {
    let lane = card_lane(&st.chain_id).ok_or("VEY is not sold on this chain")?;
    if cents < lane.min_cents || cents > lane.max_cents {
        return Err(format!("a purchase is from {} to {} cents", lane.min_cents, lane.max_cents));
    }
    let open = st.treasury.lane.as_ref().is_some_and(|g| g.until > st.height) && !st.treasury.frozen;
    Ok(json!({"cents": cents, "currency": "EUR", "vey": lane.buy(st.treasury.sold, cents), "open": open, "test": true}))
}
