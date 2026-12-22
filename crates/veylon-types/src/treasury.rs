//! QIP-0028: the Genesis Treasury. A vault with no private key: every ".vey" payment goes in whole,
//! nothing is burned (owner decision 2026-12-18), and VEY leaves only through a passed resonance
//! proposal (QIP-0029), which every node checks.
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::{hash, H256};
use veylon_crypto::serde_hex::bytes;

/// Mainnet opens the vault for incoming .vey payments only (owner decision 2026-12-18: no burning of L1 VEY,
/// every domain payment goes whole to the Genesis Treasury). Spending stays closed: hrt_rules is None there.
pub const TREASURY_MAINNET_HEIGHT: u64 = 29_900;
/// Chains with the treasury and the height it starts at.
pub const TREASURY_CHAINS: &[(&str, u64)] =
    &[("veylon-mainnet", TREASURY_MAINNET_HEIGHT), ("veylon-testnet-v3", 620), ("veylon-devnet-flex", 0)];

pub fn treasury_from(chain_id: &str) -> Option<u64> {
    TREASURY_CHAINS.iter().find(|(c, _)| *c == chain_id).map(|(_, h)| *h)
}

pub fn treasury_active(chain_id: &str, height: u64) -> bool {
    treasury_from(chain_id).is_some_and(|h| height >= h)
}

/// The vault's account. Wallet accounts are hashed under "veylon.account.v0", so no public key maps here.
pub fn treasury_id(chain_id: &str) -> H256 {
    hash("veylon.treasury.v1", &[chain_id.as_bytes()])
}

/// How a ".vey" price is divided at `height`: (burned, to the vault, to the reward reserve).
pub fn domain_split(chain_id: &str, height: u64, price: u64) -> (u64, u64, u64) {
    if treasury_active(chain_id, height) {
        (0, price, 0)
    } else {
        let burn = crate::domain_burn(price);
        (burn, 0, price - burn)
    }
}

/// The card lane's numbers. Money is in euro cents, prices in millionths of a euro per VEY.
/// Who may attest is not here: a resonance proposal (QIP-0029) names the attestors.
#[derive(Clone, Copy)]
pub struct CardLane {
    pub start_price: u64,
    pub price_step: u64,
    /// VEY (base units) sold before the price goes up one step
    pub tranche: u64,
    /// share of the vault that may leave per `window_ms`
    pub limit_bps: u64,
    pub window_ms: u64,
    /// the limit is never smaller than this, so a queue always finishes
    pub limit_floor: u64,
    pub min_cents: u64,
    pub max_cents: u64,
    /// most one buyer may pay per `window_ms`
    pub buyer_window_cents: u64,
    /// sales above this per `window_ms` pause the lane until the quorum restarts it
    pub anomaly_cents: u64,
}

const VEY: u64 = 1_000_000_000;

/// TEST VALUES: 0.10 EUR for the first 1,000 VEY, +0.001 EUR per further 1,000 VEY.
const TEST_LANE: CardLane = CardLane {
    start_price: 100_000,
    price_step: 1_000,
    tranche: 1_000 * VEY,
    limit_bps: 1_000,
    window_ms: 86_400_000,
    limit_floor: 10 * VEY,
    min_cents: 100,
    max_cents: 10_000,
    buyer_window_cents: 10_000,
    anomaly_cents: 30_000,
};

/// None: VEY cannot be sold on this chain (mainnet: no price, no lane).
pub fn card_lane(chain_id: &str) -> Option<CardLane> {
    hrt_rules(chain_id).map(|_| TEST_LANE)
}

impl CardLane {
    /// Price of the next VEY after `sold` base units.
    pub fn price_at(&self, sold: u64) -> u64 {
        self.start_price + self.price_step * (sold / self.tranche)
    }

    /// VEY (base units) that `cents` buy after `sold`, walking the steps of the curve.
    pub fn buy(&self, sold: u64, cents: u64) -> u64 {
        // money in millionths of a euro
        let mut money = cents.min(self.max_cents) as u128 * 10_000;
        let (mut at, mut got) = (sold, 0u64);
        while money > 0 {
            let price = self.price_at(at) as u128;
            let left = self.tranche - at % self.tranche;
            let cost = (left as u128 * price).div_ceil(VEY as u128);
            if money < cost {
                got += (money * VEY as u128 / price) as u64;
                break;
            }
            money -= cost;
            got += left;
            at += left;
        }
        got
    }
}

// ---------------------------------------------------------------- QIP-0029: resonance

/// The three circles and their limits on one chain.
#[derive(Clone, Copy)]
pub struct HrtRules {
    /// voting window, blocks
    pub window: u64,
    /// lock-in to execution, blocks
    pub wait: u64,
    /// blocks per snapshot and heartbeat epoch
    pub epoch: u64,
    /// a node identity younger than this weighs nothing
    pub node_age: u64,
    /// a heartbeat counts for this many epochs
    pub beat_valid: u64,
    pub weight_cap: u64,
    pub min_nodes: usize,
    pub node_bond: u64,
    pub deposit: u64,
    pub max_open: usize,
    pub max_spend_bps: u64,
    pub miner_bps: u64,
    pub node_bps: u64,
    pub holder_bps: u64,
    pub quorum_bps: u64,
    /// most one account may weigh in the holder circle, share of the coins counted at opening
    pub holder_cap_bps: u64,
    /// smallest balance at opening that carries a holder vote
    pub holder_min: u64,
}

const fn test_rules(window: u64, wait: u64, epoch: u64, node_age: u64) -> HrtRules {
    HrtRules {
        window,
        wait,
        epoch,
        node_age,
        beat_valid: 3,
        weight_cap: 10,
        min_nodes: 3,
        node_bond: 5 * VEY,
        deposit: 10 * VEY,
        max_open: 4,
        max_spend_bps: 1_000,
        miner_bps: 9_000,
        node_bps: 7_500,
        holder_bps: 6_600,
        quorum_bps: 2_000,
        holder_cap_bps: 1_000,
        holder_min: VEY,
    }
}

/// None: nothing can leave the vault on this chain (mainnet until the owner decides).
pub fn hrt_rules(chain_id: &str) -> Option<HrtRules> {
    match chain_id {
        "veylon-testnet-v3" => Some(test_rules(60, 24, 20, 60)),
        "veylon-devnet-flex" => Some(test_rules(10, 3, 5, 5)),
        _ => None,
    }
}

/// Holds node bonds and proposal deposits; no key, like the vault.
pub fn escrow_id(chain_id: &str) -> H256 {
    hash("veylon.treasury.escrow.v1", &[chain_id.as_bytes()])
}

/// What a passed proposal does. Nothing else can move the vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TreasuryAction {
    /// an exact amount to an exact account (hex id)
    Spend { to: String, amount: u64 },
    /// open the card lane until a height; no attestors closes it
    Lane { attestors: Vec<String>, quorum: u8, until: u64 },
}

/// What a node identity does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeOp {
    Join,
    /// proof that a synced node answered in this epoch: see `beat_answer`
    Beat { epoch: u64, answer: String },
    Leave,
}

/// The fragment (0..6) a node must answer about in an epoch.
pub fn beat_fragment(node: &H256, epoch: u64) -> usize {
    (hash("veylon.treasury.beat.pick.v1", &[node, &epoch.to_le_bytes()])[0] % 6) as usize
}

pub fn beat_answer(node: &H256, fragment: &[u8]) -> H256 {
    hash("veylon.treasury.beat.v1", &[node, fragment])
}

/// The treasury figures every node splits 4-of-6 at the start of an epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreasurySnapshot {
    pub chain_id: String,
    /// the block whose coinbase carries the commitment; figures are as of the block before it
    pub height: u64,
    pub vault: u64,
    pub domain_in: u64,
    /// VEY that would have been burned before the treasury: token creation, forfeited purse bonds
    pub other_in: u64,
    pub domain_payments: u64,
    /// plain transfers anyone sent to the vault
    pub donated: u64,
    pub sold: u64,
    /// VEY the sale lane has paid out to buyers
    pub released: u64,
    pub spent: u64,
    pub fees_paid: u64,
    pub owed: u64,
    /// deposits of rejected proposals
    pub forfeited: u64,
    pub previous: String,
}

/// Marker in front of the proposal ids a miner approves.
const MINER_YES: &[u8] = b"TV";

/// Coinbase extra: the snapshot commitment at epoch blocks, then the approved proposal ids.
pub fn hrt_extra(commit: Option<H256>, yes: &[u32]) -> Vec<u8> {
    let mut out = commit.map(|c| c.to_vec()).unwrap_or_default();
    if !yes.is_empty() {
        out.extend_from_slice(MINER_YES);
        for id in yes.iter().take(4) {
            out.extend_from_slice(&id.to_le_bytes());
        }
    }
    out
}

/// The proposal ids in a coinbase extra; `commit_first` skips the 32-byte commitment.
pub fn hrt_extra_yes(extra: &[u8], commit_first: bool) -> Vec<u32> {
    let rest = extra.get(if commit_first { 32 } else { 0 }..).unwrap_or_default();
    let Some(ids) = rest.strip_prefix(MINER_YES) else { return vec![] };
    if ids.len() % 4 != 0 || ids.len() > 16 {
        return vec![];
    }
    let mut out: Vec<u32> = ids.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// One attestor's ML-DSA-65 signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    #[serde(with = "bytes")]
    pub pk: Vec<u8>,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

/// Message every attestor signs for a release.
pub fn release_msg(chain_id: &str, buyer: &H256, currency: &str, paid_cents: u64, receipt: &H256, min_vey: u64, fee: u64) -> H256 {
    hash(
        "veylon.treasury.release.v1",
        &[chain_id.as_bytes(), buyer, currency.as_bytes(), &paid_cents.to_le_bytes(), receipt, &min_vey.to_le_bytes(), &fee.to_le_bytes()],
    )
}

/// Message signed to stop (`freeze`) or restart releases; `seq` stops replays.
pub fn freeze_msg(chain_id: &str, freeze: bool, seq: u64, fee: u64) -> H256 {
    hash("veylon.treasury.freeze.v1", &[chain_id.as_bytes(), &[freeze as u8], &seq.to_le_bytes(), &fee.to_le_bytes()])
}
