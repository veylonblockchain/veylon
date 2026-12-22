//! Module HANDLE v1: the registry behind `vey1@name` (rules in docs/QIP-0021-SHORT-HANDLES.md).
//! Active only on test chains where the deployment was signalled active.

use crate::{State, MAINNET_CHAIN_ID};
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_crypto::keys::account_id;
use veylon_crypto::serde_hex::h256;
use veylon_types::handle::*;
use veylon_types::{is_test_chain, Tx};

/// One registered handle. The signed transaction that last changed it is `tx`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleRecord {
    pub name: String,
    /// account that controls the name (it cannot be handed to another key)
    #[serde(with = "h256")]
    pub owner: H256,
    /// account of the receiving address (the full address is in the signed transaction `tx`)
    #[serde(with = "h256")]
    pub target: H256,
    /// short code of that address for the sender to compare before a first payment
    pub fingerprint: String,
    pub active: bool,
    pub seq: u32,
    pub claimed_height: u64,
    pub updated_height: u64,
    #[serde(with = "h256")]
    pub tx: H256,
}

/// What resolving a name returns.
#[derive(Clone, Debug, Serialize)]
pub struct HandleView {
    #[serde(flatten)]
    pub record: HandleRecord,
    /// transparent account that is paid now (the target after any key migration)
    #[serde(with = "h256")]
    pub pay_to: H256,
    pub height: u64,
}

impl State {
    /// Are handles switched on here? Test chains and mainnet, once miners have activated the module.
    pub fn handles_enabled(&self) -> bool {
        self.pow.is_some() && (is_test_chain(&self.chain_id) || self.chain_id == MAINNET_CHAIN_ID) && self.deployment_active(HANDLE_DEPLOYMENT).is_some()
    }

    /// Name requests accepted in the epoch before the one that contains `height`.
    fn handle_load_before(&self, height: u64) -> u32 {
        let (epoch, this, previous) = self.handle_load;
        match (height / HANDLE_LOAD_EPOCH).checked_sub(epoch) {
            Some(0) => previous,
            Some(1) => this,
            _ => 0,
        }
    }

    /// Work a wallet should put into a new request: enough for this epoch and the next one.
    pub fn handle_pow_bits_hint(&self) -> u32 {
        handle_pow_bits_for(self.handle_load_before(self.height + 1)).max(handle_pow_bits_for(self.handle_load_before(self.height + HANDLE_LOAD_EPOCH)))
    }

    fn count_handle_load(&mut self) {
        let epoch = self.height / HANDLE_LOAD_EPOCH;
        let previous = self.handle_load_before(self.height);
        let this = if self.handle_load.0 == epoch { self.handle_load.1 } else { 0 };
        self.handle_load = (epoch, this + 1, previous);
    }

    pub fn resolve_handle(&self, input: &str) -> Result<Option<HandleView>, String> {
        let p = parse_handle(input)?;
        Ok(self.handles.get(&p.name).map(|r| {
            let pay_to = self.resolve_account(&r.target);
            HandleView { record: r.clone(), pay_to, height: self.height }
        }))
    }

    /// The handle an account controls, if any (also found after a key migration).
    pub fn handle_of(&self, acc: &H256) -> Option<&HandleRecord> {
        let name = self.handle_owners.get(&to_hex(acc)).or_else(|| {
            self.migrations.keys().filter(|old| self.resolve_account(old) == *acc).find_map(|old| self.handle_owners.get(&to_hex(old)))
        })?;
        self.handles.get(name)
    }

    /// Free names this account can claim right now, as (counter, name).
    pub fn handle_candidates(&self, acc: &H256, want: usize) -> Vec<(u32, String)> {
        let t = open_tier(self.handles.len() as u64).id;
        (0..HANDLE_MAX_CANDIDATES)
            .filter_map(|c| derive_handle(acc, t, c).map(|n| (c, n)))
            .filter(|(_, n)| !self.handles.contains_key(n))
            .take(want)
            .collect()
    }

    pub(crate) fn apply_handle(&mut self, tx: &Tx) -> Result<(), String> {
        if !self.handles_enabled() {
            return Err("short names (vey1@) are not switched on on this network".into());
        }
        let used = if self.handle_block.0 == self.height { self.handle_block.1 } else { 0 };
        if used >= HANDLE_MAX_PER_BLOCK {
            return Err(format!("handle queue full: at most {HANDLE_MAX_PER_BLOCK} per block, try again in the next block"));
        }
        let shielded = self.pow.as_ref().map(|p| p.shielded_enabled).unwrap_or(true);
        match tx {
            Tx::HandleClaim { owner_pk, name, tier, counter, address, anchor, pow_nonce, sig } => {
                let p = parse_handle(name)?;
                if &p.name != name {
                    return Err(format!("the handle must be sent in canonical form '{}'", p.name));
                }
                let owner = account_id(owner_pk);
                if self.migrations.contains_key(&owner) {
                    return Err("this account key was migrated; sign with the new key".into());
                }
                if let Some(r) = self.handle_of(&owner) {
                    return Err(format!("this wallet already has the handle {}", r.name));
                }
                let open = open_tier(self.handles.len() as u64).id;
                if p.tier.id != *tier || *tier < open {
                    return Err(format!("new handles must use length tier {open} or longer"));
                }
                if *counter >= HANDLE_MAX_CANDIDATES || derive_handle(&owner, *tier, *counter).as_ref() != Some(name) {
                    return Err("this name is not generated from this wallet's key".into());
                }
                if self.handles.contains_key(name) {
                    return Err(format!("{name} is already taken"));
                }
                if unpack_address(address)?.account_id != owner {
                    return Err("a new handle must point at the claiming wallet's own address".into());
                }
                self.check_handle_proof(&handle_claim_msg(&self.chain_id, owner_pk, name, *tier, *counter, address, anchor), owner_pk, anchor, *pow_nonce, sig)?;
                self.handle_owners.insert(to_hex(&owner), name.clone());
                self.handles.insert(
                    name.clone(),
                    HandleRecord { name: name.clone(), owner, target: owner, fingerprint: handle_fingerprint(address), active: true, seq: 0, claimed_height: self.height, updated_height: self.height, tx: tx.hash() },
                );
            }
            Tx::HandleUpdate { owner_pk, name, address, active, seq, anchor, pow_nonce, sig } => {
                let Some(rec) = self.handles.get(name).cloned() else { return Err("no such handle".into()) };
                let signer = account_id(owner_pk);
                if self.migrations.contains_key(&signer) || self.resolve_account(&rec.owner) != signer {
                    return Err("only the wallet that owns this handle can change it".into());
                }
                if rec.seq.checked_add(1) != Some(*seq) {
                    return Err(format!("bad sequence number {seq} (expected {})", rec.seq.saturating_add(1)));
                }
                if self.height < rec.updated_height + HANDLE_UPDATE_COOLDOWN {
                    return Err(format!("a handle can be changed once per {HANDLE_UPDATE_COOLDOWN} blocks; wait until block {}", rec.updated_height + HANDLE_UPDATE_COOLDOWN));
                }
                let target = unpack_address(address)?.account_id;
                self.check_handle_proof(&handle_update_msg(&self.chain_id, owner_pk, name, address, *active, *seq, anchor), owner_pk, anchor, *pow_nonce, sig)?;
                self.handle_owners.remove(&to_hex(&rec.owner));
                self.handle_owners.insert(to_hex(&signer), name.clone());
                self.handles.insert(name.clone(), HandleRecord { owner: signer, target, fingerprint: handle_fingerprint(address), active: *active, seq: *seq, updated_height: self.height, tx: tx.hash(), ..rec });
            }
            _ => return Err("not a handle transaction".into()),
        }
        self.handle_block = (self.height, used + 1);
        self.count_handle_load();
        if !shielded {
            // same as other transparent state changes: bind it into the commitment tree
            self.tree.append(hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
        }
        Ok(())
    }

    fn check_handle_proof(&self, msg: &H256, pk: &[u8], anchor: &H256, pow_nonce: u64, sig: &[u8]) -> Result<(), String> {
        if !self.anchors.iter().rev().take(HANDLE_ANCHOR_DEPTH).any(|a| a == anchor) {
            return Err("unknown or expired anchor: build the request again".into());
        }
        let bits = handle_pow_bits_for(self.handle_load_before(self.height));
        if !handle_pow_ok(msg, pow_nonce, bits) {
            return Err(format!("not enough proof of work ({bits} bits are needed now): build the request again"));
        }
        if !self.sig_ok(pk, &handle_signed(msg, pow_nonce), sig) {
            return Err("bad handle signature".into());
        }
        Ok(())
    }
}
