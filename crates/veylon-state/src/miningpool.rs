//! QIP-0044: private mining pools in the chain. One record per pool, signed by the owner's wallet key;
//! a newer version replaces it. A wallet owns one pool. Active where the `mining-pools` deployment is.

use crate::State;
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::{hash, to_hex, H256};
use veylon_crypto::serde_hex::h256;
use veylon_types::miningpool::*;
use veylon_types::Tx;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MiningPoolRecord {
    pub object: SignedPool,
    /// block that holds this version
    pub updated_height: u64,
    /// the transaction that holds it
    #[serde(with = "h256")]
    pub tx: H256,
}

impl State {
    pub fn mining_pools_enabled(&self) -> bool {
        self.pow.is_some() && self.deployment_active(MINING_POOL_DEPLOYMENT).is_some()
    }

    pub(crate) fn apply_mining_pool(&mut self, tx: &Tx) -> Result<(), String> {
        let Tx::MiningPool { object } = tx else { return Err("not a pool record".into()) };
        if !self.mining_pools_enabled() {
            return Err("pool records are not switched on on this network yet".into());
        }
        let used = if self.mining_pool_block.0 == self.height { self.mining_pool_block.1 } else { 0 };
        if used >= POOL_MAX_PER_BLOCK {
            return Err(format!("pool record queue full: at most {POOL_MAX_PER_BLOCK} per block"));
        }
        let pool = &object.pool;
        pool.check_shape()?;
        let id = to_hex(&pool.id(&self.chain_id));
        let owner = to_hex(&pool.owner());
        if self.migrations.contains_key(&pool.owner()) {
            return Err("this account key was migrated; sign with the new key".into());
        }
        match self.mining_pools.get(&id) {
            Some(old) => {
                if pool.seq <= old.object.pool.seq {
                    return Err(format!("the chain already has version {} of this pool", old.object.pool.seq));
                }
                if self.height < old.updated_height + POOL_UPDATE_COOLDOWN {
                    return Err(format!("a pool record changes once per {POOL_UPDATE_COOLDOWN} blocks"));
                }
            }
            None => {
                if self.mining_pool_owners.contains_key(&owner) {
                    return Err("this wallet already has a pool".into());
                }
            }
        }
        if !object.pow_ok(&self.chain_id) {
            return Err("not enough proof of work on the pool record".into());
        }
        if !self.sig_ok(&pool.owner_pk, &pool.message(&self.chain_id), &object.sig) {
            return Err("bad pool signature".into());
        }
        self.mining_pool_owners.insert(owner, id.clone());
        self.mining_pools.insert(id, MiningPoolRecord { object: object.clone(), updated_height: self.height, tx: tx.hash() });
        self.mining_pool_block = (self.height, used + 1);
        if !self.pow.as_ref().map(|p| p.shielded_enabled).unwrap_or(true) {
            // same as other transparent state changes: bind it into the commitment tree
            self.tree.append(hash("veylon.transparent.leaf.v1", &[&tx.hash()]));
        }
        Ok(())
    }
}
