//! Private mining pools as chain objects (QIP-0044, owner order 2027-01-01).
//!
//! A private pool is a small record signed by its owner's wallet key: name, fee, members and one-time
//! invite codes. Nodes pass it to each other at once, so a pool works the moment it is made, and when
//! the `mining-pools` rule is active the same signed record is written into the chain. No node owns a
//! pool: every node keeps its shares and can give out its work, so the owner's computer can be off.
//!
//! An invite is 16 random bytes that travel in a link or QR code. From them anyone holding the code
//! derives an ML-DSA-65 key; the signed record carries only the hash of its public key and the block
//! height where it stops working, so removing the hash revokes it. A friend asks to join by signing
//! their own account with the invite key: every node can check that without learning the code, nobody
//! can turn the request into one for another account, and the owner approves by signing the next
//! version of the record.

use crate::H256;
use serde::{Deserialize, Serialize};
use veylon_crypto::hash::hash;
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::SigningKey;
use veylon_crypto::serde_hex::{bytes, h256, h256_vec};

/// BIP9 deployment that lets pool records into blocks.
pub const MINING_POOL_DEPLOYMENT: &str = "mining-pools";
pub const MINING_POOL_DEPLOYMENT_BIT: u32 = 12;
pub const POOL_NAME_MAX: usize = 32;
pub const POOL_MEMBERS_MAX: usize = 64;
pub const POOL_INVITES_MAX: usize = 16;
pub const POOL_FEE_MAX_BPS: u16 = 2_000;
/// The largest whole number a web page keeps exactly (2^53 - 1).
pub const POOL_NUMBER_MAX: u64 = (1 << 53) - 1;
/// A fee address is a full `vey1...` address; this is only a size limit.
const FEE_ADDRESS_MAX: usize = 4_096;
const PK_MAX: usize = 4_096;
/// Leading zero bits of the work every record carries (about four million hashes), so the network
/// cannot be filled with records for free.
pub const POOL_POW_BITS: u32 = 22;
/// Records allowed in one block.
pub const POOL_MAX_PER_BLOCK: u32 = 1;
/// Minimum blocks between two versions of one pool in the chain. Nodes use the newest signed version at
/// once; only its copy in the chain waits.
pub const POOL_UPDATE_COOLDOWN: u64 = 30;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Invite {
    #[serde(with = "h256")]
    pub code_hash: H256,
    /// the invite works while the chain is below this height
    pub until: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Removed {
    #[serde(with = "h256")]
    pub account: H256,
    /// shares built on this height or later no longer count
    pub at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MiningPool {
    #[serde(with = "bytes")]
    pub owner_pk: Vec<u8>,
    /// chosen by the creator; with the owner's key it gives the pool its id
    pub salt: u64,
    pub name: String,
    pub fee_bps: u16,
    /// where the owner's fee goes; empty when the fee is 0
    #[serde(default)]
    pub fee_address: String,
    #[serde(with = "h256_vec")]
    pub members: Vec<H256>,
    #[serde(default)]
    pub removed: Vec<Removed>,
    #[serde(default)]
    pub invites: Vec<Invite>,
    /// every new version has a higher number
    pub seq: u32,
}

/// The record with its signature and proof of work: what nodes pass on and what a block carries.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPool {
    pub pool: MiningPool,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
    pub pow_nonce: u64,
}

impl MiningPool {
    pub fn owner(&self) -> H256 {
        account_id(&self.owner_pk)
    }

    pub fn id(&self, chain_id: &str) -> H256 {
        hash("veylon.pool.id.v1", &[chain_id.as_bytes(), &self.owner_pk, &self.salt.to_le_bytes()])
    }

    /// What the owner signs: every field, each with its length.
    pub fn message(&self, chain_id: &str) -> H256 {
        let mut members = Vec::with_capacity(self.members.len() * 32);
        self.members.iter().for_each(|m| members.extend_from_slice(m));
        let mut removed = Vec::with_capacity(self.removed.len() * 40);
        self.removed.iter().for_each(|r| {
            removed.extend_from_slice(&r.account);
            removed.extend_from_slice(&r.at.to_le_bytes());
        });
        let mut invites = Vec::with_capacity(self.invites.len() * 40);
        self.invites.iter().for_each(|i| {
            invites.extend_from_slice(&i.code_hash);
            invites.extend_from_slice(&i.until.to_le_bytes());
        });
        hash(
            "veylon.pool.object.v1",
            &[chain_id.as_bytes(), &self.owner_pk, &self.salt.to_le_bytes(), self.name.as_bytes(), &self.fee_bps.to_le_bytes(), self.fee_address.as_bytes(), &members, &removed, &invites, &self.seq.to_le_bytes()],
        )
    }

    /// The limits every node applies, whatever the chain height.
    pub fn check_shape(&self) -> Result<(), String> {
        if self.owner_pk.is_empty() || self.owner_pk.len() > PK_MAX {
            return Err("bad owner key".into());
        }
        // web pages carry the record as JSON, where a larger number would lose digits and break the signature
        let heights = self.removed.iter().map(|r| r.at).chain(self.invites.iter().map(|i| i.until));
        if std::iter::once(self.salt).chain(heights).any(|n| n > POOL_NUMBER_MAX) {
            return Err("a number in the pool record is too large".into());
        }
        if self.name.trim() != self.name || self.name.is_empty() || self.name.len() > POOL_NAME_MAX * 2 || self.name.chars().count() > POOL_NAME_MAX {
            return Err(format!("the pool name needs 1 to {POOL_NAME_MAX} characters, without spaces at the ends"));
        }
        if self.name.chars().any(|c| c.is_control() || matches!(c, '<' | '>' | '&' | '"' | '\'' | '`')) {
            return Err("the pool name has a character that is not allowed".into());
        }
        if self.fee_bps > POOL_FEE_MAX_BPS {
            return Err(format!("the fee is at most {}%", POOL_FEE_MAX_BPS / 100));
        }
        if (self.fee_bps == 0) != self.fee_address.is_empty() || self.fee_address.len() > FEE_ADDRESS_MAX {
            return Err("a fee needs a fee address, and no fee needs none".into());
        }
        if self.members.is_empty() || self.members.len() > POOL_MEMBERS_MAX {
            return Err(format!("a pool has 1 to {POOL_MEMBERS_MAX} members"));
        }
        if self.members.iter().collect::<std::collections::BTreeSet<_>>().len() != self.members.len() {
            return Err("a member is listed twice".into());
        }
        if !self.members.contains(&self.owner()) {
            return Err("the owner is a member of their own pool".into());
        }
        if self.removed.len() > POOL_MEMBERS_MAX || self.invites.len() > POOL_INVITES_MAX {
            return Err("too many removed members or open invites".into());
        }
        Ok(())
    }

    /// May a share of `account`, built on block `parent_height`, count in this pool?
    pub fn counts(&self, account: &H256, parent_height: u64) -> bool {
        self.members.contains(account) || self.removed.iter().any(|r| r.account == *account && parent_height < r.at)
    }
}

impl SignedPool {
    pub fn pow_ok(&self, chain_id: &str) -> bool {
        crate::handle::handle_pow_ok(&self.pool.message(chain_id), self.pow_nonce, POOL_POW_BITS)
    }
}

/// Find the proof of work of a record (wallet side).
pub fn pool_pow_solve(msg: &H256) -> u64 {
    crate::handle::handle_pow_solve(msg, POOL_POW_BITS)
}

/// The signing key an invite code stands for.
pub fn invite_key(code: &[u8]) -> SigningKey {
    SigningKey::from_seed(&hash("veylon.pool.invite.seed.v1", &[code]))
}

/// What the record stores for one invite.
pub fn invite_hash(pool_id: &H256, invite_pk: &[u8]) -> H256 {
    hash("veylon.pool.invite.v1", &[pool_id, invite_pk])
}

/// What the invite key signs when its holder asks to join with `account`.
pub fn join_message(pool_id: &H256, account: &H256) -> H256 {
    hash("veylon.pool.join.v1", &[pool_id, account])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> MiningPool {
        let pk = vec![7u8; 32];
        let me = account_id(&pk);
        MiningPool { owner_pk: pk, salt: 1, name: "friends".into(), fee_bps: 0, fee_address: String::new(), members: vec![me], removed: vec![], invites: vec![], seq: 0 }
    }

    #[test]
    fn every_field_is_signed_and_the_id_stays() {
        let p = pool();
        let (id, msg) = (p.id("c"), p.message("c"));
        let mut other = [p.clone(), p.clone(), p.clone(), p.clone(), p.clone()];
        other[0].name = "others".into();
        other[1].seq = 1;
        other[2].members.push([1; 32]);
        other[3].invites.push(Invite { code_hash: [2; 32], until: 5 });
        other[4].removed.push(Removed { account: [3; 32], at: 5 });
        for o in &other {
            assert_eq!(o.id("c"), id);
            assert_ne!(o.message("c"), msg);
        }
        assert_ne!(p.id("d"), id);
    }

    #[test]
    fn limits() {
        assert!(pool().check_shape().is_ok());
        let bad: [fn(&mut MiningPool); 7] = [
            |p| p.salt = POOL_NUMBER_MAX + 1,
            |p| p.name = " a".into(),
            |p| p.name = "<b>".into(),
            |p| p.fee_bps = 100,
            |p| p.fee_bps = 2_001,
            |p| p.members = vec![[9; 32]],
            |p| p.members.push(p.members[0]),
        ];
        for f in bad {
            let mut p = pool();
            f(&mut p);
            assert!(p.check_shape().is_err());
        }
    }

    #[test]
    fn an_invite_signs_only_the_account_it_was_asked_for() {
        let key = invite_key(b"0123456789abcdef");
        let sig = key.sign(&join_message(&[1; 32], &[2; 32]));
        assert!(veylon_crypto::mldsa::verify(key.public_key(), &join_message(&[1; 32], &[2; 32]), &sig));
        assert!(!veylon_crypto::mldsa::verify(key.public_key(), &join_message(&[1; 32], &[3; 32]), &sig));
        assert_ne!(invite_hash(&[1; 32], key.public_key()), invite_hash(&[4; 32], key.public_key()));
    }

    #[test]
    fn a_removed_member_keeps_what_they_did_before() {
        let mut p = pool();
        p.removed.push(Removed { account: [5; 32], at: 100 });
        assert!(p.counts(&[5; 32], 99));
        assert!(!p.counts(&[5; 32], 100));
        assert!(!p.counts(&[6; 32], 1));
        assert!(p.counts(&p.owner(), 1_000_000));
    }
}
