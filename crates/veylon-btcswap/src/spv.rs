//! Bitcoin payment proof without a Bitcoin node (SPV): the wallet checks the block headers
//! (proof of work and difficulty) from a built-in starting block and the Merkle path of the
//! payment. Whoever hands over the data cannot invent a payment without mining real Bitcoin blocks.

use bitcoin::block::Header;
use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::params::Params;
use bitcoin::{CompactTarget, Network, Transaction, TxMerkleNode, Txid, Work};
use serde::{Deserialize, Serialize};

use crate::{BtcLock, Funding, SwapError};

const RETARGET: u32 = 2016;
const MEDIAN_SPAN: usize = 11;

#[derive(Debug, PartialEq, Eq)]
pub enum SpvError {
    Network,
    Header,
    Link,
    Difficulty,
    Work,
    Time,
    LessWork,
    Unknown,
    Proof,
    Payment(SwapError),
}

impl std::fmt::Display for SpvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            SpvError::Network => "this Bitcoin network is not supported",
            SpvError::Header => "a block header cannot be read",
            SpvError::Link => "a block header does not follow the one before it",
            SpvError::Difficulty => "a block header claims the wrong difficulty",
            SpvError::Work => "a block header has not enough proof of work",
            SpvError::Time => "a block header has an impossible time",
            SpvError::LessWork => "the offered blocks carry less work than the ones already known",
            SpvError::Unknown => "that block is not known yet",
            SpvError::Proof => "the payment is not proven to be in that block",
            SpvError::Payment(e) => return e.fmt(f),
        };
        f.write_str(text)
    }
}
impl std::error::Error for SpvError {}

/// A block the wallet starts from. `period_start_time` is the time of the first block of its
/// 2016-block difficulty period (needed to check the next change of difficulty).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub height: u32,
    /// the 80-byte header, hex
    pub header: String,
    pub period_start_time: u32,
}

fn header_from_hex(hex: &str) -> Result<Header, SpvError> {
    let bytes = <[u8; 80] as bitcoin::hashes::hex::FromHex>::from_hex(hex.trim()).map_err(|_| SpvError::Header)?;
    deserialize(&bytes).map_err(|_| SpvError::Header)
}

/// The best known chain from the checkpoint upwards.
#[derive(Clone, Debug)]
pub struct Headers {
    params: Params,
    base_height: u32,
    period_start_time: u32,
    /// `list[i]` is the header at `base_height + i`
    list: Vec<Header>,
}

fn params_of(network: Network) -> Result<Params, SpvError> {
    match network {
        Network::Bitcoin => Ok(Params::MAINNET),
        Network::Signet => Ok(Params::SIGNET),
        Network::Regtest => Ok(Params::REGTEST),
        // testnet's "20 minute" difficulty exception is not checked here, so it is not offered
        _ => Err(SpvError::Network),
    }
}

fn total_work(list: &[Header]) -> Option<Work> {
    let mut it = list.iter();
    let first = it.next()?.work();
    Some(it.fold(first, |sum, h| sum + h.work()))
}

impl Headers {
    pub fn new(network: Network, checkpoint: &Checkpoint) -> Result<Headers, SpvError> {
        let params = params_of(network)?;
        let header = header_from_hex(&checkpoint.header)?;
        if header.validate_pow(header.target()).is_err() || header.target() > params.max_attainable_target {
            return Err(SpvError::Work);
        }
        Ok(Headers { params, base_height: checkpoint.height, period_start_time: checkpoint.period_start_time, list: vec![header] })
    }

    pub fn tip_height(&self) -> u32 {
        self.base_height + self.list.len() as u32 - 1
    }
    pub fn base_height(&self) -> u32 {
        self.base_height
    }
    pub fn header(&self, height: u32) -> Option<&Header> {
        self.list.get(height.checked_sub(self.base_height)? as usize)
    }

    fn required_bits(&self, chain: &[Header], height: u32) -> Result<CompactTarget, SpvError> {
        let last = chain.last().ok_or(SpvError::Link)?;
        if height % RETARGET != 0 || self.params.no_pow_retargeting {
            return Ok(last.bits);
        }
        let first = height - RETARGET;
        let start = match first.checked_sub(self.base_height) {
            Some(i) => chain.get(i as usize).ok_or(SpvError::Link)?.time,
            None => self.period_start_time,
        };
        Ok(CompactTarget::from_next_work_required(last.bits, u64::from(last.time.saturating_sub(start)), &self.params))
    }

    /// Add consecutive headers (hex) starting at `from_height`. A branch that starts below the tip
    /// replaces the old one only when it carries more work. On any bad header nothing changes.
    pub fn connect(&mut self, from_height: u32, headers: &[String]) -> Result<u32, SpvError> {
        if from_height <= self.base_height || from_height > self.tip_height() + 1 {
            return Err(SpvError::Link);
        }
        let keep = (from_height - self.base_height) as usize;
        let mut chain = self.list[..keep].to_vec();
        for hex in headers {
            let height = self.base_height + chain.len() as u32;
            let h = header_from_hex(hex)?;
            let prev = chain.last().ok_or(SpvError::Link)?;
            if h.prev_blockhash != prev.block_hash() {
                return Err(SpvError::Link);
            }
            if h.bits != self.required_bits(&chain, height)? {
                return Err(SpvError::Difficulty);
            }
            if h.validate_pow(h.target()).is_err() {
                return Err(SpvError::Work);
            }
            if chain.len() >= MEDIAN_SPAN {
                let mut times: Vec<u32> = chain[chain.len() - MEDIAN_SPAN..].iter().map(|x| x.time).collect();
                times.sort_unstable();
                if h.time <= times[MEDIAN_SPAN / 2] {
                    return Err(SpvError::Time);
                }
            }
            chain.push(h);
        }
        if keep < self.list.len() && total_work(&chain) <= total_work(&self.list) {
            // the same blocks sent again change nothing and are not an error
            if self.list.starts_with(&chain) {
                return Ok(self.tip_height());
            }
            return Err(SpvError::LessWork);
        }
        self.list = chain;
        Ok(self.tip_height())
    }

    /// Confirmations of `txid`, proven by the Merkle path `branch` (from the transaction upwards)
    /// at position `pos` in the block at `height`.
    pub fn confirmations(&self, txid: Txid, height: u32, branch: &[TxMerkleNode], pos: u32) -> Result<u32, SpvError> {
        let header = self.header(height).ok_or(SpvError::Unknown)?;
        if branch.len() > 32 {
            return Err(SpvError::Proof);
        }
        let mut node = txid.to_raw_hash();
        let mut at = pos;
        for sibling in branch {
            let sibling = sibling.to_raw_hash();
            let (left, right) = if at & 1 == 0 { (node, sibling) } else { (sibling, node) };
            let mut both = [0u8; 64];
            both[..32].copy_from_slice(left.as_byte_array());
            both[32..].copy_from_slice(right.as_byte_array());
            node = sha256d::Hash::hash(&both);
            at >>= 1;
        }
        if at != 0 || TxMerkleNode::from_raw_hash(node) != header.merkle_root {
            return Err(SpvError::Proof);
        }
        Ok(self.tip_height() - height + 1)
    }

    /// The swap payment: the transaction pays exactly `sats` to the lock and is in the chain.
    pub fn payment(&self, lock: &BtcLock, sats: u64, tx: &Transaction, height: u32, branch: &[TxMerkleNode], pos: u32) -> Result<(Funding, u32), SpvError> {
        // a 64-byte transaction could be confused with an inner node of the Merkle tree
        if tx.base_size() == 64 {
            return Err(SpvError::Proof);
        }
        let funding = lock.find_funding(tx, sats).map_err(SpvError::Payment)?;
        let conf = self.confirmations(funding.outpoint.txid, height, branch, pos)?;
        Ok((funding, conf))
    }
}
