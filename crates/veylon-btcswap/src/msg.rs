//! The messages two people exchange to agree on a swap. Every message is signed with the sender's
//! Veylon key (ML-DSA-65), so a node that passes messages along cannot change or invent them.
//!
//! `offer` (maker) -> `take` (taker, who made the secret) -> `accept` (maker). The three together are
//! the terms. `locked` only tells the other side where to look; it is never believed without checking
//! the chain.

use bitcoin::{Network, PublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use veylon_crypto::{hash::hash, keys::account_id, mldsa, H256};

use crate::timing::TakerPays;
use crate::{BtcLock, SwapError, MIN_LOCK_SATS};

pub const MAINNET_CHAIN: &str = "veylon-mainnet";
pub const MAX_BODY: usize = 1024;
pub const OFFER_MAX_SECS: u64 = 7 * 24 * 3600;
pub const TAKE_MAX_SECS: u64 = 24 * 3600;
/// `locked` notes are kept this long.
pub const LOCKED_KEEP_SECS: u64 = 3 * 24 * 3600;
/// Clock difference tolerated between computers.
pub const SKEW_SECS: u64 = 600;
/// The whole supply in base units.
pub const MAX_VEY_QVL: u64 = 1_000_000_000_000_000_000;
pub const MAX_SATS: u64 = 2_100_000_000_000_000;

#[derive(Debug, PartialEq, Eq)]
pub enum MsgError {
    Chain,
    Size,
    Encoding,
    Signature,
    Body(&'static str),
    Expired,
    Link(&'static str),
}

impl std::fmt::Display for MsgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MsgError::Chain => f.write_str("the message belongs to another network"),
            MsgError::Size => f.write_str("the message is too large"),
            MsgError::Encoding => f.write_str("the message cannot be read"),
            MsgError::Signature => f.write_str("the signature is wrong"),
            MsgError::Body(s) => write!(f, "the message is not valid: {s}"),
            MsgError::Expired => f.write_str("the message has expired"),
            MsgError::Link(s) => write!(f, "the messages do not belong together: {s}"),
        }
    }
}
impl std::error::Error for MsgError {}

/// VEY amounts travel as text: they do not fit in a JavaScript number.
mod dec {
    use super::*;
    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(serde::de::Error::custom("not a number"));
        }
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Where a Bitcoin lock can be found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtcRef {
    pub txid: String,
    pub vout: u32,
    pub timeout: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    Offer {
        /// what the person who takes it pays with
        pays: TakerPays,
        #[serde(with = "dec")]
        vey: u64,
        sats: u64,
        btc_key: String,
        btc_network: String,
        expires: u64,
        nonce: u64,
    },
    Cancel {
        offer: String,
    },
    Take {
        offer: String,
        /// SHA-256 of the taker's secret
        hash: String,
        btc_key: String,
        nonce: u64,
        expires: u64,
    },
    Accept {
        take: String,
        expires: u64,
    },
    Locked {
        take: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        btc: Option<BtcRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vey: Option<String>,
        ts: u64,
    },
}

fn hex32(s: &str) -> Result<H256, MsgError> {
    // one spelling only, so that an id cannot be written in two ways
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(MsgError::Body("a 64-character code is wrong"));
    }
    veylon_crypto::hash::from_hex32(s).map_err(|_| MsgError::Body("a 64-character code is wrong"))
}

pub fn btc_key(s: &str) -> Result<PublicKey, MsgError> {
    let key: PublicKey = s.parse().map_err(|_| MsgError::Body("the Bitcoin key is wrong"))?;
    if !key.compressed {
        return Err(MsgError::Body("the Bitcoin key is wrong"));
    }
    Ok(key)
}

pub fn network(name: &str) -> Result<Network, MsgError> {
    match name {
        "bitcoin" => Ok(Network::Bitcoin),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(MsgError::Body("unknown Bitcoin network")),
    }
}

impl Body {
    /// Checks that do not depend on the time.
    fn check(&self) -> Result<(), MsgError> {
        match self {
            Body::Offer { vey, sats, btc_key: key, btc_network, .. } => {
                if *vey == 0 || *vey > MAX_VEY_QVL {
                    return Err(MsgError::Body("the VEY amount is wrong"));
                }
                if *sats < MIN_LOCK_SATS || *sats > MAX_SATS {
                    return Err(MsgError::Body("the BTC amount is wrong"));
                }
                btc_key(key)?;
                network(btc_network)?;
            }
            Body::Cancel { offer } => {
                hex32(offer)?;
            }
            Body::Take { offer, hash, btc_key: key, .. } => {
                hex32(offer)?;
                hex32(hash)?;
                btc_key(key)?;
            }
            Body::Accept { take, .. } => {
                hex32(take)?;
            }
            Body::Locked { take, btc, vey, .. } => {
                hex32(take)?;
                if btc.is_some() == vey.is_some() {
                    return Err(MsgError::Body("a lock note names exactly one lock"));
                }
                if let Some(b) = btc {
                    hex32(&b.txid)?;
                    if b.timeout == 0 || b.timeout >= 500_000_000 {
                        return Err(MsgError::Body("the timeout is wrong"));
                    }
                }
                if let Some(v) = vey {
                    hex32(v)?;
                }
            }
        }
        Ok(())
    }

    /// Until when a node should keep passing this message on.
    pub fn keep_until(&self) -> u64 {
        match self {
            Body::Offer { expires, .. } | Body::Take { expires, .. } | Body::Accept { expires, .. } => *expires,
            // a cancel must live at least as long as any offer it can cancel
            Body::Cancel { .. } => u64::MAX,
            Body::Locked { ts, .. } => ts.saturating_add(LOCKED_KEEP_SECS),
        }
    }

    /// Is the message acceptable as a new one at time `now`?
    pub fn check_time(&self, now: u64) -> Result<(), MsgError> {
        let within = |expires: u64, max: u64| {
            if expires <= now {
                Err(MsgError::Expired)
            } else if expires > now.saturating_add(max + SKEW_SECS) {
                Err(MsgError::Body("it lasts too long"))
            } else {
                Ok(())
            }
        };
        match self {
            Body::Offer { expires, .. } => within(*expires, OFFER_MAX_SECS),
            Body::Take { expires, .. } | Body::Accept { expires, .. } => within(*expires, TAKE_MAX_SECS),
            Body::Cancel { .. } => Ok(()),
            Body::Locked { ts, .. } => {
                if *ts > now.saturating_add(SKEW_SECS) || ts.saturating_add(LOCKED_KEEP_SECS) <= now {
                    Err(MsgError::Expired)
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// A message as it travels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// Veylon chain id
    pub chain: String,
    /// the exact JSON text that was signed
    pub body: String,
    /// ML-DSA-65 public key, hex
    pub pk: String,
    /// signature, hex
    pub sig: String,
}

/// A message whose signature has been checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: String,
    /// the Veylon account that signed it
    pub from: H256,
    pub body: Body,
}

fn digest(chain: &str, body: &str) -> H256 {
    hash("veylon.swap.msg.v1", &[chain.as_bytes(), body.as_bytes()])
}

impl Signed {
    /// Sign a message. `sign` is the wallet's ML-DSA-65 signing function for `pk`.
    pub fn new<E>(chain: &str, body: &Body, pk: &[u8], sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>) -> Result<Signed, E> {
        let body = serde_json::to_string(body).expect("a message always serialises");
        let sig = sign(&digest(chain, &body))?;
        Ok(Signed { chain: chain.to_string(), body, pk: hex::encode(pk), sig: hex::encode(sig) })
    }

    /// Check the signature and the contents. Time is checked separately with [`Body::check_time`]:
    /// an old message stays proof of what was agreed.
    pub fn open(&self, chain: &str) -> Result<Message, MsgError> {
        if self.chain != chain {
            return Err(MsgError::Chain);
        }
        if self.body.len() > MAX_BODY || self.pk.len() != mldsa::PK_LEN * 2 || self.sig.len() != mldsa::SIG_LEN * 2 {
            return Err(MsgError::Size);
        }
        let pk = hex::decode(&self.pk).map_err(|_| MsgError::Encoding)?;
        let sig = hex::decode(&self.sig).map_err(|_| MsgError::Encoding)?;
        if !mldsa::verify(&pk, &digest(&self.chain, &self.body), &sig) {
            return Err(MsgError::Signature);
        }
        let body: Body = serde_json::from_str(&self.body).map_err(|_| MsgError::Encoding)?;
        body.check()?;
        // real VEY is never traded for bitcoin of a test network
        if chain == MAINNET_CHAIN && matches!(&body, Body::Offer { btc_network, .. } if btc_network != "bitcoin") {
            return Err(MsgError::Body("this network trades real bitcoin only"));
        }
        Ok(Message { id: self.id_for(&pk), from: account_id(&pk), body })
    }

    fn id_for(&self, pk: &[u8]) -> String {
        hex::encode(hash("veylon.swap.id.v1", &[self.chain.as_bytes(), self.body.as_bytes(), pk]))
    }

    /// The id this message would have. Says nothing about the signature: use it only to skip a
    /// message that is already held.
    pub fn id(&self) -> Option<String> {
        if self.body.len() > MAX_BODY || self.pk.len() != mldsa::PK_LEN * 2 {
            return None;
        }
        Some(self.id_for(&hex::decode(&self.pk).ok()?))
    }
}

/// What both sides agreed to, proven by the three signed messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub offer_id: String,
    pub take_id: String,
    pub pays: TakerPays,
    /// base units (1 VEY = 1,000,000,000)
    pub vey: u64,
    pub sats: u64,
    pub hash: [u8; 32],
    pub maker: H256,
    pub taker: H256,
    pub maker_btc: PublicKey,
    pub taker_btc: PublicKey,
    pub network: Network,
    /// the numbers from which each side derives its own Bitcoin key (and the taker the secret)
    pub offer_nonce: u64,
    pub take_nonce: u64,
    /// the first lock must be made before this time
    pub accept_expires: u64,
}

impl Terms {
    pub fn new(chain: &str, offer: &Signed, take: &Signed, accept: &Signed) -> Result<Terms, MsgError> {
        let offer = offer.open(chain)?;
        let take = take.open(chain)?;
        let accept = accept.open(chain)?;
        let Body::Offer { pays, vey, sats, btc_key: maker_key, btc_network, nonce: offer_nonce, .. } = &offer.body else {
            return Err(MsgError::Link("the first is not an offer"));
        };
        let Body::Take { offer: of, hash, btc_key: taker_key, nonce: take_nonce, .. } = &take.body else {
            return Err(MsgError::Link("the second is not a take"));
        };
        let Body::Accept { take: tk, expires } = &accept.body else {
            return Err(MsgError::Link("the third is not an accept"));
        };
        if of != &offer.id {
            return Err(MsgError::Link("the take is for another offer"));
        }
        if tk != &take.id {
            return Err(MsgError::Link("the accept is for another take"));
        }
        if accept.from != offer.from {
            return Err(MsgError::Link("only the maker of the offer can accept it"));
        }
        if take.from == offer.from {
            return Err(MsgError::Link("both sides are the same account"));
        }
        let maker_btc = btc_key(maker_key)?;
        let taker_btc = btc_key(taker_key)?;
        if maker_btc == taker_btc {
            return Err(MsgError::Link("both sides use the same Bitcoin key"));
        }
        Ok(Terms {
            offer_id: offer.id.clone(),
            take_id: take.id.clone(),
            pays: *pays,
            vey: *vey,
            sats: *sats,
            hash: hex32(hash)?,
            maker: offer.from,
            taker: take.from,
            maker_btc,
            taker_btc,
            network: network(btc_network)?,
            offer_nonce: *offer_nonce,
            take_nonce: *take_nonce,
            accept_expires: *expires,
        })
    }

    /// The Bitcoin lock of this swap with the given timeout.
    pub fn btc_lock(&self, timeout: u32) -> Result<BtcLock, SwapError> {
        let (claim, refund) = match self.pays {
            TakerPays::Btc => (self.maker_btc, self.taker_btc),
            TakerPays::Vey => (self.taker_btc, self.maker_btc),
        };
        BtcLock::new(self.hash, claim, refund, timeout)
    }
}
