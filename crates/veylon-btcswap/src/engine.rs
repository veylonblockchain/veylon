//! What to do next in a swap, from the agreed terms and what both chains show. The wallet asks again
//! after every new block and does exactly what comes back. Nothing is decided by a server.
//!
//! The taker is the "initiator": they made the secret, lock first and reveal it by taking the second
//! lock. The maker is the "responder": they lock second and use the revealed secret on the first lock.

use serde::{Deserialize, Serialize};
use veylon_crypto::H256;

use crate::msg::Terms;
use crate::timing::{may_lock_second, may_reveal, rules, TakerPays, Wait};

/// A Veylon lock that was sent but never appeared is given up this long after the accept expired.
const LOST_LOCK_GRACE_SECS: u64 = 3_600;
/// A Bitcoin payment is no longer asked for when fewer spare blocks than this would remain.
const PAY_MARGIN_BLOCKS: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Maker,
    Taker,
}

/// What this side already did. The wallet writes it down BEFORE it sends anything.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mine {
    /// timeout chosen for my Bitcoin lock (it is part of the address)
    #[serde(default)]
    pub btc_timeout: Option<u32>,
    /// id of the Veylon lock I sent
    #[serde(default)]
    pub vey_htlc: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Spend {
    None,
    Claim,
    Refund,
}

/// The Bitcoin lock as proven by block headers, never as a server merely says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcSeen {
    pub timeout: u32,
    /// it holds exactly the agreed amount
    pub exact: bool,
    pub confirmations: u32,
    pub spend: Spend,
    #[serde(default)]
    pub spend_confirmed: bool,
}

/// The Veylon lock as the nodes report it (`GET /api/htlc/{id}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcView {
    pub id: String,
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub hash_alg: String,
    pub hashlock: String,
    pub refund_height: u64,
    pub created_height: u64,
    /// "locked" | "claimed" | "refunded"
    pub status: String,
    #[serde(default)]
    pub preimage: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    /// unix time
    pub now: u64,
    pub btc_tip: u32,
    #[serde(default)]
    pub btc: Option<BtcSeen>,
    pub vey_height: u64,
    #[serde(default)]
    pub htlc: Option<HtlcView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// the other side has not locked yet
    OtherLock,
    Confirmations,
    /// my own lock is on its way
    OwnLock,
    /// the other side has to move
    OtherSide,
    ClaimSent,
    RefundSent,
    TooLate,
    Expired,
    WrongAmount,
    /// the other lock is not the agreed one
    WrongLock,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum Step {
    /// Pay exactly the agreed satoshi to the lock address with this timeout.
    LockBtc { timeout: u32 },
    LockVey { to: String, amount: String, hashlock: String, refund_height: u64 },
    ClaimBtc,
    ClaimVey { htlc: String },
    RefundBtc,
    RefundVey { htlc: String },
    Wait { why: Why },
    /// I have received the coins I was buying.
    Done,
    /// I have my own coins back.
    Refunded,
    /// Nothing of mine is locked and the swap cannot go on.
    Abort { why: Why },
    /// The other side has my coins and I cannot take theirs. Only possible if this wallet stayed
    /// closed past a deadline.
    Lost,
}

/// One of the two locks, seen the same way on both chains.
#[derive(Clone, Copy, Debug)]
enum Leg {
    Missing,
    Open { right: bool, exact: bool, mined_at: u64, tip: u64, timeout: u64 },
    Claimed { confirmed: bool },
    Refunded { confirmed: bool },
}

fn btc_leg(seen: &Seen) -> Leg {
    let Some(b) = &seen.btc else { return Leg::Missing };
    match b.spend {
        Spend::Claim => Leg::Claimed { confirmed: b.spend_confirmed },
        Spend::Refund => Leg::Refunded { confirmed: b.spend_confirmed },
        Spend::None => {
            let tip = u64::from(seen.btc_tip);
            let mined_at = if b.confirmations == 0 { 0 } else { (tip + 1).saturating_sub(u64::from(b.confirmations)) };
            Leg::Open { right: true, exact: b.exact, mined_at, tip, timeout: u64::from(b.timeout) }
        }
    }
}

fn vey_leg(terms: &Terms, seen: &Seen) -> Leg {
    let Some(h) = &seen.htlc else { return Leg::Missing };
    let (from, to): (&H256, &H256) = match terms.pays {
        TakerPays::Btc => (&terms.maker, &terms.taker),
        TakerPays::Vey => (&terms.taker, &terms.maker),
    };
    let right = h.sender == hex::encode(from) && h.recipient == hex::encode(to) && h.hash_alg == "Sha256" && h.hashlock == hex::encode(terms.hash);
    match h.status.as_str() {
        "locked" => Leg::Open { right, exact: h.amount == terms.vey, mined_at: h.created_height, tip: seen.vey_height, timeout: h.refund_height },
        "claimed" if right => Leg::Claimed { confirmed: true },
        "refunded" if right => Leg::Refunded { confirmed: true },
        _ => Leg::Missing,
    }
}

fn wait(why: Why) -> Step {
    Step::Wait { why }
}
fn abort(why: Why) -> Step {
    Step::Abort { why }
}

struct Ctx<'a> {
    terms: &'a Terms,
    mine: &'a Mine,
    seen: &'a Seen,
    /// my own lock is the Bitcoin one
    my_btc: bool,
}

impl Ctx<'_> {
    fn lock_own(&self, blocks: u64) -> Step {
        if self.my_btc {
            Step::LockBtc { timeout: self.mine.btc_timeout.unwrap_or_else(|| self.seen.btc_tip.saturating_add(blocks as u32)) }
        } else {
            let to = match self.terms.pays {
                TakerPays::Btc => self.terms.taker,
                TakerPays::Vey => self.terms.maker,
            };
            Step::LockVey {
                to: hex::encode(to),
                amount: self.terms.vey.to_string(),
                hashlock: hex::encode(self.terms.hash),
                refund_height: self.seen.vey_height.saturating_add(blocks),
            }
        }
    }
    fn htlc_id(&self) -> String {
        self.seen.htlc.as_ref().map(|h| h.id.clone()).unwrap_or_default()
    }
    fn claim_other(&self) -> Step {
        if self.my_btc {
            Step::ClaimVey { htlc: self.htlc_id() }
        } else {
            Step::ClaimBtc
        }
    }
    fn refund_own(&self) -> Step {
        if self.my_btc {
            Step::RefundBtc
        } else {
            Step::RefundVey { htlc: self.htlc_id() }
        }
    }
}

/// The next step for `role`. Pure: the same input always gives the same answer.
pub fn next(terms: &Terms, role: Role, mine: &Mine, seen: &Seen) -> Step {
    let my_btc = matches!((terms.pays, role), (TakerPays::Btc, Role::Taker) | (TakerPays::Vey, Role::Maker));
    let c = Ctx { terms, mine, seen, my_btc };
    let btc = btc_leg(seen);
    let vey = vey_leg(terms, seen);
    let (own, other) = if my_btc { (btc, vey) } else { (vey, btc) };

    // the other lock is claimed: only I could have done that
    match other {
        Leg::Claimed { confirmed: true } => return Step::Done,
        Leg::Claimed { confirmed: false } => return wait(Why::ClaimSent),
        _ => {}
    }
    match role {
        Role::Taker => initiator(&c, own, other),
        Role::Maker => responder(&c, own, other),
    }
}

fn initiator(c: &Ctx, own: Leg, other: Leg) -> Step {
    let r = rules(c.terms.pays);
    // after taking my own coins back I never reveal the secret
    if let Leg::Refunded { confirmed } = own {
        return if confirmed { Step::Refunded } else { wait(Why::RefundSent) };
    }
    let may_still_claim = match own {
        Leg::Open { exact, tip, timeout, right, .. } => right && exact && tip < timeout,
        Leg::Claimed { .. } => true,
        _ => false,
    };
    let mut why = Why::OtherSide;
    if let Leg::Open { right, exact, mined_at, tip, timeout } = other {
        if !right || !exact {
            why = if right { Why::WrongAmount } else { Why::WrongLock };
        } else if may_still_claim {
            match may_reveal(r, tip, mined_at, timeout) {
                Ok(()) => return c.claim_other(),
                Err(Wait::Confirmations(_)) => why = Why::Confirmations,
                Err(Wait::TooLate) => why = Why::TooLate,
            }
        }
    }
    match own {
        Leg::Open { exact, tip, timeout, .. } => {
            if tip >= timeout {
                c.refund_own()
            } else if !exact {
                wait(Why::WrongAmount)
            } else {
                wait(why)
            }
        }
        // my lock was taken, so the secret is out: the other lock must be claimed already or claimable
        Leg::Claimed { .. } => match other {
            Leg::Missing => wait(Why::OtherLock),
            Leg::Open { .. } if why == Why::Confirmations => wait(why),
            _ => Step::Lost,
        },
        Leg::Missing => {
            let sent = if c.my_btc { c.mine.btc_timeout.is_some() } else { c.mine.vey_htlc.is_some() };
            if !sent {
                return if c.seen.now >= c.terms.accept_expires { abort(Why::Expired) } else { c.lock_own(r.first_lock) };
            }
            if c.my_btc {
                // keep asking for the payment only while the other side would still accept it
                let left = c.mine.btc_timeout.unwrap_or(0).saturating_sub(c.seen.btc_tip);
                if u64::from(left) < r.first_min_left + r.first_confirmations + u64::from(PAY_MARGIN_BLOCKS) {
                    abort(Why::TooLate)
                } else {
                    c.lock_own(r.first_lock)
                }
            } else if c.seen.now > c.terms.accept_expires.saturating_add(LOST_LOCK_GRACE_SECS) {
                abort(Why::Expired)
            } else {
                wait(Why::OwnLock)
            }
        }
        Leg::Refunded { .. } => unreachable!("handled above"),
    }
}

fn responder(c: &Ctx, own: Leg, other: Leg) -> Step {
    let r = rules(c.terms.pays);
    match own {
        // the taker took my lock: the secret is public now
        Leg::Claimed { .. } => match other {
            // a Bitcoin claim stays valid after the timeout until the refund is mined; a Veylon claim does not
            Leg::Open { tip, timeout, .. } => {
                if c.my_btc && tip >= timeout {
                    Step::Lost
                } else {
                    c.claim_other()
                }
            }
            Leg::Missing => wait(Why::OtherLock),
            _ => Step::Lost,
        },
        Leg::Refunded { confirmed } => {
            if confirmed {
                Step::Refunded
            } else {
                wait(Why::RefundSent)
            }
        }
        Leg::Open { exact, tip, timeout, .. } => {
            if tip >= timeout {
                c.refund_own()
            } else if !exact {
                wait(Why::WrongAmount)
            } else {
                wait(Why::OtherSide)
            }
        }
        Leg::Missing => {
            // a Veylon lock that was sent is never sent a second time
            if !c.my_btc && c.mine.vey_htlc.is_some() {
                return wait(Why::OwnLock);
            }
            match other {
                Leg::Open { right, exact, mined_at, tip, timeout } => {
                    if !right {
                        return abort(Why::WrongLock);
                    }
                    if !exact {
                        return abort(Why::WrongAmount);
                    }
                    match may_lock_second(r, tip, mined_at, timeout) {
                        Err(Wait::Confirmations(_)) => wait(Why::Confirmations),
                        Err(Wait::TooLate) => abort(Why::TooLate),
                        Ok(()) => {
                            if c.my_btc {
                                if let Some(chosen) = c.mine.btc_timeout {
                                    let left = u64::from(chosen.saturating_sub(c.seen.btc_tip));
                                    if left < r.second_min_left + r.second_confirmations + u64::from(PAY_MARGIN_BLOCKS) {
                                        return abort(Why::TooLate);
                                    }
                                }
                            }
                            c.lock_own(r.second_lock)
                        }
                    }
                }
                Leg::Refunded { .. } => abort(Why::TooLate),
                _ => {
                    if c.seen.now >= c.terms.accept_expires.saturating_add(LOST_LOCK_GRACE_SECS) {
                        abort(Why::Expired)
                    } else {
                        wait(Why::OtherLock)
                    }
                }
            }
        }
    }
}
