//! When each side may safely act. A Bitcoin block takes about 600 s and a Veylon block about 10 s.
//!
//! The side that made the secret locks first and for much longer than the other side, so the other side
//! always has time to use the secret after it appears.

/// What the person who takes an offer pays with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TakerPays {
    /// The taker pays BTC and receives VEY: Bitcoin is locked first.
    Btc,
    /// The taker pays VEY and receives BTC: Veylon is locked first.
    Vey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// Lock lengths, in blocks of the chain that holds the lock.
    pub first_lock: u64,
    pub second_lock: u64,
    /// Confirmations of the first lock before the second one is made.
    pub first_confirmations: u64,
    /// Confirmations of the second lock before the secret is used.
    pub second_confirmations: u64,
    /// The first lock must still have at least this many blocks left when the second one is made.
    pub first_min_left: u64,
    /// The second lock must still have at least this many blocks left when the secret is used.
    pub second_min_left: u64,
}

/// Mainnet rules. Bitcoin: 144 blocks are about a day. Veylon: 360 blocks are about an hour.
pub const fn rules(pays: TakerPays) -> Rules {
    match pays {
        // BTC for 24 h first, then VEY for 12 h
        TakerPays::Btc => Rules { first_lock: 144, second_lock: 4_320, first_confirmations: 3, second_confirmations: 30, first_min_left: 108, second_min_left: 360 },
        // VEY for 36 h first, then BTC for 12 h: Bitcoin blocks can be slow, so the margin is wider
        TakerPays::Vey => Rules { first_lock: 12_960, second_lock: 72, first_confirmations: 30, second_confirmations: 3, first_min_left: 10_800, second_min_left: 12 },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// Not enough confirmations yet: try again after this many blocks.
    Confirmations(u64),
    /// Too little time is left before the refund: do not go on, take your own coins back after the timeout.
    TooLate,
}

fn check(tip: u64, mined_at: u64, timeout: u64, need_conf: u64, min_left: u64) -> Result<(), Wait> {
    if timeout.saturating_sub(tip) < min_left {
        return Err(Wait::TooLate);
    }
    let have = if mined_at == 0 || mined_at > tip { 0 } else { tip - mined_at + 1 };
    if have < need_conf {
        return Err(Wait::Confirmations(need_conf - have));
    }
    Ok(())
}

/// May the second lock be made? Heights belong to the chain of the first lock.
pub fn may_lock_second(r: Rules, tip: u64, first_mined_at: u64, first_timeout: u64) -> Result<(), Wait> {
    check(tip, first_mined_at, first_timeout, r.first_confirmations, r.first_min_left)
}

/// May the secret be used on the second lock? Heights belong to the chain of the second lock.
pub fn may_reveal(r: Rules, tip: u64, second_mined_at: u64, second_timeout: u64) -> Result<(), Wait> {
    check(tip, second_mined_at, second_timeout, r.second_confirmations, r.second_min_left)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_lock_always_outlives_the_second() {
        let btc = |b: u64| b * 600;
        let vey = |b: u64| b * 10;
        let a = rules(TakerPays::Btc);
        let b = rules(TakerPays::Vey);
        // even when the second lock is made at the latest allowed moment, a whole margin remains
        assert!(btc(a.first_min_left) >= vey(a.second_lock) + 6 * 3600);
        assert!(vey(b.first_min_left) >= btc(b.second_lock) * 2 + 6 * 3600);
    }

    #[test]
    fn waits_for_confirmations_and_stops_when_late() {
        let r = rules(TakerPays::Btc);
        // unconfirmed, then 1 of 3, then enough
        assert_eq!(may_lock_second(r, 100, 0, 244), Err(Wait::Confirmations(3)));
        assert_eq!(may_lock_second(r, 100, 100, 244), Err(Wait::Confirmations(2)));
        assert_eq!(may_lock_second(r, 102, 100, 244), Ok(()));
        // the refund is near: no second lock
        assert_eq!(may_lock_second(r, 140, 100, 244), Err(Wait::TooLate));
        // the secret is never used on a lock that is about to end
        assert_eq!(may_reveal(r, 5_000, 1_000, 5_100), Err(Wait::TooLate));
        assert_eq!(may_reveal(r, 1_029, 1_000, 5_320), Ok(()));
    }
}
