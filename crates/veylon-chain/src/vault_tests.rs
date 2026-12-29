//! Staking ("Resonance Vault"): end-to-end and hostile tests on a mined devnet-flex chain.
//! Run with --nocapture to see the measured numbers (lines starting with "METRICS").
use super::dex_tests::T;
use super::*;
use veylon_crypto::hash::to_hex;
use veylon_types::treasury::treasury_id;
use veylon_types::vault::*;
use veylon_wallet_core::Wallet;

const V: u64 = UNIT;
const CHAIN: &str = "veylon-devnet-flex";

fn id(w: &Wallet) -> H256 {
    w.current_account_id()
}

/// One "day" of the lab chain, in blocks.
fn day() -> u64 {
    vault_blocks_per_day(CHAIN)
}

fn stake(t: &T, w: &Wallet, amount: u64, days: u16, nonce: u64) -> Tx {
    w.build_vault_lock(amount, days, t.fee(), nonce).unwrap()
}
fn claim(t: &T, w: &Wallet, position: H256, nonce: u64) -> Tx {
    w.build_vault_claim(position, t.fee(), nonce).unwrap()
}
fn leave(t: &T, w: &Wallet, position: H256, nonce: u64) -> Tx {
    w.build_vault_exit(position, t.fee(), nonce).unwrap()
}

fn wait(t: &mut T, blocks: u64) {
    for _ in 0..blocks {
        t.mine(&[]);
    }
}

/// A chain with one pool (1000 VEY against 1,000,000 tokens) opened by `lp`.
fn market() -> (T, Wallet, Wallet, H256) {
    let mut t = T::new();
    let (lp, trader) = (t.wallet(), t.wallet());
    t.fund(&lp, 5_000 * V);
    t.fund(&trader, 5_000 * V);
    let token = t.make_token(&lp, 1_000_000 * V);
    let open = t.create(&lp, token, 1_000 * V, 1_000_000 * V, 0);
    t.mine(&[open]);
    (t, lp, trader, token)
}

/// Buy the token for `vey` base units.
fn buy(t: &mut T, w: &Wallet, token: H256, vey: u64) {
    let tx = t.swap(w, token, true, vey, 1, t.c.height() + 50, t.nonce(w));
    t.mine(&[tx]);
}

fn only_position(t: &T, w: &Wallet) -> (H256, VaultPosition) {
    let mine = t.c.state.vault_positions_of(&id(w));
    assert_eq!(mine.len(), 1);
    (veylon_crypto::hash::from_hex32(mine[0].0).unwrap(), mine[0].1.clone())
}

fn refused(t: &T, tx: &Tx, part: &str) {
    let mut s = t.c.state.clone();
    let before = serde_json::to_vec(&s).unwrap();
    let e = s.apply_tx(tx, u32::MAX).expect_err("must be refused");
    assert!(e.contains(part), "wanted '{part}', got '{e}'");
    assert_eq!(serde_json::to_vec(&s).unwrap(), before, "a refused transaction changed the state");
}

#[test]
fn vault_is_a_test_chain_rule_only() {
    assert!(vault_active("veylon-devnet-flex", 0));
    for chain in ["veylon-mainnet", "veylon-testnet-v3", "something-mainnet"] {
        assert!(!vault_active(chain, u64::MAX), "{chain} must not stake");
    }
    let (t, _, trader, _) = market();
    for chain in ["veylon-mainnet", "veylon-testnet-v3"] {
        let mut s = t.c.state.clone();
        s.chain_id = chain.into();
        let e = s.apply_tx(&stake(&t, &trader, 10 * V, 30, 0), u32::MAX).unwrap_err();
        assert!(e.contains("not switched on"), "{e}");
    }
}

#[test]
fn vault_whole_life_on_mined_chain() {
    let (mut t, _lp, trader, token) = market();
    let (flex, long) = (t.wallet(), t.wallet());
    t.fund(&flex, 1_000 * V);
    t.fund(&long, 1_000 * V);
    let treasury = treasury_id(CHAIN);
    let treasury_shares = |t: &T| t.c.state.dex_shares_of(&token, &treasury);

    // Nobody staked: the protocol share becomes treasury pool shares, as before.
    buy(&mut t, &trader, token, 10 * V);
    let before_stake = treasury_shares(&t);
    assert!(before_stake > 0);
    assert!(t.c.state.vault.is_unused());

    let txs = [stake(&t, &flex, 100 * V, 0, 0), stake(&t, &long, 100 * V, 180, 0)];
    t.mine(&txs);
    assert_eq!(t.c.state.vault.locked, 200 * V);
    assert_eq!(t.bal(&flex), 900 * V - t.fee());

    // Still warming up: no cut yet.
    buy(&mut t, &trader, token, 10 * V);
    assert_eq!(t.c.state.vault.pot, 0);
    assert!(treasury_shares(&t) > before_stake);
    wait(&mut t, day());
    assert_eq!(t.c.state.vault.weight, 100 * V + 250 * V, "180 days weighs 2.5 times flexible");

    // Now every swap pays the stakers, in both directions, instead of the treasury shares.
    let held = treasury_shares(&t);
    buy(&mut t, &trader, token, 70 * V);
    let cut_in = 70 * V * 5 / 10_000;
    assert_eq!(t.c.state.vault.pot, cut_in);
    let tokens = t.tok(&token, &trader) / 4;
    let back = t.swap(&trader, token, false, tokens, 1, t.c.height() + 50, t.nonce(&trader));
    let vey_before = t.bal(&trader);
    t.mine(&[back]);
    let got = t.bal(&trader) + t.fee() - vey_before;
    let cut_out = got * 5 / 10_000;
    assert_eq!(t.c.state.vault.pot, cut_in + cut_out);
    assert_eq!(treasury_shares(&t), held, "the protocol share is not taken twice");

    let (flex_id, flex_pos) = only_position(&t, &flex);
    let (long_id, long_pos) = only_position(&t, &long);
    let pot = t.c.state.vault.pot;
    let flex_reward = t.c.state.vault.reward_of(&flex_pos);
    let long_reward = t.c.state.vault.reward_of(&long_pos);
    assert!(flex_reward + long_reward <= pot && pot - flex_reward - long_reward <= 4, "{flex_reward} + {long_reward} of {pot}");
    assert!(long_reward.abs_diff(flex_reward * 5 / 2) <= 4);
    println!("METRICS vault pot={pot} flex={flex_reward} days180={long_reward} (base units, 1 VEY = 1e9)");

    // Claim pays exactly the reward, once.
    let before = t.bal(&flex);
    let tx = claim(&t, &flex, flex_id, t.nonce(&flex));
    t.mine(&[tx]);
    assert_eq!(t.bal(&flex), before + flex_reward - t.fee());
    refused(&t, &claim(&t, &flex, flex_id, t.nonce(&flex)), "no reward to take yet");

    // Leaving a 180-day lock early costs 6 %, paid to the treasury; nothing is burned.
    let treasury_vey = t.c.state.accounts.get(&treasury).map_or(0, |a| a.available);
    let donated = t.c.state.treasury.donated;
    let burned = t.c.state.total_burned;
    let tx = leave(&t, &long, long_id, t.nonce(&long));
    t.mine(&[tx]);
    assert_eq!(t.c.state.accounts[&treasury].available, treasury_vey + 6 * V);
    assert_eq!(t.c.state.treasury.donated, donated + 6 * V);
    assert_eq!(t.c.state.total_burned, burned);
    assert_eq!(t.c.state.vault.weight, 100 * V, "a leaving lock stops earning at once");
    let (_, long_pos) = only_position(&t, &long);
    assert_eq!(long_pos.amount, 94 * V);
    let banked = long_pos.accrued;
    buy(&mut t, &trader, token, 20 * V);
    assert_eq!(t.c.state.vault.reward_of(&only_position(&t, &long).1), banked);
    refused(&t, &leave(&t, &long, long_id, t.nonce(&long)), "already leaving");
    refused(&t, &claim(&t, &long, long_id, t.nonce(&long)), "leaving");

    // A flexible lock leaves without a fee. Both are paid after the 7-day delay, not before.
    let flex_more = t.c.state.vault.reward_of(&only_position(&t, &flex).1);
    let tx = leave(&t, &flex, flex_id, t.nonce(&flex));
    t.mine(&[tx]);
    let (flex_bal, long_bal) = (t.bal(&flex), t.bal(&long));
    wait(&mut t, VAULT_EXIT_DAYS * day() - 1);
    assert_eq!(t.bal(&flex), flex_bal, "paid too early");
    wait(&mut t, 1);
    assert_eq!(t.bal(&flex), flex_bal + 100 * V + flex_more);
    assert_eq!(t.bal(&long), long_bal + 94 * V + banked);
    assert!(t.c.state.vault.positions.is_empty() && t.c.state.vault.queue.is_empty());
    assert_eq!((t.c.state.vault.locked, t.c.state.vault.weight), (0, 0));
    assert!(t.c.state.vault.pot <= 8, "only rounding dust may stay: {}", t.c.state.vault.pot);

    // Nobody staked again: the treasury shares come back.
    let held = treasury_shares(&t);
    buy(&mut t, &trader, token, 10 * V);
    assert!(treasury_shares(&t) > held);
}

#[test]
fn vault_refuses_bad_requests() {
    let (mut t, _lp, trader, token) = market();
    let (alice, mallory) = (t.wallet(), t.wallet());
    t.fund(&alice, 1_000 * V);
    t.fund(&mallory, 1_000 * V);

    refused(&t, &stake(&t, &alice, 10 * V, 45, 0), "flexible, 30, 90 or 180");
    refused(&t, &stake(&t, &alice, V / 2, 0, 0), "smallest lock");
    refused(&t, &stake(&t, &alice, 1_000 * V, 0, 0), "insufficient balance");
    refused(&t, &alice.build_vault_lock(10 * V, 0, t.fee() - 1, 0).unwrap(), "fee must be");
    refused(&t, &stake(&t, &alice, 10 * V, 0, 7), "bad nonce");
    // somebody else's key in `from_pk`, signed by the attacker
    let forged = mallory.sign_account_tx(Tx::VaultLock { from_pk: alice.account_pk().unwrap(), amount: 10 * V, days: 0, fee: t.fee(), nonce: 0, sig: vec![] }).unwrap();
    refused(&t, &forged, "signature");

    let tx = stake(&t, &alice, 10 * V, 30, 0);
    t.mine(std::slice::from_ref(&tx));
    let (pos, p) = only_position(&t, &alice);
    assert_eq!(pos, tx.hash());
    assert_eq!(p.unlock_height, p.opened + 30 * day());
    refused(&t, &claim(&t, &alice, pos, 1), "no reward to take yet");
    refused(&t, &claim(&t, &mallory, pos, 0), "no such lock");
    refused(&t, &leave(&t, &mallory, pos, 0), "no such lock");
    refused(&t, &leave(&t, &alice, [9u8; 32], 1), "no such lock");
    // the same signed lock cannot be replayed
    refused(&t, &tx, "bad nonce");

    // Leaving during the warm-up: the lock never earns and is still paid back.
    let out = leave(&t, &alice, pos, 1);
    t.mine(&[out]);
    buy(&mut t, &trader, token, 10 * V);
    wait(&mut t, VAULT_EXIT_DAYS * day());
    assert_eq!(t.c.state.vault.pot, 0);
    assert_eq!(t.c.state.vault.weight, 0);
    let fee = t.fee();
    assert_eq!(t.bal(&alice), 1_000 * V - 2 * fee - 10 * V * 200 / 10_000, "2 % for leaving a 30-day lock early");

    // An account cannot fill the state with locks.
    let n0 = t.nonce(&mallory);
    let many: Vec<Tx> = (0..VAULT_MAX_POSITIONS as u64).map(|i| stake(&t, &mallory, V, 0, n0 + i)).collect();
    t.mine(&many);
    refused(&t, &stake(&t, &mallory, V, 0, n0 + VAULT_MAX_POSITIONS as u64), "at most");
}

/// The only liquidity provider who is also the only staker trades with themself: it can never pay.
#[test]
fn vault_wash_trading_does_not_pay() {
    let (mut t, lp, _trader, token) = market();
    let tx = stake(&t, &lp, 1_000 * V, 180, t.nonce(&lp));
    t.mine(&[tx]);
    wait(&mut t, day());
    let worth = |t: &T| {
        let pool = t.pool(&token);
        let mine = t.c.state.dex_shares_of(&token, &id(&lp));
        let share = (pool.reserve_vey as u128 * mine as u128 / pool.shares as u128) as u64;
        t.bal(&lp) + share + t.c.state.vault.reward_of(&only_position(t, &lp).1)
    };
    let start = worth(&t);
    for _ in 0..5 {
        buy(&mut t, &lp, token, 100 * V);
        let tokens = t.tok(&token, &lp);
        let back = t.swap(&lp, token, false, tokens, 1, t.c.height() + 50, t.nonce(&lp));
        t.mine(&[back]);
    }
    let end = worth(&t);
    println!("METRICS vault wash_trade 5 round trips of 100 VEY: change={} base units", end as i128 - start as i128);
    assert!(end < start, "wash trading made money: {start} -> {end}");
}

/// Stakers are paid out of the treasury's share: a liquidity provider earns what they earned before.
#[test]
fn vault_does_not_cost_the_liquidity_provider() {
    let value = |staked: bool| {
        let (mut t, lp, trader, token) = market();
        if staked {
            let tx = stake(&t, &trader, 100 * V, 0, t.nonce(&trader));
            t.mine(&[tx]);
        }
        wait(&mut t, day() + 1);
        buy(&mut t, &trader, token, 100 * V);
        let pool = t.pool(&token);
        let mine = t.c.state.dex_shares_of(&token, &id(&lp)) as u128;
        (mine * pool.reserve_vey as u128 / pool.shares as u128, mine * pool.reserve_tok as u128 / pool.shares as u128, pool.reserve_vey, pool.reserve_tok)
    };
    let (vey_off, tok_off, rv, rt) = value(false);
    let (vey_on, tok_on, ..) = value(true);
    // both valued at the same price
    let at = |vey: u128, tok: u128| vey + tok * rv as u128 / rt as u128;
    let (off, on) = (at(vey_off, tok_off), at(vey_on, tok_on));
    let cut = (100 * V * 5 / 10_000) as u128;
    println!("METRICS vault lp_value without_stakers={off} with_stakers={on} stakers_got={cut}");
    assert!(off.abs_diff(on) * 20 < cut, "liquidity provider paid for the stakers: {off} vs {on}");
}

#[test]
fn vault_survives_a_snapshot() {
    let (mut t, _lp, trader, token) = market();
    let empty = serde_json::to_string(&t.c.state).unwrap();
    assert!(!empty.contains("\"vault\""), "an unused vault must not change old snapshots");
    let tx = stake(&t, &trader, 100 * V, 90, t.nonce(&trader));
    t.mine(&[tx]);
    wait(&mut t, day());
    buy(&mut t, &trader, token, 10 * V);
    let bytes = serde_json::to_vec(&t.c.state).unwrap();
    let back: veylon_state::State = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(back.vault, t.c.state.vault);
    back.check_supply().unwrap();
    assert!(back.vault.pot > 0 && back.vault.positions.contains_key(&to_hex(&only_position(&t, &trader).0)));
}
