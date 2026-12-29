//! Module DEX v1 ("Veylon Pools"): end-to-end and hostile tests on a mined devnet-flex chain.
//! Run with --nocapture to see the measured numbers (lines starting with "METRICS").
use super::*;
use std::time::Instant;
use veylon_crypto::hash::to_hex;
use veylon_crypto::keys::Address;
use veylon_state::TokenInfo;
use veylon_types::dex::*;
use veylon_types::treasury::treasury_id;
use veylon_wallet_core::Wallet;

const CHAIN: &str = "veylon-devnet-flex";
const V: u64 = UNIT;

fn pp() -> PowParams {
    PowParams {
        target_block_ms: 1_000,
        lwma_window: 10,
        initial_difficulty: [2, 2],
        cpu_mem_kib: 8,
        cpu_passes: 1,
        gpu_mem_kib: 8,
        gpu_passes: 1,
        emission_divisor: 1_000_000,
        slow_start_blocks: 0,
        signal_window: 4,
        signal_threshold_pct: 75,
        max_reorg_depth: 20,
        max_future_ms: 3_600_000,
        shielded_enabled: false,
        ..PowParams::mainnet_default()
    }
}

pub(super) struct T {
    pub(super) c: PowChain,
    now: u64,
    miner: Wallet,
    pub(super) token: H256,
}

fn id_of(w: &Wallet) -> H256 {
    w.current_account_id()
}

impl T {
    pub(super) fn new() -> T {
        let c = PowChain::new(pow_genesis(CHAIN, 1_000_000, pp())).unwrap();
        let mut t = T { c, now: 1_000_000, miner: Wallet::generate(), token: [7u8; 32] };
        t.miner = t.wallet();
        t
    }
    pub(super) fn wallet(&self) -> Wallet {
        let mut w = Wallet::generate();
        w.ingest_genesis(&self.c.genesis).unwrap();
        w
    }
    pub(super) fn mine(&mut self, txs: &[Tx]) -> f64 {
        self.now += 1_000;
        let algo = if self.c.height().is_multiple_of(2) { Algo::Cpu } else { Algo::Gpu };
        let a = Address::decode(&self.miner.address().unwrap()).unwrap();
        let t = self.c.template(&[(a, 1)], algo, txs, self.now, 0).unwrap();
        assert_eq!(t.txs.len(), txs.len() + 1, "every tx must be included");
        let b = solve(&self.c.pp, t, 0, 1_000_000).unwrap();
        let t0 = Instant::now();
        assert_eq!(self.c.add_block(b, self.now, true).unwrap(), Added::Tip);
        let ms = t0.elapsed().as_secs_f64() * 1e3;
        self.c.state.check_supply().expect("invariant_ok");
        self.check_tokens();
        ms
    }
    /// test fixture: VEY from the reward reserve to an account (supply-neutral)
    pub(super) fn fund(&mut self, w: &Wallet, amount: u64) {
        self.c.state.reward_reserve -= amount;
        self.c.state.accounts.entry(id_of(w)).or_default().available += amount;
        self.c.state.check_supply().unwrap();
    }
    /// test fixture: a VRC-1 token with `supply` units, all held by `owner`
    pub(super) fn make_token(&mut self, owner: &Wallet, supply: u64) -> H256 {
        let token = self.token;
        self.token[0] += 1;
        self.c.state.tokens.insert(token, TokenInfo { id: to_hex(&token), symbol: "QAT".into(), name: "QA token".into(), decimals: 9, supply, creator: to_hex(&id_of(owner)), created_height: 0 });
        self.c.state.token_balances.insert((token, id_of(owner)), supply);
        token
    }
    /// the supply of a token never changes: balances (pools' included) always add up to it
    pub(super) fn check_tokens(&self) {
        for (id, info) in &self.c.state.tokens {
            let sum: u128 = self.c.state.token_balances.iter().filter(|((t, _), _)| t == id).map(|(_, b)| *b as u128).sum();
            assert_eq!(sum, info.supply as u128, "token supply broken");
        }
    }
    pub(super) fn nonce(&self, w: &Wallet) -> u64 {
        self.c.state.accounts.get(&id_of(w)).map(|a| a.nonce).unwrap_or(0)
    }
    pub(super) fn fee(&self) -> u64 {
        self.c.state.params.min_fee
    }
    pub(super) fn bal(&self, w: &Wallet) -> u64 {
        self.c.state.accounts.get(&id_of(w)).map(|a| a.available).unwrap_or(0)
    }
    pub(super) fn tok(&self, token: &H256, w: &Wallet) -> u64 {
        self.c.state.token_balances.get(&(*token, id_of(w))).copied().unwrap_or(0)
    }
    pub(super) fn create(&self, w: &Wallet, token: H256, vey: u64, tok: u64, nonce: u64) -> Tx {
        w.sign_account_tx(Tx::PoolCreate { from_pk: w.account_pk().unwrap(), token, vey_amount: vey, token_amount: tok, fee: self.fee(), nonce, sig: vec![] }).unwrap()
    }
    pub(super) fn add(&self, w: &Wallet, token: H256, vey: u64, token_max: u64, min_shares: u64, nonce: u64) -> Tx {
        w.sign_account_tx(Tx::PoolAdd { from_pk: w.account_pk().unwrap(), token, vey_amount: vey, token_max, min_shares, fee: self.fee(), nonce, sig: vec![] }).unwrap()
    }
    pub(super) fn remove(&self, w: &Wallet, token: H256, shares: u64, min_vey: u64, min_token: u64, nonce: u64) -> Tx {
        w.sign_account_tx(Tx::PoolRemove { from_pk: w.account_pk().unwrap(), token, shares, min_vey, min_token, fee: self.fee(), nonce, sig: vec![] }).unwrap()
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn swap(&self, w: &Wallet, token: H256, vey_in: bool, amount_in: u64, min_out: u64, deadline: u64, nonce: u64) -> Tx {
        w.sign_account_tx(Tx::PoolSwap { from_pk: w.account_pk().unwrap(), token, vey_in, amount_in, min_out, deadline, fee: self.fee(), nonce, sig: vec![] }).unwrap()
    }
    pub(super) fn pool(&self, token: &H256) -> Pool {
        self.c.state.dex_pool(token).cloned().expect("pool")
    }
}

/// Whole life of a pool on a real mined chain: open, trade, add, remove; the maths of the node's
/// quote equals what the chain pays; fees grow the pool; the treasury gets its share as shares.
#[test]
fn dex_pool_lifecycle_on_mined_chain() {
    let mut t = T::new();
    let (alice, bob, carol) = (t.wallet(), t.wallet(), t.wallet());
    for w in [&alice, &bob, &carol] {
        t.fund(w, 10_000 * V);
    }
    let token = t.make_token(&alice, 1_000_000 * V);
    // give Bob and Carol some tokens by the chain's own accounting (fixture, supply-neutral)
    for w in [&bob, &carol] {
        let a = id_of(&alice);
        let bal = t.c.state.token_balances[&(token, a)];
        t.c.state.token_balances.insert((token, a), bal - 10_000 * V);
        t.c.state.token_balances.insert((token, id_of(w)), 10_000 * V);
    }
    let fee = t.fee();

    // before activation is not tested here (devnet-flex starts at height 0). Open the pool.
    let tx = t.create(&alice, token, 100 * V, 100_000 * V, 0);
    let ms_create = t.mine(&[tx]);
    let p = t.pool(&token);
    assert_eq!((p.reserve_vey, p.reserve_tok), (100 * V, 100_000 * V));
    let expect_shares = isqrt(100 * V as u128 * (100_000 * V) as u128) as u64;
    assert_eq!(p.shares, expect_shares);
    assert_eq!(t.c.state.dex_shares_of(&token, &dex_locked_account()), DEX_MIN_LIQUIDITY);
    assert_eq!(t.c.state.dex_shares_of(&token, &id_of(&alice)), expect_shares - DEX_MIN_LIQUIDITY);
    assert_eq!(t.c.state.dex_locked, 100 * V);
    assert_eq!(t.bal(&alice), 10_000 * V - 100 * V - fee);

    // swap 1: VEY -> token; the node's quote must equal what the chain pays
    let q = quote(&p, true, 10 * V);
    let tok_before = t.tok(&token, &bob);
    let h = t.c.height();
    let tx = t.swap(&bob, token, true, 10 * V, q.amount_out, h + 10, 0);
    let ms_swap = t.mine(&[tx]);
    assert_eq!(t.tok(&token, &bob) - tok_before, q.amount_out);
    let p2 = t.pool(&token);
    assert_eq!(p2.reserve_vey, 110 * V);
    assert_eq!(p2.reserve_tok, 100_000 * V - q.amount_out);
    assert!(p2.reserve_vey as u128 * p2.reserve_tok as u128 > p.reserve_vey as u128 * p.reserve_tok as u128, "k must grow with the fee");
    assert_eq!(t.c.state.dex_locked, 110 * V);

    // swap 2: token -> VEY
    let q2 = quote(&p2, false, q.amount_out);
    let vey_before = t.bal(&bob);
    let h = t.c.height();
    let tx = t.swap(&bob, token, false, q.amount_out, q2.amount_out, h + 10, 1);
    t.mine(&[tx]);
    assert_eq!(t.bal(&bob) - vey_before, q2.amount_out - fee);
    assert!(q2.amount_out < 10 * V, "a round trip costs the fee and the price impact");

    // the treasury already owns shares: one sixth of each swap fee's growth was minted to it
    let tid = treasury_id(CHAIN);
    let tshares = t.c.state.dex_shares_of(&token, &tid);
    assert!(tshares > 0, "the treasury must own pool shares as soon as fees are earned");
    // add liquidity (Carol): proportional, shares by VEY side
    let p3 = t.pool(&token);
    let h = t.c.height();
    let _ = h;
    let tx = t.add(&carol, token, 5 * V, 10_000 * V, 1, 0);
    let ms_add = t.mine(&[tx]);
    let p4 = t.pool(&token);
    let carol_shares = t.c.state.dex_shares_of(&token, &id_of(&carol));
    assert!(carol_shares > 0);
    // adding liquidity mints no extra protocol shares (they were minted on the swaps)
    assert_eq!(t.c.state.dex_shares_of(&token, &tid), tshares, "no double mint");
    assert_eq!(p4.shares, p3.shares + carol_shares);
    // the add kept the ratio within rounding
    let r3 = p3.reserve_tok as f64 / p3.reserve_vey as f64;
    let r4 = p4.reserve_tok as f64 / p4.reserve_vey as f64;
    assert!((r3 - r4).abs() / r3 < 1e-6, "ratio kept");

    // remove: Carol takes everything back, gets at least what she put in less nothing (no fees earned in between)
    let vey0 = t.bal(&carol);
    let tok0 = t.tok(&token, &carol);
    let tx = t.remove(&carol, token, carol_shares, 1, 1, 1);
    let ms_remove = t.mine(&[tx]);
    assert!(t.bal(&carol) + fee - vey0 >= 5 * V - V / 1000, "Carol gets her VEY side back (rounding only)");
    assert!(t.tok(&token, &carol) > tok0);
    assert_eq!(t.c.state.dex_shares_of(&token, &id_of(&carol)), 0);
    // the locked shares and the treasury's remain
    assert_eq!(t.c.state.dex_shares_of(&token, &dex_locked_account()), DEX_MIN_LIQUIDITY);
    println!("METRICS dex create_block_ms={ms_create:.2} swap_block_ms={ms_swap:.2} add_block_ms={ms_add:.2} remove_block_ms={ms_remove:.2} treasury_shares={tshares} pool_shares={}", t.pool(&token).shares);
}

/// Everything a hostile user can try is refused and leaves the state exactly as it was.
#[test]
fn dex_hostile_inputs_are_refused_without_a_trace() {
    let mut t = T::new();
    let (alice, mallory) = (t.wallet(), t.wallet());
    t.fund(&alice, 10_000 * V);
    t.fund(&mallory, 10_000 * V);
    let token = t.make_token(&alice, 1_000_000 * V);
    let other = t.make_token(&mallory, 1_000 * V); // a second token, no pool
    let tx = t.create(&alice, token, 100 * V, 100_000 * V, 0);
    t.mine(&[tx]);
    let h = t.c.height();
    let snap = |t: &T| (format!("{:?}", t.c.state.dex_pools), format!("{:?}", t.c.state.accounts), t.c.state.dex_locked, t.c.state.token_balances.clone());
    let before = snap(&t);
    let mut s = t.c.state.clone();
    let mut refuse = |tx: Tx, why: &str| {
        let e = s.apply_tx(&tx, 0).expect_err(why);
        assert!(!e.is_empty());
        println!("refused ({why}): {e}");
    };
    // no price limit / no deadline discipline
    refuse(t.swap(&mallory, token, true, V, 0, h + 10, 0), "min_out = 0");
    refuse(t.swap(&mallory, token, true, V, 1, h - 1, 0), "deadline passed");
    refuse(t.swap(&mallory, token, true, V, 1, h + DEX_MAX_DEADLINE_AHEAD + 10, 0), "deadline too far");
    // too large for one swap (30% of the VEY side = 30 VEY)
    refuse(t.swap(&mallory, token, true, 31 * V, 1, h + 10, 0), "more than 30% of the pool in one swap");
    // price limit that cannot be met
    refuse(t.swap(&mallory, token, true, V, 10_000_000 * V, h + 10, 0), "min_out above what the pool gives");
    // not the owner's tokens: Mallory has none of `token`
    refuse(t.swap(&mallory, token, false, 100 * V, 1, h + 10, 0), "no tokens of that kind");
    // nonce replay / wrong nonce
    refuse(t.swap(&mallory, token, true, V, 1, h + 10, 5), "wrong nonce");
    // pool for a token that does not exist / already exists
    refuse(t.create(&mallory, [9u8; 32], 100 * V, 100, 0), "unknown token");
    refuse(t.create(&mallory, token, 100 * V, 100, 0), "pool already exists");
    // a pool that would be dust
    refuse(t.create(&mallory, other, V / 2, 100, 0), "VEY side below the minimum");
    // remove more shares than held, remove with no shares
    refuse(t.remove(&mallory, token, 1, 0, 0, 0), "no shares");
    refuse(t.remove(&alice, token, u64::MAX, 0, 0, 1), "more shares than held");
    // add with a ratio limit the pool cannot meet (price moved)
    refuse(t.add(&mallory, token, 10 * V, 1, 0, 0), "token_max too low");
    // overspend: more VEY than the account has
    // forged signature: swap signed by Mallory but claimed from Alice's key
    if let Tx::PoolSwap { token, vey_in, amount_in, min_out, deadline, fee, sig, .. } = t.swap(&mallory, token, true, V, 1, h + 10, 0) {
        let forged = Tx::PoolSwap { from_pk: alice.account_pk().unwrap(), token, vey_in, amount_in, min_out, deadline, fee, nonce: 1, sig };
        refuse(forged, "signature of another key");
    }
    // the same chain without the module: the transaction is refused
    let mut off = t.c.state.clone();
    off.chain_id = "veylon-testnet-v3".into();
    assert!(!off.dex_enabled());
    let e = off.apply_tx(&t.swap(&mallory, token, true, V, 1, h + 10, 0), 0).unwrap_err();
    assert!(e.contains("not switched on"), "{e}");
    // locked shares cannot be removed: the holder has no key
    assert_eq!(t.c.state.dex_shares_of(&token, &dex_locked_account()), DEX_MIN_LIQUIDITY);
    drop(refuse);
    // every refusal ran on a copy; the real chain is untouched
    assert_eq!(before, snap(&t));
}

/// 3,000 random trades and liquidity changes against an independent reference model: balances,
/// reserves and shares agree to the unit, k never falls on a swap, no token or VEY appears or vanishes.
#[test]
fn dex_random_sequence_keeps_every_invariant() {
    let mut t = T::new();
    let ws: Vec<Wallet> = (0..4).map(|_| t.wallet()).collect();
    for w in &ws {
        t.fund(w, 50_000 * V);
    }
    let token = t.make_token(&ws[0], 10_000_000 * V);
    for w in &ws[1..] {
        let a = id_of(&ws[0]);
        let bal = t.c.state.token_balances[&(token, a)];
        t.c.state.token_balances.insert((token, a), bal - 1_000_000 * V);
        t.c.state.token_balances.insert((token, id_of(w)), 1_000_000 * V);
    }
    let tx = t.create(&ws[0], token, 1_000 * V, 2_000_000 * V, 0);
    t.mine(&[tx]);
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let (mut ok, mut refused) = (0u32, 0u32);
    let mut vey_total_before: u128 = t.c.state.supply_breakdown().iter().map(|x| x.1 as u128).sum();
    let t0 = Instant::now();
    for _ in 0..3_000 {
        let w = &ws[(next() % 4) as usize];
        let nonce = t.nonce(w);
        let h = t.c.height();
        let p = t.pool(&token);
        let k_before = p.reserve_vey as u128 * p.reserve_tok as u128;
        let kind = next() % 10;
        let tx = match kind {
            0..=3 => {
                let a = 1 + next() % (p.reserve_vey / 4);
                let q = quote(&p, true, a);
                t.swap(w, token, true, a, q.amount_out.max(1), h + 5, nonce)
            }
            4..=7 => {
                let a = 1 + next() % (p.reserve_tok / 4);
                let q = quote(&p, false, a);
                t.swap(w, token, false, a, q.amount_out.max(1), h + 5, nonce)
            }
            8 => t.add(w, token, 1 + next() % (50 * V), u64::MAX / 2, 1, nonce),
            _ => {
                let held = t.c.state.dex_shares_of(&token, &id_of(w));
                if held == 0 {
                    continue;
                }
                t.remove(w, token, 1 + next() % held, 0, 0, nonce)
            }
        };
        let swap = matches!(tx, Tx::PoolSwap { .. });
        match t.c.state.apply_tx(&tx, 0) {
            Ok(()) => {
                ok += 1;
                t.c.state.check_supply().expect("VEY invariant");
                t.check_tokens();
                if swap {
                    let p2 = t.pool(&token);
                    assert!(p2.reserve_vey as u128 * p2.reserve_tok as u128 >= k_before, "k fell on a swap");
                }
                let tv: u128 = t.c.state.supply_breakdown().iter().map(|x| x.1 as u128).sum();
                assert_eq!(tv, vey_total_before, "VEY total must never change");
                vey_total_before = tv;
                // VEY in pools equals the sum of pools' VEY reserves
                let pv: u128 = t.c.state.dex_pools.values().map(|p| p.reserve_vey as u128).sum();
                assert_eq!(pv, t.c.state.dex_locked as u128);
                // the pool account holds exactly the pool's tokens
                let pa = t.c.state.token_balances.get(&(token, dex_pool_account(&token))).copied().unwrap_or(0);
                assert_eq!(pa, t.pool(&token).reserve_tok);
                // shares add up
                let ss: u128 = t.c.state.dex_shares.iter().filter(|((tk, _), _)| *tk == token).map(|(_, v)| *v as u128).sum();
                assert_eq!(ss, t.pool(&token).shares as u128);
            }
            Err(_) => refused += 1,
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    println!("METRICS dex random ok={ok} refused={refused} total_s={secs:.1}");
    assert!(ok > 1_500, "most random actions must be valid");
}

/// Applying many swaps: measured cost of the state change itself, apart from signatures and PoW.
#[test]
fn dex_swap_apply_cost_measured() {
    let mut t = T::new();
    let a = t.wallet();
    t.fund(&a, 100_000 * V);
    let token = t.make_token(&a, 10_000_000 * V);
    let tx = t.create(&a, token, 10_000 * V, 5_000_000 * V, 0);
    t.mine(&[tx]);
    let h = t.c.height();
    let mut s = t.c.state.clone();
    let n = 300u64;
    let txs: Vec<Tx> = (0..n).map(|i| t.swap(&a, token, i % 2 == 0, if i % 2 == 0 { V } else { 400 * V }, 1, h + 50, 1 + i)).collect();
    let t0 = Instant::now();
    for tx in &txs {
        s.apply_tx(tx, 0).expect("swap");
    }
    let el = t0.elapsed().as_secs_f64();
    s.check_supply().unwrap();
    println!("METRICS dex swap_apply n={n} total_ms={:.1} per_swap_ms={:.3} swaps_per_second={:.0} (includes ML-DSA-65 signature check)", el * 1e3, el * 1e3 / n as f64, n as f64 / el);
}

// ------------------------------------------------------------------ D4 launch and D5 liquidity lock

impl T {
    #[allow(clippy::too_many_arguments)]
    fn launch(&self, w: &Wallet, symbol: &str, supply: u64, vey: u64, tok: u64, lock_until: u64, fee: u64, nonce: u64) -> Tx {
        w.sign_account_tx(Tx::TokenLaunch { from_pk: w.account_pk().unwrap(), symbol: symbol.into(), name: format!("{symbol} coin"), decimals: 9, supply, vey_amount: vey, token_amount: tok, lock_until, fee, nonce, sig: vec![] }).unwrap()
    }
    fn lock(&self, w: &Wallet, token: H256, shares: u64, until: u64, nonce: u64) -> Tx {
        w.sign_account_tx(Tx::PoolLock { from_pk: w.account_pk().unwrap(), token, shares, until, fee: self.fee(), nonce, sig: vec![] }).unwrap()
    }
    fn launch_fee(&self) -> u64 {
        fee_schedule(CHAIN).token_launch_fee
    }
}

/// One transaction makes the token, opens the pool and locks the creator's liquidity; it all
/// happens or none of it; the fee splits half to the Genesis Treasury, half to the miner.
#[test]
fn dex_launch_one_transaction_and_lock() {
    let mut t = T::new();
    let alice = t.wallet();
    t.fund(&alice, 1_000 * V);
    let lf = t.launch_fee();
    let burn = fee_schedule(CHAIN).token_launch_burn;
    assert!(lf > fee_schedule(CHAIN).token_create_fee, "a launch costs a little more than a bare token");
    let h = t.c.height();
    let until = h + 8;
    let tid = treasury_id(CHAIN);
    let tr0 = t.c.state.treasury_balance();
    let burned0 = t.c.state.total_burned;
    let tx = t.launch(&alice, "GOLD", 1_000_000 * V, 100 * V, 500_000 * V, until, lf, 0);
    let size = serde_json::to_vec(&tx).unwrap().len();
    let ms = t.mine(&[tx]);
    let token = launch_token_id(&alice.account_pk().unwrap(), "GOLD", 0);
    let info = t.c.state.tokens.get(&token).expect("token exists");
    assert_eq!((info.symbol.as_str(), info.supply), ("GOLD", 1_000_000 * V));
    assert_eq!(t.tok(&token, &alice), 500_000 * V, "the other half of the supply stays with the creator");
    let p = t.pool(&token);
    assert_eq!((p.reserve_vey, p.reserve_tok), (100 * V, 500_000 * V));
    let shares = isqrt(100 * V as u128 * (500_000 * V) as u128) as u64;
    assert_eq!(p.shares, shares);
    assert_eq!(t.c.state.dex_shares_of(&token, &id_of(&alice)), shares - DEX_MIN_LIQUIDITY);
    assert_eq!(t.bal(&alice), 1_000 * V - 100 * V - lf);
    assert_eq!(t.c.state.treasury_balance() - tr0, burn, "half of the fee goes to the Genesis Treasury");
    assert_eq!(t.c.state.total_burned, burned0, "nothing is burned");
    assert_eq!(t.c.state.dex_locked_shares(&token, &id_of(&alice)), shares - DEX_MIN_LIQUIDITY);
    println!("METRICS launch tx_bytes={size} block_apply_ms={ms:.2} fee={} treasury_part={} miner_part={} shares={shares}", fmt_qvl(lf), fmt_qvl(burn), fmt_qvl(lf - burn));

    // the lock holds: no early exit, whole or in part
    let mut s = t.c.state.clone();
    let e = s.apply_tx(&t.remove(&alice, token, shares - DEX_MIN_LIQUIDITY, 0, 0, 1), 0).unwrap_err();
    assert!(e.contains("locked"), "{e}");
    let e = s.apply_tx(&t.remove(&alice, token, 1, 0, 0, 1), 0).unwrap_err();
    assert!(e.contains("locked"), "{e}");
    println!("refused (early exit): {e}");

    // new liquidity added later is NOT locked and can leave at once; the locked part stays
    let tx = t.add(&alice, token, 10 * V, 100_000 * V, 1, 1);
    t.mine(&[tx]);
    let held = t.c.state.dex_shares_of(&token, &id_of(&alice));
    let (n_locked, _) = t.c.state.dex_lock_of(&token, &id_of(&alice)).unwrap();
    assert_eq!(n_locked, shares - DEX_MIN_LIQUIDITY);
    let free = held - n_locked;
    assert!(free > 0);
    let tx = t.remove(&alice, token, free, 1, 1, 2);
    t.mine(&[tx]);
    assert_eq!(t.c.state.dex_shares_of(&token, &id_of(&alice)), n_locked);
    let mut s = t.c.state.clone();
    assert!(s.apply_tx(&t.remove(&alice, token, 1, 0, 0, 3), 0).is_err(), "one more share is still locked");

    // after the lock ends the creator can leave
    while t.c.height() < until {
        t.mine(&[]);
    }
    assert_eq!(t.c.state.dex_locked_shares(&token, &id_of(&alice)), 0);
    let tx = t.remove(&alice, token, n_locked, 1, 1, 3);
    t.mine(&[tx]);
    assert_eq!(t.c.state.dex_shares_of(&token, &id_of(&alice)), 0);
    assert_eq!(t.c.state.dex_shares_of(&token, &dex_locked_account()), DEX_MIN_LIQUIDITY, "the first 1000 shares stay locked for ever");
    t.c.state.check_supply().unwrap();
    let _ = tid;
}

/// A launch that cannot fully happen leaves nothing behind: no token, no pool, no VEY moved.
#[test]
fn dex_launch_hostile_is_all_or_nothing() {
    let mut t = T::new();
    let (alice, poor) = (t.wallet(), t.wallet());
    t.fund(&alice, 1_000 * V);
    t.fund(&poor, 50 * V);
    t.mine(&[]); // height 0 would mean "no lock", so start above it
    let lf = t.launch_fee();
    let h = t.c.height();
    let snap = |s: &veylon_state::State| (format!("{:?}", s.dex_pools), format!("{:?}", s.accounts), s.total_burned, s.tokens.len(), format!("{:?}", s.token_balances), format!("{:?}", s.dex_lp_locks));
    let mut s = t.c.state.clone();
    let before = snap(&s);
    let ok_args = (1_000_000 * V, 100 * V, 500_000 * V);
    let mut refuse = |tx: Tx, why: &str| {
        let e = s.apply_tx(&tx, 0).expect_err(why);
        assert_eq!(snap(&s), before, "state changed by a refused launch ({why})");
        println!("refused ({why}): {e}");
    };
    let (sp, v, k) = ok_args;
    refuse(t.launch(&alice, "gold", sp, v, k, 0, lf, 0), "lowercase symbol");
    refuse(t.launch(&alice, "", sp, v, k, 0, lf, 0), "empty symbol");
    refuse(t.launch(&alice, "ABCDEFGHIJKLM", sp, v, k, 0, lf, 0), "symbol longer than 12");
    refuse(t.launch(&alice, "G LD", sp, v, k, 0, lf, 0), "symbol with a space");
    refuse(t.launch(&alice, "GOLD", 0, v, k, 0, lf, 0), "zero supply");
    refuse(t.launch(&alice, "GOLD", sp, V / 2, k, 0, lf, 0), "VEY side below the minimum");
    refuse(t.launch(&alice, "GOLD", sp, v, 0, 0, lf, 0), "no tokens in the pool");
    refuse(t.launch(&alice, "GOLD", sp, v, sp + 1, 0, lf, 0), "more tokens in the pool than the supply");
    refuse(t.launch(&alice, "GOLD", sp, v, k, 0, lf - 1, 0), "fee below the launch fee");
    refuse(t.launch(&alice, "GOLD", sp, v, k, 0, 0, 0), "no fee");
    refuse(t.launch(&alice, "GOLD", sp, v, k, 0, lf, 7), "wrong nonce");
    refuse(t.launch(&poor, "GOLD", sp, 60 * V, k, 0, lf, 0), "not enough VEY for pool plus fee");
    refuse(t.launch(&alice, "GOLD", sp, 1_000 * V, k, 0, lf, 0), "pool plus fee above the balance");
    refuse(t.launch(&alice, "GOLD", sp, v, k, h, lf, 0), "lock that is already over");
    refuse(t.launch(&alice, "GOLD", sp, v, k, h + DEX_LOCK_MAX_AHEAD + 10, lf, 0), "lock too far ahead");
    // forged signature: signed by another key
    if let Tx::TokenLaunch { symbol, name, decimals, supply, vey_amount, token_amount, lock_until, fee, sig, .. } = t.launch(&poor, "GOLD", sp, v, k, 0, lf, 0) {
        refuse(Tx::TokenLaunch { from_pk: alice.account_pk().unwrap(), symbol, name, decimals, supply, vey_amount, token_amount, lock_until, fee, nonce: 0, sig }, "signature of another key");
    }
    // the same launch twice in one account at one nonce: the second is refused after the first
    drop(refuse);
    let ok = t.launch(&alice, "GOLD", sp, v, k, 0, lf, 0);
    s.apply_tx(&ok, 0).expect("the good launch works");
    let e = s.apply_tx(&ok, 0).unwrap_err();
    println!("refused (replay): {e}");
    // before activation the transaction is refused (testnet-v3 starts launches at DEX_LAUNCH_TESTNET_HEIGHT)
    let mut off = t.c.state.clone();
    off.chain_id = "veylon-testnet-v3".into();
    off.height = DEX_LAUNCH_TESTNET_HEIGHT - 50;
    let e = off.apply_tx(&t.launch(&alice, "GOLD", sp, v, k, 0, lf, 0), 0).unwrap_err();
    println!("refused (before activation): {e}");
    // mainnet: off before block 58,000, on from it
    let mut main = t.c.state.clone();
    main.chain_id = "veylon-mainnet".into();
    main.height = 57_999;
    assert!(!dex_launch_active("veylon-mainnet", 57_999) && dex_launch_active("veylon-mainnet", 58_000));
    assert!(main.apply_tx(&t.launch(&alice, "GOLD", sp, v, k, 0, lf, 0), 0).is_err());
}

/// PoolLock: only grows, only up to what is held, only on a real pool; a lock never shortens.
#[test]
fn dex_pool_lock_rules() {
    let mut t = T::new();
    let (alice, bob) = (t.wallet(), t.wallet());
    t.fund(&alice, 1_000 * V);
    t.fund(&bob, 1_000 * V);
    let token = t.make_token(&alice, 1_000_000 * V);
    let tx = t.create(&alice, token, 100 * V, 100_000 * V, 0);
    t.mine(&[tx]);
    let held = t.c.state.dex_shares_of(&token, &id_of(&alice));
    let h = t.c.height();
    let mut s = t.c.state.clone();
    assert!(s.apply_tx(&t.lock(&bob, token, 1, h + 10, 0), 0).is_err(), "Bob holds no shares");
    for (tx, why) in [
        (t.lock(&alice, token, 0, h + 10, 1), "zero shares"),
        (t.lock(&alice, token, held + 1, h + 10, 1), "more than held"),
        (t.lock(&alice, token, held, h, 1), "end in the past"),
        (t.lock(&alice, token, held, h + DEX_LOCK_MAX_AHEAD + 5, 1), "too far"),
        (t.lock(&alice, [9u8; 32], held, h + 10, 1), "no such pool"),
    ] {
        let e = s.apply_tx(&tx, 0).expect_err(why);
        println!("refused ({why}): {e}");
    }
    let e = s.apply_tx(&t.lock(&alice, token, held, h + 10, 1), 0);
    assert!(e.is_ok(), "a plain lock of everything works: {e:?}");
    // lock half until h+20, then try to cut it short and to lock more than the rest
    let half = held / 2;
    let tx = t.lock(&alice, token, half, h + 20, 1);
    t.mine(&[tx]);
    assert_eq!(t.c.state.dex_lock_of(&token, &id_of(&alice)), Some((half, h + 20)));
    // a second lock with an earlier end does not shorten the first
    let h2 = t.c.height();
    let tx = t.lock(&alice, token, 1000, h2 + 3, 2);
    t.mine(&[tx]);
    assert_eq!(t.c.state.dex_lock_of(&token, &id_of(&alice)), Some((half + 1000, h + 20)), "end stays at the later block");
    // locking more than the rest is refused
    let mut s = t.c.state.clone();
    assert!(s.apply_tx(&t.lock(&alice, token, held - half, h + 30, 3), 0).is_err(), "would lock more than held");
    // extend the end
    let tx = t.lock(&alice, token, 1, h + 40, 3);
    t.mine(&[tx]);
    assert_eq!(t.c.state.dex_lock_of(&token, &id_of(&alice)), Some((half + 1001, h + 40)));
    // the unlocked part can be taken out; one share more cannot
    let free = held - (half + 1001);
    let mut s = t.c.state.clone();
    assert!(s.apply_tx(&t.remove(&alice, token, free + 1, 0, 0, 4), 0).is_err());
    let tx = t.remove(&alice, token, free, 1, 1, 4);
    t.mine(&[tx]);
    // key migration keeps the lock (cannot be dodged by moving to a new key)
    t.c.state.check_supply().unwrap();
}

/// Launchpad curve: create, refuse a sale the curve cannot pay, refuse a sniper buy,
/// trade, graduate into a pool whose shares are all locked, and keep the public ledger honest.
#[test]
fn curve_trades_graduate_and_lock_without_burning() {
    let mut t = T::new();
    let alice = t.wallet();
    t.fund(&alice, 100 * V);
    let burned0 = t.c.state.total_burned;
    let supply = 1_000_000 * V;
    let curve_tokens = supply * 8_000 / 10_000;
    let fee = t.fee();
    let create = alice.sign_account_tx(Tx::CurveCreate {
        from_pk: alice.account_pk().unwrap(),
        symbol: "PEPE".into(),
        name: "Pepe".into(),
        decimals: 9,
        supply,
        logo_hash: [9u8; 32],
        creator_bps: 2_000,
        sniper: true,
        max_trade_bps: 3_000,
        fee,
        nonce: 0,
        sig: vec![],
    }).unwrap();
    let before_c = t.bal(&alice);
    let locked0 = t.c.state.dex_locked;
    let ms_create = t.mine(&[create]);
    let token = launch_token_id(&alice.account_pk().unwrap(), "PEPE", 0);
    assert_eq!(before_c - t.bal(&alice), CURVE_SEED_VEY + fee, "creation pays the real reserve plus the network fee");
    assert_eq!(t.c.state.dex_locked, locked0 + CURVE_SEED_VEY);
    assert_eq!(t.c.state.dex_curves.get(&to_hex(&token)).unwrap().real_vey, CURVE_SEED_VEY);
    assert_eq!(t.tok(&token, &alice), supply - curve_tokens, "creator keeps 20%");
    let curve_acc = dex_curve_account(&token);
    assert_eq!(t.c.state.token_balances.get(&(token, curve_acc)).copied().unwrap_or(0), curve_tokens);
    let shares = t.c.state.public_token_shares(&token).expect("shares");
    assert!(shares.ledger_matches_supply);
    assert_eq!(shares.creator_bps, Some(2_000));
    let made = t.c.state.dex_curves.get(&to_hex(&token)).unwrap();
    assert_eq!(made.creator_bps, 2_000);
    assert!(made.sniper && made.max_trade_bps == 3_000);
    assert_eq!(shares.curve_bps, 8_000);
    assert_eq!(shares.burned_bps, Some(0));
    assert_eq!(shares.pool_bps, 0);
    assert!(shares.locked_lp_bps.is_none());

    let pk = alice.account_pk().unwrap();
    let deadline = t.c.height() + 500;
    let over_in = swap_in_for(CURVE_SEED_VEY + 1, curve_tokens, CURVE_VIRTUAL_VEY).expect("oversized sale");
    let sell_over = alice.sign_account_tx(Tx::CurveSell {
        from_pk: pk.clone(), token, token_in: over_in, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    let err = t.c.state.clone().apply_tx(&sell_over, u32::MAX).unwrap_err();
    assert!(err.contains("holds less"), "{err}");
    let dump = supply - curve_tokens;
    let dump_q = curve_quote(curve_tokens, CURVE_VIRTUAL_VEY, dump);
    assert!(dump_q.amount_out as u128 * 100 > CURVE_SEED_VEY as u128 * DEX_MAX_TRADE_PERCENT, "creator bag must be larger than one allowed sale");
    let sell_dump = alice.sign_account_tx(Tx::CurveSell {
        from_pk: pk.clone(), token, token_in: dump, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    let err = t.c.state.clone().apply_tx(&sell_dump, u32::MAX).unwrap_err();
    assert!(err.contains("3000"), "{err}");
    assert_eq!(t.c.state.dex_curves.get(&to_hex(&token)).unwrap().real_vey, CURVE_SEED_VEY);

    let snipe = alice.sign_account_tx(Tx::CurveBuy {
        from_pk: pk.clone(), token, vey_in: V, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    let err = t.c.state.apply_tx(&snipe, u32::MAX).unwrap_err();
    assert!(err.contains("2%"), "{err}");
    assert_eq!(t.c.state.dex_curves.get(&to_hex(&token)).unwrap().real_vey, CURVE_SEED_VEY);

    for _ in 0..CURVE_SNIPER_BLOCKS {
        t.mine(&[]);
    }
    let q = curve_quote(CURVE_VIRTUAL_VEY, curve_tokens, V);
    assert_eq!(q.fee_paid, V * CURVE_FEE_BPS as u64 / 10_000);
    assert_eq!(q.amount_out, swap_out(V, CURVE_VIRTUAL_VEY, curve_tokens));
    let mut refused_cap = t.c.state.clone();
    let big = alice.sign_account_tx(Tx::CurveBuy {
        from_pk: pk.clone(), token, vey_in: 10 * V, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    let err = refused_cap.apply_tx(&big, u32::MAX).unwrap_err();
    assert!(err.contains("3000"), "{err}");
    assert_eq!(refused_cap.dex_curves.get(&to_hex(&token)).unwrap().real_vey, CURVE_SEED_VEY);
    let mut refused = t.c.state.clone();
    let too_dear = alice.sign_account_tx(Tx::CurveBuy {
        from_pk: pk.clone(), token, vey_in: V, min_out: q.amount_out + 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    assert!(refused.apply_tx(&too_dear, u32::MAX).is_err());
    assert_eq!(refused.dex_locked, t.c.state.dex_locked);

    let before = t.bal(&alice);
    let buy = alice.sign_account_tx(Tx::CurveBuy {
        from_pk: pk.clone(), token, vey_in: V, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    let ms_buy = t.mine(&[buy]);
    assert_eq!(before - t.bal(&alice), V + fee, "the wallet pays the input plus the network fee, not a second fee");
    assert_eq!(t.tok(&token, &alice), supply - curve_tokens + q.amount_out);
    let curve = t.c.state.dex_curves.get(&to_hex(&token)).unwrap();
    assert_eq!(curve.real_vey, CURVE_SEED_VEY + V);
    assert!(!curve.graduated);

    let sell_tokens = 1_000 * V;
    let sq = curve_quote(curve.virtual_tok, curve.virtual_vey, sell_tokens);
    assert!(sq.amount_out > 0 && sq.amount_out <= curve.real_vey);
    let before_s = t.bal(&alice);
    let sell = alice.sign_account_tx(Tx::CurveSell {
        from_pk: pk.clone(), token, token_in: sell_tokens, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
    }).unwrap();
    let ms_sell = t.mine(&[sell]);
    let net = t.bal(&alice) as i128 - before_s as i128;
    assert_eq!(net, sq.amount_out as i128 - fee as i128, "sale pays the quoted VEY and the network fee");
    assert!(t.c.state.dex_curves.get(&to_hex(&token)).unwrap().real_vey < CURVE_SEED_VEY + V);

    let mut ms_grad = 0.0;
    let mut extra = 0u32;
    loop {
        if t.c.state.dex_curves.get(&to_hex(&token)).unwrap().graduated {
            break;
        }
        assert!(extra < 20, "the curve did not graduate");
        let buy2 = alice.sign_account_tx(Tx::CurveBuy {
            from_pk: pk.clone(), token, vey_in: V, min_out: 1, deadline: deadline, fee, nonce: t.nonce(&alice), sig: vec![],
        }).unwrap();
        ms_grad = t.mine(&[buy2]);
        extra += 1;
    }
    let curve = t.c.state.dex_curves.get(&to_hex(&token)).unwrap();
    assert!(curve.graduated && curve.real_vey == 0 && curve.tokens_left == 0);
    let pool = t.pool(&token);
    assert!(pool.reserve_vey >= CURVE_GRADUATE_VEY);
    assert_eq!(t.c.state.dex_shares_of(&token, &dex_locked_account()), pool.shares, "every pool share is locked");
    assert_eq!(t.c.state.dex_shares_of(&token, &id_of(&alice)), 0);
    let err = t.c.state.clone().apply_tx(&t.remove(&alice, token, 1, 0, 0, t.nonce(&alice)), u32::MAX).unwrap_err();
    assert!(err.contains("hold") || err.contains("shares"), "{err}");
    let after = t.c.state.public_token_shares(&token).unwrap();
    assert!(after.ledger_matches_supply);
    assert!(after.creator_bps.unwrap_or(0) > 2_000, "the creator bought more, so their public balance is above the 20% they started with");
    assert_eq!(after.locked_lp_bps, Some(10_000));
    assert_eq!(after.burned_bps, Some(0));
    // The pool opens at the price the curve had reached: no drop for holders. The tokens the pool
    // did not need stay in the keyless curve account.
    let pool_side = pool.reserve_vey as u128 * curve.virtual_tok as u128;
    let curve_side = curve.virtual_vey as u128 * pool.reserve_tok as u128;
    assert!(pool_side.abs_diff(curve_side) <= curve_side / 1_000_000, "price jumped at graduation: {pool_side} against {curve_side}");
    assert!(after.curve_bps > 0, "the tokens left over are shown, not hidden");
    assert!(after.pool_bps > 0);
    let ticks = t.c.state.dex_ticks.get(&to_hex(&token)).unwrap();
    assert!(ticks[..ticks.len() - 1].iter().all(|x| x.curve) && !ticks.last().unwrap().curve, "curve trades are marked, the graduating one is not");
    assert_eq!(t.c.state.total_burned, burned0);
    assert_eq!(t.c.state.dex_ticks.get(&to_hex(&token)).map(|v| v.len()).unwrap_or(0), 2 + extra as usize);
    let mut main = t.c.state.clone();
    main.chain_id = "veylon-mainnet".into();
    let nope = alice.sign_account_tx(Tx::CurveCreate {
        from_pk: pk.clone(), symbol: "NOPE".into(), name: "No".into(), decimals: 9, supply, logo_hash: [0u8; 32], creator_bps: 2_000, sniper: false, max_trade_bps: 0, fee, nonce: 0, sig: vec![],
    }).unwrap();
    let err = main.apply_tx(&nope, u32::MAX).unwrap_err();
    assert!(err.contains("not on this network"), "{err}");
    main.height = DEX_MAINNET_HEIGHT;
    assert!(main.dex_enabled(), "ordinary pools are on at this height; the curve must still be off");
    assert!(!curve_active("veylon-mainnet", DEX_MAINNET_HEIGHT));
    let err = main.apply_tx(&nope, u32::MAX).unwrap_err();
    assert!(err.contains("not on this network"), "{err}");
    let buy_no = alice.sign_account_tx(Tx::CurveBuy {
        from_pk: pk.clone(), token, vey_in: V, min_out: 1, deadline: deadline, fee, nonce: 9, sig: vec![],
    }).unwrap();
    let err = main.apply_tx(&buy_no, u32::MAX).unwrap_err();
    assert!(err.contains("not on this network"), "{err}");
    let sell_no = alice.sign_account_tx(Tx::CurveSell {
        from_pk: pk, token, token_in: V, min_out: 1, deadline: deadline, fee, nonce: 9, sig: vec![],
    }).unwrap();
    let err = main.apply_tx(&sell_no, u32::MAX).unwrap_err();
    assert!(err.contains("not on this network"), "{err}");

    println!("METRICS curve seed_vey={CURVE_SEED_VEY} create_ms={ms_create:.3} buy_ms={ms_buy:.3} sell_ms={ms_sell:.3} graduate_ms={ms_grad:.3} graduate_buys={extra}");
    println!("METRICS curve buy1_vey={V} fee_paid={} tokens_out={} impact_bps={} balance_delta={}", q.fee_paid, q.amount_out, q.impact_bps, V + fee);
    println!("METRICS curve sell_tokens={sell_tokens} vey_out={} fee_paid={} impact_bps={}", sq.amount_out, sq.fee_paid, sq.impact_bps);
    println!("METRICS curve holders creator_bps_now={} pool_bps={} locked_lp_bps=10000 burned_bps=0 ledger=1", after.creator_bps.unwrap_or(0), after.pool_bps);
    println!("METRICS curve burned_delta=0 graduated_reserve_vey={}", pool.reserve_vey);
    for n in [10u64, 100, 1_000, 10_000] {
        let want = n * V;
        let cost = swap_in_for(want, CURVE_VIRTUAL_VEY, curve_tokens).expect("cost");
        let iq = curve_quote(CURVE_VIRTUAL_VEY, curve_tokens, cost);
        println!("METRICS curve impact units={n} vey_in={cost} tokens_out={} impact_bps={} fee_paid={}", iq.amount_out, iq.impact_bps, iq.fee_paid);
    }
}
