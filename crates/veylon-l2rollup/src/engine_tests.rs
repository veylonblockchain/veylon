//! Tests of the L2 v2 engine: honest flows, measured sizes (lines "METRICS"), and hostile cases.
//! Run with `--nocapture` to see the numbers.
use crate::engine::*;
use veylon_crypto::hash::H256;
use veylon_crypto::keys::account_id;
use veylon_crypto::mldsa::SigningKey;
use veylon_types::UNIT;

const R: u32 = 9;
const L1: u64 = 1_000;

struct Who {
    key: SigningKey,
    id: H256,
}

fn who(seed: u8) -> Who {
    let key = SigningKey::from_seed(&[seed; 32]);
    let id = account_id(&key.public_key());
    Who { key, id }
}

fn ticker(s: &str) -> [u8; 8] {
    let mut t = [0u8; 8];
    t[..s.len()].copy_from_slice(s.as_bytes());
    t
}

struct Net {
    st: L2State,
    seq: Who,
    treasury: H256,
}

impl Net {
    fn new() -> Self {
        let seq = who(200);
        let treasury = who(201).id;
        Net { st: L2State::genesis(R, treasury, seq.id), seq, treasury }
    }
    /// Sign `body` for `w` using the CURRENT state: its index, nonce and whether the key is shown.
    fn tx(&self, w: &Who, body: Body) -> L2Tx {
        let idx = self.st.index_of(&w.id).expect("account exists on L2");
        L2Tx::signed(R, &w.key, idx, self.st.nonce(idx), body, !self.st.key_known(idx))
    }
    fn idx(&self, w: &Who) -> u32 {
        self.st.index_of(&w.id).unwrap()
    }
    fn fund(&mut self, w: &Who, vey: u64) {
        let (b, next) = self.st.build_batch(L1, vec![(w.id, vey)], vec![]).unwrap();
        assert_eq!(self.st.check_batch(&b), Verdict::Honest);
        self.st = next;
    }
    /// One transaction per batch; returns Err text when the engine refuses it.
    fn one(&mut self, tx: L2Tx) -> Result<(), String> {
        let (b, next) = self.st.build_batch(L1, vec![], vec![tx])?;
        assert_eq!(self.st.check_batch(&b), Verdict::Honest);
        self.st = next;
        self.st.check_supply().unwrap();
        Ok(())
    }
    fn refused(&self, tx: L2Tx, why: &str) {
        let e = self.st.build_batch(L1, vec![], vec![tx]).err().unwrap_or_else(|| panic!("must be refused: {why}"));
        assert!(e.contains(why), "expected '{why}' in '{e}'");
    }
}

fn vey(n: u64) -> u64 {
    n * UNIT
}

#[test]
fn honest_life_of_a_meme_token_with_pool() {
    let mut n = Net::new();
    let (alice, bob, carol) = (who(1), who(2), who(3));
    n.fund(&alice, vey(1000));
    n.fund(&bob, vey(500));
    let a = n.idx(&alice);
    // alice makes a burnable fixed token with 1,000,000 units, then pays bob a few
    n.one(n.tx(&alice, Body::TokenCreate { ticker: ticker("PEPE"), supply: 1_000_000_000_000, cap: 1_000_000_000_000, mintable: false, burnable: true, nft: false })).unwrap();
    let asset = 1u32;
    assert_eq!(n.st.balance(a, asset), 1_000_000_000_000);
    assert_eq!(n.st.balance(IDX_TREASURY, VEY), TOKEN_CREATE_FEE);
    let b = n.idx(&bob);
    n.one(n.tx(&alice, Body::Transfer { to: ToRef::Idx(b), asset, amount: 1_000_000_000 })).unwrap();
    // pool: 100 VEY against 500,000,000,000 PEPE
    n.one(n.tx(&alice, Body::PoolCreate { asset, vey: vey(100), tok: 500_000_000_000 })).unwrap();
    let p = n.st.pool(asset).unwrap().clone();
    assert_eq!(p.vey, vey(100));
    assert_eq!(n.st.shares_of(asset, IDX_LOCKED), 1000, "first 1000 shares are locked for ever");
    // bob buys with 10 VEY
    let (rin, rout) = (p.vey, p.tok);
    let out = veylon_types::dex::swap_out(vey(10), rin, rout);
    let h = L1 + 50;
    n.one(n.tx(&bob, Body::PoolSwap { asset, vey_in: true, amount_in: vey(10), min_out: out, deadline: h })).unwrap();
    assert_eq!(n.st.balance(b, asset), 1_000_000_000 + out);
    // the treasury gets pool shares from the fee (1/6 of growth)
    assert!(n.st.shares_of(asset, IDX_TREASURY) > 0, "treasury owns pool shares after a swap");
    // bob sells part back
    n.one(n.tx(&bob, Body::PoolSwap { asset, vey_in: false, amount_in: 1_000_000_000, min_out: 1, deadline: h })).unwrap();
    // alice adds liquidity and later removes some
    n.one(n.tx(&alice, Body::PoolAdd { asset, vey: vey(10), tok_max: u64::MAX, min_shares: 1 })).unwrap();
    n.one(n.tx(&alice, Body::PoolRemove { asset, shares: 1_000_000, min_vey: 0, min_tok: 0 })).unwrap();
    // burn is allowed because she chose it
    n.one(n.tx(&alice, Body::Burn { asset, amount: 1_000_000 })).unwrap();
    assert_eq!(n.st.token(asset).unwrap().supply, 1_000_000_000_000 - 1_000_000);
    // carol is brand new: gets VEY by transfer to a NEW id, then withdraws to L1
    n.one(n.tx(&alice, Body::Transfer { to: ToRef::New(carol.id), asset: VEY, amount: vey(5) })).unwrap();
    n.one(n.tx(&carol, Body::Withdraw { asset: VEY, amount: vey(2) })).unwrap();
    assert_eq!(n.st.exits().len(), 1);
    assert_eq!(n.st.vey_exited, vey(2));
    n.st.check_supply().unwrap();
}

#[test]
fn follower_replays_the_posted_data_and_signatures_to_the_same_root() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(100));
    n.fund(&b, vey(100));
    let ai = n.idx(&a);
    let bi = n.idx(&b);
    let t1 = n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: vey(1) });
    let t2 = n.tx(&b, Body::Transfer { to: ToRef::Idx(ai), asset: VEY, amount: vey(2) });
    let before = n.st.clone();
    let (batch, after) = n.st.build_batch(L1, vec![], vec![t1, t2]).unwrap();
    let data = batch.data().unwrap();
    let sigs = batch.sigs();
    let mut follower = before.clone();
    let s = follower.apply_batch(&data, &sigs).unwrap();
    assert_eq!(s.root, after.root());
    assert_eq!(follower.root(), after.root());
    // data alone (signatures withheld) is not enough
    let mut other = before.clone();
    assert!(other.apply_batch(&data, &[]).unwrap_err().contains("signatures"));
    assert!(other.apply_batch(&data, &[vec![], vec![]]).is_err(), "empty signatures are refused");
    assert_eq!(other.root(), before.root(), "a refused batch changes nothing");
}

#[test]
fn metrics_bytes_per_transaction_and_per_batch() {
    let mut n = Net::new();
    let users: Vec<Who> = (10..30).map(who).collect();
    for u in &users {
        n.fund(u, vey(100_000));
    }
    // first spend of every user carries the key (1,952 bytes, once); do that and then measure repeat payments
    for u in &users {
        let to = n.idx(&users[0]);
        if n.idx(u) != to {
            n.one(n.tx(u, Body::Transfer { to: ToRef::Idx(to), asset: VEY, amount: 1 })).unwrap();
        }
    }
    let first = n.tx(&users[1], Body::Transfer { to: ToRef::Idx(n.idx(&users[0])), asset: VEY, amount: 12_500_000_000 });
    assert!(first.pk.is_none(), "the second payment of an account carries no key");
    let small_idx = first.data_bytes().len();
    // realistic: a chain with about a million accounts (3-byte indices) and an amount like 12.5 VEY
    let repeat_pay = L2Tx::signed(R, &users[1].key, 1_000_000, 5, Body::Transfer { to: ToRef::Idx(2_000_000), asset: VEY, amount: 12_500_000_000 }, false).data_bytes().len();
    println!("METRICS payment with tiny account numbers: {small_idx} bytes");
    let swap_like = L2Tx::signed(R, &users[1].key, 5, 3, Body::PoolSwap { asset: 7, vey_in: true, amount_in: 12_345_678_901, min_out: 98_765_432, deadline: 1_234_567 }, false);
    let swap_bytes = swap_like.data_bytes().len();
    let first_spend = L2Tx::signed(R, &users[1].key, 5, 0, Body::Transfer { to: ToRef::Idx(1), asset: VEY, amount: 1 }, true).data_bytes().len();
    let new_to = L2Tx::signed(R, &users[1].key, 5, 3, Body::Transfer { to: ToRef::New([7u8; 32]), asset: VEY, amount: 1_000_000 }, false).data_bytes().len();
    let sig_len = first.sig.len();
    println!("METRICS repeat payment (data on L1): {repeat_pay} bytes; swap: {swap_bytes} bytes; payment to a new account: {new_to} bytes; first spend (key shown once): {first_spend} bytes; signature kept off-chain: {sig_len} bytes");
    // a full batch of repeat payments
    let mut txs = Vec::new();
    let mut nonces: std::collections::BTreeMap<u32, u64> = Default::default();
    let mut k = 0usize;
    let mut size = 0usize;
    loop {
        let u = &users[1 + (k % 19)];
        let i = n.idx(u);
        let nonce = n.st.nonce(i) + nonces.get(&i).copied().unwrap_or(0);
        *nonces.entry(i).or_default() += 1;
        let t = L2Tx::signed(R, &u.key, i, nonce, Body::Transfer { to: ToRef::Idx(n.idx(&users[0])), asset: VEY, amount: 12_500_000_000 + k as u64 }, false);
        size += t.data_bytes().len();
        if size > 31_000 || txs.len() >= 4000 {
            break;
        }
        txs.push(t);
        k += 1;
    }
    let count = txs.len();
    let t0 = std::time::Instant::now();
    let (b, _) = n.st.build_batch(L1, vec![], txs).unwrap();
    let build_ms = t0.elapsed().as_millis();
    let data = b.data().unwrap();
    let mut follower = n.st.clone();
    let t1 = std::time::Instant::now();
    follower.apply_batch(&data, &b.sigs()).unwrap();
    println!("METRICS building the batch of {count} (sign check + run + roots): {build_ms} ms; a follower replaying it with signatures: {} ms", t1.elapsed().as_millis());
    println!("METRICS one 32 KiB L1 blob carries {count} payments: {} bytes in total ({} bytes per payment incl. header); old prototype: 5 payments per blob", data.len(), data.len() / count);
    assert!(count > 800, "the compact format must carry far more than the old 5 per blob");
    assert!(data.len() <= MAX_DATA);
    // L1 can also hold the signature Merkle root: 32 bytes for the whole batch
    assert_eq!(b.header.sig_root, b.compute_sig_root());
}

#[test]
fn hostile_signatures_nonces_keys_and_money() {
    let mut n = Net::new();
    let (a, b, m) = (who(1), who(2), who(66));
    n.fund(&a, vey(10));
    n.fund(&b, vey(10));
    n.fund(&m, vey(10));
    let bi = n.idx(&b);
    let ai = n.idx(&a);
    let pay = |amount| Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount };

    // bad signature: a tx signed by mallory but claiming to be alice
    let mut forged = L2Tx::signed(R, &m.key, ai, 0, pay(1), true);
    n.refused(forged.clone(), "does not match the account");
    // alice's key but a signature from another key
    forged = n.tx(&a, pay(1));
    forged.sig = m.key.sign(&forged.sighash(R));
    n.refused(forged, "bad ML-DSA-65 signature");
    // signature made for another rollup id cannot be replayed here
    let other_rollup = L2Tx::signed(R + 1, &a.key, ai, 0, pay(1), true);
    n.refused(other_rollup, "bad ML-DSA-65 signature");
    // amount changed after signing
    let mut tampered = n.tx(&a, pay(1));
    tampered.body = pay(5);
    n.refused(tampered, "bad ML-DSA-65 signature");
    // first spend without the key
    let no_key = L2Tx::signed(R, &a.key, ai, 0, pay(1), false);
    n.refused(no_key, "must carry its public key");
    // honest payment goes through; then replay and wrong nonce are refused
    let good = n.tx(&a, pay(1));
    n.one(good.clone()).unwrap();
    n.refused(good, "bad nonce");
    let skip = L2Tx::signed(R, &a.key, ai, 5, pay(1), false);
    n.refused(skip, "bad nonce");
    // key posted twice
    let twice = L2Tx::signed(R, &a.key, ai, 1, pay(1), true);
    n.refused(twice, "already known");
    // overspend, zero amount, self transfer, unknown asset, unknown receiver, receiver already indexed
    n.refused(n.tx(&a, pay(vey(1000))), "insufficient");
    n.refused(n.tx(&a, pay(0)), "above 0");
    n.refused(n.tx(&a, Body::Transfer { to: ToRef::Idx(ai), asset: VEY, amount: 1 }), "same account");
    n.refused(n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: 77, amount: 1 }), "unknown asset");
    n.refused(n.tx(&a, Body::Transfer { to: ToRef::Idx(9999), asset: VEY, amount: 1 }), "unknown receiver");
    n.refused(n.tx(&a, Body::Transfer { to: ToRef::New(b.id), asset: VEY, amount: 1 }), "already has an index");
    // cannot pay the fee: an account with dust
    let dust = who(77);
    n.one(n.tx(&a, Body::Transfer { to: ToRef::New(dust.id), asset: VEY, amount: 50 })).unwrap();
    n.refused(n.tx(&dust, Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: 1 }), "insufficient");
    n.st.check_supply().unwrap();
}

#[test]
fn hostile_tokens_mint_cap_nft_and_the_anti_rug_rule() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(100));
    n.fund(&b, vey(100));
    let bi = n.idx(&b);
    // capped mintable token: supply 100, cap 150
    n.one(n.tx(&a, Body::TokenCreate { ticker: ticker("MEME"), supply: 100_000, cap: 150_000, mintable: true, burnable: false, nft: false })).unwrap();
    let t = 1u32;
    // anti-rug: no pool while the mint right is open
    n.refused(n.tx(&a, Body::PoolCreate { asset: t, vey: vey(10), tok: 100_000 }), "mint right is still open");
    // somebody else cannot mint or lock the mint right
    n.refused(n.tx(&b, Body::Mint { asset: t, to: ToRef::Idx(bi), amount: 1 }), "only the creator");
    n.refused(n.tx(&b, Body::MintLock { asset: t }), "only the creator");
    // creator cannot pass the cap
    n.refused(n.tx(&a, Body::Mint { asset: t, to: ToRef::Idx(bi), amount: 50_001 }), "pass the cap");
    n.refused(n.tx(&a, Body::Mint { asset: t, to: ToRef::Idx(bi), amount: u64::MAX }), "overflow");
    n.one(n.tx(&a, Body::Mint { asset: t, to: ToRef::Idx(bi), amount: 50_000 })).unwrap();
    assert_eq!(n.st.token(t).unwrap().supply, 150_000);
    n.refused(n.tx(&a, Body::Mint { asset: t, to: ToRef::Idx(bi), amount: 1 }), "pass the cap");
    // burn is refused on a token not made burnable
    n.refused(n.tx(&b, Body::Burn { asset: t, amount: 1 }), "not made burnable");
    // lock the mint right: no more minting, and now the pool may open
    n.one(n.tx(&a, Body::MintLock { asset: t })).unwrap();
    n.refused(n.tx(&a, Body::Mint { asset: t, to: ToRef::Idx(bi), amount: 1 }), "cannot be minted");
    n.one(n.tx(&a, Body::PoolCreate { asset: t, vey: vey(10), tok: 100_000 })).unwrap();
    // second pool for the same token is refused
    n.refused(n.tx(&a, Body::PoolCreate { asset: t, vey: vey(10), tok: 1 }), "already has a pool");
    // fixed token rules
    n.refused(n.tx(&a, Body::TokenCreate { ticker: ticker("BAD"), supply: 5, cap: 9, mintable: false, burnable: false, nft: false }), "cap = supply");
    n.refused(n.tx(&a, Body::TokenCreate { ticker: ticker("bad"), supply: 5, cap: 5, mintable: false, burnable: false, nft: false }), "ticker");
    n.refused(n.tx(&a, Body::TokenCreate { ticker: [0u8; 8], supply: 5, cap: 5, mintable: false, burnable: false, nft: false }), "ticker");
    n.refused(n.tx(&a, Body::TokenCreate { ticker: ticker("ZERO"), supply: 0, cap: 0, mintable: false, burnable: false, nft: false }), "above 0");
    n.refused(n.tx(&a, Body::TokenCreate { ticker: ticker("LOW"), supply: 10, cap: 5, mintable: true, burnable: false, nft: false }), "cap");
    // NFT: one item, moves one at a time, no pool
    n.one(n.tx(&a, Body::TokenCreate { ticker: ticker("ART1"), supply: 1, cap: 1, mintable: false, burnable: false, nft: true })).unwrap();
    let nft = 2u32;
    n.refused(n.tx(&a, Body::TokenCreate { ticker: ticker("ART2"), supply: 2, cap: 2, mintable: false, burnable: false, nft: true }), "NFT");
    n.refused(n.tx(&a, Body::PoolCreate { asset: nft, vey: vey(10), tok: 1 }), "NFT");
    n.refused(n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: nft, amount: 2 }), "one at a time");
    n.one(n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: nft, amount: 1 })).unwrap();
    assert_eq!(n.st.balance(bi, nft), 1);
    n.refused(n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: nft, amount: 1 }), "insufficient");
    n.st.check_supply().unwrap();
}

#[test]
fn hostile_pool_rules_same_as_l1() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(1000));
    n.fund(&b, vey(1000));
    let (ai, bi) = (n.idx(&a), n.idx(&b));
    n.one(n.tx(&a, Body::TokenCreate { ticker: ticker("DOGE2"), supply: 1_000_000_000, cap: 1_000_000_000, mintable: false, burnable: false, nft: false })).unwrap();
    n.one(n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: 1, amount: 100_000_000 })).unwrap();
    // pool too small / tokens missing
    n.refused(n.tx(&a, Body::PoolCreate { asset: 1, vey: UNIT - 1, tok: 1_000 }), "at least 1 VEY");
    n.refused(n.tx(&a, Body::PoolCreate { asset: 1, vey: vey(1), tok: 0 }), "at least 1 VEY");
    n.refused(n.tx(&a, Body::PoolCreate { asset: 1, vey: vey(1), tok: 2_000_000_000 }), "insufficient");
    n.refused(n.tx(&a, Body::PoolCreate { asset: 5, vey: vey(1), tok: 1 }), "only for L2 tokens");
    n.refused(n.tx(&a, Body::PoolSwap { asset: 1, vey_in: true, amount_in: 1, min_out: 1, deadline: L1 + 5 }), "no pool");
    n.one(n.tx(&a, Body::PoolCreate { asset: 1, vey: vey(100), tok: 500_000_000 })).unwrap();
    let before = n.st.pool(1).unwrap().clone();
    // swap without a price limit, past deadline, deadline too far, above 30 % of the input side
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: vey(1), min_out: 0, deadline: L1 + 5 }), "without a price limit");
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: vey(1), min_out: 1, deadline: L1 - 1 }), "deadline");
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: vey(1), min_out: 1, deadline: L1 + MAX_DEADLINE_AHEAD + 1 }), "too far");
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: vey(31), min_out: 1, deadline: L1 + 5 }), "30%");
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: false, amount_in: 160_000_000, min_out: 1, deadline: L1 + 5 }), "30%");
    // price moved: min_out above what the pool gives
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: vey(1), min_out: u64::MAX, deadline: L1 + 5 }), "price moved");
    // dust swap that rounds to zero
    n.refused(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: 1, min_out: 1, deadline: L1 + 5 }), "too small");
    assert_eq!(n.st.pool(1).unwrap(), &before, "refused swaps leave the pool untouched");
    // sandwich-shaped trade: k never goes down through swaps
    let k0 = before.vey as u128 * before.tok as u128;
    for _ in 0..5 {
        n.one(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: true, amount_in: vey(10), min_out: 1, deadline: L1 + 5 })).unwrap();
        n.one(n.tx(&b, Body::PoolSwap { asset: 1, vey_in: false, amount_in: 10_000_000, min_out: 1, deadline: L1 + 5 })).unwrap();
    }
    let p = n.st.pool(1).unwrap();
    assert!(p.vey as u128 * p.tok as u128 >= k0, "the fee only ever grows k");
    // locked shares cannot be removed, ever; own shares can; a lock holds them until its block
    let held = n.st.shares_of(1, ai);
    assert_eq!(n.st.shares_of(1, IDX_LOCKED), 1000);
    n.refused(n.tx(&a, Body::PoolRemove { asset: 1, shares: held + 1, min_vey: 0, min_tok: 0 }), "fewer shares");
    n.one(n.tx(&a, Body::PoolLock { asset: 1, shares: held, until: L1 + 500 })).unwrap();
    n.refused(n.tx(&a, Body::PoolRemove { asset: 1, shares: 1, min_vey: 0, min_tok: 0 }), "locked");
    n.refused(n.tx(&a, Body::PoolLock { asset: 1, shares: 1, until: L1 - 1 }), "end after now");
    n.refused(n.tx(&a, Body::PoolLock { asset: 1, shares: 1, until: L1 + MAX_LOCK_AHEAD + 1 }), "ahead");
    n.refused(n.tx(&b, Body::PoolLock { asset: 1, shares: 1, until: L1 + 5 }), "do not hold");
    // min amounts protect the remover
    n.refused(n.tx(&b, Body::PoolAdd { asset: 1, vey: vey(1), tok_max: 1, min_shares: 0 }), "price moved");
    n.refused(n.tx(&b, Body::PoolAdd { asset: 1, vey: vey(1), tok_max: u64::MAX, min_shares: u64::MAX }), "fewer shares");
    n.st.check_supply().unwrap();
}

#[test]
fn hostile_sequencer_lies_are_caught_by_a_challenger() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(100));
    n.fund(&b, vey(100));
    let bi = n.idx(&b);
    let base = n.st.clone();
    let t = n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: vey(1) });
    let (honest, _) = base.build_batch(L1, vec![], vec![t.clone()]).unwrap();
    assert_eq!(base.check_batch(&honest), Verdict::Honest);

    // 1) wrong state root (steals money in the claimed root)
    let mut lie = honest.clone();
    lie.header.new_root[0] ^= 1;
    assert!(matches!(base.check_batch(&lie), Verdict::Fraud(Fraud::WrongRoot { .. })));

    // 2) bad sig_root
    let mut lie = honest.clone();
    lie.header.sig_root[3] ^= 1;
    assert_eq!(base.check_batch(&lie), Verdict::Fraud(Fraud::BadSigRoot));

    // 3) a transaction with a bad signature, committed in a consistent sig_root: L1 can judge this alone
    let mut lie = honest.clone();
    lie.txs[0].sig[10] ^= 1;
    lie.header.sig_root = lie.compute_sig_root();
    match base.check_batch(&lie) {
        Verdict::Fraud(Fraud::InvalidTx(0, e)) => assert!(e.contains("signature")),
        v => panic!("{v:?}"),
    }
    let proof = sig_leaf_proof(&lie, 0).unwrap();
    assert!(judge_bad_signature(R, &lie.header, &lie.txs[0], a.key.public_key(), &proof), "L1 convicts the sequencer with 3 small facts");
    // ...and the honest batch cannot be attacked this way
    let good_proof = sig_leaf_proof(&honest, 0).unwrap();
    assert!(!judge_bad_signature(R, &honest.header, &honest.txs[0], a.key.public_key(), &good_proof));
    // a challenger's invented signature that is not under the committed sig_root proves nothing
    let mut fake = honest.txs[0].clone();
    fake.sig[0] ^= 1;
    assert!(!judge_bad_signature(R, &honest.header, &fake, a.key.public_key(), &good_proof));
    // a wrong proof path proves nothing
    let mut bad_path = proof.clone();
    bad_path.index = 1;
    assert!(!judge_bad_signature(R, &lie.header, &lie.txs[0], a.key.public_key(), &bad_path));

    // 4) an invalid transaction (overspend) slipped into the batch
    let rich = L2Tx::signed(R, &a.key, n.idx(&a), 0, Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: vey(5000) }, true);
    let mut lie = honest.clone();
    lie.txs = vec![rich];
    lie.header.sig_root = lie.compute_sig_root();
    assert!(matches!(base.check_batch(&lie), Verdict::Fraud(Fraud::InvalidTx(0, _))));

    // 5) a batch that does not follow the previous state (a fork / reordering)
    let mut lie = honest.clone();
    lie.header.prev_root[0] ^= 1;
    assert!(matches!(base.check_batch(&lie), Verdict::Fraud(Fraud::WrongPrevious(_))));
    let mut lie = honest.clone();
    lie.header.height += 1;
    assert!(matches!(base.check_batch(&lie), Verdict::Fraud(Fraud::WrongPrevious(_))));
    let mut lie = honest.clone();
    lie.header.rollup += 1;
    assert!(matches!(base.check_batch(&lie), Verdict::Fraud(Fraud::WrongPrevious(_))));

    // 6) fake deposit: a deposit for zero, or one that breaks the supply books
    let mut lie = honest.clone();
    lie.deposits = vec![(b.id, 0)];
    assert!(matches!(base.check_batch(&lie), Verdict::Fraud(Fraud::BadDeposit(_))));

    // 7) censorship: the sequencer simply leaves a user's tx out. The engine cannot see that; L1's forced
    //    inclusion handles it. Here we show the user's tx stays valid on the same state (nonce unchanged).
    let (skipped, after) = base.build_batch(L1, vec![], vec![]).unwrap();
    assert_eq!(base.check_batch(&skipped), Verdict::Honest);
    let (late, _) = after.build_batch(L1 + 1, vec![], vec![t]).unwrap();
    assert_eq!(after.check_batch(&late), Verdict::Honest);
}

#[test]
fn malformed_data_is_refused_without_panic() {
    let mut n = Net::new();
    let a = who(1);
    n.fund(&a, vey(10));
    let t = L2Tx::signed(R, &a.key, n.idx(&a), 0, Body::Transfer { to: ToRef::New([9u8; 32]), asset: VEY, amount: 1 }, true);
    let (b, _) = n.st.build_batch(L1, vec![], vec![t]).unwrap();
    let data = b.data().unwrap();
    assert_eq!(Batch::from_data(&data).unwrap().txs.len(), 1);
    // every truncation fails cleanly
    for cut in 0..data.len() {
        assert!(Batch::from_data(&data[..cut]).is_err(), "truncation at {cut}");
    }
    // trailing byte, bad magic, unknown kind, non-canonical number, oversize
    let mut x = data.clone();
    x.push(0);
    assert!(Batch::from_data(&x).is_err());
    let mut x = data.clone();
    x[0] = b'X';
    assert!(Batch::from_data(&x).is_err());
    assert!(Batch::from_data(&vec![0u8; MAX_DATA + 1]).is_err());
    // flipping any single byte never panics (it either fails to decode or decodes to something else)
    for i in 0..data.len().min(400) {
        let mut y = data.clone();
        y[i] ^= 0xff;
        let _ = Batch::from_data(&y);
    }
    // a 10-byte all-ones number overflows cleanly
    let mut z = data[..8].to_vec();
    z.extend_from_slice(&[0xff; 12]);
    assert!(Batch::from_data(&z).is_err());
}

#[test]
fn exit_proofs_for_balances_and_shares_and_forgeries() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(100));
    n.fund(&b, vey(50));
    n.one(n.tx(&a, Body::TokenCreate { ticker: ticker("EXIT"), supply: 10_000_000, cap: 10_000_000, mintable: false, burnable: false, nft: false })).unwrap();
    n.one(n.tx(&a, Body::PoolCreate { asset: 1, vey: vey(10), tok: 5_000_000 })).unwrap();
    let root = n.st.root();
    let ai = n.idx(&a);
    let bi = n.idx(&b);
    let p = n.st.prove_balance(bi, VEY).unwrap();
    assert!(p.verify(&root));
    assert_eq!(p.leaf, StateLeaf::Balance { idx: bi, asset: VEY, amount: vey(50) });
    let s = n.st.prove_shares(1, ai).unwrap();
    assert!(s.verify(&root));
    assert!(!p.verify(&n.st.build_batch(L1, vec![], vec![]).unwrap().1.root()), "a proof is for one root only");
    // forged amounts do not verify
    let mut forged = p.clone();
    forged.leaf = StateLeaf::Balance { idx: bi, asset: VEY, amount: vey(5000) };
    assert!(!forged.verify(&root));
    let mut forged = s.clone();
    forged.leaf = StateLeaf::Shares { asset: 1, idx: ai, shares: u64::MAX, lock: (0, 0) };
    assert!(!forged.verify(&root));
    // a proof of a zero balance does not exist
    assert!(n.st.prove_balance(bi, 1).is_none());
    // a balance proof is not a shares proof
    let mut cross = p.clone();
    cross.leaf = StateLeaf::Shares { asset: 1, idx: ai, shares: 1, lock: (0, 0) };
    assert!(!cross.verify(&root));
}

/// Small deterministic generator for the random test.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn pick(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn random_sequences_never_break_the_books() {
    let mut n = Net::new();
    let users: Vec<Who> = (40..46).map(who).collect();
    for u in &users {
        n.fund(u, vey(200));
    }
    let mut rng = Lcg(12345);
    let (mut ok, mut refused) = (0u32, 0u32);
    let mut tokens = 0u32;
    // setup: every user makes a token and shares half of it with everybody, so most random moves are valid
    for u in &users {
        n.one(n.tx(u, Body::TokenCreate { ticker: ticker("SEED"), supply: 1_000_000_000_000, cap: 1_000_000_000_000, mintable: false, burnable: true, nft: false })).unwrap();
        tokens += 1;
        for v in &users {
            if v.id != u.id {
                n.one(n.tx(u, Body::Transfer { to: ToRef::Idx(n.idx(v)), asset: tokens, amount: 100_000_000_000 })).unwrap();
            }
        }
    }
    for step in 0..160u32 {
        let u = &users[rng.pick(users.len() as u64) as usize];
        let v = &users[rng.pick(users.len() as u64) as usize];
        let vi = n.idx(v);
        let asset = if tokens == 0 { 0 } else { rng.pick(tokens as u64 + 1) as u32 };
        let amt = 1 + rng.pick(5_000_000_000);
        let body = match rng.pick(11) {
            0 => Body::TokenCreate { ticker: ticker(&format!("T{step}")), supply: 1_000_000 + rng.pick(1_000_000_000), cap: 0, mintable: false, burnable: rng.pick(2) == 0, nft: false },
            1 => Body::Transfer { to: ToRef::Idx(vi), asset, amount: amt % 100_000_000 + 1 },
            2 => Body::Burn { asset, amount: 1 + rng.pick(1000) },
            3 => Body::PoolCreate { asset, vey: vey(1 + rng.pick(50)), tok: 1_000 + rng.pick(500_000) },
            4 => Body::PoolAdd { asset, vey: vey(1 + rng.pick(5)), tok_max: u64::MAX, min_shares: 1 },
            5 => Body::PoolRemove { asset, shares: 1 + rng.pick(1_000_000), min_vey: 0, min_tok: 0 },
            6 | 7 => Body::PoolSwap { asset, vey_in: rng.pick(2) == 0, amount_in: 1 + rng.pick(3_000_000_000), min_out: 1, deadline: L1 + 10 },
            8 => Body::Withdraw { asset, amount: 1 + rng.pick(50_000) },
            9 => Body::PoolLock { asset, shares: 1 + rng.pick(1000), until: L1 + 1 + rng.pick(100) },
            _ => Body::Transfer { to: ToRef::Idx(vi), asset: VEY, amount: amt },
        };
        let body = match body {
            Body::TokenCreate { supply, burnable, ticker, .. } => Body::TokenCreate { ticker, supply, cap: supply, mintable: false, burnable, nft: false },
            b => b,
        };
        let tx = n.tx(u, body);
        let was_token = matches!(tx.body, Body::TokenCreate { .. });
        match n.one(tx) {
            Ok(()) => {
                ok += 1;
                if was_token {
                    tokens += 1;
                }
            }
            Err(_) => refused += 1,
        }
        n.st.check_supply().expect("the books always balance");
    }
    println!("METRICS random run: {ok} transactions applied, {refused} refused, {tokens} tokens, books balanced after every one");
    assert!(ok > 60, "the random run must actually exercise the engine");
    assert_eq!(n.treasury.len(), 32);
}

#[test]
fn the_state_root_depends_on_everything() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(10));
    n.fund(&b, vey(10));
    let r0 = n.st.root();
    // two independent copies replay to the same root, and different histories differ
    let mut c1 = n.st.clone();
    let mut c2 = n.st.clone();
    let t = n.tx(&a, Body::Transfer { to: ToRef::Idx(n.idx(&b)), asset: VEY, amount: 7 });
    let (b1, _) = c1.build_batch(L1, vec![], vec![t.clone()]).unwrap();
    let (b2, _) = c2.build_batch(L1 + 1, vec![], vec![t]).unwrap();
    c1.apply_batch(&b1.data().unwrap(), &b1.sigs()).unwrap();
    c2.apply_batch(&b2.data().unwrap(), &b2.sigs()).unwrap();
    assert_eq!(c1.root(), c2.root(), "the L1 height used as time does not change plain payments");
    assert_ne!(c1.root(), r0);
    assert_eq!(c1.height, n.st.height + 1);
    let _ = n.seq.id;
}

// ---- pieces the L1 side relies on ----

#[test]
fn forced_requests_run_best_effort_and_a_bad_one_changes_nothing() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(100));
    n.fund(&b, vey(100));
    let (ai, bi) = (n.idx(&a), n.idx(&b));
    let good = n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: vey(1) });
    // b asks for more than b owns: as a normal transaction this refuses the batch, as a forced one it is skipped
    let broke = n.tx(&b, Body::Transfer { to: ToRef::Idx(ai), asset: VEY, amount: vey(900) });
    assert!(n.st.build_batch(L1, vec![], vec![broke.clone()]).is_err());
    let (batch, after) = n.st.build_batch_forced(L1, vec![], 2, vec![good, broke]).unwrap();
    assert_eq!(batch.header.forced, 2);
    assert_eq!(n.st.check_batch(&batch), Verdict::Honest);
    assert_eq!(after.balance(bi, VEY), vey(101));
    assert_eq!(after.nonce(bi), 0, "the skipped request did not even use b's nonce");
    // the header travels in the data
    let again = Batch::from_data(&batch.data().unwrap()).unwrap();
    assert_eq!(again.header.forced, 2);
    // a forced count above the number of transactions is refused
    assert!(n.st.build_batch_forced(L1, vec![], 1, vec![]).is_err());
}

#[test]
fn judge_checks_state_without_keys_or_signatures() {
    let mut n = Net::new();
    let (a, b) = (who(1), who(2));
    n.fund(&a, vey(100));
    n.fund(&b, vey(100));
    let bi = n.idx(&b);
    let t = n.tx(&a, Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: vey(3) });
    let (honest, _) = n.st.build_batch(L1, vec![], vec![t.clone()]).unwrap();
    // the previous state shipped as a key-less snapshot reproduces the committed root
    let snap = n.st.snapshot();
    let rebuilt = L2State::from_snapshot(&snap).unwrap();
    assert_eq!(rebuilt.root(), n.st.root());
    println!("METRICS snapshot of a 4-account state: {} bytes", snap.len());
    // data only (signatures are NOT needed by the state judge)
    let posted = Batch::from_data(&honest.data().unwrap()).unwrap();
    assert_eq!(rebuilt.judge_state(&posted), None, "an honest batch passes");
    // a lying root is caught
    let mut lie = posted.clone();
    lie.header.new_root = [7u8; 32];
    assert!(rebuilt.judge_state(&lie).unwrap().contains("not the real result"));
    // a transaction that cannot run is caught
    let mut broke = t.clone();
    broke.body = Body::Transfer { to: ToRef::Idx(bi), asset: VEY, amount: vey(5000) };
    let mut bad = posted.clone();
    bad.txs = vec![broke];
    assert!(rebuilt.judge_state(&bad).unwrap().contains("invalid"));
    // truncated or padded snapshots are refused
    assert!(L2State::from_snapshot(&snap[..snap.len() - 1]).is_err());
    let mut pad = snap.clone();
    pad.push(0);
    assert!(L2State::from_snapshot(&pad).is_err());
}

#[test]
fn proofs_round_trip_through_bytes_and_cover_every_tree() {
    let mut n = Net::new();
    let a = who(1);
    n.fund(&a, vey(1000));
    let ai = n.idx(&a);
    n.one(n.tx(&a, Body::TokenCreate { ticker: ticker("ZZ"), supply: 5_000_000, cap: 5_000_000, mintable: false, burnable: false, nft: false })).unwrap();
    n.one(n.tx(&a, Body::PoolCreate { asset: 1, vey: vey(50), tok: 1_000_000 })).unwrap();
    n.one(n.tx(&a, Body::Withdraw { asset: VEY, amount: vey(7) })).unwrap();
    n.one(n.tx(&a, Body::Withdraw { asset: 1, amount: 1000 })).unwrap();
    let root = n.st.root();
    let proofs = vec![
        n.st.prove_account(ai).unwrap(),
        n.st.prove_balance(ai, VEY).unwrap(),
        n.st.prove_token(1).unwrap(),
        n.st.prove_pool(1).unwrap(),
        n.st.prove_shares(1, ai).unwrap(),
        n.st.prove_exit(0).unwrap(),
        n.st.prove_exit(1).unwrap(),
    ];
    for p in proofs {
        assert!(p.verify(&root));
        let bytes = p.encode();
        let q = StateProof::decode(&bytes).unwrap();
        assert_eq!(q, p);
        assert!(q.verify(&root));
        assert!(!q.verify(&[1u8; 32]));
        println!("METRICS proof bytes: {}", bytes.len());
    }
    // the exit leaf carries who is paid and what token it is
    match n.st.prove_exit(1).unwrap().leaf {
        StateLeaf::Exit(e) => {
            assert_eq!(e.id, a.id);
            assert_eq!(&e.ticker[..2], b"ZZ");
            assert_eq!(e.amount, 1000);
        }
        _ => panic!("exit leaf"),
    }
    // a changed amount breaks the proof
    let mut bytes = n.st.prove_balance(ai, VEY).unwrap().encode();
    bytes[3] ^= 1;
    if let Ok(q) = StateProof::decode(&bytes) {
        assert!(!q.verify(&root));
    }
}
