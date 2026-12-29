//! Module DEX v1 ("Veylon Pools"): the state rules. Types and maths: `veylon_types::dex`.
//!
//! Money is conserved on every path: VEY a pool holds is counted in `dex_locked` (part of the
//! 1,000,000,000 VEY supply invariant) and the tokens a pool holds sit in `token_balances` under
//! the pool's own account, so the sum of balances of a token stays equal to its supply.
use crate::State;
use veylon_crypto::hash::{to_hex, H256};
use veylon_types::dex::*;
use veylon_types::treasury::treasury_id;
use veylon_types::{fee_schedule, fmt_qvl, launch_token_id, Tx};
use veylon_crypto::keys::account_id;
use crate::TokenInfo;

impl State {
    pub fn dex_enabled(&self) -> bool {
        self.pow.is_some() && dex_active(&self.chain_id, self.height)
    }

    pub fn dex_pool(&self, token: &H256) -> Option<&Pool> {
        self.dex_pools.get(&to_hex(token))
    }

    pub fn dex_shares_of(&self, token: &H256, acc: &H256) -> u64 {
        self.dex_shares.get(&(*token, *acc)).copied().unwrap_or(0)
    }

    /// All shares an account holds: (token id, shares).
    pub fn dex_positions_of(&self, acc: &H256) -> Vec<(H256, u64)> {
        self.dex_shares.iter().filter(|((_, a), _)| a == acc).map(|((t, _), s)| (*t, *s)).collect()
    }

    /// Shares of `acc` that are locked right now (an ended lock counts as zero).
    pub fn dex_locked_shares(&self, token: &H256, acc: &H256) -> u64 {
        match self.dex_lp_locks.get(&(*token, *acc)) {
            Some((n, until)) if *until > self.height => *n,
            _ => 0,
        }
    }

    /// (locked shares, locked until block) when a lock is still running.
    pub fn dex_lock_of(&self, token: &H256, acc: &H256) -> Option<(u64, u64)> {
        self.dex_lp_locks.get(&(*token, *acc)).copied().filter(|(_, until)| *until > self.height)
    }

    /// Open the pool and hand out the first shares (shared by PoolCreate and TokenLaunch).
    fn dex_open_pool(&mut self, token: &H256, id: &H256, vey_amount: u64, token_amount: u64, shares: u64) {
        self.dex_locked += vey_amount;
        let pool = Pool { token: *token, reserve_vey: vey_amount, reserve_tok: token_amount, shares, root_k_last: shares, created_height: self.height, swaps: 0, volume_vey: 0 };
        self.dex_add_shares(token, &dex_locked_account(), DEX_MIN_LIQUIDITY);
        self.dex_add_shares(token, id, shares - DEX_MIN_LIQUIDITY);
        self.dex_pools.insert(to_hex(token), pool);
    }

    fn dex_check_lock_until(&self, until: u64) -> Result<(), String> {
        if until <= self.height {
            return Err("the lock must end after the current block".into());
        }
        if until > self.height + DEX_LOCK_MAX_AHEAD {
            return Err(format!("a lock may end at most {DEX_LOCK_MAX_AHEAD} blocks ahead"));
        }
        Ok(())
    }

    fn dex_add_shares(&mut self, token: &H256, acc: &H256, n: u64) {
        *self.dex_shares.entry((*token, *acc)).or_default() += n;
    }

    /// The protocol share of one swap: treasury pool shares, unless the stakers were just paid
    /// it in VEY (`cut > 0`), so that it is never taken twice.
    fn dex_protocol_share(&mut self, pool: &mut Pool, cut: u64) {
        if cut == 0 {
            self.dex_mint_protocol_share(pool);
        }
    }

    /// Uniswap-v2 protocol share: when the pool has grown (fees stay in it), one sixth of the
    /// growth is minted as shares to the Genesis Treasury. Run before any change of liquidity.
    fn dex_mint_protocol_share(&mut self, pool: &mut Pool) {
        let root_k = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
        if pool.root_k_last > 0 && root_k > pool.root_k_last {
            let num = pool.shares as u128 * (root_k - pool.root_k_last) as u128;
            let den = root_k as u128 * 5 + pool.root_k_last as u128;
            let liq = (num / den) as u64;
            if liq > 0 {
                pool.shares += liq;
                let tid = treasury_id(&self.chain_id);
                self.dex_add_shares(&pool.token, &tid, liq);
            }
        }
    }

    fn dex_token_take(&mut self, token: &H256, from: &H256, to: &H256, amount: u64) -> Result<(), String> {
        let bal = self.token_balances.get(&(*token, *from)).copied().unwrap_or(0);
        if bal < amount {
            return Err(format!("insufficient token balance {bal} (need {amount})"));
        }
        if bal == amount {
            self.token_balances.remove(&(*token, *from));
        } else {
            self.token_balances.insert((*token, *from), bal - amount);
        }
        *self.token_balances.entry((*token, *to)).or_default() += amount;
        Ok(())
    }

    /// Bridge automatic purchase: swap `amount` of `token` held by `acc` for VEY in the token's pool
    /// (same maths and limits as a PoolSwap, but no fee, no nonce: the deposit transaction paid).
    /// On Err nothing has changed; the caller keeps the wrapped coin in `acc`.
    pub(crate) fn dex_auto_buy(&mut self, token: &H256, acc: &H256, amount: u64, min_out: u64) -> Result<u64, String> {
        if !self.dex_enabled() {
            return Err("the DEX is not switched on on this network".into());
        }
        let mut pool = self.dex_pool(token).cloned().ok_or("no pool for this token")?;
        if amount == 0 || min_out == 0 {
            return Err("nothing to swap or no price limit".into());
        }
        let (rin, rout) = (pool.reserve_tok, pool.reserve_vey);
        if amount as u128 * 100 > rin as u128 * DEX_MAX_TRADE_PERCENT {
            return Err(format!("one swap may put in at most {DEX_MAX_TRADE_PERCENT}% of the pool's input side"));
        }
        let out = swap_out(amount, rin, rout);
        if out == 0 || out >= rout {
            return Err("amount too small".into());
        }
        if out < min_out {
            return Err(format!("price moved: would give {out}, below the buyer's minimum {min_out}"));
        }
        let pool_acc = dex_pool_account(token);
        self.dex_token_take(token, acc, &pool_acc, amount)?;
        self.accounts.entry(*acc).or_default().available += out;
        let cut = self.vault_cut(out);
        self.dex_locked -= out + cut;
        pool.reserve_tok += amount;
        pool.reserve_vey -= out + cut;
        pool.volume_vey += out as u128;
        pool.swaps += 1;
        self.vault_earn(cut);
        self.dex_protocol_share(&mut pool, cut);
        pool.root_k_last = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
        self.dex_pools.insert(to_hex(token), pool);
        Ok(out)
    }

    pub(crate) fn apply_dex(&mut self, tx: &Tx) -> Result<(), String> {
        let curve_tx = matches!(tx, Tx::CurveCreate { .. } | Tx::CurveBuy { .. } | Tx::CurveSell { .. });
        if curve_tx {
            // Curve stays off on every mainnet id, including after the ordinary DEX height.
            if !curve_active(&self.chain_id, self.height) {
                return Err("the launchpad curve is not on this network".into());
            }
        } else if !self.dex_enabled() {
            return Err("the DEX is not switched on on this network (yet)".into());
        }
        let fee_of = |t: &Tx| t.account_fee().unwrap_or(0);
        if matches!(tx, Tx::PoolLock { .. } | Tx::TokenLaunch { .. }) && !dex_launch_active(&self.chain_id, self.height) {
            return Err("launch and liquidity lock are not switched on on this network (yet)".into());
        }
        match tx {
            Tx::PoolCreate { from_pk, token, vey_amount, token_amount, nonce, sig, .. } => {
                if !self.tokens.contains_key(token) {
                    return Err("unknown token".into());
                }
                if self.dex_pools.contains_key(&to_hex(token)) {
                    return Err("this token already has a pool: add liquidity to it".into());
                }
                if *vey_amount < DEX_MIN_POOL_VEY {
                    return Err(format!("a pool opens with at least {} on the VEY side", fmt_qvl(DEX_MIN_POOL_VEY)));
                }
                if *token_amount == 0 {
                    return Err("token side is empty".into());
                }
                let shares = isqrt(*vey_amount as u128 * *token_amount as u128) as u64;
                if shares <= DEX_MIN_LIQUIDITY {
                    return Err("deposit too small for a pool".into());
                }
                let fee = fee_of(tx);
                let need = vey_amount.checked_add(fee).ok_or("overflow")?;
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                let pool_acc = dex_pool_account(token);
                self.dex_token_take(token, &id, &pool_acc, *token_amount)?;
                self.acct_charge(tx, &id, need, fee);
                self.dex_open_pool(token, &id, *vey_amount, *token_amount, shares);
            }
            Tx::PoolAdd { from_pk, token, vey_amount, token_max, min_shares, nonce, sig, .. } => {
                let mut pool = self.dex_pool(token).cloned().ok_or("no pool for this token")?;
                if *vey_amount == 0 {
                    return Err("nothing to add".into());
                }
                self.dex_mint_protocol_share(&mut pool);
                let tok_need = ((*vey_amount as u128 * pool.reserve_tok as u128 + pool.reserve_vey as u128 - 1) / pool.reserve_vey as u128) as u64;
                let shares = (*vey_amount as u128 * pool.shares as u128 / pool.reserve_vey as u128) as u64;
                if tok_need == 0 || shares == 0 {
                    return Err("amount too small".into());
                }
                if tok_need > *token_max {
                    return Err(format!("the pool needs {tok_need} tokens for that VEY (limit {token_max}): the price moved"));
                }
                if shares < *min_shares {
                    return Err(format!("would give {shares} shares, below the minimum {min_shares}"));
                }
                let fee = fee_of(tx);
                let need = vey_amount.checked_add(fee).ok_or("overflow")?;
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                let pool_acc = dex_pool_account(token);
                self.dex_token_take(token, &id, &pool_acc, tok_need)?;
                self.acct_charge(tx, &id, need, fee);
                self.dex_locked += vey_amount;
                pool.reserve_vey += vey_amount;
                pool.reserve_tok += tok_need;
                pool.shares += shares;
                pool.root_k_last = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
                self.dex_add_shares(token, &id, shares);
                self.dex_pools.insert(to_hex(token), pool);
            }
            Tx::PoolRemove { from_pk, token, shares, min_vey, min_token, nonce, sig, .. } => {
                let mut pool = self.dex_pool(token).cloned().ok_or("no pool for this token")?;
                if *shares == 0 {
                    return Err("nothing to remove".into());
                }
                let fee = fee_of(tx);
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let held = self.dex_shares_of(token, &id);
                if held < *shares {
                    return Err(format!("you hold {held} shares of this pool, not {shares}"));
                }
                let locked = self.dex_locked_shares(token, &id);
                if held - locked < *shares {
                    let until = self.dex_lock_of(token, &id).map_or(0, |l| l.1);
                    return Err(format!("{locked} of your {held} shares are locked until block {until}; you can take out {} now", held - locked));
                }
                self.dex_mint_protocol_share(&mut pool);
                let vey_out = (*shares as u128 * pool.reserve_vey as u128 / pool.shares as u128) as u64;
                let tok_out = (*shares as u128 * pool.reserve_tok as u128 / pool.shares as u128) as u64;
                if vey_out < *min_vey || tok_out < *min_token {
                    return Err(format!("would give {} VEY and {tok_out} tokens, below your minimum", fmt_qvl(vey_out)));
                }
                if vey_out == 0 && tok_out == 0 {
                    return Err("amount too small".into());
                }
                let pool_acc = dex_pool_account(token);
                self.dex_token_take(token, &pool_acc, &id, tok_out)?;
                self.acct_charge(tx, &id, fee, fee);
                self.accounts.entry(id).or_default().available += vey_out;
                self.dex_locked -= vey_out;
                pool.reserve_vey -= vey_out;
                pool.reserve_tok -= tok_out;
                pool.shares -= shares;
                pool.root_k_last = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
                let key = (*token, id);
                let left = held - shares;
                if left == 0 {
                    self.dex_shares.remove(&key);
                } else {
                    self.dex_shares.insert(key, left);
                }
                self.dex_pools.insert(to_hex(token), pool);
            }
            Tx::PoolSwap { from_pk, token, vey_in, amount_in, min_out, deadline, nonce, sig, .. } => {
                let mut pool = self.dex_pool(token).cloned().ok_or("no pool for this token")?;
                if *amount_in == 0 {
                    return Err("nothing to swap".into());
                }
                if *min_out == 0 {
                    return Err("min_out must be above 0: a swap without a price limit is not allowed".into());
                }
                if self.height > *deadline {
                    return Err(format!("the swap's deadline (block {deadline}) has passed"));
                }
                if *deadline > self.height + DEX_MAX_DEADLINE_AHEAD {
                    return Err("deadline too far ahead".into());
                }
                let (rin, rout) = if *vey_in { (pool.reserve_vey, pool.reserve_tok) } else { (pool.reserve_tok, pool.reserve_vey) };
                if *amount_in as u128 * 100 > rin as u128 * DEX_MAX_TRADE_PERCENT {
                    return Err(format!("one swap may put in at most {DEX_MAX_TRADE_PERCENT}% of the pool's input side; split it"));
                }
                let out = swap_out(*amount_in, rin, rout);
                if out == 0 || out >= rout {
                    return Err("amount too small".into());
                }
                if out < *min_out {
                    return Err(format!("price moved: would give {out}, below your minimum {min_out}"));
                }
                let fee = fee_of(tx);
                let id;
                // While somebody is staked, part of the VEY side of the swap goes to the stakers
                // instead of becoming treasury pool shares (see `veylon_types::vault`).
                let cut = self.vault_cut(if *vey_in { *amount_in } else { out });
                if *vey_in {
                    let need = amount_in.checked_add(fee).ok_or("overflow")?;
                    id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                    let pool_acc = dex_pool_account(token);
                    self.dex_token_take(token, &pool_acc, &id, out)?;
                    self.acct_charge(tx, &id, need, fee);
                    self.dex_locked += amount_in - cut;
                    pool.reserve_vey += amount_in - cut;
                    pool.reserve_tok -= out;
                    pool.volume_vey += *amount_in as u128;
                } else {
                    id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                    let pool_acc = dex_pool_account(token);
                    self.dex_token_take(token, &id, &pool_acc, *amount_in)?;
                    self.acct_charge(tx, &id, fee, fee);
                    self.accounts.entry(id).or_default().available += out;
                    self.dex_locked -= out + cut;
                    pool.reserve_tok += amount_in;
                    pool.reserve_vey -= out + cut;
                    pool.volume_vey += out as u128;
                }
                pool.swaps += 1;
                self.vault_earn(cut);
                self.dex_protocol_share(&mut pool, cut);
                pool.root_k_last = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
                let (trade_vey, trade_tok) = if *vey_in { (*amount_in, out) } else { (out, *amount_in) };
                self.dex_note(token, trade_vey, trade_tok, *vey_in, pool.reserve_vey, pool.reserve_tok);
                self.dex_pools.insert(to_hex(token), pool);
            }
            Tx::PoolLock { from_pk, token, shares, until, nonce, sig, .. } => {
                if self.dex_pool(token).is_none() {
                    return Err("no pool for this token".into());
                }
                if *shares == 0 {
                    return Err("nothing to lock".into());
                }
                self.dex_check_lock_until(*until)?;
                let fee = fee_of(tx);
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let held = self.dex_shares_of(token, &id);
                let (old_n, old_until) = self.dex_lock_of(token, &id).unwrap_or((0, 0));
                let new_n = old_n.checked_add(*shares).ok_or("overflow")?;
                if new_n > held {
                    return Err(format!("you hold {held} shares of this pool and {old_n} are already locked: cannot lock {shares} more"));
                }
                self.acct_charge(tx, &id, fee, fee);
                // a lock only grows: more shares, a later end; it is never shortened
                self.dex_lp_locks.insert((*token, id), (new_n, old_until.max(*until)));
            }
            Tx::TokenLaunch { from_pk, symbol, name, decimals, supply, vey_amount, token_amount, lock_until, nonce, sig, .. } => {
                let fees = fee_schedule(&self.chain_id);
                let fee = fee_of(tx);
                if fee < fees.token_launch_fee {
                    return Err(format!("a launch pays at least the launch fee {}", fmt_qvl(fees.token_launch_fee)));
                }
                if symbol.is_empty() || symbol.len() > 12 || !symbol.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
                    return Err("symbol: 1-12 chars A-Z 0-9".into());
                }
                if name.is_empty() || name.len() > 64 || *decimals > 18 || *supply == 0 {
                    return Err("bad name, decimals (<= 18) or supply (> 0)".into());
                }
                if *vey_amount < DEX_MIN_POOL_VEY {
                    return Err(format!("a pool opens with at least {} on the VEY side", fmt_qvl(DEX_MIN_POOL_VEY)));
                }
                if *token_amount == 0 || *token_amount > *supply {
                    return Err("the pool side must be between 1 and the whole supply".into());
                }
                let shares = isqrt(*vey_amount as u128 * *token_amount as u128) as u64;
                if shares <= DEX_MIN_LIQUIDITY {
                    return Err("deposit too small for a pool".into());
                }
                if *lock_until != 0 {
                    self.dex_check_lock_until(*lock_until)?;
                }
                let need = vey_amount.checked_add(fee).ok_or("overflow")?;
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                debug_assert_eq!(id, account_id(from_pk));
                let token = launch_token_id(from_pk, symbol, *nonce);
                if self.tokens.contains_key(&token) {
                    return Err("token id already exists".into());
                }
                self.acct_charge(tx, &id, need, fee);
                // Same split as TokenCreate: half of the fee to the Genesis Treasury, half stays for the miner.
                let burn = fees.token_launch_burn.min(self.reward_reserve);
                self.reward_reserve -= burn;
                self.burn_or_keep(burn);
                self.tokens.insert(token, TokenInfo { id: to_hex(&token), symbol: symbol.clone(), name: name.clone(), decimals: *decimals, supply: *supply, creator: to_hex(&id), created_height: self.height });
                self.token_balances.insert((token, id), *supply);
                let pool_acc = dex_pool_account(&token);
                self.dex_token_take(&token, &id, &pool_acc, *token_amount)?;
                self.dex_open_pool(&token, &id, *vey_amount, *token_amount, shares);
                if *lock_until != 0 {
                    self.dex_lp_locks.insert((token, id), (shares - DEX_MIN_LIQUIDITY, *lock_until));
                }
            }
            Tx::CurveCreate { from_pk, symbol, name, decimals, supply, logo_hash, creator_bps, sniper, max_trade_bps, nonce, sig, .. } => {
                if !curve_active(&self.chain_id, self.height) {
                    return Err("the launchpad curve is not on this network".into());
                }
                if symbol.len() < 2 || symbol.len() > 12 || !symbol.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) {
                    return Err("symbol: 2-12 chars A-Z 0-9".into());
                }
                if name.is_empty() || name.len() > 64 || *decimals > 18 || *supply == 0 {
                    return Err("bad name, decimals (<= 18) or supply (> 0)".into());
                }
                if *creator_bps > 10_000 || *max_trade_bps > 10_000 {
                    return Err("shares and trade limits are from 0 to 10,000 parts per 10,000".into());
                }
                let curve_tokens = (*supply as u128 * (10_000 - *creator_bps as u128) / 10_000) as u64;
                let creator_tokens = supply.checked_sub(curve_tokens).ok_or("overflow")?;
                if curve_tokens == 0 {
                    return Err("the curve must keep some tokens, so people can buy. Leave at least 0.01% on the curve".into());
                }
                let fee = fee_of(tx);
                let need = fee.checked_add(CURVE_SEED_VEY).ok_or("overflow")?;
                if self.dex_locked.checked_add(CURVE_SEED_VEY).is_none() {
                    return Err("overflow".into());
                }
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                let token = launch_token_id(from_pk, symbol, *nonce);
                if self.tokens.contains_key(&token) || self.dex_curves.contains_key(&to_hex(&token)) {
                    return Err("token id already exists".into());
                }
                self.acct_charge(tx, &id, need, fee);
                self.dex_locked += CURVE_SEED_VEY;
                self.tokens.insert(token, TokenInfo { id: to_hex(&token), symbol: symbol.clone(), name: name.clone(), decimals: *decimals, supply: *supply, creator: to_hex(&id), created_height: self.height });
                if creator_tokens > 0 {
                    self.token_balances.insert((token, id), creator_tokens);
                }
                let curve_acc = dex_curve_account(&token);
                self.token_balances.insert((token, curve_acc), curve_tokens);
                self.dex_curves.insert(to_hex(&token), Curve {
                    token,
                    virtual_vey: CURVE_VIRTUAL_VEY,
                    virtual_tok: curve_tokens,
                    real_vey: CURVE_SEED_VEY,
                    tokens_left: curve_tokens,
                    created_height: self.height,
                    creator: id,
                    supply: *supply,
                    graduated: false,
                    logo_hash: *logo_hash,
                    creator_bps: *creator_bps,
                    sniper: *sniper,
                    max_trade_bps: *max_trade_bps,
                });
            }
            Tx::CurveBuy { from_pk, token, vey_in, min_out, deadline, nonce, sig, .. } => {
                if !curve_active(&self.chain_id, self.height) {
                    return Err("the launchpad curve is not on this network".into());
                }
                self.curve_deadline(*deadline)?;
                if *vey_in == 0 || *min_out == 0 {
                    return Err("nothing to buy, or no price limit".into());
                }
                let mut curve = self.dex_curves.get(&to_hex(token)).cloned().ok_or("this token is not on the curve")?;
                if curve.graduated {
                    return Err("this token has graduated: trade it in the pool".into());
                }
                let q = curve_quote(curve.virtual_vey, curve.virtual_tok, *vey_in);
                let out = q.amount_out;
                if out == 0 || out > curve.tokens_left || out >= curve.virtual_tok {
                    return Err("amount too small".into());
                }
                if curve.max_trade_bps > 0 && (*vey_in as u128) * 10_000 > curve.virtual_vey as u128 * curve.max_trade_bps as u128 {
                    return Err(format!("one buy may put in at most {} parts per 10,000 of the curve's virtual VEY. Virtual VEY is the price formula, not the real reserve", curve.max_trade_bps));
                }
                if out < *min_out {
                    return Err(format!("price moved: would give {out}, below your minimum {min_out}"));
                }
                let fee = fee_of(tx);
                let need = vey_in.checked_add(fee).ok_or("overflow")?;
                let id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                if curve.sniper && self.height < curve.created_height + CURVE_SNIPER_BLOCKS {
                    let cap = curve.supply as u128 * CURVE_SNIPER_BPS as u128 / 10_000;
                    let have = self.token_balances.get(&(*token, id)).copied().unwrap_or(0) as u128;
                    if have + out as u128 > cap {
                        return Err(format!("for the first {CURVE_SNIPER_BLOCKS} blocks one wallet can hold at most 2% of the supply"));
                    }
                }
                let new_real = curve.real_vey.checked_add(*vey_in).ok_or("overflow")?;
                let new_left = curve.tokens_left.checked_sub(out).ok_or("overflow")?;
                let new_virtual_vey = curve.virtual_vey.checked_add(*vey_in).ok_or("overflow")?;
                let new_virtual_tok = curve.virtual_tok.checked_sub(out).ok_or("overflow")?;
                if new_real >= CURVE_GRADUATE_VEY {
                    let pool_tok = curve_pool_tokens(new_real, new_virtual_vey, new_left);
                    let shares = isqrt(new_real as u128 * pool_tok as u128) as u64;
                    if pool_tok == 0 || new_real < DEX_MIN_POOL_VEY || shares <= DEX_MIN_LIQUIDITY {
                        return Err("this buy would reach graduation without enough left to open a locked pool".into());
                    }
                }
                let curve_acc = dex_curve_account(token);
                self.dex_token_take(token, &curve_acc, &id, out)?;
                self.acct_charge(tx, &id, need, fee);
                self.dex_locked = self.dex_locked.checked_add(*vey_in).ok_or("overflow")?;
                curve.virtual_vey = new_virtual_vey;
                curve.virtual_tok = new_virtual_tok;
                curve.real_vey = new_real;
                curve.tokens_left = new_left;
                self.dex_curves.insert(to_hex(token), curve);
                let graduated = new_real >= CURVE_GRADUATE_VEY;
                if graduated {
                    self.dex_graduate(token)?;
                }
                let (rv, rt) = if graduated {
                    let p = self.dex_pool(token).ok_or("pool missing after graduation")?;
                    (p.reserve_vey, p.reserve_tok)
                } else {
                    let c = self.dex_curves.get(&to_hex(token)).ok_or("curve missing")?;
                    (c.real_vey, c.tokens_left)
                };
                self.dex_note(token, *vey_in, out, true, rv, rt);
                if !graduated {
                    self.dex_note_on_curve(token);
                }
            }
            Tx::CurveSell { from_pk, token, token_in, min_out, deadline, nonce, sig, .. } => {
                if !curve_active(&self.chain_id, self.height) {
                    return Err("the launchpad curve is not on this network".into());
                }
                self.curve_deadline(*deadline)?;
                if *token_in == 0 || *min_out == 0 {
                    return Err("nothing to sell, or no price limit".into());
                }
                let mut curve = self.dex_curves.get(&to_hex(token)).cloned().ok_or("this token is not on the curve")?;
                if curve.graduated {
                    return Err("this token has graduated: trade it in the pool".into());
                }
                let q = curve_quote(curve.virtual_tok, curve.virtual_vey, *token_in);
                let out = q.amount_out;
                if out == 0 || out > curve.real_vey || out >= curve.virtual_vey {
                    return Err("the curve holds less VEY than that sale would pay".into());
                }
                if curve.max_trade_bps > 0 && out as u128 * 10_000 > curve.real_vey as u128 * curve.max_trade_bps as u128 {
                    return Err(format!("one sale can pay at most {} parts per 10,000 of the real reserve", curve.max_trade_bps));
                }
                if out < *min_out {
                    return Err(format!("price moved: would give {out}, below your minimum {min_out}"));
                }
                let fee = fee_of(tx);
                let id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                let curve_acc = dex_curve_account(token);
                self.dex_token_take(token, &id, &curve_acc, *token_in)?;
                self.acct_charge(tx, &id, fee, fee);
                self.accounts.entry(id).or_default().available += out;
                self.dex_locked -= out;
                curve.virtual_tok += token_in;
                curve.virtual_vey -= out;
                curve.real_vey -= out;
                curve.tokens_left += token_in;
                let rv = curve.real_vey;
                let rt = curve.tokens_left;
                self.dex_curves.insert(to_hex(token), curve);
                self.dex_note(token, out, *token_in, false, rv, rt);
                self.dex_note_on_curve(token);
            }
            _ => return Err("not a DEX transaction".into()),
        }
        Ok(())
    }

    fn curve_deadline(&self, deadline: u64) -> Result<(), String> {
        if self.height > deadline {
            return Err(format!("the trade's deadline (block {deadline}) has passed"));
        }
        if deadline > self.height + DEX_MAX_DEADLINE_AHEAD {
            return Err("deadline too far ahead".into());
        }
        Ok(())
    }

    /// Move the curve's real VEY into a pool, with the tokens that keep the curve's last price.
    /// Every pool share goes to the keyless lock account, so the liquidity cannot be pulled; the
    /// tokens not needed stay in the keyless curve account. VEY is already counted in `dex_locked`.
    fn dex_graduate(&mut self, token: &H256) -> Result<(), String> {
        let mut curve = self.dex_curves.get(&to_hex(token)).cloned().ok_or("no curve")?;
        if curve.graduated {
            return Err("already graduated".into());
        }
        if self.dex_pools.contains_key(&to_hex(token)) {
            return Err("this token already has a pool".into());
        }
        let pool_tok = curve_pool_tokens(curve.real_vey, curve.virtual_vey, curve.tokens_left);
        let shares = isqrt(curve.real_vey as u128 * pool_tok as u128) as u64;
        if pool_tok == 0 || curve.real_vey < DEX_MIN_POOL_VEY || shares <= DEX_MIN_LIQUIDITY {
            return Err("not enough left to open a pool".into());
        }
        let curve_acc = dex_curve_account(token);
        let pool_acc = dex_pool_account(token);
        self.dex_token_take(token, &curve_acc, &pool_acc, pool_tok)?;
        let pool = Pool {
            token: *token,
            reserve_vey: curve.real_vey,
            reserve_tok: pool_tok,
            shares,
            root_k_last: shares,
            created_height: self.height,
            swaps: 0,
            volume_vey: 0,
        };
        self.dex_add_shares(token, &dex_locked_account(), shares);
        self.dex_pools.insert(to_hex(token), pool);
        curve.graduated = true;
        curve.tokens_left = 0;
        curve.real_vey = 0;
        self.dex_curves.insert(to_hex(token), curve);
        Ok(())
    }

    fn dex_note(&mut self, token: &H256, vey: u64, tok: u64, buy: bool, reserve_vey: u64, reserve_tok: u64) {
        let v = self.dex_ticks.entry(to_hex(token)).or_default();
        v.push(DexTick { height: self.height, time_ms: self.block_ts_ms, vey, tok, buy, reserve_vey, reserve_tok, curve: false });
        if v.len() > DEX_TICK_KEEP {
            let drop = v.len() - DEX_TICK_KEEP;
            v.drain(0..drop);
        }
    }

    /// Mark the trade just noted as a curve trade, so its price is read with the virtual reserve.
    fn dex_note_on_curve(&mut self, token: &H256) {
        if let Some(t) = self.dex_ticks.get_mut(&to_hex(token)).and_then(|v| v.last_mut()) {
            t.curve = true;
        }
    }

    /// Percentages only. System accounts (the pool and the curve) are not people.
    /// When the public balances do not add up to the supply, person percentages are left empty.
    pub fn public_token_shares(&self, token: &H256) -> Option<PublicShares> {
        let info = self.tokens.get(token)?;
        let supply = info.supply as u128;
        if supply == 0 {
            return None;
        }
        let pool_acc = dex_pool_account(token);
        let curve_acc = dex_curve_account(token);
        let mut people: Vec<u128> = Vec::new();
        let mut sum = 0u128;
        let mut pool_bal = 0u128;
        let mut curve_bal = 0u128;
        for ((tok, acc), bal) in &self.token_balances {
            if tok != token {
                continue;
            }
            let n = *bal as u128;
            sum += n;
            if *acc == pool_acc {
                pool_bal = n;
            } else if *acc == curve_acc {
                curve_bal = n;
            } else {
                people.push(n);
            }
        }
        let bps = |part: u128| (part * 10_000 / supply) as u64;
        let matches = sum == supply;
        people.sort_unstable_by(|a, b| b.cmp(a));
        let take = |n: usize| people.iter().take(n).sum::<u128>();
        let creator_bps = veylon_crypto::hash::from_hex32(&info.creator).ok().map(|id| {
            bps(self.token_balances.get(&(*token, id)).copied().unwrap_or(0) as u128)
        });
        let locked_lp_bps = self.dex_pool(token).map(|p| {
            if p.shares == 0 {
                return 0;
            }
            let locked_acct = self.dex_shares_of(token, &dex_locked_account()) as u128;
            let mut timed = 0u128;
            for ((t, _), (n, until)) in &self.dex_lp_locks {
                if t == token && *until > self.height {
                    timed += *n as u128;
                }
            }
            let locked = (locked_acct + timed).min(p.shares as u128);
            (locked * 10_000 / p.shares as u128) as u64
        });
        Some(PublicShares {
            // Nobody holding yet is 0%, not "cannot be shown": the ledger is complete.
            largest_bps: if matches { Some(bps(take(1))) } else { None },
            top5_bps: if matches { Some(bps(take(5))) } else { None },
            top10_bps: if matches { Some(bps(take(10))) } else { None },
            creator_bps: if matches { creator_bps } else { None },
            locked_lp_bps,
            pool_bps: bps(pool_bal),
            curve_bps: bps(curve_bal),
            burned_bps: if matches { Some(0) } else { None },
            ledger_matches_supply: matches,
        })
    }
}
