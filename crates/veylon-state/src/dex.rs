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
        self.dex_locked -= out;
        pool.reserve_tok += amount;
        pool.reserve_vey -= out;
        pool.volume_vey += out as u128;
        pool.swaps += 1;
        self.dex_mint_protocol_share(&mut pool);
        pool.root_k_last = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
        self.dex_pools.insert(to_hex(token), pool);
        Ok(out)
    }

    pub(crate) fn apply_dex(&mut self, tx: &Tx) -> Result<(), String> {
        if !self.dex_enabled() {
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
                if *vey_in {
                    let need = amount_in.checked_add(fee).ok_or("overflow")?;
                    id = self.acct_check(tx, from_pk, sig, *nonce, need)?;
                    let pool_acc = dex_pool_account(token);
                    self.dex_token_take(token, &pool_acc, &id, out)?;
                    self.acct_charge(tx, &id, need, fee);
                    self.dex_locked += amount_in;
                    pool.reserve_vey += amount_in;
                    pool.reserve_tok -= out;
                    pool.volume_vey += *amount_in as u128;
                } else {
                    id = self.acct_check(tx, from_pk, sig, *nonce, fee)?;
                    let pool_acc = dex_pool_account(token);
                    self.dex_token_take(token, &id, &pool_acc, *amount_in)?;
                    self.acct_charge(tx, &id, fee, fee);
                    self.accounts.entry(id).or_default().available += out;
                    self.dex_locked -= out;
                    pool.reserve_tok += amount_in;
                    pool.reserve_vey -= out;
                    pool.volume_vey += out as u128;
                }
                pool.swaps += 1;
                // The Genesis Treasury takes its 1/6 of the fee growth at once, as pool shares.
                self.dex_mint_protocol_share(&mut pool);
                pool.root_k_last = isqrt(pool.reserve_vey as u128 * pool.reserve_tok as u128) as u64;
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
            _ => return Err("not a DEX transaction".into()),
        }
        Ok(())
    }
}
