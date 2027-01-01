//! Veylon core data types: amounts, transactions, votes, QCs, blocks, genesis.
pub mod cbtag;
pub mod handle;
pub mod purse;
pub mod pooljob;
pub mod dex;
pub mod vault;
pub mod fastpay;
pub mod wide;
pub mod zk;
pub mod miningpool;
pub mod modules;
pub mod xchain;
pub use xchain::*;
pub mod treasury;
pub use treasury::*;
use veylon_crypto::hash::{hash, H256};
use veylon_crypto::note::EncryptedNote;
use veylon_crypto::serde_hex::{bytes, h256, h256_vec};
use serde::{Deserialize, Serialize};

/// 1 VEY = 10^9 base units ("veils").
pub const UNIT: u64 = 1_000_000_000;
pub const TOTAL_SUPPLY_QVL: u64 = 1_000_000_000;
pub const TOTAL_SUPPLY: u64 = TOTAL_SUPPLY_QVL * UNIT; // 1e18 < u64::MAX

pub fn fmt_qvl(v: u64) -> String {
    let whole = v / UNIT;
    let frac = v % UNIT;
    let mut w = whole.to_string();
    let mut i = w.len() as isize - 3;
    while i > 0 {
        w.insert(i as usize, ',');
        i -= 3;
    }
    if frac == 0 {
        format!("{w} VEY")
    } else {
        let f = format!("{frac:09}");
        format!("{w}.{} VEY", f.trim_end_matches('0'))
    }
}

pub fn parse_qvl(s: &str) -> Result<u64, String> {
    let s = s.trim().replace([',', '_'], "");
    let s = s.trim_end_matches("VEY").trim();
    let (w, f) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if f.len() > 9 {
        return Err("max 9 decimals".into());
    }
    let whole: u64 = if w.is_empty() { 0 } else { w.parse().map_err(|_| format!("bad amount '{s}'"))? };
    let frac: u64 = if f.is_empty() { 0 } else { format!("{f:0<9}").parse().map_err(|_| format!("bad amount '{s}'"))? };
    whole.checked_mul(UNIT).and_then(|x| x.checked_add(frac)).ok_or_else(|| "amount overflow".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputNote {
    #[serde(with = "h256")]
    pub cm: H256,
    pub enc: EncryptedNote,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofBlob {
    pub system: String,
    #[serde(with = "bytes")]
    pub bytes: Vec<u8>,
}

/// A shielded spend/output bundle. Amounts never appear in clear (except `fee` and
/// `public_out`, the value leaving the shielded pool, e.g. for staking).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldedBundle {
    #[serde(with = "h256")]
    pub anchor: H256,
    #[serde(with = "h256_vec")]
    pub nullifiers: Vec<H256>,
    pub outputs: Vec<OutputNote>,
    pub fee: u64,
    pub public_out: u64,
    pub proof: ProofBlob,
    /// One-time ML-DSA-65 key; its hash is a public input of the proof (binds proof <-> tx).
    #[serde(with = "bytes")]
    pub binding_pk: Vec<u8>,
    #[serde(with = "bytes")]
    pub binding_sig: Vec<u8>,
}

pub fn binding_pk_hash(pk: &[u8]) -> H256 {
    hash("veylon.binding.pk.v0", &[pk])
}

impl ShieldedBundle {
    pub fn output_cms(&self) -> Vec<H256> {
        self.outputs.iter().map(|o| o.cm).collect()
    }
    /// Message signed by the binding key (and, for Stake, the account key).
    pub fn sighash(&self, chain_id: &str, kind: &str, extra: &[u8]) -> H256 {
        let nfs: Vec<u8> = self.nullifiers.concat();
        let outs: Vec<u8> = self.outputs.iter().flat_map(|o| {
            let mut v = o.cm.to_vec();
            v.extend_from_slice(&o.enc.digest());
            v
        }).collect();
        hash(
            "veylon.sighash.v0",
            &[
                chain_id.as_bytes(),
                kind.as_bytes(),
                &self.anchor,
                &nfs,
                &outs,
                &self.fee.to_le_bytes(),
                &self.public_out.to_le_bytes(),
                &binding_pk_hash(&self.binding_pk),
                extra,
            ],
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Tx {
    /// Private transfer inside the shielded pool.
    Shielded { bundle: ShieldedBundle },
    /// Move `bundle.public_out` from the shielded pool into bonded stake of `account_pk`.
    Stake {
        bundle: ShieldedBundle,
        #[serde(with = "bytes")]
        account_pk: Vec<u8>,
        validator: u32,
        #[serde(with = "bytes")]
        account_sig: Vec<u8>,
    },
    /// Begin unbonding; funds become withdrawable after `unbonding_blocks`.
    Unstake {
        #[serde(with = "bytes")]
        account_pk: Vec<u8>,
        validator: u32,
        amount: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Move transparent account funds (rewards, unbonded stake, vested tokens) into a new
    /// shielded note. The value is public; the note owner is not.
    Withdraw {
        #[serde(with = "bytes")]
        account_pk: Vec<u8>,
        amount: u64,
        output: OutputNote,
        #[serde(with = "h256")]
        inner: H256,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Double-sign evidence (two votes, same validator & view, different blocks).
    Evidence { a: Vote, b: Vote },
    /// Register a new validator (ML-DSA-65 consensus key). Becomes eligible for the active
    /// set at an epoch boundary once it has at least `min_validator_stake` bonded.
    RegisterValidator {
        #[serde(with = "bytes")]
        pk: Vec<u8>,
        name: String,
        commission_bps: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Governance: an active validator proposes a protocol upgrade.
    GovPropose {
        validator: u32,
        target_version: u32,
        activation_height: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Governance: an active validator approves a proposal.
    GovVote {
        validator: u32,
        proposal_id: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Protocol v3+: a validator jailed for DOWNTIME (not for double-signing) asks to rejoin after
    /// its jail period. It re-enters the active set at a later epoch boundary if it still has
    /// enough stake and ranks within `max_validators`.
    Unjail {
        validator: u32,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// testnet-v2 (PoW): the LAST tx of every PoW block. Mints `subsidy + block fees` from the
    /// unmined reserve into up to 16 shielded notes (several outputs = P2Pool-style payouts).
    /// Amounts are public (like Withdraw); recipients are hidden.
    Coinbase {
        height: u64,
        outputs: Vec<CoinbaseOutput>,
        /// <= 64 bytes of miner data; pool shares commit to (pool, previous share, miner) here so
        /// the proof of work binds the share credit.
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "bytes")]
        extra: Vec<u8>,
        /// TRANSPARENT payouts (account id, amount): used instead of `outputs` on chains with
        /// shielded transactions disabled (mainnet at genesis; mainnet has shielded transactions on now).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        payouts: Vec<Payout>,
    },
    /// Transparent VEY transfer between accounts (mainnet at genesis: the only way to move VEY
    /// while shielded transactions are disabled). Replay-protected by the sender's account nonce.
    Transfer {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        to: H256,
        amount: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// testnet-v2: create a native token. `bundle` pays the VEY fee (>= TOKEN_CREATE_FEE).
    /// Token balances are TRANSPARENT account balances (shielded tokens are a follow-up).
    TokenCreate {
        bundle: ShieldedBundle,
        #[serde(with = "bytes")]
        creator_pk: Vec<u8>,
        symbol: String,
        name: String,
        decimals: u8,
        supply: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// testnet-v2: transfer a native token between accounts; `bundle` pays the VEY fee.
    TokenTransfer {
        bundle: ShieldedBundle,
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        #[serde(with = "h256")]
        to: H256,
        amount: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// testnet-v2 L2 hook: a rollup sequencer anchors an L2 state root and posts a data blob
    /// (data availability). The first commit for `rollup` registers its sequencer key.
    L2Commit {
        bundle: ShieldedBundle,
        rollup: u32,
        l2_height: u64,
        #[serde(with = "h256")]
        state_root: H256,
        #[serde(with = "bytes")]
        data: Vec<u8>,
        #[serde(with = "bytes")]
        sequencer_pk: Vec<u8>,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Crypto-agility (QIP-0012): move an account (token balances, token authority, rollup
    /// sequencer rights) from `old_pk` to `new_pk` (a tagged key of another algorithm). Both keys
    /// sign the same sighash. `bundle` pays the fee. Shielded VEY migrates by a normal private
    /// transfer to an address of the new key set (notes are not signature-locked).
    KeyMigrate {
        bundle: ShieldedBundle,
        #[serde(with = "bytes")]
        old_pk: Vec<u8>,
        #[serde(with = "bytes")]
        new_pk: Vec<u8>,
        #[serde(with = "bytes")]
        sig_old: Vec<u8>,
        #[serde(with = "bytes")]
        sig_new: Vec<u8>,
    },
    /// T7: register or renew a ".vey" name, paid from the transparent account of 'owner_pk'.
    /// 'name' is the canonical label (no ".vey" suffix, see normalize_domain); 'price' must equal
    /// domain_price(name, terms) exactly (no surprise charges). Once the Genesis Treasury is active
    /// (mainnet, height 29 900) 100% of the price goes to the treasury and nothing is burned (see
    /// domain_split). Older blocks keep the legacy split (half burned, half to the reward reserve) so
    /// they still validate. 'fee' goes to the block's miner.
    DomainRegister {
        #[serde(with = "bytes")]
        owner_pk: Vec<u8>,
        name: String,
        terms: u32,
        price: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// QIP-0027: open, point or remove a name under another one (`label.parent.vey`). Only the
    /// owner of the direct parent may open or point it; a zero `target` removes it (parent owner or
    /// subdomain owner). There is no name price, only the network fee.
    DomainSubdomain {
        #[serde(with = "bytes")]
        owner_pk: Vec<u8>,
        /// canonical parent path without ".vey", for example "alice" or "shop.alice"
        parent: String,
        label: String,
        /// account that will control the subdomain, or all zeros to remove it
        #[serde(with = "h256")]
        target: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// P1b: move `bundle.public_out` from the shielded pool into the TRANSPARENT account `to`
    /// (the reverse of Withdraw). Needed on shielded-enabled PoW chains (testnet-v2), where mining
    /// rewards arrive as shielded notes but `.vey` registrations and transparent transfers are paid
    /// from account balances. The amount is public, the spent notes are not. `to` is bound by the
    /// one-time binding signature (sighash extra = unshield_extra(to)), and the binding key is a
    /// public input of the STARK proof, so nobody can redirect the funds. Supply-neutral:
    /// shielded_pool -= public_out + fee; account += public_out; fee -> block reward as usual.
    Unshield {
        bundle: ShieldedBundle,
        #[serde(with = "h256")]
        to: H256,
    },
    /// T9 (testnet, PowParams::evm_enabled): deploy EVM init code from the PQ account 'from_pk'.
    /// 'fee' (>= max(min_fee, gas_limit * EVM_GAS_PRICE_VEILS)) is paid in VEY; value must be 0.
    EvmDeploy {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "bytes")]
        bytecode: Vec<u8>,
        gas_limit: u64,
        value: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// T9 (testnet): call an EVM contract (20-byte address 'to').
    EvmCall {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "bytes")]
        to: Vec<u8>,
        #[serde(with = "bytes")]
        calldata: Vec<u8>,
        gas_limit: u64,
        value: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B1/B2 (testnet, bridges_enabled): mint 1:1 wrapped tokens for a source-chain lock event
    /// attested by >= threshold committee members (ML-DSA-65). Submitted (fee paid) by any account.
    BridgeDeposit {
        #[serde(with = "bytes")]
        submitter_pk: Vec<u8>,
        message: BridgeMessage,
        attestations: Vec<RelayerSig>,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B1/B2: burn wrapped tokens and open a withdrawal ticket (release on the source chain to
    /// 'dest'), with a forced-exit timelock.
    BridgeWithdraw {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        chain: BridgeChain,
        amount: u64,
        #[serde(with = "bytes")]
        dest: Vec<u8>,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B1/B2: committee attests (>= threshold) that ticket was released on the source chain.
    BridgeRelease {
        #[serde(with = "bytes")]
        submitter_pk: Vec<u8>,
        #[serde(with = "h256")]
        ticket: H256,
        #[serde(with = "bytes")]
        release_tx: Vec<u8>,
        attestations: Vec<RelayerSig>,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B1/B2: the ticket owner re-mints the burned wrapped tokens when the committee did not
    /// attest a release before the forced-exit height (users are not trapped by the operators).
    BridgeForcedExit {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        ticket: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B3: lock 'amount' VEY for 'recipient' under a hashlock until 'refund_height'.
    HtlcCreate {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        recipient: H256,
        amount: u64,
        hash_alg: HashLock,
        #[serde(with = "bytes")]
        hashlock: Vec<u8>,
        refund_height: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B3: recipient claims with the preimage (only while height < refund_height); fee is taken
    /// from the HTLC amount.
    HtlcClaim {
        #[serde(with = "bytes")]
        claimer_pk: Vec<u8>,
        #[serde(with = "h256")]
        htlc: H256,
        #[serde(with = "bytes")]
        preimage: Vec<u8>,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// B3: sender refunds (only once height >= refund_height); fee taken from the HTLC amount.
    HtlcRefund {
        #[serde(with = "bytes")]
        sender_pk: Vec<u8>,
        #[serde(with = "h256")]
        htlc: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module HANDLE v1: claim a short name (`vey1@klomba4821`) for this account. No VEY is needed:
    /// a proof of work, one handle per account and a per-block limit stand in for a fee.
    HandleClaim {
        #[serde(with = "bytes")]
        owner_pk: Vec<u8>,
        /// canonical full name, equal to `derive_handle(account, tier, counter)`
        name: String,
        tier: u8,
        counter: u32,
        /// receiving address behind the name (`handle::pack_address`), this account's own
        #[serde(with = "bytes")]
        address: Vec<u8>,
        #[serde(with = "h256")]
        anchor: H256,
        pow_nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module HANDLE v1: the owner changes the address behind the name or switches it off/on.
    HandleUpdate {
        #[serde(with = "bytes")]
        owner_pk: Vec<u8>,
        name: String,
        #[serde(with = "bytes")]
        address: Vec<u8>,
        active: bool,
        /// previous sequence number plus one (replay protection)
        seq: u32,
        #[serde(with = "h256")]
        anchor: H256,
        pow_nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module PURSE v1: lock a value and a bond and name who may draw from them (test chains).
    PurseOpen {
        #[serde(with = "bytes")]
        owner_pk: Vec<u8>,
        value: u64,
        bond: u64,
        /// account ids, sorted, each once
        #[serde(with = "h256_vec")]
        members: Vec<H256>,
        expiry: u64,
        redeem_until: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module PURSE v1: redeem the payer's signed cheque. Only the payee can send it (otherwise the
    /// payer could redeem old cheques piece by piece and let the fees eat the money). The fee comes
    /// out of the amount, so a payee needs no balance.
    PurseRedeem {
        #[serde(with = "h256")]
        purse: H256,
        #[serde(with = "h256")]
        payee: H256,
        total: u64,
        fee: u64,
        /// the purse owner's signature over `purse::cheque_msg`
        #[serde(with = "bytes")]
        cheque: Vec<u8>,
        #[serde(with = "bytes")]
        payee_pk: Vec<u8>,
        /// the payee's account signature over this transaction
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module PURSE v1: after the redeem deadline, return what is left to the owner (or burn it
    /// if the owner overspent). Anybody may send it.
    PurseClose {
        #[serde(with = "h256")]
        purse: H256,
    },
    /// QIP-0028: release VEY from the Genesis Treasury to a buyer whose payment the attestors
    /// confirmed. The chain computes the amount; the fee comes out of it.
    TreasuryRelease {
        #[serde(with = "h256")]
        buyer: H256,
        currency: String,
        paid_cents: u64,
        /// SHA-256 of "<provider>:<payment id>"; released once only
        #[serde(with = "h256")]
        receipt: H256,
        min_vey: u64,
        fee: u64,
        attest: Vec<Attestation>,
    },
    /// QIP-0028: stop releases (one attestor) or restart them (quorum).
    TreasuryFreeze {
        freeze: bool,
        seq: u64,
        fee: u64,
        attest: Vec<Attestation>,
    },
    /// QIP-0029: ask the three circles to spend from the treasury or open the card lane.
    TreasuryPropose {
        #[serde(with = "bytes")]
        pk: Vec<u8>,
        action: TreasuryAction,
        title: String,
        /// hash of the document that justifies it
        #[serde(with = "h256")]
        evidence: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// QIP-0029: one vote, as a registered node identity (`node`) or as a holder of coins.
    TreasuryVote {
        #[serde(with = "bytes")]
        pk: Vec<u8>,
        proposal: u32,
        approve: bool,
        node: bool,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// QIP-0029: join, heartbeat or leave as a node identity.
    TreasuryNode {
        #[serde(with = "bytes")]
        pk: Vec<u8>,
        op: NodeOp,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module DEX v1: open the pool of `token` against VEY with a first deposit of both sides.
    PoolCreate {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        vey_amount: u64,
        token_amount: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module DEX v1: add liquidity at the pool's current ratio. Takes `vey_amount` VEY and as many
    /// tokens as the ratio needs (at most `token_max`); pays out at least `min_shares` shares.
    PoolAdd {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        vey_amount: u64,
        token_max: u64,
        min_shares: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module DEX v1: give back `shares` for VEY and tokens, at least `min_vey` and `min_token`.
    PoolRemove {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        shares: u64,
        min_vey: u64,
        min_token: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module DEX v1: swap in one pool. `vey_in` true: VEY for the token; false: token for VEY.
    /// `min_out` must be > 0 and the block must not be past `deadline`.
    PoolSwap {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        vey_in: bool,
        amount_in: u64,
        min_out: u64,
        deadline: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module DEX v1, liquidity lock (QIP-0031 D5): lock `shares` of the sender's pool shares until
    /// block `until`. A lock only grows (more shares, later block); it cannot be shortened or removed
    /// early. Locked shares cannot be removed from the pool and are visible to everybody on L1.
    PoolLock {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        shares: u64,
        until: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Lock `amount` VEY in the Resonance Vault (`days` = 0 flexible, 30, 90 or
    /// 180) to receive a share of real trading fees. See `vault`.
    VaultLock {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        amount: u64,
        days: u16,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Take the reward one of the sender's locks has earned so far.
    VaultClaim {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        position: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Stop a lock. It is paid back, with its reward, after the exit delay.
    VaultExit {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        position: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Module DEX v1, one-transaction launch (QIP-0031 D4): creates the token, opens its pool with
    /// `vey_amount` VEY and `token_amount` of the new supply, and locks the creator's pool shares
    /// until block `lock_until` (0 = no lock). All or nothing. `fee` must be at least the chain's
    /// token creation fee: half goes to the Genesis Treasury, half to the miner (as for TokenCreate).
    TokenLaunch {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        symbol: String,
        name: String,
        decimals: u8,
        supply: u64,
        vey_amount: u64,
        token_amount: u64,
        lock_until: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Move public VEY into the L2 escrow. The same account can take it back
    /// with `L2ExitClaim` after an anchored batch credited this lock and withdrew the same amount.
    /// Nothing is burned. Mainnet rejects this.
    L2Deposit {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        rollup: u32,
        amount: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Return a deposit that no anchored batch has credited yet.
    L2DepositRefund {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        lock: H256,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Pay a credited lock back to the same public account. The withdrawal blob
    /// must be an L2 batch already anchored on this chain, and it must withdraw the same amount.
    L2ExitClaim {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        lock: H256,
        #[serde(with = "bytes")]
        withdraw_blob: Vec<u8>,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Create a token and list it on a VEY bonding curve.
    /// `creator_bps` is the share the creator keeps (0 to 9_999). The rest sits on the curve.
    /// `sniper` turns on the short early-buy limit. `max_trade_bps` of 0 means no extra trade limit.
    /// Nothing is burned. Mainnet rejects this. `logo_hash` is the fingerprint of the picture, not the picture.
    CurveCreate {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        symbol: String,
        name: String,
        decimals: u8,
        supply: u64,
        #[serde(with = "h256")]
        logo_hash: H256,
        creator_bps: u64,
        sniper: bool,
        max_trade_bps: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Buy the curve token with public VEY. `vey_in` is the whole payment.
    /// The 0.30 % fee stays inside the price. `min_out` is required.
    CurveBuy {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        vey_in: u64,
        min_out: u64,
        deadline: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// Test chain only. Sell the curve token back, up to the VEY the curve actually holds.
    CurveSell {
        #[serde(with = "bytes")]
        from_pk: Vec<u8>,
        #[serde(with = "h256")]
        token: H256,
        token_in: u64,
        min_out: u64,
        deadline: u64,
        fee: u64,
        nonce: u64,
        #[serde(with = "bytes")]
        sig: Vec<u8>,
    },
    /// QIP-0044: a private mining pool's signed record, new or changed. No VEY is needed: a proof of
    /// work and a per-block limit stand in for a fee, as for short names.
    MiningPool {
        object: crate::miningpool::SignedPool,
    },
}

/// Id of a token made by `TokenLaunch` (there is no fee bundle, so the account nonce makes it unique).
pub fn launch_token_id(creator_pk: &[u8], symbol: &str, nonce: u64) -> H256 {
    hash("veylon.token.launch.id.v1", &[creator_pk, symbol.as_bytes(), &nonce.to_le_bytes()])
}

/// Sighash extra data of an Unshield (binds the destination account).
pub fn unshield_extra(to: &H256) -> Vec<u8> {
    hash("veylon.unshield.extra.v1", &[to]).to_vec()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payout {
    #[serde(with = "h256")]
    pub account: H256,
    pub amount: u64,
}

/// Message signed by a transparent Transfer.
pub fn transfer_msg(chain_id: &str, from_pk: &[u8], to: &H256, amount: u64, fee: u64, nonce: u64) -> H256 {
    hash("veylon.transfer.v1", &[chain_id.as_bytes(), from_pk, to, &amount.to_le_bytes(), &fee.to_le_bytes(), &nonce.to_le_bytes()])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinbaseOutput {
    pub amount: u64,
    pub output: OutputNote,
    #[serde(with = "h256")]
    pub inner: H256,
}

/// Minimum VEY fee to create a token (spam protection): 0.1 VEY (fee schedule v2, used by mainnet and
/// every new chain). TOKEN_CREATE_BURN of it (half) is the "burn share": with an active Genesis Treasury (mainnet) it goes to
/// the treasury and nothing is destroyed (State::burn_or_keep); only chains without a treasury destroy it.
/// The rest goes to the miner like any fee. The public testnet-v2 chain keeps FEES_LEGACY (see fee_schedule).
pub const TOKEN_CREATE_FEE: u64 = UNIT / 10;
pub const TOKEN_CREATE_BURN: u64 = UNIT / 20;
/// Launch (token + pool in one transaction): 0.2 VEY, half to the Genesis Treasury, half for the miner (owner: "raise the fee a little", 2026-12-22).
pub const TOKEN_LAUNCH_FEE: u64 = UNIT / 5;
pub const TOKEN_LAUNCH_BURN: u64 = UNIT / 10;
/// Max DA blob per L2Commit and the extra fee per byte.
pub const L2_MAX_DATA: usize = 32 * 1024;
pub const L2_FEE_PER_BYTE: u64 = 1_000;
/// Test chains only. After this many blocks with no new fast-lane commit, an unspent lock
/// can come back on L1. Not a mainnet rule: mainnet refuses the lock and the exit.
pub const L2_HALT_BLOCKS: u64 = 6;
pub const MAX_COINBASE_OUTPUTS: usize = 16;

// ------------------------------------------------------------------ T7: ".vey" domain registry
pub const DOMAIN_SUFFIX: &str = ".vey";
pub const DOMAIN_MIN_LEN: usize = 3;
pub const DOMAIN_MAX_LEN: usize = 32;
/// One registration term in blocks (~1 year at the 60 s testnet-v2 target block time).
pub const DOMAIN_TERM_BLOCKS: u64 = 525_600;
/// Max terms bought at once, and max remaining lifetime after a renewal.
pub const DOMAIN_MAX_TERMS: u32 = 10;
/// Tiered price per term by label length (shorter = scarcer = more expensive).
/// Fee schedule v2 (owner-approved 2026-12-11): 20 / 5 / 1 VEY per term.
pub const DOMAIN_PRICE_3: u64 = 20 * UNIT;
pub const DOMAIN_PRICE_4: u64 = 5 * UNIT;
pub const DOMAIN_PRICE_5_PLUS: u64 = UNIT;
/// LEGACY split only (before the Genesis Treasury is active): share of the price that is burned (basis
/// points); the rest goes to the reward reserve. With an active treasury see domain_split: 100% to the treasury.
pub const DOMAIN_BURN_BPS: u64 = 5_000;

/// Protocol fees that are consensus rules (base units). They are NOT fixed in genesis: a later
/// protocol version can lower them (BIP9-style upgrade) if the VEY price rises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSchedule {
    pub token_create_fee: u64,
    pub token_create_burn: u64,
    /// One-transaction launch (`TokenLaunch`): fee floor and the part that goes to the Genesis Treasury (the rest stays for the miner).
    pub token_launch_fee: u64,
    pub token_launch_burn: u64,
    pub domain_price_3: u64,
    pub domain_price_4: u64,
    pub domain_price_5_plus: u64,
}

/// Fee schedule v2: mainnet and every chain created from now on.
pub const FEES_V2: FeeSchedule = FeeSchedule {
    token_create_fee: TOKEN_CREATE_FEE,
    token_create_burn: TOKEN_CREATE_BURN,
    token_launch_fee: TOKEN_LAUNCH_FEE,
    token_launch_burn: TOKEN_LAUNCH_BURN,
    domain_price_3: DOMAIN_PRICE_3,
    domain_price_4: DOMAIN_PRICE_4,
    domain_price_5_plus: DOMAIN_PRICE_5_PLUS,
};

/// Original schedule the public testnet-v2 chain was started with (1 VEY token creation,
/// 100 / 25 / 5 VEY domains). Kept for that chain only, so running seed and community nodes stay in
/// consensus; it can move to v2 with a coordinated protocol upgrade.
pub const FEES_LEGACY: FeeSchedule = FeeSchedule {
    token_create_fee: UNIT,
    token_create_burn: UNIT / 2,
    token_launch_fee: 2 * UNIT,
    token_launch_burn: UNIT,
    domain_price_3: 100 * UNIT,
    domain_price_4: 25 * UNIT,
    domain_price_5_plus: 5 * UNIT,
};

/// Chains that started before fee schedule v2.
pub const LEGACY_FEE_CHAINS: &[&str] = &["veylon-testnet-v2"];

/// The fee schedule that applies on a chain.
pub fn fee_schedule(chain_id: &str) -> FeeSchedule {
    if LEGACY_FEE_CHAINS.contains(&chain_id) {
        FEES_LEGACY
    } else {
        FEES_V2
    }
}

impl FeeSchedule {
    /// Price for 'terms' terms of a canonical label (tiered by length, like domain_price).
    pub fn domain_price(&self, label: &str, terms: u32) -> Option<u64> {
        if terms == 0 || terms > DOMAIN_MAX_TERMS {
            return None;
        }
        let per = match label.len() {
            0..=3 => self.domain_price_3,
            4 => self.domain_price_4,
            _ => self.domain_price_5_plus,
        };
        per.checked_mul(terms as u64)
    }
}

/// Domain price on a given chain under the term rules (chains without flex domains).
pub fn domain_price_for(chain_id: &str, label: &str, terms: u32) -> Option<u64> {
    fee_schedule(chain_id).domain_price(label, terms)
}

// ------------------------------------------------------------------ QIP-0023: flex domains
// On a "flex" chain, from its activation height, a DomainRegister's `terms` field counts DAYS
// (1..=DOMAIN_FLEX_MAX_DAYS) or is DOMAIN_FOREVER, and labels may be 1-100 chars. Price =
// entry fee by length + rent per day, where the entry fee also buys the equivalent of 60 days of
// rent (so rent/day = entry / 60). Forever = entry + 20 years of rent, and no number of days ever
// costs more than forever. Approved for mainnet by the owner on 2026-12-17.

/// `terms` value that registers a name forever (it never expires).
pub const DOMAIN_FOREVER: u32 = u32::MAX;
/// Longest finite registration or remaining lifetime on a flex chain (100 years).
pub const DOMAIN_FLEX_MAX_DAYS: u32 = 36_500;
pub const DOMAIN_FLEX_MIN_LEN: usize = 1;
pub const DOMAIN_FLEX_MAX_LEN: usize = 100;
/// Rent days that a forever registration pays for (20 years).
pub const DOMAIN_FLEX_FOREVER_DAYS: u64 = 7_300;
/// The entry fee equals this many days of rent.
pub const DOMAIN_FLEX_ENTRY_DAYS: u64 = 60;
/// Expiry height of a forever name.
pub const DOMAIN_NEVER_EXPIRES: u64 = u64::MAX;

/// Block from which mainnet uses flex domains and names v2 (owner's decision, 2026-12-17). Every
/// block before it keeps the term rules.
pub const DOMAIN_MAINNET_HEIGHT: u64 = 29_500;
/// Chains with flex domains and the height they start at. testnet-v3 had term-based registrations
/// at heights 80 and 89, so flex starts after them.
pub const DOMAIN_FLEX_CHAINS: &[(&str, u64)] =
    &[("veylon-mainnet", DOMAIN_MAINNET_HEIGHT), ("veylon-testnet-v3", 139), ("veylon-devnet-flex", 0)];

/// Height from which a chain uses flex domains, or None.
pub fn domain_flex_from(chain_id: &str) -> Option<u64> {
    DOMAIN_FLEX_CHAINS.iter().find(|(c, _)| *c == chain_id).map(|(_, h)| *h)
}

/// True when a DomainRegister applied at `height` uses the flex rules.
pub fn domain_flex_active(chain_id: &str, height: u64) -> bool {
    domain_flex_from(chain_id).is_some_and(|h| height >= h)
}

/// Entry fee by label length on a flex chain (1-2 chars are premium, never forbidden).
pub fn domain_flex_entry(label: &str) -> u64 {
    match label.len() {
        0..=1 => 500 * UNIT,
        2 => 100 * UNIT,
        3 => 20 * UNIT,
        4 => 5 * UNIT,
        _ => UNIT,
    }
}

/// Flex price for `days` days (or DOMAIN_FOREVER), rounded up to the base unit. None if out of range.
pub fn domain_flex_price(label: &str, days: u32) -> Option<u64> {
    let rent_days = match days {
        DOMAIN_FOREVER => DOMAIN_FLEX_FOREVER_DAYS,
        0 => return None,
        d if d > DOMAIN_FLEX_MAX_DAYS => return None,
        d => (d as u64).min(DOMAIN_FLEX_FOREVER_DAYS),
    };
    let entry = domain_flex_entry(label) as u128;
    let p = (entry * (DOMAIN_FLEX_ENTRY_DAYS + rent_days) as u128).div_ceil(DOMAIN_FLEX_ENTRY_DAYS as u128);
    u64::try_from(p).ok()
}

// ------------------------------------------------------------------ QIP-0027: names v2
// Subdomains, a grace period for the previous owner, and a cap on the size of one name's tree.
// It needs flex domains. On mainnet it starts in the same block as they do.

/// Chains with names v2 and the height it starts at.
pub const DOMAIN_V2_CHAINS: &[(&str, u64)] =
    &[("veylon-mainnet", DOMAIN_MAINNET_HEIGHT), ("veylon-testnet-v3", 240), ("veylon-devnet-flex", 0)];
/// Labels in one path: `d.c.b.a.vey` is 4.
pub const DOMAIN_MAX_DEPTH: usize = 4;
/// Subdomains that may exist under one registered name, all levels together (bounds the state one
/// registration can create).
pub const DOMAIN_MAX_SUBDOMAINS: usize = 1_000;
/// Days after expiry in which only the previous owner can renew. The name does not resolve then.
pub const DOMAIN_GRACE_DAYS: u64 = 30;

/// Height from which a chain has names v2, or None.
pub fn domain_v2_from(chain_id: &str) -> Option<u64> {
    DOMAIN_V2_CHAINS.iter().find(|(c, _)| *c == chain_id).map(|(_, h)| *h)
}

pub fn domain_v2_active(chain_id: &str, height: u64) -> bool {
    domain_v2_from(chain_id).is_some_and(|h| height >= h) && domain_flex_active(chain_id, height)
}

/// Last block (exclusive) in which an expired name is still held for its previous owner.
pub fn domain_held_until(chain_id: &str, height: u64, block_time_ms: u64, expires_at: u64) -> u64 {
    if !domain_v2_active(chain_id, height) {
        return expires_at;
    }
    expires_at.saturating_add((86_400_000 / block_time_ms.max(1)).max(1) * DOMAIN_GRACE_DAYS)
}

/// Canonical form of a name or a name under a name: `Pay.Alice.VEY` -> `pay.alice`. At most
/// DOMAIN_MAX_DEPTH labels, each under the rules of normalize_domain.
pub fn normalize_domain_path(input: &str) -> Result<String, String> {
    let t = input.trim();
    if !t.is_ascii() {
        return Err("domain must be ASCII (a-z 0-9 -)".into());
    }
    let lower = t.to_ascii_lowercase();
    let path = lower.strip_suffix(DOMAIN_SUFFIX).unwrap_or(&lower);
    let labels: Vec<&str> = path.split('.').collect();
    if labels.len() > DOMAIN_MAX_DEPTH {
        return Err(format!("a name may have at most {DOMAIN_MAX_DEPTH} parts before .vey"));
    }
    for label in &labels {
        // a second ".vey" suffix is not silently removed
        if normalize_domain(label)? != *label {
            return Err("\".vey\" may only be written once, at the end".into());
        }
    }
    Ok(path.to_string())
}

/// Message signed by a DomainSubdomain.
#[allow(clippy::too_many_arguments)]
pub fn domain_sub_msg(chain_id: &str, owner_pk: &[u8], parent: &str, label: &str, target: &H256, fee: u64, nonce: u64) -> H256 {
    hash("veylon.domain.sub.v1", &[chain_id.as_bytes(), owner_pk, parent.as_bytes(), label.as_bytes(), target, &fee.to_le_bytes(), &nonce.to_le_bytes()])
}

/// Label length rule of a chain at a height.
pub fn domain_label_check(chain_id: &str, height: u64, label: &str) -> Result<(), String> {
    let (lo, hi) = if domain_flex_active(chain_id, height) { (DOMAIN_FLEX_MIN_LEN, DOMAIN_FLEX_MAX_LEN) } else { (DOMAIN_MIN_LEN, DOMAIN_MAX_LEN) };
    if label.len() < lo || label.len() > hi {
        return Err(format!("domain label must be {lo}-{hi} chars"));
    }
    Ok(())
}

/// The price a DomainRegister must carry on a chain at a height (flex or term rules).
pub fn domain_price_at(chain_id: &str, height: u64, label: &str, terms: u32) -> Option<u64> {
    if domain_flex_active(chain_id, height) {
        domain_flex_price(label, terms)
    } else {
        domain_price_for(chain_id, label, terms)
    }
}

/// Human-readable range of the `terms` field on a chain at a height.
pub fn domain_terms_hint(chain_id: &str, height: u64) -> String {
    if domain_flex_active(chain_id, height) {
        format!("days must be 1-{DOMAIN_FLEX_MAX_DAYS} or forever ({DOMAIN_FOREVER})")
    } else {
        format!("terms must be 1-{DOMAIN_MAX_TERMS}")
    }
}

/// Canonical label of a ".vey" name: ASCII only, lowercased, one optional ".vey" suffix removed,
/// then 1-100 chars of a-z 0-9 '-', no leading/trailing '-', no "xn--"-style punycode prefix
/// (blocks IDN homograph look-alikes). Anything else is rejected, never silently rewritten.
/// The length a chain accepts for a registration is checked separately (domain_label_check).
pub fn normalize_domain(input: &str) -> Result<String, String> {
    let t = input.trim();
    if !t.is_ascii() {
        return Err("domain must be ASCII (a-z 0-9 -)".into());
    }
    let lower = t.to_ascii_lowercase();
    let label = lower.strip_suffix(DOMAIN_SUFFIX).unwrap_or(&lower);
    if label.len() < DOMAIN_FLEX_MIN_LEN || label.len() > DOMAIN_FLEX_MAX_LEN {
        return Err(format!("domain label must be {DOMAIN_FLEX_MIN_LEN}-{DOMAIN_FLEX_MAX_LEN} chars"));
    }
    if !label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
        return Err("domain may only contain a-z, 0-9 and '-'".into());
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err("domain may not start or end with '-'".into());
    }
    if label.len() >= 4 && &label[2..4] == "--" {
        return Err("labels with '--' at positions 3-4 (punycode style) are not allowed".into());
    }
    Ok(label.to_string())
}

/// Price of one term for a canonical label (by length tier).
pub fn domain_price_per_term(label: &str) -> u64 {
    match label.len() {
        0..=3 => DOMAIN_PRICE_3,
        4 => DOMAIN_PRICE_4,
        _ => DOMAIN_PRICE_5_PLUS,
    }
}

/// Total price for 'terms' terms; None if terms is 0 or above DOMAIN_MAX_TERMS.
pub fn domain_price(label: &str, terms: u32) -> Option<u64> {
    if terms == 0 || terms > DOMAIN_MAX_TERMS {
        return None;
    }
    domain_price_per_term(label).checked_mul(terms as u64)
}

/// Legacy burned part of a domain price (only used by domain_split before the Genesis Treasury is active).
pub fn domain_burn(price: u64) -> u64 {
    (price as u128 * DOMAIN_BURN_BPS as u128 / 10_000) as u64
}

/// Message signed by a DomainRegister.
pub fn domain_msg(chain_id: &str, owner_pk: &[u8], name: &str, terms: u32, price: u64, fee: u64, nonce: u64) -> H256 {
    hash("veylon.domain.register.v1", &[chain_id.as_bytes(), owner_pk, name.as_bytes(), &terms.to_le_bytes(), &price.to_le_bytes(), &fee.to_le_bytes(), &nonce.to_le_bytes()])
}

/// Protected words that phishing names typically imitate.
pub const DOMAIN_PROTECTED_WORDS: &[&str] = &["veylon", "official", "support", "wallet", "airdrop", "foundation", "admin", "helpdesk", "giveaway"];

/// Wallet/UX helper (NOT a consensus rule): warn when a label imitates a protected word, e.g.
/// "veyl0n-support" or "0fficial". Digit look-alikes (0->o, 1->l, 3->e, 4->a, 5->s, 7->t) and
/// '-' are folded before matching. Returns a human-readable warning or None.
pub fn domain_phishing_warning(label: &str) -> Option<String> {
    let folded: String = label
        .chars()
        .filter(|c| *c != '-')
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            o => o,
        })
        .collect();
    for w in DOMAIN_PROTECTED_WORDS {
        if folded.contains(w) {
            let exact = label.contains(w);
            return Some(if exact {
                format!("'{label}.vey' contains the protected word '{w}': it is NOT an official Veylon name unless verified")
            } else {
                format!("'{label}.vey' imitates '{w}' with look-alike characters: likely phishing")
            });
        }
    }
    None
}

pub fn token_extra(creator_or_from: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = vec![creator_or_from];
    parts.extend_from_slice(fields);
    hash("veylon.token.extra.v0", &parts).to_vec()
}
pub fn token_create_extra(pk: &[u8], symbol: &str, name: &str, decimals: u8, supply: u64) -> Vec<u8> {
    token_extra(pk, &[symbol.as_bytes(), name.as_bytes(), &[decimals], &supply.to_le_bytes()])
}
pub fn token_transfer_extra(pk: &[u8], token: &H256, to: &H256, amount: u64) -> Vec<u8> {
    token_extra(pk, &[token, to, &amount.to_le_bytes()])
}
pub fn key_migrate_extra(old_pk: &[u8], new_pk: &[u8]) -> Vec<u8> {
    token_extra(old_pk, &[&hash("veylon.keymigrate.newpk.v1", &[new_pk])])
}
pub fn l2_extra(pk: &[u8], rollup: u32, l2_height: u64, state_root: &H256, data: &[u8]) -> Vec<u8> {
    let dh = hash("veylon.l2.data.v0", &[data]);
    token_extra(pk, &[&rollup.to_le_bytes(), &l2_height.to_le_bytes(), state_root, &dh])
}
/// Token id: unique per creation (bound to the fee bundle's first nullifier).
pub fn token_id(creator_pk: &[u8], symbol: &str, first_nullifier: &H256) -> H256 {
    hash("veylon.token.id.v0", &[creator_pk, symbol.as_bytes(), first_nullifier])
}

/// Highest protocol version this software understands.
/// v3 = open validator set rules (liveness jailing, voting-power cap, unjail, testnet min stake);
/// PREPARED, activated only through an on-chain governance upgrade (see docs/BECOME_A_VALIDATOR.md).
pub const SUPPORTED_PROTOCOL_VERSION: u32 = 3;

/// Feature flags keyed by protocol version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Features {
    pub max_outputs: u32,
}
pub fn features(version: u32, params: &Params) -> Features {
    match version {
        0 | 1 => Features { max_outputs: params.max_outputs },
        // v2: allow up to 8 outputs per shielded bundle (batch payments)
        _ => Features { max_outputs: params.max_outputs.max(8) },
    }
}

/// Consensus rules that depend on the protocol version. Deliberately NOT stored in genesis (adding
/// fields to `Params` would change the genesis hash of running networks); new versions derive them
/// from `Params` + chain id, so every node computes the same values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    pub version: u32,
    pub max_outputs: u32,
    /// Jail active validators that neither proposed nor signed a QC for `downtime_window` blocks.
    pub liveness_jailing: bool,
    /// Downtime window = max(downtime_window_min, 3 * active set size + 20) blocks.
    pub downtime_window_min: u64,
    /// Stake cut for downtime (bps); double-signing keeps using `Params::slash_bps`.
    pub downtime_slash_bps: u64,
    /// Blocks a downtime-jailed validator must wait before `Unjail`.
    pub downtime_jail_blocks: u64,
    /// Max voting power of one validator, in bps of the active set's total power (0 = no cap).
    /// Below 1/3 so that no single validator going offline can halt the chain.
    pub max_power_bps: u64,
    /// Minimum self+delegated stake to be eligible for the active set.
    pub min_validator_stake: u64,
}

pub fn is_test_chain(chain_id: &str) -> bool {
    chain_id.contains("testnet") || chain_id.contains("devnet") || chain_id.contains("local")
}

/// Testnet minimum validator stake under v3 (lets the testnet validator faucet onboard newcomers).
pub const TESTNET_V3_MIN_VALIDATOR_STAKE: u64 = 10_000 * UNIT;

pub fn rules(version: u32, params: &Params, chain_id: &str) -> Rules {
    let f = features(version, params);
    let mut r = Rules {
        version,
        max_outputs: f.max_outputs,
        liveness_jailing: false,
        downtime_window_min: 0,
        downtime_slash_bps: 0,
        downtime_jail_blocks: 0,
        max_power_bps: 0,
        min_validator_stake: params.min_validator_stake,
    };
    if version >= 3 {
        r.liveness_jailing = true;
        r.downtime_window_min = (params.epoch_length * 2).max(100);
        r.downtime_slash_bps = 10; // 0.1 %
        r.downtime_jail_blocks = params.epoch_length.max(30);
        r.max_power_bps = 3_000; // 30 %
        if is_test_chain(chain_id) {
            r.min_validator_stake = params.min_validator_stake.min(TESTNET_V3_MIN_VALIDATOR_STAKE);
        }
    }
    r
}

/// Cap every power at `cap_bps` of the (capped) total by water-filling: find c such that
/// sum(min(p_i, c)) * cap_bps / 10000 == c (approximately), then return min(p_i, c).
/// If the cap cannot be met (fewer than 10000/cap_bps validators) everyone gets the same power.
#[allow(clippy::needless_range_loop)] // index loops mirror the spec layout; kept as-is for auditability
pub fn cap_powers(powers: &[u64], cap_bps: u64) -> Vec<u64> {
    if cap_bps == 0 || cap_bps >= 10_000 || powers.is_empty() {
        return powers.to_vec();
    }
    let n = powers.len() as u128;
    if n * cap_bps as u128 <= 10_000 {
        let m = powers.iter().copied().min().unwrap_or(0).max(1);
        return vec![m; powers.len()];
    }
    let mut sorted: Vec<u64> = powers.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let total: u128 = sorted.iter().map(|x| *x as u128).sum();
    let bps = cap_bps as u128;
    // k = number of capped validators (largest ones)
    let mut rest = total;
    let mut cap = u128::MAX;
    for k in 0..sorted.len() {
        // assume top k are capped at c: c = bps * (k*c + rest) / 10000 -> c = bps*rest / (10000 - k*bps)
        let denom = 10_000u128.saturating_sub(k as u128 * bps);
        if denom == 0 {
            break;
        }
        let c = bps * rest / denom;
        if (sorted[k] as u128) <= c {
            cap = if k == 0 { u128::MAX } else { c };
            break;
        }
        rest -= sorted[k] as u128;
        cap = c;
    }
    powers.iter().map(|p| (*p as u128).min(cap).max(1) as u64).collect()
}

pub fn unjail_msg(chain_id: &str, validator: u32) -> H256 {
    hash("veylon.unjail.v0", &[chain_id.as_bytes(), &validator.to_le_bytes()])
}

pub fn register_msg(chain_id: &str, pk: &[u8], name: &str, commission_bps: u64) -> H256 {
    hash("veylon.register.v0", &[chain_id.as_bytes(), pk, name.as_bytes(), &commission_bps.to_le_bytes()])
}
pub fn gov_propose_msg(chain_id: &str, validator: u32, target_version: u32, activation_height: u64) -> H256 {
    hash(
        "veylon.gov.propose.v0",
        &[chain_id.as_bytes(), &validator.to_le_bytes(), &target_version.to_le_bytes(), &activation_height.to_le_bytes()],
    )
}
pub fn gov_vote_msg(chain_id: &str, validator: u32, proposal_id: u64) -> H256 {
    hash("veylon.gov.vote.v0", &[chain_id.as_bytes(), &validator.to_le_bytes(), &proposal_id.to_le_bytes()])
}

impl Tx {
    pub fn hash(&self) -> H256 {
        hash("veylon.tx.v0", &[&serde_json::to_vec(self).expect("tx json")])
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Tx::Shielded { .. } => "shielded",
            Tx::Stake { .. } => "stake",
            Tx::Unstake { .. } => "unstake",
            Tx::Withdraw { .. } => "withdraw",
            Tx::Evidence { .. } => "evidence",
            Tx::RegisterValidator { .. } => "register_validator",
            Tx::GovPropose { .. } => "gov_propose",
            Tx::GovVote { .. } => "gov_vote",
            Tx::Unjail { .. } => "unjail",
            Tx::Coinbase { .. } => "coinbase",
            Tx::Transfer { .. } => "transfer",
            Tx::TokenCreate { .. } => "token_create",
            Tx::TokenTransfer { .. } => "token_transfer",
            Tx::L2Commit { .. } => "l2_commit",
            Tx::KeyMigrate { .. } => "key_migrate",
            Tx::DomainRegister { .. } => "domain_register",
            Tx::DomainSubdomain { .. } => "domain_subdomain",
            Tx::HandleClaim { .. } => "handle_claim",
            Tx::HandleUpdate { .. } => "handle_update",
            Tx::PurseOpen { .. } => "purse_open",
            Tx::PurseRedeem { .. } => "purse_redeem",
            Tx::PurseClose { .. } => "purse_close",
            Tx::TreasuryRelease { .. } => "treasury_release",
            Tx::TreasuryFreeze { .. } => "treasury_freeze",
            Tx::TreasuryPropose { .. } => "treasury_propose",
            Tx::TreasuryVote { .. } => "treasury_vote",
            Tx::TreasuryNode { .. } => "treasury_node",
            Tx::Unshield { .. } => "unshield",
            Tx::EvmDeploy { .. } => "evm_deploy",
            Tx::EvmCall { .. } => "evm_call",
            Tx::BridgeDeposit { .. } => "bridge_deposit",
            Tx::BridgeWithdraw { .. } => "bridge_withdraw",
            Tx::BridgeRelease { .. } => "bridge_release",
            Tx::BridgeForcedExit { .. } => "bridge_forced_exit",
            Tx::HtlcCreate { .. } => "htlc_create",
            Tx::HtlcClaim { .. } => "htlc_claim",
            Tx::HtlcRefund { .. } => "htlc_refund",
            Tx::PoolCreate { .. } => "pool_create",
            Tx::PoolAdd { .. } => "pool_add",
            Tx::PoolRemove { .. } => "pool_remove",
            Tx::PoolSwap { .. } => "pool_swap",
            Tx::PoolLock { .. } => "pool_lock",
            Tx::TokenLaunch { .. } => "token_launch",
            Tx::L2Deposit { .. } => "l2_deposit",
            Tx::L2DepositRefund { .. } => "l2_deposit_refund",
            Tx::L2ExitClaim { .. } => "l2_exit_claim",
            Tx::CurveCreate { .. } => "curve_create",
            Tx::CurveBuy { .. } => "curve_buy",
            Tx::CurveSell { .. } => "curve_sell",
            Tx::VaultLock { .. } => "vault_lock",
            Tx::VaultClaim { .. } => "vault_claim",
            Tx::VaultExit { .. } => "vault_exit",
            Tx::MiningPool { .. } => "mining_pool",
        }
    }
    /// The part of this tx's fee that the block's miner may claim in the coinbase
    /// (the token-creation burn is excluded).
    pub fn miner_fee(&self, chain_id: &str, height: u64) -> u64 {
        let f = self.bundle().map(|b| b.fee).unwrap_or(0);
        match self {
            Tx::TokenCreate { .. } => f.saturating_sub(fee_schedule(chain_id).token_create_burn),
            Tx::TokenLaunch { fee, .. } => fee.saturating_sub(fee_schedule(chain_id).token_launch_burn),
            Tx::Transfer { fee, .. }
            | Tx::DomainRegister { fee, .. }
            | Tx::DomainSubdomain { fee, .. }
            | Tx::TreasuryRelease { fee, .. }
            | Tx::TreasuryFreeze { fee, .. }
            | Tx::TreasuryPropose { fee, .. }
            | Tx::TreasuryVote { fee, .. }
            | Tx::TreasuryNode { fee, .. } => *fee,
            t => t.account_fee().unwrap_or(f),
        }
    }

    /// Fee of the account-signed T9 / bridge / HTLC transactions.
    pub fn account_fee(&self) -> Option<u64> {
        match self {
            Tx::EvmDeploy { fee, .. }
            | Tx::EvmCall { fee, .. }
            | Tx::BridgeDeposit { fee, .. }
            | Tx::BridgeWithdraw { fee, .. }
            | Tx::BridgeRelease { fee, .. }
            | Tx::BridgeForcedExit { fee, .. }
            | Tx::HtlcCreate { fee, .. }
            | Tx::HtlcClaim { fee, .. }
            | Tx::HtlcRefund { fee, .. }
            | Tx::PoolCreate { fee, .. }
            | Tx::PoolAdd { fee, .. }
            | Tx::PoolRemove { fee, .. }
            | Tx::PoolSwap { fee, .. }
            | Tx::PoolLock { fee, .. }
            | Tx::TokenLaunch { fee, .. }
            | Tx::L2Deposit { fee, .. }
            | Tx::L2DepositRefund { fee, .. }
            | Tx::L2ExitClaim { fee, .. }
            | Tx::CurveCreate { fee, .. }
            | Tx::CurveBuy { fee, .. }
            | Tx::CurveSell { fee, .. }
            | Tx::VaultLock { fee, .. }
            | Tx::VaultClaim { fee, .. }
            | Tx::VaultExit { fee, .. }
            | Tx::PurseOpen { fee, .. }
            | Tx::PurseRedeem { fee, .. }
            | Tx::TreasuryPropose { fee, .. }
            | Tx::TreasuryVote { fee, .. }
            | Tx::TreasuryNode { fee, .. } => Some(*fee),
            _ => None,
        }
    }

    fn account_sig_mut(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            Tx::EvmDeploy { sig, .. }
            | Tx::EvmCall { sig, .. }
            | Tx::BridgeDeposit { sig, .. }
            | Tx::BridgeWithdraw { sig, .. }
            | Tx::BridgeRelease { sig, .. }
            | Tx::BridgeForcedExit { sig, .. }
            | Tx::HtlcCreate { sig, .. }
            | Tx::HtlcClaim { sig, .. }
            | Tx::HtlcRefund { sig, .. }
            | Tx::PoolCreate { sig, .. }
            | Tx::PoolAdd { sig, .. }
            | Tx::PoolRemove { sig, .. }
            | Tx::PoolSwap { sig, .. }
            | Tx::PoolLock { sig, .. }
            | Tx::TokenLaunch { sig, .. }
            | Tx::L2Deposit { sig, .. }
            | Tx::L2DepositRefund { sig, .. }
            | Tx::L2ExitClaim { sig, .. }
            | Tx::CurveCreate { sig, .. }
            | Tx::CurveBuy { sig, .. }
            | Tx::CurveSell { sig, .. }
            | Tx::VaultLock { sig, .. }
            | Tx::VaultClaim { sig, .. }
            | Tx::VaultExit { sig, .. }
            | Tx::PurseOpen { sig, .. }
            | Tx::PurseRedeem { sig, .. }
            | Tx::TreasuryPropose { sig, .. }
            | Tx::TreasuryVote { sig, .. }
            | Tx::TreasuryNode { sig, .. } => Some(sig),
            _ => None,
        }
    }

    /// Message signed (ML-DSA-65 / agile PQ key) by the account of a T9 / bridge / HTLC tx:
    /// domain-separated hash of chain id + kind + canonical JSON of the tx with an empty sig.
    pub fn account_sighash(&self, chain_id: &str) -> Option<H256> {
        let mut t = self.clone();
        t.account_sig_mut()?.clear();
        Some(hash("veylon.acct.tx.v1", &[chain_id.as_bytes(), self.kind().as_bytes(), &serde_json::to_vec(&t).expect("tx json")]))
    }

    /// Fill in the account signature (wallet side). Errors for other tx kinds.
    pub fn sign_account(mut self, chain_id: &str, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<Tx, String> {
        let m = self.account_sighash(chain_id).ok_or("not an account-signed tx kind")?;
        let s = sign(&m);
        *self.account_sig_mut().expect("checked") = s;
        Ok(self)
    }

    pub fn bundle(&self) -> Option<&ShieldedBundle> {
        match self {
            Tx::Shielded { bundle } | Tx::Stake { bundle, .. } | Tx::Unshield { bundle, .. } => Some(bundle),
            Tx::TokenCreate { bundle, .. } | Tx::TokenTransfer { bundle, .. } | Tx::L2Commit { bundle, .. } | Tx::KeyMigrate { bundle, .. } => Some(bundle),
            _ => None,
        }
    }
    /// The non-note leaf a cross-chain transaction adds to the note tree when it is applied.
    pub fn account_leaf(&self) -> Option<H256> {
        match self {
            Tx::EvmDeploy { .. } | Tx::EvmCall { .. } | Tx::BridgeDeposit { .. } | Tx::BridgeWithdraw { .. } | Tx::BridgeRelease { .. } | Tx::BridgeForcedExit { .. } | Tx::HtlcCreate { .. } | Tx::HtlcClaim { .. } | Tx::HtlcRefund { .. } | Tx::PoolCreate { .. } | Tx::PoolAdd { .. } | Tx::PoolRemove { .. } | Tx::PoolSwap { .. } | Tx::PoolLock { .. } | Tx::TokenLaunch { .. } | Tx::CurveCreate { .. } | Tx::CurveBuy { .. } | Tx::CurveSell { .. } | Tx::VaultLock { .. } | Tx::VaultClaim { .. } | Tx::VaultExit { .. } => {
                Some(hash("veylon.transparent.leaf.v1", &[&self.hash()]))
            }
            _ => None,
        }
    }
    /// Output commitments appended to the note tree by this tx, in order.
    pub fn output_notes(&self) -> Vec<&OutputNote> {
        match self {
            Tx::Shielded { bundle } | Tx::Stake { bundle, .. } | Tx::Unshield { bundle, .. } => bundle.outputs.iter().collect(),
            Tx::TokenCreate { bundle, .. } | Tx::TokenTransfer { bundle, .. } | Tx::L2Commit { bundle, .. } | Tx::KeyMigrate { bundle, .. } => bundle.outputs.iter().collect(),
            Tx::Withdraw { output, .. } => vec![output],
            Tx::Coinbase { outputs, .. } => outputs.iter().map(|o| &o.output).collect(),
            _ => vec![],
        }
    }
    pub fn nullifiers(&self) -> Vec<H256> {
        self.bundle().map(|b| b.nullifiers.clone()).unwrap_or_default()
    }
}

pub fn stake_extra(account_pk: &[u8], validator: u32) -> Vec<u8> {
    hash("veylon.stake.extra.v0", &[account_pk, &validator.to_le_bytes()]).to_vec()
}
pub fn unstake_msg(chain_id: &str, pk: &[u8], validator: u32, amount: u64, nonce: u64) -> H256 {
    hash(
        "veylon.unstake.v0",
        &[chain_id.as_bytes(), pk, &validator.to_le_bytes(), &amount.to_le_bytes(), &nonce.to_le_bytes()],
    )
}
pub fn withdraw_msg(chain_id: &str, pk: &[u8], amount: u64, output: &OutputNote, inner: &H256, nonce: u64) -> H256 {
    hash(
        "veylon.withdraw.v0",
        &[
            chain_id.as_bytes(),
            pk,
            &amount.to_le_bytes(),
            &output.cm,
            &output.enc.digest(),
            inner,
            &nonce.to_le_bytes(),
        ],
    )
}

// ---------------------------------------------------------------- consensus objects

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub view: u64,
    #[serde(with = "h256")]
    pub block_hash: H256,
    pub voter: u32,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

pub fn vote_msg(chain_id: &str, view: u64, block_hash: &H256) -> H256 {
    hash("veylon.vote.v0", &[chain_id.as_bytes(), &view.to_le_bytes(), block_hash])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoteSig {
    pub voter: u32,
    #[serde(with = "bytes")]
    pub sig: Vec<u8>,
}

/// Quorum certificate: >= 2f+1 (by stake) ML-DSA-65 signatures on (view, block_hash).
/// ML-DSA has no aggregation, so a QC is a list of signatures (~3.3 KB each).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QC {
    pub view: u64,
    #[serde(with = "h256")]
    pub block_hash: H256,
    pub votes: Vec<VoteSig>,
}

impl QC {
    pub fn genesis(genesis_hash: H256) -> Self {
        QC { view: 0, block_hash: genesis_hash, votes: vec![] }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub chain_id: String,
    /// Protocol version this block was produced under (governance-controlled upgrades).
    pub protocol_version: u32,
    pub height: u64,
    pub view: u64,
    #[serde(with = "h256")]
    pub parent: H256,
    pub justify: QC,
    pub proposer: u32,
    #[serde(with = "h256")]
    pub tx_root: H256,
    pub timestamp_ms: u64,
}

impl BlockHeader {
    pub fn hash(&self) -> H256 {
        hash("veylon.block.header.v0", &[&serde_json::to_vec(self).expect("header json")])
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Tx>,
    #[serde(with = "bytes")]
    pub proposer_sig: Vec<u8>,
}

impl Block {
    pub fn hash(&self) -> H256 {
        self.header.hash()
    }
}

/// Inclusion check against a header tx_root: the full ordered tx-hash list re-hashes to the root
/// and contains txh at index (proof size = 32 bytes per tx in the block).
pub fn verify_tx_inclusion(root: &H256, tx_hashes: &[H256], index: usize, txh: &H256) -> bool {
    let hs: Vec<u8> = tx_hashes.iter().flatten().copied().collect();
    tx_hashes.get(index) == Some(txh) && hash("veylon.txroot.v0", &[&hs]) == *root
}

/// Flat commitment (not a Merkle tree; changing it is a consensus change). See verify_tx_inclusion.
pub fn tx_root(txs: &[Tx]) -> H256 {
    let hs: Vec<u8> = txs.iter().flat_map(|t| t.hash()).collect();
    hash("veylon.txroot.v0", &[&hs])
}

/// Wallet-scan view of a committed block: only what a wallet needs to find and track its notes
/// (nullifiers + new note commitments/ciphertexts, in chain order). Served by `/api/scan` so browser
/// wallets do not download signatures/QCs or empty blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactBlock {
    pub height: u64,
    #[serde(with = "h256_vec")]
    pub nullifiers: Vec<H256>,
    pub outputs: Vec<OutputNote>,
}

impl CompactBlock {
    /// None for blocks that do not touch the shielded pool.
    pub fn from_block(b: &Block) -> Option<CompactBlock> {
        let nullifiers: Vec<H256> = b.txs.iter().flat_map(|t| t.nullifiers()).collect();
        let outputs: Vec<OutputNote> = b.txs.iter().flat_map(|t| t.output_notes().into_iter().cloned()).collect();
        if nullifiers.is_empty() && outputs.is_empty() {
            return None;
        }
        Some(CompactBlock { height: b.header.height, nullifiers, outputs })
    }
}

// ---------------------------------------------------------------- PoW blocks (testnet-v2)

/// PoW block header. `version` low 16 bits = protocol version, bits 16..29 = BIP9-style miner
/// signalling bits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowHeader {
    pub chain_id: String,
    pub version: u32,
    pub height: u64,
    #[serde(with = "h256")]
    pub parent: H256,
    #[serde(with = "h256")]
    pub tx_root: H256,
    pub timestamp_ms: u64,
    pub algo: u8,
    pub difficulty: u64,
    pub nonce: u64,
}

impl PowHeader {
    /// PoW pre-image: all fields except the nonce.
    pub fn pre_hash(&self) -> H256 {
        hash(
            "veylon.pow.pre.v1",
            &[
                self.chain_id.as_bytes(),
                &self.version.to_le_bytes(),
                &self.height.to_le_bytes(),
                &self.parent,
                &self.tx_root,
                &self.timestamp_ms.to_le_bytes(),
                &[self.algo],
                &self.difficulty.to_le_bytes(),
            ],
        )
    }
    /// Block id.
    pub fn hash(&self) -> H256 {
        hash("veylon.pow.id.v1", &[&self.pre_hash(), &self.nonce.to_le_bytes()])
    }
    pub fn protocol_version(&self) -> u32 {
        self.version & 0xffff
    }
    pub fn signals(&self, bit: u32) -> bool {
        bit < 14 && (self.version >> (16 + bit)) & 1 == 1
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowBlock {
    pub header: PowHeader,
    pub txs: Vec<Tx>,
}

impl PowBlock {
    pub fn hash(&self) -> H256 {
        self.header.hash()
    }
    pub fn compact(&self) -> Option<CompactBlock> {
        let nullifiers: Vec<H256> = self.txs.iter().flat_map(|t| t.nullifiers()).collect();
        // Wallets rebuild the note tree from this list, so it must hold every leaf the chain
        // appended, in the same order. Cross-chain transactions append a leaf that is not a note;
        // it is sent with an empty ciphertext, which no wallet can open as its own.
        let mut outputs: Vec<OutputNote> = vec![];
        for t in &self.txs {
            outputs.extend(t.output_notes().into_iter().cloned());
            if let Some(cm) = t.account_leaf() {
                outputs.push(OutputNote { cm, enc: EncryptedNote { kem_ct: vec![], ciphertext: vec![] } });
            }
        }
        if nullifiers.is_empty() && outputs.is_empty() {
            return None;
        }
        Some(CompactBlock { height: self.header.height, nullifiers, outputs })
    }
}

// ---------------------------------------------------------------- genesis

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    pub block_time_ms: u64,
    pub unbonding_blocks: u64,
    /// Per-block staking reward = reward_reserve_remaining / reward_divisor.
    pub reward_divisor: u64,
    pub min_fee: u64,
    pub slash_bps: u64,
    pub blocks_per_year: u64,
    pub max_inputs: u32,
    pub max_outputs: u32,
    pub max_block_txs: u32,
    /// Validator-set changes take effect at epoch boundaries (set for epoch e+2 is fixed
    /// at the end of epoch e).
    pub epoch_length: u64,
    pub max_validators: u32,
    pub min_validator_stake: u64,
    /// Minimum blocks between an upgrade proposal and its activation height.
    pub gov_min_delay: u64,
}

impl Default for Params {
    fn default() -> Self {
        Params {
            block_time_ms: 2000,
            unbonding_blocks: 302_400, // 7 days at 2 s
            reward_divisor: 157_680_000, // ~9.5 %/yr of the remaining reserve at 2 s blocks
            min_fee: 10_000, // 0.00001 VEY (UNIT = 10^9)
            slash_bps: 500,   // 5 %
            blocks_per_year: 15_768_000,
            max_inputs: 4,
            max_outputs: 4,
            max_block_txs: 500,
            epoch_length: 43_200, // 1 day at 2 s
            max_validators: 100,
            min_validator_stake: 100_000 * UNIT,
            gov_min_delay: 302_400,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vesting {
    pub total: u64,
    pub start_height: u64,
    pub cliff_blocks: u64,
    pub duration_blocks: u64,
}

impl Vesting {
    /// Linear vesting from `start_height` over `duration_blocks`, nothing before the cliff.
    pub fn unlocked(&self, height: u64) -> u64 {
        if height < self.start_height + self.cliff_blocks {
            return 0;
        }
        if self.duration_blocks == 0 {
            return self.total;
        }
        let elapsed = (height - self.start_height).min(self.duration_blocks);
        ((self.total as u128 * elapsed as u128) / self.duration_blocks as u128) as u64
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisValidator {
    pub name: String,
    #[serde(with = "bytes")]
    pub pk: Vec<u8>,
    #[serde(with = "h256")]
    pub account_id: H256,
    pub self_stake: u64,
    pub commission_bps: u64,
}

/// Liquid genesis allocation delivered as a shielded note. `value` + `inner` are published
/// so anyone can check `cm` and the total supply; the owner stays hidden.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisNote {
    pub category: String,
    pub value: u64,
    #[serde(with = "h256")]
    pub inner: H256,
    pub output: OutputNote,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisAccount {
    pub category: String,
    pub label: String,
    #[serde(with = "h256")]
    pub account_id: H256,
    pub available: u64,
    pub vesting: Option<Vesting>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    #[serde(default = "one")]
    pub initial_protocol_version: u32,
    pub genesis_time_ms: u64,
    pub params: Params,
    pub reward_reserve: u64,
    pub validators: Vec<GenesisValidator>,
    pub notes: Vec<GenesisNote>,
    pub accounts: Vec<GenesisAccount>,
    pub allocation_summary: Vec<(String, u64)>,
    /// testnet-v2: present => proof-of-work chain (no validators, no staking, whole supply in the
    /// unmined reserve). Absent on the PoS testnet (keeps its genesis hash unchanged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow: Option<veylon_pow::PowParams>,
}

fn one() -> u32 {
    1
}

impl Genesis {
    pub fn hash(&self) -> H256 {
        hash("veylon.genesis.v0", &[&serde_json::to_vec(self).expect("genesis json")])
    }

    /// Checks every published note commitment and that everything sums to exactly 1e9 VEY.
    pub fn verify_supply(&self) -> Result<Vec<(String, u64)>, String> {
        let mut parts: Vec<(String, u64)> = vec![];
        let mut total: u128 = self.reward_reserve as u128;
        parts.push(("staking reward reserve".into(), self.reward_reserve));
        let mut notes = 0u128;
        for (i, n) in self.notes.iter().enumerate() {
            if veylon_crypto::note::commitment_from_inner(n.value, &n.inner) != n.output.cm {
                return Err(format!("genesis note {i} commitment mismatch"));
            }
            notes += n.value as u128;
        }
        parts.push(("genesis shielded notes".into(), notes as u64));
        total += notes;
        let mut acc = 0u128;
        for a in &self.accounts {
            acc += a.available as u128 + a.vesting.as_ref().map(|v| v.total as u128).unwrap_or(0);
        }
        parts.push(("genesis accounts (incl. vesting)".into(), acc as u64));
        total += acc;
        let mut st = 0u128;
        for v in &self.validators {
            if veylon_crypto::keys::account_id(&v.pk) != v.account_id {
                return Err(format!("validator {} account_id mismatch", v.name));
            }
            st += v.self_stake as u128;
        }
        parts.push(("genesis validator self-stake".into(), st as u64));
        total += st;
        if total != TOTAL_SUPPLY as u128 {
            return Err(format!("total {} != {} base units", total, TOTAL_SUPPLY));
        }
        Ok(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn amounts() {
        assert_eq!(parse_qvl("1.5").unwrap(), 1_500_000_000);
        assert_eq!(parse_qvl("1,000").unwrap(), 1000 * UNIT);
        assert_eq!(fmt_qvl(1_500_000_000), "1.5 VEY");
        assert_eq!(fmt_qvl(TOTAL_SUPPLY), "1,000,000,000 VEY");
        assert!(parse_qvl("0.0000000001").is_err());
    }
    #[test]
    fn power_cap_water_filling() {
        // one whale: 70 vs 4 x 10 -> whale capped at 30 % of the capped total
        let p = cap_powers(&[70, 10, 10, 10, 10], 3_000);
        let t: u64 = p.iter().sum();
        assert!(p[0] * 10_000 <= t * 3_000 + 10_000, "{p:?}");
        assert_eq!(&p[1..], &[10, 10, 10, 10]);
        // nobody above the cap -> unchanged
        assert_eq!(cap_powers(&[25, 25, 25, 25, 20], 3_000), vec![25, 25, 25, 25, 20]);
        // too few validators to satisfy a 30 % cap -> equal power
        assert_eq!(cap_powers(&[90, 5, 5], 3_000), vec![5, 5, 5]);
        // the live public testnet distribution is not affected by a 30 % cap
        let live = [12_500u64, 12_500, 12_500, 12_500, 16_667];
        assert_eq!(cap_powers(&live, 3_000), live.to_vec());
    }
    #[test]
    fn v3_rules() {
        let p = Params::default();
        let r1 = rules(1, &p, "quantaveil-public-testnet-1");
        assert!(!r1.liveness_jailing && r1.max_power_bps == 0 && r1.min_validator_stake == p.min_validator_stake);
        let r3 = rules(3, &p, "quantaveil-public-testnet-1");
        assert!(r3.liveness_jailing && r3.max_power_bps == 3_000);
        assert_eq!(r3.min_validator_stake, TESTNET_V3_MIN_VALIDATOR_STAKE);
        assert_eq!(rules(3, &p, "veylon-mainnet-1").min_validator_stake, p.min_validator_stake);
    }
    #[test]
    fn vesting_schedule() {
        let v = Vesting { total: 1000, start_height: 0, cliff_blocks: 10, duration_blocks: 100 };
        assert_eq!(v.unlocked(9), 0);
        assert_eq!(v.unlocked(10), 100);
        assert_eq!(v.unlocked(50), 500);
        assert_eq!(v.unlocked(1000), 1000);
    }
}

// ---------------------------------------------------------------- L2 / L3 hooks (DESIGN STUBS)
// TODO(L2): none of the types below are wired into consensus or state yet. They fix the
// intended wire format so wallets/explorers can be designed against it. See
// docs/L2_L3_ROADMAP.md. Activation is planned via a governance protocol upgrade.

/// A rollup registered on L1 (TODO: registration tx, bonding of sequencers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupId(pub u32);

/// Periodic commitment of an L2's state root, with a STARK proof of the state transition
/// (TODO: STARK verifier for the L2 VM / circuit; DA blob references).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupCommitment {
    pub rollup: RollupId,
    pub l2_height: u64,
    #[serde(with = "h256")]
    pub prev_state_root: H256,
    #[serde(with = "h256")]
    pub new_state_root: H256,
    /// Hash of the L2 data published in this L1 block's data-availability space.
    #[serde(with = "h256")]
    pub da_commitment: H256,
    /// Root of the L2 -> L1 withdrawal queue after this batch.
    #[serde(with = "h256")]
    pub withdrawals_root: H256,
    pub proof: ProofBlob,
}

/// Deposit of shielded VEY into a rollup's bridge: spends L1 notes (bundle.public_out =
/// amount) and creates an L2 note commitment the L2 must include (TODO).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDeposit {
    pub rollup: RollupId,
    pub bundle: ShieldedBundle,
    #[serde(with = "h256")]
    pub l2_note_commitment: H256,
}

/// Withdrawal proven against a finalized RollupCommitment.withdrawals_root (TODO).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeWithdrawal {
    pub rollup: RollupId,
    pub l2_height: u64,
    pub amount: u64,
    pub output: OutputNote,
    #[serde(with = "h256")]
    pub inner: H256,
    #[serde(with = "h256_vec")]
    pub inclusion_path: Vec<H256>,
}

/// Escape hatch: if a rollup stops posting commitments for `escape_after_blocks`, users can
/// force-withdraw from the last finalized state root (TODO).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForcedWithdrawalRequest {
    pub rollup: RollupId,
    pub withdrawal: BridgeWithdrawal,
}


#[cfg(test)]
mod domain_tests {
    use super::*;

    #[test]
    fn normalize_and_validate() {
        assert_eq!(normalize_domain("Alice.VEY").unwrap(), "alice");
        assert_eq!(normalize_domain(" bob-42.vey ").unwrap(), "bob-42");
        assert_eq!(normalize_domain(&"a".repeat(32)).unwrap().len(), 32);
        assert_eq!(normalize_domain("ai.vey").unwrap(), "ai");
        assert_eq!(normalize_domain("X").unwrap(), "x");
        assert_eq!(normalize_domain(&"a".repeat(100)).unwrap().len(), 100);
        for bad in ["-ab", "ab-", "-", "a b", "a.b", "a_b", "xn--ab", "ab--c", "\u{430}l1ce", "abc.eth", &"a".repeat(101), "", ".vey"] {
            assert!(normalize_domain(bad).is_err(), "{bad}");
        }
        // term chains (mainnet) keep 3-32 for registrations; flex chains accept 1-100
        for (label, main_ok, flex_ok) in [("a", false, true), ("ai", false, true), ("abc", true, true), (&*"a".repeat(32), true, true), (&*"a".repeat(33), false, true), (&*"a".repeat(100), false, true)] {
            assert_eq!(domain_label_check("veylon-mainnet", DOMAIN_MAINNET_HEIGHT - 1, label).is_ok(), main_ok, "{label} mainnet");
            assert_eq!(domain_label_check("veylon-testnet-v3", 139, label).is_ok(), flex_ok, "{label} flex");
            assert_eq!(domain_label_check("veylon-testnet-v3", 138, label).is_ok(), main_ok, "{label} before activation");
        }
    }

    #[test]
    fn flex_prices() {
        assert_eq!(domain_flex_from("veylon-mainnet"), Some(DOMAIN_MAINNET_HEIGHT));
        assert!(!domain_flex_active("veylon-mainnet", DOMAIN_MAINNET_HEIGHT - 1));
        assert!(domain_flex_active("veylon-mainnet", DOMAIN_MAINNET_HEIGHT));
        assert!(!domain_v2_active("veylon-mainnet", DOMAIN_MAINNET_HEIGHT - 1));
        assert!(domain_v2_active("veylon-mainnet", DOMAIN_MAINNET_HEIGHT));
        assert!(!domain_flex_active("veylon-testnet-v3", 89));
        assert!(domain_flex_active("veylon-testnet-v3", 139));
        // 1 day: entry + 1/60 of the entry, rounded up
        assert_eq!(domain_flex_price("a", 1), Some((500 * UNIT * 61).div_ceil(60)));
        assert_eq!(domain_flex_price("ai", 1), Some((100 * UNIT * 61).div_ceil(60)));
        assert_eq!(domain_flex_price("abcde", 1), Some(1_016_666_667));
        assert_eq!(domain_flex_price(&"z".repeat(100), 365), Some((UNIT * 425).div_ceil(60)));
        // forever = entry + 20 years of rent
        assert_eq!(domain_flex_price("a", DOMAIN_FOREVER), Some((500 * UNIT * 7_360).div_ceil(60)));
        assert_eq!(domain_flex_price("abcde", DOMAIN_FOREVER), Some((UNIT * 7_360).div_ceil(60)));
        // range
        assert_eq!(domain_flex_price("abc", 0), None);
        // no number of days costs more than forever
        assert_eq!(domain_flex_price("abc", DOMAIN_FLEX_MAX_DAYS), domain_flex_price("abc", DOMAIN_FOREVER));
        assert_eq!(domain_flex_price("abc", 7_300), domain_flex_price("abc", DOMAIN_FOREVER));
        assert!(domain_flex_price("abc", 7_299) < domain_flex_price("abc", DOMAIN_FOREVER));
        assert_eq!(domain_flex_price("abc", DOMAIN_FLEX_MAX_DAYS + 1), None);
        // the price grows with days and shrinks with length
        assert!(domain_flex_price("abc", 2) > domain_flex_price("abc", 1));
        assert!(domain_flex_price("a", 30) > domain_flex_price("ab", 30));
        // mainnet keeps term prices at any height
        assert_eq!(domain_price_at("veylon-mainnet", DOMAIN_MAINNET_HEIGHT - 1, "abc", 1), Some(20 * UNIT));
        assert_eq!(domain_price_at("veylon-mainnet", DOMAIN_MAINNET_HEIGHT - 1, "abc", 11), None);
        assert_eq!(domain_price_at("veylon-mainnet", DOMAIN_MAINNET_HEIGHT, "abc", 1), domain_flex_price("abc", 1));
        assert_eq!(domain_price_at("veylon-testnet-v3", 80, "abcde", 1), Some(UNIT));
        assert_eq!(domain_price_at("veylon-testnet-v3", 200, "abcde", 1), Some(1_016_666_667));
    }

    #[test]
    fn tiered_prices_and_burn() {
        assert_eq!(domain_price("abc", 1), Some(20 * UNIT));
        assert_eq!(domain_price("abcd", 1), Some(5 * UNIT));
        assert_eq!(domain_price("abcde", 1), Some(UNIT));
        assert_eq!(domain_price(&"z".repeat(32), 10), Some(10 * UNIT));
        // fee schedule v2 (mainnet / new chains) vs the legacy schedule of the running testnet-v2
        assert_eq!(TOKEN_CREATE_FEE, UNIT / 10);
        const { assert!(TOKEN_CREATE_BURN <= TOKEN_CREATE_FEE) };
        assert_eq!(fee_schedule("veylon-mainnet"), FEES_V2);
        assert_eq!(fee_schedule("veylon-testnet-v2"), FEES_LEGACY);
        assert_eq!(domain_price_for("veylon-mainnet", "abc", 1), Some(20 * UNIT));
        assert_eq!(domain_price_for("veylon-testnet-v2", "abc", 1), Some(100 * UNIT));
        assert_eq!(domain_price_for("veylon-testnet-v2", "abcde", 2), Some(10 * UNIT));
        assert_eq!(Params::default().min_fee * 100_000, UNIT);
        assert_eq!(domain_price("abc", 0), None);
        assert_eq!(domain_price("abc", DOMAIN_MAX_TERMS + 1), None);
        assert_eq!(domain_burn(100 * UNIT), 50 * UNIT);
        assert_eq!(domain_burn(5 * UNIT + 1), (5 * UNIT).div_ceil(2));
    }

    #[test]
    fn phishing_helper() {
        assert!(domain_phishing_warning("veyl0n-support").unwrap().contains("look-alike"));
        assert!(domain_phishing_warning("0fficial").is_some());
        assert!(domain_phishing_warning("veylon").unwrap().contains("protected"));
        assert!(domain_phishing_warning("alice").is_none());
        assert!(domain_phishing_warning("quantum-cafe").is_none());
    }
}
