//! Wallet core: key management, chain scanning (trial decryption), note selection and
//! transaction building. Pure Rust, no I/O — compiled natively for the CLI/node faucet
//! and to WebAssembly for the browser wallet (crates/veylon-wasm).
use veylon_crypto::hash::{from_hex32, random32, to_hex, H256};
use veylon_crypto::keys::{Address, ViewingKey, WalletKeys};
use veylon_crypto::kem::KemKeypair;
use veylon_crypto::mldsa::SigningKey;
use veylon_crypto::note::{commitment_from_inner, derive_rho, encrypt_note, try_decrypt_note, Note};
use veylon_crypto::serde_hex::h256;
use veylon_crypto::tree::CommitmentTree;
use veylon_proof::{InputWitness, ShieldedProofSystem, Stark16ProofSystem, StarkProofSystem, StarkZk16ProofSystem, StarkZkProofSystem, Statement, Witness, MAX_INPUTS};
use veylon_types::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OwnedNote {
    pub note: Note,
    pub position: u64,
    #[serde(with = "h256")]
    pub cm: H256,
    #[serde(with = "h256")]
    pub nf: H256,
    pub spent: bool,
    pub pending: bool,
    pub memo: String,
    pub height: u64,
    /// Wallet height when the note was locked by a payment of ours (0 = unknown / older wallet file).
    /// A lock whose payment never appears on chain is released by `release_stale_pending`.
    #[serde(default)]
    pub pending_since: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WalletData {
    pub chain_id: String,
    pub genesis_hash: Option<String>,
    pub synced_height: u64,
    pub tree: CommitmentTree,
    pub notes: Vec<OwnedNote>,
    /// crypto-agility: algorithm id of the account (token/L2) key; 0 = original ML-DSA-65 key.
    /// Set after a confirmed key migration (QIP-0012).
    #[serde(default)]
    pub account_alg: u8,
    /// The network accepts zero-knowledge payments now (QIP-0043), as the node reported at the last sync.
    /// While true, every private payment this wallet builds is zero-knowledge.
    #[serde(default)]
    pub zk: bool,
}

pub struct ScanKeys {
    pub owner_tag: H256,
    pub nk: H256,
    pub account_id: H256,
    pub kem: KemKeypair,
}

pub struct Wallet {
    pub scan: ScanKeys,
    pub spend: Option<WalletKeys>,
    pub data: WalletData,
    /// Set by a device without memory for the 16-coin zero-knowledge proof (about 460 MiB): while zero-knowledge
    /// is on, a payment then spends at most 4 coins and small coins are merged first. Never stored.
    pub small_device: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Balance {
    pub spendable: u64,
    pub pending: u64,
    pub unspent_notes: usize,
    pub synced_height: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recipient {
    pub address: String,
    pub amount: u64,
    pub memo: String,
}

impl Wallet {
    pub fn from_seed(seed: H256) -> Self {
        let k = WalletKeys::from_seed(seed);
        let scan = ScanKeys { owner_tag: k.owner_tag, nk: k.nk, account_id: k.account_id(), kem: k.kem.clone() };
        Wallet { scan, spend: Some(k), data: WalletData::default(), small_device: false }
    }
    pub fn generate() -> Self {
        Self::from_seed(random32())
    }
    pub fn from_seed_hex(s: &str) -> Result<Self, String> {
        Ok(Self::from_seed(from_hex32(s)?))
    }
    pub fn from_viewing_key(vk: &ViewingKey) -> Result<Self, String> {
        let kem = vk.kem().ok_or("bad viewing key")?;
        Ok(Wallet { scan: ScanKeys { owner_tag: vk.owner_tag, nk: vk.nk, account_id: vk.account_id, kem }, spend: None, data: WalletData::default(), small_device: false })
    }
    pub fn seed_hex(&self) -> Option<String> {
        self.spend.as_ref().map(|k| to_hex(&k.seed))
    }
    pub fn address(&self) -> Option<String> {
        self.spend.as_ref().map(|k| k.address().encode())
    }
    pub fn account_id(&self) -> H256 {
        self.scan.account_id
    }
    pub fn account_id_hex(&self) -> String {
        to_hex(&self.scan.account_id)
    }
    pub fn viewing_key(&self) -> Option<ViewingKey> {
        self.spend.as_ref().map(|k| k.viewing_key())
    }

    fn try_add(&mut self, cm: &H256, enc: &veylon_crypto::note::EncryptedNote, position: u64, height: u64) {
        if let Some((note, memo)) = try_decrypt_note(&self.scan.kem, &self.scan.owner_tag, enc, cm) {
            let nf = note.nullifier(&self.scan.nk);
            self.data.notes.push(OwnedNote { note, position, cm: *cm, nf, spent: false, pending: false, memo, height, pending_since: 0 });
        }
    }

    pub fn ingest_genesis(&mut self, g: &Genesis) -> Result<(), String> {
        let gh = to_hex(&g.hash());
        match &self.data.genesis_hash {
            Some(h) if h == &gh => return Ok(()),
            Some(_) => return Err("wallet was synced against a different genesis; reset it".into()),
            None => {}
        }
        self.data = WalletData { chain_id: g.chain_id.clone(), genesis_hash: Some(gh), ..Default::default() };
        for n in &g.notes {
            let pos = self.data.tree.append_leaf(n.output.cm);
            self.try_add(&n.output.cm, &n.output.enc, pos, 0);
        }
        Ok(())
    }

    pub fn ingest_block(&mut self, b: &Block) -> Result<(), String> {
        if b.header.height <= self.data.synced_height {
            return Ok(());
        }
        if b.header.height != self.data.synced_height + 1 {
            return Err(format!("gap: wallet at {}, got block {}", self.data.synced_height, b.header.height));
        }
        for tx in &b.txs {
            for nf in tx.nullifiers() {
                for n in self.data.notes.iter_mut() {
                    if n.nf == nf {
                        n.spent = true;
                        n.pending = false;
                    }
                }
            }
            for o in tx.output_notes() {
                let pos = self.data.tree.append_leaf(o.cm);
                self.try_add(&o.cm, &o.enc, pos, b.header.height);
            }
        }
        self.data.synced_height = b.header.height;
        Ok(())
    }

    /// Compact scan (from `/api/scan`): `blocks` are the shielded-pool-touching blocks in
    /// (synced_height, to], in order; heights in between had no notes/nullifiers. Outputs are
    /// appended before nullifiers are applied, which matches per-tx processing (a note can only be
    /// spent after it was created).
    pub fn ingest_compact(&mut self, to: u64, blocks: &[veylon_types::CompactBlock]) -> Result<(), String> {
        self.ingest_compact_hinted(to, blocks, None)
    }

    /// Positions (0, 1, 2 ... over every output of `blocks`, in order) of the outputs that are addressed to this wallet.
    /// It only reads the wallet keys, so a helper copy of the wallet can do this work on another thread while the main
    /// wallet goes on; the result is passed to `ingest_compact_hinted`.
    pub fn scan_hits(&self, blocks: &[veylon_types::CompactBlock]) -> Vec<u32> {
        let mut hits = Vec::new();
        let mut i: u32 = 0;
        for c in blocks {
            for o in &c.outputs {
                if try_decrypt_note(&self.scan.kem, &self.scan.owner_tag, &o.enc, &o.cm).is_some() {
                    hits.push(i);
                }
                i += 1;
            }
        }
        hits
    }

    /// Like `ingest_compact`; with `hits` (from `scan_hits` for the same blocks) the slow trial decryption is skipped for
    /// every output that is not in the list. `None` tries every output.
    pub fn ingest_compact_hinted(&mut self, to: u64, blocks: &[veylon_types::CompactBlock], hits: Option<&std::collections::HashSet<u32>>) -> Result<(), String> {
        let mut last = self.data.synced_height;
        let mut idx: u32 = 0;
        for c in blocks {
            if c.height <= self.data.synced_height {
                idx += c.outputs.len() as u32;
                continue;
            }
            if c.height <= last || c.height > to {
                return Err(format!("scan out of order: block {} (wallet at {last}, to {to})", c.height));
            }
            for o in &c.outputs {
                let pos = self.data.tree.append_leaf(o.cm);
                if hits.map_or(true, |h| h.contains(&idx)) {
                    self.try_add(&o.cm, &o.enc, pos, c.height);
                }
                idx += 1;
            }
            for nf in &c.nullifiers {
                for n in self.data.notes.iter_mut() {
                    if n.nf == *nf {
                        n.spent = true;
                        n.pending = false;
                    }
                }
            }
            last = c.height;
        }
        if to > self.data.synced_height {
            self.data.synced_height = to;
        }
        Ok(())
    }

    pub fn balance(&self) -> Balance {
        let mut b = Balance { spendable: 0, pending: 0, unspent_notes: 0, synced_height: self.data.synced_height };
        for n in self.data.notes.iter().filter(|n| !n.spent) {
            // zero-value change notes (left by exact-amount payments and merges) are not coins
            if n.note.value > 0 {
                b.unspent_notes += 1;
            }
            if n.pending {
                b.pending += n.note.value;
            } else {
                b.spendable += n.note.value;
            }
        }
        b
    }

    /// Record what the node said at sync time: zero-knowledge payments are on or off (QIP-0043).
    pub fn set_zk(&mut self, on: bool) {
        self.data.zk = on;
    }

    /// How many notes one transaction may spend on this network now: 16 once the wide scheme (QIP-0039)
    /// is active at the height this wallet has synced to, else 4. The wallet height is never ahead of the node's.
    pub fn input_cap(&self) -> usize {
        if veylon_types::wide::wide_active(&self.data.chain_id, self.data.synced_height) && !(self.data.zk && self.small_device) {
            veylon_types::wide::WIDE_MAX_INPUTS
        } else {
            MAX_INPUTS
        }
    }

    /// Build the fast-path cache of the note tree (`CommitmentTree::prepare`): at most `budget` hashes per call, true when
    /// complete. Without it a Merkle path costs one hash per note of the whole chain (16 s on mainnet's 62 906 notes).
    /// See `CommitmentTree::set_lazy` / `work` / `put_nodes`: lets a page hash a long chain in several threads.
    pub fn tree_lazy(&mut self, v: bool) {
        self.data.tree.set_lazy(v);
    }
    pub fn tree_work(&self, max: usize) -> Option<(usize, usize, Vec<u8>)> {
        self.data.tree.work(max)
    }
    pub fn tree_put(&mut self, d: usize, start: usize, flat: &[u8]) -> Result<(), String> {
        self.data.tree.put_nodes(d, start, flat)
    }
    pub fn prepare_paths(&mut self, budget: usize) -> bool {
        self.data.tree.prepare(budget)
    }
    /// (hashes done, hashes needed) of the cache, for a progress bar.
    pub fn paths_progress(&self) -> (usize, usize) {
        self.data.tree.cache_progress()
    }

    /// What one transaction can pay right now: the sum of the largest notes it may spend (input_cap), pending ones excluded.
    pub fn payable(&self) -> u64 {
        let mut v: Vec<u64> = self.data.notes.iter().filter(|n| !n.spent && !n.pending && n.note.value > 0).map(|n| n.note.value).collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v.into_iter().take(self.input_cap()).fold(0u64, |s, x| s.saturating_add(x))
    }

    pub fn clear_pending(&mut self) {
        for n in self.data.notes.iter_mut() {
            n.pending = false;
        }
    }

    pub fn mark_pending(&mut self, tx: &Tx) {
        let nfs = tx.nullifiers();
        for n in self.data.notes.iter_mut() {
            if nfs.contains(&n.nf) {
                n.pending = true;
                n.pending_since = self.data.synced_height;
            }
        }
    }

    /// A payment that was signed but never reached a block (lost connection, closed app, dropped by the
    /// node) would keep its notes locked as "pending" for ever. Release every lock older than
    /// `max_age_blocks` whose notes are still unspent on chain. A payment that is in fact still waiting
    /// is then refused by the node as a double spend, so nothing can be lost. Returns how many notes were freed.
    pub fn release_stale_pending(&mut self, max_age_blocks: u64) -> usize {
        let h = self.data.synced_height;
        let mut freed = 0;
        for n in self.data.notes.iter_mut() {
            if n.pending && !n.spent && h >= n.pending_since.saturating_add(max_age_blocks) {
                n.pending = false;
                freed += 1;
            }
        }
        freed
    }

    fn select(&self, needed: u64) -> Result<Vec<OwnedNote>, String> {
        let mut avail: Vec<&OwnedNote> = self.data.notes.iter().filter(|n| !n.spent && !n.pending && n.note.value > 0).collect();
        avail.sort_by_key(|n| std::cmp::Reverse(n.note.value));
        let mut out = vec![];
        let mut sum = 0u128;
        let cap = self.input_cap();
        for n in avail.into_iter().take(cap) {
            out.push(n.clone());
            sum += n.note.value as u128;
            if sum >= needed as u128 {
                return Ok(out);
            }
        }
        Err(format!(
            "insufficient spendable funds: need {}, have {} in the {} largest notes (pending notes are excluded until confirmed)",
            fmt_qvl(needed),
            fmt_qvl(sum as u64),
            cap
        ))
    }

    fn build_bundle(&self, recipients: &[Recipient], fee: u64, public_out: u64, kind: &str, extra: &[u8]) -> Result<ShieldedBundle, String> {
        let mut needed: u128 = fee as u128 + public_out as u128;
        for r in recipients {
            needed += r.amount as u128;
        }
        if needed > u64::MAX as u128 {
            return Err("amount overflow".into());
        }
        let inputs = self.select(needed as u64)?;
        self.build_bundle_from(inputs, recipients, fee, public_out, kind, extra)
    }

    /// Like `build_bundle`, but spends exactly the given notes (at most MAX_INPUTS).
    fn build_bundle_from(&self, inputs: Vec<OwnedNote>, recipients: &[Recipient], fee: u64, public_out: u64, kind: &str, extra: &[u8]) -> Result<ShieldedBundle, String> {
        let keys = self.spend.as_ref().ok_or("view-only wallet cannot spend")?;
        let cap = self.input_cap();
        if inputs.is_empty() || inputs.len() > cap {
            return Err(format!("a transaction spends 1 to {cap} notes"));
        }
        let mut parsed = vec![];
        let mut needed: u128 = fee as u128 + public_out as u128;
        for r in recipients {
            let a = Address::decode(&r.address)?;
            needed += r.amount as u128;
            parsed.push((a, r.amount, r.memo.clone()));
        }
        let have: u128 = inputs.iter().map(|n| n.note.value as u128).sum();
        if needed > have {
            return Err("the chosen notes do not cover the amount".into());
        }
        let mut anchor = None;
        let mut witnesses = vec![];
        let mut nfs = vec![];
        let mut total_in = 0u64;
        for n in &inputs {
            let path = self.data.tree.path(n.position).ok_or("note position not in tree")?;
            // One pass over the tree less: the root follows from the first path.
            anchor = anchor.or_else(|| path.compute_root(&n.cm));
            nfs.push(n.nf);
            total_in += n.note.value;
            witnesses.push(InputWitness { note: n.note.clone(), path, ask: keys.ask, nk: keys.nk });
        }
        let anchor = anchor.ok_or("nothing to spend")?;
        let change = total_in - needed as u64;
        parsed.push((keys.address(), change, "change".to_string()));
        let mut out_notes = vec![];
        let mut outputs = vec![];
        for (j, (addr, value, memo)) in parsed.iter().enumerate() {
            let note = Note { value: *value, owner_tag: addr.owner_tag, rho: derive_rho(&nfs[0], j as u32), r: random32() };
            let enc = encrypt_note(&addr.ek, &note, memo).ok_or("note encryption failed")?;
            outputs.push(OutputNote { cm: note.commitment(), enc });
            out_notes.push(note);
        }
        let binding = SigningKey::generate();
        let st = Statement {
            anchor,
            nullifiers: nfs.clone(),
            output_cms: outputs.iter().map(|o| o.cm).collect(),
            fee,
            public_out,
            binding_pk_hash: binding_pk_hash(binding.public_key()),
        };
        // up to 4 inputs: the narrow scheme; 5..=16: the wide scheme (QIP-0039). Each has a zero-knowledge form (QIP-0043).
        let wide = nfs.len() > MAX_INPUTS;
        let w = Witness { inputs: witnesses, outputs: out_notes };
        let (system, proof) = match (self.data.zk, wide) {
            (false, false) => (StarkProofSystem.id(), StarkProofSystem.prove(&st, &w)?),
            (false, true) => (Stark16ProofSystem.id(), Stark16ProofSystem.prove(&st, &w)?),
            (true, false) => (StarkZkProofSystem.id(), StarkZkProofSystem.prove(&st, &w)?),
            (true, true) => (StarkZk16ProofSystem.id(), StarkZk16ProofSystem.prove(&st, &w)?),
        };
        let mut bundle = ShieldedBundle {
            anchor,
            nullifiers: nfs,
            outputs,
            fee,
            public_out,
            proof: ProofBlob { system: system.to_string(), bytes: proof },
            binding_pk: binding.public_key().to_vec(),
            binding_sig: vec![],
        };
        let sh = bundle.sighash(&self.data.chain_id, kind, extra);
        bundle.binding_sig = binding.sign(&sh);
        Ok(bundle)
    }

    /// One round of note merging. Each transaction spends up to MAX_INPUTS of the largest free notes
    /// and pays their sum (minus the fee) back to this wallet as ONE note, so a later payment of any
    /// size needs fewer inputs. Transactions in one round use different notes, so all of them can be
    /// submitted together. Returns no transaction when there is nothing worth merging.
    pub fn build_merge_round(&self, fee: u64, max_txs: usize) -> Result<Vec<Tx>, String> {
        let me = self.address().ok_or("view-only wallet cannot spend")?;
        let mut avail: Vec<&OwnedNote> = self.data.notes.iter().filter(|n| !n.spent && !n.pending && n.note.value > 0).collect();
        avail.sort_by_key(|n| std::cmp::Reverse(n.note.value));
        // Choose the groups first (cheap), then prove them side by side: every group spends its own
        // notes, so the proofs do not depend on each other. The order of the result stays the same.
        let mut jobs: Vec<(Vec<OwnedNote>, Recipient)> = vec![];
        for group in avail.chunks(self.input_cap()) {
            if jobs.len() >= max_txs || group.len() < 2 {
                break;
            }
            let sum: u128 = group.iter().map(|n| n.note.value as u128).sum();
            if sum <= fee as u128 {
                break; // dust: merging would cost more than it is worth
            }
            let inputs: Vec<OwnedNote> = group.iter().map(|n| (*n).clone()).collect();
            let r = Recipient { address: me.clone(), amount: (sum - fee as u128) as u64, memo: "merge".into() };
            jobs.push((inputs, r));
        }
        // all processor cores (at most 16); VEYLON_PROVE_THREADS=1 gives the old one-at-a-time behaviour (for measuring)
        let cores = std::env::var("VEYLON_PROVE_THREADS").ok().and_then(|v| v.parse::<usize>().ok()).filter(|n| *n >= 1).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
        let workers = cores.clamp(1, 16).min(jobs.len().max(1));
        let next = std::sync::atomic::AtomicUsize::new(0);
        let mut built: Vec<Option<Result<Tx, String>>> = (0..jobs.len()).map(|_| None).collect();
        let slots = std::sync::Mutex::new(&mut built);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((inputs, r)) = jobs.get(i) else { break };
                    let tx = self.build_bundle_from(inputs.clone(), std::slice::from_ref(r), fee, 0, "shielded", &[]).map(|bundle| Tx::Shielded { bundle });
                    slots.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(tx);
                });
            }
        });
        drop(slots);
        built.into_iter().map(|t| t.unwrap_or_else(|| Err("a merge transaction was not built".into()))).collect()
    }

    /// Number of free notes (not spent, not waiting for a confirmation).
    pub fn free_notes(&self) -> usize {
        self.data.notes.iter().filter(|n| !n.spent && !n.pending && n.note.value > 0).count()
    }

    pub fn build_send(&self, recipients: &[Recipient], fee: u64) -> Result<Tx, String> {
        if recipients.is_empty() || recipients.iter().any(|r| r.amount == 0) {
            return Err("amount must be > 0".into());
        }
        Ok(Tx::Shielded { bundle: self.build_bundle(recipients, fee, 0, "shielded", &[])? })
    }

    pub fn build_stake(&self, validator: u32, amount: u64, fee: u64) -> Result<Tx, String> {
        let keys = self.spend.as_ref().ok_or("view-only wallet")?;
        let pk = keys.account.public_key().to_vec();
        let extra = stake_extra(&pk, validator);
        let bundle = self.build_bundle(&[], fee, amount, "stake", &extra)?;
        let account_sig = keys.account.sign(&bundle.sighash(&self.data.chain_id, "stake", &extra));
        Ok(Tx::Stake { bundle, account_pk: pk, validator, account_sig })
    }

    /// P1b: move `amount` of shielded VEY into the transparent account `to` (default: this wallet's
    /// current account), e.g. to pay a `.vey` registration on a shielded-enabled chain.
    pub fn build_unshield(&self, to: Option<H256>, amount: u64, fee: u64) -> Result<Tx, String> {
        if amount == 0 {
            return Err("amount must be > 0".into());
        }
        let to = to.unwrap_or_else(|| self.current_account_id());
        let extra = unshield_extra(&to);
        let bundle = self.build_bundle(&[], fee, amount, "unshield", &extra)?;
        Ok(Tx::Unshield { bundle, to })
    }

    pub fn build_unstake(&self, validator: u32, amount: u64, nonce: u64) -> Result<Tx, String> {
        let keys = self.spend.as_ref().ok_or("view-only wallet")?;
        let pk = keys.account.public_key().to_vec();
        let sig = keys.account.sign(&unstake_msg(&self.data.chain_id, &pk, validator, amount, nonce));
        Ok(Tx::Unstake { account_pk: pk, validator, amount, nonce, sig })
    }

    pub fn build_withdraw(&self, amount: u64, nonce: u64) -> Result<Tx, String> {
        let keys = self.spend.as_ref().ok_or("view-only wallet")?;
        let pk = keys.account.public_key().to_vec();
        // rho must be unique; no input nullifier exists here, so derive from account+nonce.
        let rho = veylon_crypto::hash::hash("veylon.withdraw.rho.v0", &[&keys.account_id(), &nonce.to_le_bytes(), &random32()]);
        let note = Note { value: amount, owner_tag: keys.owner_tag, rho, r: random32() };
        let enc = encrypt_note(&keys.kem.ek, &note, "withdraw").ok_or("enc failed")?;
        let inner = note.inner();
        debug_assert_eq!(commitment_from_inner(amount, &inner), note.commitment());
        let output = OutputNote { cm: note.commitment(), enc };
        let sig = keys.account.sign(&withdraw_msg(&self.data.chain_id, &pk, amount, &output, &inner, nonce));
        Ok(Tx::Withdraw { account_pk: pk, amount, output, inner, nonce, sig })
    }
}

/// testnet-v2: a coinbase output paying `amount` to `addr` (amount + inner published, owner hidden).
pub fn make_coinbase_output(addr: &Address, amount: u64, chain_id: &str, height: u64, index: u64) -> Result<CoinbaseOutput, String> {
    let rho = veylon_crypto::hash::hash("veylon.coinbase.rho.v0", &[chain_id.as_bytes(), &height.to_le_bytes(), &index.to_le_bytes(), &random32()]);
    let note = Note { value: amount, owner_tag: addr.owner_tag, rho, r: random32() };
    let enc = encrypt_note(&addr.ek, &note, &format!("mined block {height}")).ok_or("encryption failed")?;
    Ok(CoinbaseOutput { amount, inner: note.inner(), output: OutputNote { cm: note.commitment(), enc } })
}

/// The account key the wallet currently signs token / L2 / migration txs with.
/// Short-lived value (built per signature), so the variant size difference is irrelevant.
#[allow(clippy::large_enum_variant)]
pub enum AccountSigner<'a> {
    Legacy(&'a veylon_crypto::mldsa::SigningKey),
    Agile(veylon_crypto::agility::AnySigningKey),
}

impl AccountSigner<'_> {
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            AccountSigner::Legacy(k) => k.public_key().to_vec(),
            AccountSigner::Agile(k) => k.public_key(),
        }
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            AccountSigner::Legacy(k) => k.sign(msg),
            AccountSigner::Agile(k) => k.sign(msg),
        }
    }
}

impl Wallet {
    fn signer_for(&self, alg: u8) -> Result<AccountSigner<'_>, String> {
        let keys = self.spend.as_ref().ok_or("view-only wallet")?;
        if alg == 0 || alg == veylon_crypto::agility::AlgId::MlDsa65 as u8 {
            return Ok(AccountSigner::Legacy(&keys.account));
        }
        let a = veylon_crypto::agility::AlgId::from_u8(alg).ok_or("unknown algorithm id")?;
        Ok(AccountSigner::Agile(veylon_crypto::agility::account_key_from_wallet_seed(a, &keys.seed)?))
    }
    /// Current account signer (after a migration: the new key).
    pub fn account_signer(&self) -> Result<AccountSigner<'_>, String> {
        self.signer_for(self.data.account_alg)
    }
    /// Account id of the current account key (changes after a key migration).
    pub fn current_account_id(&self) -> H256 {
        match self.account_signer() {
            Ok(s) => veylon_crypto::keys::account_id(&s.public_key()),
            Err(_) => self.scan.account_id,
        }
    }
    /// Public key of the current account signer (ML-DSA-65 unless migrated to another PQ alg).
    pub fn account_pk(&self) -> Result<Vec<u8>, String> {
        Ok(self.account_signer()?.public_key())
    }
    /// Sign a T9 EVM / bridge / HTLC tx (built with this wallet's account_pk and an empty sig)
    /// with the post-quantum account key.
    pub fn sign_account_tx(&self, tx: Tx) -> Result<Tx, String> {
        let s = self.account_signer()?;
        tx.sign_account(&self.data.chain_id, |m| s.sign(m))
    }
    /// Transparent (public account) VEY transfer: the only kind while shielded transactions are off
    /// (mainnet at genesis); afterwards used for `send --public` and exchange deposit accounts (amount is public).
    pub fn build_transfer(&self, to_account: H256, amount: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let s = self.account_signer()?;
        let pk = s.public_key();
        let sig = s.sign(&transfer_msg(&self.data.chain_id, &pk, &to_account, amount, fee, nonce));
        Ok(Tx::Transfer { from_pk: pk, to: to_account, amount, fee, nonce, sig })
    }
    /// Module PURSE v1: open an offline purse for `members` (sorted here).
    #[allow(clippy::too_many_arguments)]
    pub fn build_purse_open(&self, value: u64, bond: u64, mut members: Vec<H256>, expiry: u64, redeem_until: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        members.sort_unstable();
        members.dedup();
        let owner_pk = self.account_pk()?;
        self.sign_account_tx(Tx::PurseOpen { owner_pk, value, bond, members, expiry, redeem_until, fee, nonce, sig: vec![] })
    }
    /// Module PURSE v1: sign one offline payment. `total` is everything given to `payee` from this
    /// purse, this payment included; the caller keeps it and keeps the sum within the purse value.
    pub fn sign_cheque(&self, purse: H256, payee: H256, total: u64) -> Result<veylon_types::purse::Cheque, String> {
        let s = self.account_signer()?;
        let sig = s.sign(&veylon_types::purse::cheque_msg(&self.data.chain_id, &purse, &payee, total));
        Ok(veylon_types::purse::Cheque { purse, payee, total, sig })
    }
    /// Module PURSE v1: redeem a cheque made out to this wallet. The fee comes out of the amount.
    pub fn build_purse_redeem(&self, cheque: &veylon_types::purse::Cheque, fee: u64) -> Result<Tx, String> {
        let payee_pk = self.account_pk()?;
        self.sign_account_tx(veylon_types::purse::redeem_tx(cheque, payee_pk, fee))
    }
    /// T7: register or renew a ".vey" name (price computed from the chain's current rules). On a
    /// flex chain (QIP-0023) `terms` counts days, or is DOMAIN_FOREVER.
    pub fn build_domain_register(&self, name: &str, terms: u32, fee: u64, nonce: u64, height: u64) -> Result<Tx, String> {
        let label = normalize_domain(name)?;
        let chain = &self.data.chain_id;
        domain_label_check(chain, height, &label)?;
        let price = domain_price_at(chain, height, &label, terms).ok_or_else(|| domain_terms_hint(chain, height))?;
        let s = self.account_signer()?;
        let pk = s.public_key();
        let sig = s.sign(&domain_msg(&self.data.chain_id, &pk, &label, terms, price, fee, nonce));
        Ok(Tx::DomainRegister { owner_pk: pk, name: label, terms, price, fee, nonce, sig })
    }
    /// QIP-0027: open, point or (with a zero `target`) remove `label.parent.vey`.
    pub fn build_domain_sub(&self, parent: &str, label: &str, target: H256, fee: u64, nonce: u64) -> Result<Tx, String> {
        let parent = normalize_domain_path(parent)?;
        let label = normalize_domain(label)?;
        normalize_domain_path(&format!("{label}.{parent}"))?;
        let s = self.account_signer()?;
        let pk = s.public_key();
        let sig = s.sign(&domain_sub_msg(&self.data.chain_id, &pk, &parent, &label, &target, fee, nonce));
        Ok(Tx::DomainSubdomain { owner_pk: pk, parent, label, target, fee, nonce, sig })
    }
    /// Module HANDLE v1: claim suggestion `counter` of length tier `tier` for this wallet. No VEY
    /// is needed; computing the proof of work takes a moment.
    pub fn build_handle_claim(&self, tier: u8, counter: u32, anchor: H256, pow_bits: u32) -> Result<Tx, String> {
        let s = self.account_signer()?;
        let pk = s.public_key();
        let id = veylon_crypto::keys::account_id(&pk);
        let name = handle::derive_handle(&id, tier, counter).ok_or("this suggestion is not available, pick another")?;
        let address = self.handle_address()?;
        let msg = handle::handle_claim_msg(&self.data.chain_id, &pk, &name, tier, counter, &address, &anchor);
        let pow_nonce = handle::handle_pow_solve(&msg, pow_bits);
        let sig = s.sign(&handle::handle_signed(&msg, pow_nonce));
        Ok(Tx::HandleClaim { owner_pk: pk, name, tier, counter, address, anchor, pow_nonce, sig })
    }

    /// Point the handle at `address` (`handle::pack_address`) or switch it off / on.
    pub fn build_handle_update(&self, name: &str, address: Vec<u8>, active: bool, seq: u32, anchor: H256, pow_bits: u32) -> Result<Tx, String> {
        let name = handle::parse_handle(name)?.name;
        handle::unpack_address(&address)?;
        let s = self.account_signer()?;
        let pk = s.public_key();
        let msg = handle::handle_update_msg(&self.data.chain_id, &pk, &name, &address, active, seq, &anchor);
        let pow_nonce = handle::handle_pow_solve(&msg, pow_bits);
        let sig = s.sign(&handle::handle_signed(&msg, pow_nonce));
        Ok(Tx::HandleUpdate { owner_pk: pk, name, address, active, seq, anchor, pow_nonce, sig })
    }

    /// This wallet's receiving address in the form stored behind a handle. After a key migration the
    /// account part is the current account.
    pub fn handle_address(&self) -> Result<Vec<u8>, String> {
        let mut a = self.spend.as_ref().ok_or("view-only wallet")?.address();
        a.account_id = self.current_account_id();
        Ok(handle::pack_address(&a))
    }

    /// Signed contact card for a handle this wallet's key generated, for sharing offline.
    pub fn build_contact_card(&self, name: &str) -> Result<handle::ContactCard, String> {
        let p = handle::parse_handle(name)?;
        let s = self.account_signer()?;
        let owner_pk = s.public_key();
        let id = veylon_crypto::keys::account_id(&owner_pk);
        let counter = (0..handle::HANDLE_MAX_CANDIDATES)
            .find(|c| handle::derive_handle(&id, p.tier.id, *c).as_ref() == Some(&p.name))
            .ok_or("this name was not generated from this wallet's key")?;
        let mut card = handle::ContactCard { veylon_contact: 1, chain_id: self.data.chain_id.clone(), handle: p.name, tier: p.tier.id, counter, owner_pk, address: self.handle_address()?, sig: vec![] };
        card.sig = s.sign(&card.message());
        Ok(card)
    }

    /// QIP-0012: move token balances / authorities / sequencer rights from the current account
    /// key to a new key of algorithm `new_alg` (derived from the same seed). Call
    /// `self.data.account_alg = new_alg as u8` once the tx is confirmed.
    pub fn build_key_migrate(&self, new_alg: veylon_crypto::agility::AlgId, fee: u64) -> Result<Tx, String> {
        let old = self.account_signer()?;
        let new = self.signer_for(new_alg as u8)?;
        let (old_pk, new_pk) = (old.public_key(), new.public_key());
        let extra = key_migrate_extra(&old_pk, &new_pk);
        let bundle = self.build_bundle(&[], fee, 0, "key_migrate", &extra)?;
        let sh = bundle.sighash(&self.data.chain_id, "key_migrate", &extra);
        Ok(Tx::KeyMigrate { bundle, old_pk, new_pk, sig_old: old.sign(&sh), sig_new: new.sign(&sh) })
    }

    /// Create a native token (fee >= the chain's token creation fee, paid from shielded VEY).
    pub fn build_token_create(&self, symbol: &str, name: &str, decimals: u8, supply: u64, fee: u64) -> Result<Tx, String> {
        let signer = self.account_signer()?;
        let pk = signer.public_key();
        let extra = token_create_extra(&pk, symbol, name, decimals, supply);
        let bundle = self.build_bundle(&[], fee.max(fee_schedule(&self.data.chain_id).token_create_fee), 0, "token_create", &extra)?;
        let sig = signer.sign(&bundle.sighash(&self.data.chain_id, "token_create", &extra));
        Ok(Tx::TokenCreate { bundle, creator_pk: pk, symbol: symbol.into(), name: name.into(), decimals, supply, sig })
    }
    pub fn build_token_transfer(&self, token: H256, to_account: H256, amount: u64, fee: u64) -> Result<Tx, String> {
        let signer = self.account_signer()?;
        let pk = signer.public_key();
        let extra = token_transfer_extra(&pk, &token, &to_account, amount);
        let bundle = self.build_bundle(&[], fee, 0, "token_transfer", &extra)?;
        let sig = signer.sign(&bundle.sighash(&self.data.chain_id, "token_transfer", &extra));
        Ok(Tx::TokenTransfer { bundle, from_pk: pk, token, to: to_account, amount, sig })
    }
    /// Module DEX v1: open the pool of `token` against VEY with a first deposit of both sides.
    pub fn build_pool_create(&self, token: H256, vey_amount: u64, token_amount: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::PoolCreate { from_pk, token, vey_amount, token_amount, fee, nonce, sig: vec![] })
    }
    /// Module DEX v1: add liquidity at the pool's current ratio (takes at most `token_max` tokens).
    pub fn build_pool_add(&self, token: H256, vey_amount: u64, token_max: u64, min_shares: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::PoolAdd { from_pk, token, vey_amount, token_max, min_shares, fee, nonce, sig: vec![] })
    }
    /// Module DEX v1: give back `shares` for VEY and the token.
    pub fn build_pool_remove(&self, token: H256, shares: u64, min_vey: u64, min_token: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::PoolRemove { from_pk, token, shares, min_vey, min_token, fee, nonce, sig: vec![] })
    }
    /// Module DEX v1: swap in one pool. `deadline` is the last L1 block height that accepts the swap.
    #[allow(clippy::too_many_arguments)]
    pub fn build_pool_swap(&self, token: H256, vey_in: bool, amount_in: u64, min_out: u64, deadline: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::PoolSwap { from_pk, token, vey_in, amount_in, min_out, deadline, fee, nonce, sig: vec![] })
    }
    /// Module DEX v1.1: lock `shares` of this wallet's pool shares until block `until` (a lock only grows).
    pub fn build_pool_lock(&self, token: H256, shares: u64, until: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::PoolLock { from_pk, token, shares, until, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Stake `amount` VEY; `days` is 0 (flexible), 30, 90 or 180.
    pub fn build_vault_lock(&self, amount: u64, days: u16, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::VaultLock { from_pk, amount, days, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Take the reward of one staking lock.
    pub fn build_vault_claim(&self, position: H256, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::VaultClaim { from_pk, position, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Stop one staking lock; it is paid back after the exit delay.
    pub fn build_vault_exit(&self, position: H256, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::VaultExit { from_pk, position, fee, nonce, sig: vec![] })
    }
    /// Module DEX v1.1: make a token and open its VEY pool in ONE transaction; `lock_until` 0 = no lock.
    #[allow(clippy::too_many_arguments)]
    pub fn build_token_launch(&self, symbol: &str, name: &str, decimals: u8, supply: u64, vey_amount: u64, token_amount: u64, lock_until: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::TokenLaunch { from_pk, symbol: symbol.to_string(), name: name.to_string(), decimals, supply, vey_amount, token_amount, lock_until, fee, nonce, sig: vec![] })
    }
    /// Lock `amount` of VEY for `recipient` until `refund_height`. Only the recipient can take it,
    /// and only by showing the 32-byte secret whose hash is `hashlock`. After that block only the
    /// sender can take it back. Neither side holds the other's coin. The fee comes out of `amount`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_htlc_create(&self, recipient: H256, amount: u64, hash_alg: HashLock, hashlock: Vec<u8>, refund_height: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        if hashlock.len() != hash_alg.lock_len() {
            return Err(format!("hashlock must be {} bytes for this lock", hash_alg.lock_len()));
        }
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::HtlcCreate { from_pk, recipient, amount, hash_alg, hashlock, refund_height, fee, nonce, sig: vec![] })
    }
    /// Take a locked payment by showing the secret. Only the named recipient, and only before the refund block.
    pub fn build_htlc_claim(&self, htlc: H256, preimage: Vec<u8>, fee: u64, nonce: u64) -> Result<Tx, String> {
        if preimage.len() != HTLC_PREIMAGE_LEN {
            return Err(format!("the secret must be {HTLC_PREIMAGE_LEN} bytes"));
        }
        let claimer_pk = self.account_pk()?;
        self.sign_account_tx(Tx::HtlcClaim { claimer_pk, htlc, preimage, fee, nonce, sig: vec![] })
    }
    /// Take a locked payment back. Only the sender, and only from the refund block onward.
    pub fn build_htlc_refund(&self, htlc: H256, fee: u64, nonce: u64) -> Result<Tx, String> {
        let sender_pk = self.account_pk()?;
        self.sign_account_tx(Tx::HtlcRefund { sender_pk, htlc, fee, nonce, sig: vec![] })
    }
    /// Test chain only. List a new token on the VEY curve. `supply` is base units. `logo_hash` may be all zeros.
    #[allow(clippy::too_many_arguments)]
    pub fn build_curve_create(&self, symbol: &str, name: &str, decimals: u8, supply: u64, logo_hash: H256, creator_bps: u64, sniper: bool, max_trade_bps: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::CurveCreate { from_pk, symbol: symbol.to_string(), name: name.to_string(), decimals, supply, logo_hash, creator_bps, sniper, max_trade_bps, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Buy the curve with `vey_in` base units of public VEY.
    #[allow(clippy::too_many_arguments)]
    pub fn build_curve_buy(&self, token: H256, vey_in: u64, min_out: u64, deadline: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::CurveBuy { from_pk, token, vey_in, min_out, deadline, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Sell `token_in` base units back to the curve.
    #[allow(clippy::too_many_arguments)]
    pub fn build_curve_sell(&self, token: H256, token_in: u64, min_out: u64, deadline: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::CurveSell { from_pk, token, token_in, min_out, deadline, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Lock public VEY for an L2 credit. The returned transaction hash is the lock id.
    pub fn build_l2_deposit(&self, rollup: u32, amount: u64, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::L2Deposit { from_pk, rollup, amount, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Return a lock that no anchored batch has credited yet, or an unspent
    /// credited lock after the fast lane has posted nothing for L2_HALT_BLOCKS.
    pub fn build_l2_deposit_refund(&self, lock: H256, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::L2DepositRefund { from_pk, lock, fee, nonce, sig: vec![] })
    }
    /// Test chain only. Take a credited lock back. `withdraw_blob` is the anchored L2 batch that withdrew it.
    pub fn build_l2_exit_claim(&self, lock: H256, withdraw_blob: Vec<u8>, fee: u64, nonce: u64) -> Result<Tx, String> {
        let from_pk = self.account_pk()?;
        self.sign_account_tx(Tx::L2ExitClaim { from_pk, lock, withdraw_blob, fee, nonce, sig: vec![] })
    }
    /// L2 (testnet): sign a deposit of an L1 lock id onto this account.
    pub fn sign_l2_deposit(&self, rollup: u32, lock: H256, amount: u64, nonce: u64) -> Result<veylon_l2rollup::RollupTx, String> {
        let signer = self.account_signer()?;
        let mut tx = veylon_l2rollup::RollupTx { kind: veylon_l2rollup::TX_DEPOSIT, pk: signer.public_key(), to: lock, amount, nonce, sig: Vec::new() };
        tx.sig = signer.sign(&tx.sighash(rollup));
        Ok(tx)
    }
    /// L2 (testnet): sign a transfer (`withdraw` false) or a withdrawal request with this wallet's account key.
    pub fn sign_l2_tx(&self, rollup: u32, withdraw: bool, to: H256, amount: u64, nonce: u64) -> Result<veylon_l2rollup::RollupTx, String> {
        let signer = self.account_signer()?;
        let kind = if withdraw { veylon_l2rollup::TX_WITHDRAW } else { veylon_l2rollup::TX_TRANSFER };
        let mut tx = veylon_l2rollup::RollupTx { kind, pk: signer.public_key(), to: if withdraw { [0u8; 32] } else { to }, amount, nonce, sig: Vec::new() };
        tx.sig = signer.sign(&tx.sighash(rollup));
        Ok(tx)
    }
    /// L2 hook: anchor a rollup state root + DA blob; this wallet's account key is the sequencer key.
    pub fn build_l2_commit(&self, rollup: u32, l2_height: u64, state_root: H256, data: Vec<u8>, fee: u64) -> Result<Tx, String> {
        let signer = self.account_signer()?;
        let pk = signer.public_key();
        let extra = l2_extra(&pk, rollup, l2_height, &state_root, &data);
        let need = fee.max(100_000 + data.len() as u64 * L2_FEE_PER_BYTE);
        let bundle = self.build_bundle(&[], need, 0, "l2_commit", &extra)?;
        let sig = signer.sign(&bundle.sighash(&self.data.chain_id, "l2_commit", &extra));
        Ok(Tx::L2Commit { bundle, rollup, l2_height, state_root, data, sequencer_pk: pk, sig })
    }
}

/// Build a liquid genesis allocation as a shielded note (value + inner published).
pub fn make_genesis_note(addr: &Address, value: u64, category: &str, chain_id: &str, index: u64) -> Result<GenesisNote, String> {
    let rho = veylon_crypto::hash::hash("veylon.genesis.rho.v0", &[chain_id.as_bytes(), &index.to_le_bytes()]);
    let note = Note { value, owner_tag: addr.owner_tag, rho, r: random32() };
    let enc = encrypt_note(&addr.ek, &note, &format!("genesis: {category}")).ok_or("encryption failed")?;
    Ok(GenesisNote { category: category.to_string(), value, inner: note.inner(), output: OutputNote { cm: note.commitment(), enc } })
}


/// Forward-compatible block decoding for wallets. Transactions of kinds this wallet build does not
/// know (added by a later protocol version) are dropped and reported instead of failing the whole sync.
/// Safety: if an unknown kind created notes, the wallet's commitment tree would diverge; any spend built
/// from it then uses an anchor the node does not know and is rejected (no fund loss) — the UI should then
/// ask the user to reload/update. Returns (blocks, unknown kind names).
pub fn parse_blocks_lenient(json: &str) -> Result<(Vec<Block>, Vec<String>), String> {
    let vals: Vec<serde_json::Value> = serde_json::from_str(json).map_err(|e| format!("blocks json: {e}"))?;
    let mut out = Vec::with_capacity(vals.len());
    let mut unknown = vec![];
    for mut v in vals {
        if let Some(txs) = v.get_mut("txs").and_then(|t| t.as_array_mut()) {
            let mut keep = vec![];
            for t in txs.drain(..) {
                if serde_json::from_value::<Tx>(t.clone()).is_ok() {
                    keep.push(t);
                } else {
                    let kind = match &t {
                        serde_json::Value::Object(m) => m.keys().next().cloned().unwrap_or_default(),
                        serde_json::Value::String(s) => s.clone(),
                        _ => "?".into(),
                    };
                    unknown.push(kind);
                }
            }
            *txs = keep;
        }
        out.push(serde_json::from_value::<Block>(v).map_err(|e| format!("block: {e}"))?);
    }
    Ok((out, unknown))
}

#[cfg(test)]
mod tests;
