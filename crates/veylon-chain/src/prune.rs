//! T6a / T6b / T6d: pruned, light and archive storage modes for the testnet-v2 PoW chain.
//!
//! * **Archive** (default, `--archive`): every block body is kept forever (`pow-blocks.jsonl`).
//! * **Pruned** (`--pruned --prune-keep-blocks N`): all headers (`pow-headers.jsonl`) + one
//!   state snapshot (`pow-snapshot.json`, the state after the oldest reorg-safe block) + only the last
//!   N block bodies. Older bodies are dropped from memory and the body log is rewritten (atomic
//!   tmp + fsync + rename), so the disk space is actually reclaimed.
//! * **Light** (`--light-node`): only headers (PoW, difficulty retarget, median-time-past, chain
//!   continuity are fully checked by the same `check_header` code a full node runs) plus the note
//!   commitments needed for QV-RAM PoW views. No bodies, no account database. Transaction inclusion
//!   is checked against the verified header `tx_root`; account balances against an accounts root.
use super::*;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
pub use veylon_storage::light::{account_leaf, AccountProof};

pub const SNAPSHOT_VERSION: u32 = 1;
pub const DEFAULT_PRUNE_KEEP: u64 = 2048;
const BLOCKS: &str = "pow-blocks.jsonl";
const HEADERS: &str = "pow-headers.jsonl";
const SNAP: &str = "pow-snapshot.json";
const LIGHT: &str = "light-headers.jsonl";

/// State after best-chain block `height` (= `hash`), used for fast bootstrap of pruned nodes.
#[derive(Clone, Serialize, Deserialize)]
pub struct ChainSnapshot {
    pub version: u32,
    pub chain_id: String,
    #[serde(with = "veylon_crypto::serde_hex::h256")]
    pub genesis_hash: H256,
    pub height: u64,
    #[serde(with = "veylon_crypto::serde_hex::h256")]
    pub hash: H256,
    pub state: State,
}

/// One stored header. `cum_notes` = note commitments in all blocks up to and including this one
/// (needed for QV-RAM state views). `notes` (hex) is only filled for light nodes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeaderRec {
    pub header: PowHeader,
    pub cum_notes: u64,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Transaction inclusion proof against a header `tx_root`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxProof {
    pub height: u64,
    pub block_hash: String,
    pub index: usize,
    pub tx_hashes: Vec<String>,
    pub tx: Tx,
}

/// Deterministic BLAKE3 digest of a full state (all sets serialized sorted).
pub fn state_digest(s: &State) -> H256 {
    hash("veylon.state.digest.v1", &[&serde_json::to_vec(s).expect("state json")])
}

pub fn notes_of(b: &PowBlock) -> Vec<H256> {
    b.txs.iter().flat_map(|t| t.output_notes().into_iter().map(|o| o.cm).collect::<Vec<_>>()).collect()
}

impl PowChain {
    pub fn new_light(genesis: Genesis) -> Result<PowChain, String> {
        let mut c = PowChain::new(genesis)?;
        c.light_notes = Some(Vec::new());
        Ok(c)
    }
    pub fn is_light(&self) -> bool {
        self.light_notes.is_some()
    }
    pub fn header_at(&self, height: u64) -> Option<&PowHeader> {
        self.best.get(height as usize).and_then(|h| self.entries.get(h)).map(|e| &e.block.header)
    }
    pub fn bodies_kept(&self) -> u64 {
        (1..=self.height()).filter(|&h| self.block_at(h).is_some()).count() as u64
    }
    pub(crate) fn notes_prefix(&self, c: u64) -> Vec<H256> {
        match &self.light_notes {
            Some(v) => v[..(c as usize).min(v.len())].to_vec(),
            None => (0..c).filter_map(|i| self.state.tree.leaf(i)).collect(),
        }
    }
    /// Cumulative note count after best block `height` (from recorded counts or bodies).
    pub fn cum_notes_at(&mut self, height: u64) -> Option<u64> {
        if height == 0 {
            return Some(0);
        }
        let hh = *self.best.get(height as usize)?;
        if let Some(c) = self.cum_notes.get(&hh) {
            return Some(*c);
        }
        let mut start = height;
        while start > 0 && !self.cum_notes.contains_key(&self.best[start as usize]) {
            start -= 1;
        }
        let mut c = if start == 0 { 0 } else { self.cum_notes[&self.best[start as usize]] };
        for x in start + 1..=height {
            let bh = self.best[x as usize];
            if self.bodyless.contains(&bh) {
                return None;
            }
            let add = notes_of(&self.entries.get(&bh)?.block).len() as u64;
            c += add;
            self.cum_notes.insert(bh, c);
        }
        Some(c)
    }

    /// Drop the bodies of best-chain blocks at heights <= tip - keep (headers stay). Returns the
    /// number of bodies dropped. Side branches below that height are forgotten.
    pub fn prune_bodies(&mut self, keep: u64) -> u64 {
        let tip = self.height();
        if tip <= keep {
            return 0;
        }
        let target = tip - keep;
        let mut n = 0;
        for h in self.prune_cursor.max(1)..=target {
            if self.cum_notes_at(h).is_none() {
                break;
            }
            let bh = self.best[h as usize];
            if let Some(e) = self.entries.get_mut(&bh) {
                e.block.txs = Vec::new();
            }
            if self.bodyless.insert(bh) {
                n += 1;
            }
        }
        self.prune_cursor = self.prune_cursor.max(target + 1);
        let best = &self.best;
        self.entries.retain(|k, e| e.height > target || best.get(e.height as usize) == Some(k));
        n
    }

    /// Snapshot of the state after the oldest block still inside the reorg window.
    pub fn snapshot(&self) -> Option<ChainSnapshot> {
        let (h, s) = self.snaps.front()?;
        let e = self.entries.get(h)?;
        Some(ChainSnapshot { version: SNAPSHOT_VERSION, chain_id: self.genesis.chain_id.clone(), genesis_hash: self.genesis_hash, height: e.height, hash: *h, state: s.clone() })
    }

    /// Append a verified header without a body (light sync / snapshot bootstrap). The header is
    /// checked by the same `check_header` a full node uses (chain id, height, parent, MTP,
    /// future limit, launch gate, LWMA difficulty, checkpoints, and PoW when `verify_pow`).
    pub fn push_header_only(&mut self, header: PowHeader, cum: Option<u64>, notes: Option<Vec<H256>>, now_ms: u64, verify_pow: bool) -> Result<H256, String> {
        let b = PowBlock { header, txs: vec![] };
        let h = b.hash();
        if self.known(&h) {
            return Ok(h);
        }
        if b.header.parent != self.tip() {
            return Err("header does not extend the verified tip".into());
        }
        let parent_c = if b.header.parent == self.genesis_hash { 0 } else { *self.cum_notes.get(&b.header.parent).ok_or("parent note count unknown")? };
        let c = match (self.light_notes.as_mut(), cum) {
            (Some(v), _) => {
                let ns = notes.unwrap_or_default();
                if v.len() as u64 != parent_c {
                    return Err("light note log out of sync".into());
                }
                v.extend(ns);
                v.len() as u64
            }
            (None, Some(c)) => {
                if c < parent_c || c > self.state.tree.len() {
                    return Err("bad cumulative note count".into());
                }
                c
            }
            (None, None) => return Err("full chain needs a note count for a header-only block".into()),
        };
        self.cum_notes.insert(h, c);
        self.bodyless.insert(h);
        let (height, work, last_diff) = match self.check_header(&b, now_ms, verify_pow) {
            Ok(x) => x,
            Err(e) => {
                self.cum_notes.remove(&h);
                self.bodyless.remove(&h);
                if let Some(v) = self.light_notes.as_mut() {
                    v.truncate(parent_c as usize);
                }
                return Err(e);
            }
        };
        self.entries.insert(h, Entry { block: b, hash: h, height, work, last_diff });
        self.best.push(h);
        Ok(h)
    }

    /// Rebuild a pruned chain from a snapshot + all headers 1..=snapshot.height.
    pub fn from_snapshot(genesis: Genesis, headers: Vec<HeaderRec>, snap: ChainSnapshot, verify_pow: bool, now_ms: u64) -> Result<PowChain, String> {
        let mut c = PowChain::new(genesis)?;
        if snap.version != SNAPSHOT_VERSION || snap.genesis_hash != c.genesis_hash || snap.chain_id != c.genesis.chain_id {
            return Err("snapshot is for another chain or version".into());
        }
        if headers.len() as u64 != snap.height {
            return Err(format!("snapshot at {} but {} headers", snap.height, headers.len()));
        }
        c.state = snap.state.clone();
        let raw: Vec<PowHeader> = headers.iter().map(|r| r.header.clone()).collect();
        for (i, r) in headers.into_iter().enumerate() {
            if r.header.height != i as u64 + 1 {
                return Err("header heights not contiguous".into());
            }
            c.push_header_only(r.header, Some(r.cum_notes), None, now_ms, verify_pow)?;
        }
        if c.tip() != snap.hash {
            return Err("snapshot hash does not match the header chain".into());
        }
        c.state = snap.state;
        c.state.restore_later_deployments(&raw);
        // T9: the EVM engine is a fn pointer, not part of the snapshot.
        c.state.evm_exec = Some(crate::evm::execute);
        c.snaps.clear();
        c.snaps.push_back((snap.hash, c.state.clone()));
        c.prune_cursor = snap.height + 1;
        Ok(c)
    }

    /// Re-attach a stored body to a header-only block (checked against the header tx_root).
    pub fn attach_body(&mut self, b: PowBlock) -> bool {
        let h = b.hash();
        if !self.bodyless.contains(&h) || veylon_types::tx_root(&b.txs) != b.header.tx_root {
            return false;
        }
        let Some(e) = self.entries.get_mut(&h) else { return false };
        e.block.txs = b.txs;
        let height = e.height;
        self.bodyless.remove(&h);
        self.prune_cursor = self.prune_cursor.min(height);
        true
    }

    pub fn tx_proof(&self, txh: &H256) -> Option<TxProof> {
        for h in (1..=self.height()).rev() {
            let Some(b) = self.block_at(h) else { continue };
            if let Some(i) = b.txs.iter().position(|t| t.hash() == *txh) {
                return Some(TxProof { height: h, block_hash: to_hex(&b.hash()), index: i, tx_hashes: b.txs.iter().map(|t| to_hex(&t.hash())).collect(), tx: b.txs[i].clone() });
            }
        }
        None
    }

    /// Light-node check of a tx inclusion proof against OUR verified header.
    pub fn verify_tx_proof(&self, p: &TxProof) -> Result<(), String> {
        let hd = self.header_at(p.height).ok_or("no verified header at that height")?;
        if to_hex(&hd.hash()) != p.block_hash {
            return Err("proof is for a block that is not on our verified chain".into());
        }
        let hs: Vec<H256> = p.tx_hashes.iter().map(|x| veylon_crypto::hash::from_hex32(x).map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
        if !veylon_types::verify_tx_inclusion(&hd.tx_root, &hs, p.index, &p.tx.hash()) {
            return Err("tx inclusion proof does not match the header tx_root".into());
        }
        Ok(())
    }

    pub fn accounts_root(&self) -> H256 {
        let leaves: Vec<H256> = self.state.accounts.iter().map(|(k, a)| account_leaf(k, a.available, a.nonce)).collect();
        veylon_storage::merkle_root(&leaves)
    }

    pub fn account_proof(&self, id: &H256) -> Option<AccountProof> {
        let leaves: Vec<H256> = self.state.accounts.iter().map(|(k, a)| account_leaf(k, a.available, a.nonce)).collect();
        let index = self.state.accounts.keys().position(|k| k == id)?;
        let a = &self.state.accounts[id];
        Some(AccountProof { height: self.height(), accounts_root: veylon_storage::merkle_root(&leaves), id: *id, available: a.available, nonce: a.nonce, index: index as u32, n_leaves: leaves.len() as u32, proof: veylon_storage::merkle_proof(&leaves, index) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreMode {
    Archive,
    Pruned { keep: u64 },
    Light,
}

/// On-disk store for the three node modes (see module docs).
pub struct DiskStore {
    pub dir: PathBuf,
    pub mode: StoreMode,
    out: File,
    headers_upto: u64,
    pub snap_height: u64,
    pub compactions: u64,
}

fn read_text_trim_torn(p: &Path) -> Result<String, String> {
    let Ok(mut f) = File::open(p) else { return Ok(String::new()) };
    let mut s = Vec::new();
    f.read_to_end(&mut s).map_err(|e| e.to_string())?;
    // power cut mid-write: drop the torn final line so the next append starts on a clean line
    let keep = s.iter().rposition(|&b| b == b'\n').map(|i| i + 1).unwrap_or(0);
    if keep < s.len() {
        OpenOptions::new().write(true).open(p).and_then(|f| f.set_len(keep as u64)).map_err(|e| e.to_string())?;
        s.truncate(keep);
    }
    Ok(String::from_utf8_lossy(&s).into_owned())
}

fn write_atomic(p: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = p.with_extension("tmp");
    {
        let mut f = File::create(&tmp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp, p).map_err(|e| e.to_string())
}

fn append_file(p: &Path) -> Result<File, String> {
    OpenOptions::new().create(true).append(true).open(p).map_err(|e| e.to_string())
}

impl DiskStore {
    pub fn open(dir: &Path, mode: StoreMode, genesis: Genesis) -> Result<(PowChain, DiskStore), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        if let StoreMode::Pruned { keep } = mode {
            let depth = genesis.pow.as_ref().map(|p| p.max_reorg_depth).unwrap_or(100);
            if keep <= depth {
                return Err(format!("--prune-keep-blocks {keep} must be > max_reorg_depth {depth}"));
            }
        }
        if mode == StoreMode::Light {
            let mut c = PowChain::new_light(genesis)?;
            for line in read_text_trim_torn(&dir.join(LIGHT))?.lines() {
                let Ok(r) = serde_json::from_str::<HeaderRec>(line) else { break };
                let notes: Vec<H256> = r.notes.iter().filter_map(|x| veylon_crypto::hash::from_hex32(x).ok()).collect();
                // own storage: PoW was verified when the header was first accepted
                if c.push_header_only(r.header, None, Some(notes), u64::MAX / 4, false).is_err() {
                    break;
                }
            }
            let out = append_file(&dir.join(LIGHT))?;
            let hu = c.height();
            return Ok((c, DiskStore { dir: dir.into(), mode, out, headers_upto: hu, snap_height: 0, compactions: 0 }));
        }
        let snap_p = dir.join(SNAP);
        let (mut chain, mut snap_height) = (None, 0);
        if snap_p.exists() {
            if mode == StoreMode::Archive {
                return Err("this data dir holds a PRUNED node (pow-snapshot.json); an archive node needs a full resync into an empty data dir".into());
            }
            let snap: ChainSnapshot = serde_json::from_slice(&std::fs::read(&snap_p).map_err(|e| e.to_string())?).map_err(|e| format!("snapshot: {e}"))?;
            let hp = dir.join(HEADERS);
            let text = read_text_trim_torn(&hp)?;
            let (mut hs, mut off) = (Vec::new(), 0usize);
            for line in text.split_inclusive('\n') {
                if hs.len() as u64 == snap.height {
                    break;
                }
                hs.push(serde_json::from_str::<HeaderRec>(line.trim_end()).map_err(|e| format!("headers: {e}"))?);
                off += line.len();
            }
            if off < text.len() {
                // crash between header append and snapshot rename: drop the extra headers
                OpenOptions::new().write(true).open(&hp).and_then(|f| f.set_len(off as u64)).map_err(|e| e.to_string())?;
            }
            snap_height = snap.height;
            chain = Some(PowChain::from_snapshot(genesis.clone(), hs, snap, false, u64::MAX / 4)?);
        }
        let mut chain = match chain {
            Some(c) => c,
            None => PowChain::new(genesis)?,
        };
        for line in read_text_trim_torn(&dir.join(BLOCKS))?.lines() {
            let Ok(b) = serde_json::from_str::<PowBlock>(line) else { continue };
            if chain.known(&b.hash()) {
                chain.attach_body(b);
            } else {
                let _ = chain.add_block(b, u64::MAX / 4, false);
            }
        }
        let out = append_file(&dir.join(BLOCKS))?;
        Ok((chain, DiskStore { dir: dir.into(), mode, out, headers_upto: snap_height, snap_height, compactions: 0 }))
    }

    /// Persist an accepted block (full modes) and run pruning if due.
    pub fn append(&mut self, chain: &mut PowChain, b: &PowBlock) -> Result<(), String> {
        writeln!(self.out, "{}", serde_json::to_string(b).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        self.out.flush().map_err(|e| e.to_string())?;
        self.maybe_compact(chain).map(|_| ())
    }

    /// Persist a verified light header (+ its notes).
    pub fn append_light(&mut self, chain: &PowChain, h: &H256, notes: &[H256]) -> Result<(), String> {
        let e = chain.get(h).ok_or("unknown header")?;
        let cum = chain.cum_notes.get(h).copied().unwrap_or(0);
        let r = HeaderRec { header: e.block.header.clone(), cum_notes: cum, notes: notes.iter().map(|x| to_hex(x)).collect() };
        writeln!(self.out, "{}", serde_json::to_string(&r).unwrap()).map_err(|e| e.to_string())?;
        self.out.flush().map_err(|e| e.to_string())?;
        self.headers_upto = e.height;
        Ok(())
    }

    pub fn maybe_compact(&mut self, chain: &mut PowChain) -> Result<bool, String> {
        let StoreMode::Pruned { keep } = self.mode else { return Ok(false) };
        let every = (keep / 8).max(16);
        if chain.height() <= keep {
            return Ok(false);
        }
        let Some(snap) = chain.snapshot() else { return Ok(false) };
        if snap.height < self.snap_height + every {
            return Ok(false);
        }
        // 1) headers up to the snapshot (append + fsync)
        {
            let mut f = append_file(&self.dir.join(HEADERS))?;
            let mut buf = String::new();
            for h in self.headers_upto + 1..=snap.height {
                let header = chain.header_at(h).ok_or("missing header")?.clone();
                let c = chain.cum_notes_at(h).ok_or("missing note count")?;
                buf.push_str(&serde_json::to_string(&HeaderRec { header, cum_notes: c, notes: vec![] }).unwrap());
                buf.push('\n');
            }
            f.write_all(buf.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        self.headers_upto = snap.height;
        // 2) snapshot (atomic)
        write_atomic(&self.dir.join(SNAP), &serde_json::to_vec(&snap).map_err(|e| e.to_string())?)?;
        self.snap_height = snap.height;
        // 3) drop old bodies from memory, 4) rewrite the body log with only the last `keep`
        chain.prune_bodies(keep);
        let from = chain.height().saturating_sub(keep) + 1;
        let mut buf = String::new();
        for h in from..=chain.height() {
            if let Some(b) = chain.block_at(h) {
                buf.push_str(&serde_json::to_string(b).unwrap());
                buf.push('\n');
            }
        }
        write_atomic(&self.dir.join(BLOCKS), buf.as_bytes())?;
        self.out = append_file(&self.dir.join(BLOCKS))?;
        self.compactions += 1;
        Ok(true)
    }

    pub fn disk_bytes(&self) -> u64 {
        [BLOCKS, HEADERS, SNAP, LIGHT].iter().filter_map(|f| std::fs::metadata(self.dir.join(f)).ok()).map(|m| m.len()).sum()
    }
    pub fn file_bytes(&self, name: &str) -> u64 {
        std::fs::metadata(self.dir.join(name)).map(|m| m.len()).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------------------------
// Fast start for ARCHIVE nodes (a restart must not re-run every block of a 40,000-block chain).
//
// An archive node keeps every body in `pow-blocks.jsonl` exactly as before. Next to it, it keeps
// a reorg-safe checkpoint: `pow-fast.json` (state after a block that is at least `max_reorg_depth`
// behind the tip) and `pow-fast-headers.jsonl` (all headers up to that block). On start the chain
// is rebuilt from the checkpoint with the same `from_snapshot` code that pruned nodes use, the
// stored bodies are attached, and only the blocks after the checkpoint are executed again.
// Any problem with the checkpoint (missing, torn, wrong chain, not matching the headers) means a
// full replay, so a bad checkpoint can slow a start but never changes what the node believes.
// The files hold no keys. This is local storage only, not a consensus rule.
// ---------------------------------------------------------------------------------------------
const FAST_SNAP: &str = "pow-fast.json";
const FAST_HEADERS: &str = "pow-fast-headers.jsonl";
/// A new checkpoint is written when the oldest reorg-safe state is this many blocks past the last one.
pub const FAST_EVERY: u64 = 500;

pub struct FastStart {
    dir: PathBuf,
    headers_upto: u64,
    pub snap_height: u64,
}

impl PowChain {
    /// Height of the oldest reorg-safe state (the one `snapshot()` would return), without cloning it.
    pub fn snapshot_height(&self) -> Option<u64> {
        let (h, _) = self.snaps.front()?;
        self.entries.get(h).map(|e| e.height)
    }
}

impl FastStart {
    /// Open the checkpoint of `dir`. Returns the writer and, when the checkpoint is usable, the
    /// chain rebuilt from it (headers only up to the checkpoint; bodies are attached by the caller).
    pub fn load(dir: &Path, genesis: &Genesis) -> (FastStart, Option<(PowChain, u64)>) {
        let mut fs = FastStart { dir: dir.into(), headers_upto: 0, snap_height: 0 };
        if std::env::var_os("VEYLON_NO_FAST_START").is_some() {
            // test switch: force a full replay; the next checkpoint is rewritten from scratch
            let _ = std::fs::remove_file(dir.join(FAST_SNAP));
            let _ = std::fs::remove_file(dir.join(FAST_HEADERS));
            return (fs, None);
        }
        match Self::try_load(dir, genesis) {
            Ok(Some((c, h))) => {
                fs.headers_upto = h;
                fs.snap_height = h;
                (fs, Some((c, h)))
            }
            Ok(None) => (fs, None),
            Err(e) => {
                eprintln!("fast start: checkpoint ignored ({e}); replaying every block");
                let _ = std::fs::remove_file(dir.join(FAST_SNAP));
                let _ = std::fs::remove_file(dir.join(FAST_HEADERS));
                (fs, None)
            }
        }
    }

    fn try_load(dir: &Path, genesis: &Genesis) -> Result<Option<(PowChain, u64)>, String> {
        let sp = dir.join(FAST_SNAP);
        if !sp.exists() {
            return Ok(None);
        }
        let snap: ChainSnapshot = serde_json::from_slice(&std::fs::read(&sp).map_err(|e| e.to_string())?).map_err(|e| format!("snapshot: {e}"))?;
        let text = read_text_trim_torn(&dir.join(FAST_HEADERS))?;
        let (mut hs, mut off) = (Vec::new(), 0usize);
        for line in text.split_inclusive('\n') {
            if hs.len() as u64 == snap.height {
                break;
            }
            hs.push(serde_json::from_str::<HeaderRec>(line.trim_end()).map_err(|e| format!("headers: {e}"))?);
            off += line.len();
        }
        if off < text.len() {
            // crash between the header append and the snapshot rename: drop the extra headers
            let hp = dir.join(FAST_HEADERS);
            OpenOptions::new().write(true).open(&hp).and_then(|f| f.set_len(off as u64)).map_err(|e| e.to_string())?;
        }
        let h = snap.height;
        let c = PowChain::from_snapshot(genesis.clone(), hs, snap, false, u64::MAX / 4)?;
        Ok(Some((c, h)))
    }

    /// Write a new checkpoint when one is due. Cheap when nothing is due. Returns true if written.
    pub fn maybe_checkpoint(&mut self, chain: &mut PowChain) -> Result<bool, String> {
        let Some(sh) = chain.snapshot_height() else { return Ok(false) };
        if sh < self.snap_height + FAST_EVERY {
            return Ok(false);
        }
        let Some(snap) = chain.snapshot() else { return Ok(false) };
        // headers first (append + fsync), snapshot last (atomic): a crash in between leaves the old
        // snapshot, and the loader ignores header lines beyond it
        {
            let mut f = append_file(&self.dir.join(FAST_HEADERS))?;
            let mut buf = String::new();
            for h in self.headers_upto + 1..=snap.height {
                let header = chain.header_at(h).ok_or("missing header")?.clone();
                let c = chain.cum_notes_at(h).ok_or("missing note count")?;
                buf.push_str(&serde_json::to_string(&HeaderRec { header, cum_notes: c, notes: vec![] }).map_err(|e| e.to_string())?);
                buf.push('\n');
            }
            f.write_all(buf.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        self.headers_upto = snap.height;
        write_atomic(&self.dir.join(FAST_SNAP), &serde_json::to_vec(&snap).map_err(|e| e.to_string())?)?;
        self.snap_height = snap.height;
        Ok(true)
    }
}
