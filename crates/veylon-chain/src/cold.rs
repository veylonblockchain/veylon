//! An archive node keeps every block, but not every block body in memory: bodies deeper than the
//! hot window stay in the block log (`pow-blocks.jsonl`) and are read from there when asked for.
//! Every read is checked against the header this node already verified (same hash, same tx_root),
//! so a damaged or edited log can make a block unavailable, never different. Local storage only,
//! not a consensus rule. The node switches it off with `QV_COLD_BODIES=0`.
//!
//! Why: a chain that grows every 10 seconds must not need more memory every day. Before this, a
//! node on a 1 GB computer swapped, answered too slowly and stopped being a usable door.
use super::*;
use std::borrow::Cow;
use std::fs::File;
use std::path::Path;

/// Newest best-chain blocks whose bodies stay in memory. Far deeper than any reorg
/// (`max_reorg_depth` 100) and than the node's own look-ups over recent history (the status of a
/// transaction looks back 5,000 blocks).
pub const HOT_BLOCKS: u64 = 6_000;

/// Where one block line is in the block log.
#[derive(Clone, Copy, Debug)]
pub struct Loc {
    off: u64,
    len: u32,
}

pub(crate) struct BodyLog {
    file: Arc<File>,
    /// bodies at heights <= tip - keep leave memory
    keep: u64,
    /// where every stored block line is
    at: HashMap<H256, Loc>,
    /// blocks whose transactions are in the log only
    cold: HashSet<H256>,
    /// first best-chain height not yet looked at
    next: u64,
    /// first 8 bytes of the hash of a transaction on disk -> height of its block
    txs: HashMap<u64, u32>,
}

/// A block as the node holds it: in memory, or a place in the block log. Taking one is cheap, so a
/// server takes them under the node lock and reads them after it let go.
pub enum BlockRef {
    Held(Box<PowBlock>),
    Stored { file: Arc<File>, loc: Loc, hash: H256 },
}

impl BlockRef {
    /// None: the log no longer holds this block as it was verified.
    pub fn load(self) -> Option<PowBlock> {
        match self {
            BlockRef::Held(b) => Some(*b),
            BlockRef::Stored { file, loc, hash } => read_block(&file, loc, &hash),
        }
    }
}

/// How much of the log one call reads ahead when a run of old blocks is asked for.
const READ_AHEAD: usize = 1 << 20;

/// Reads a run of old blocks with few calls: the block after the last one is usually in memory
/// already. One call per block is slow, and on Windows many askers queue up on the file.
#[derive(Default)]
pub struct BodyReader {
    file: Option<Arc<File>>,
    at: u64,
    buf: Vec<u8>,
}

impl BodyReader {
    /// None: the log no longer holds this block as it was verified.
    pub fn load(&mut self, r: BlockRef) -> Option<PowBlock> {
        let (file, loc, hash) = match r {
            BlockRef::Held(b) => return Some(*b),
            BlockRef::Stored { file, loc, hash } => (file, loc, hash),
        };
        let len = loc.len as usize;
        let inside = self.file.as_ref().is_some_and(|f| Arc::ptr_eq(f, &file)) && loc.off >= self.at && loc.off + len as u64 <= self.at + self.buf.len() as u64;
        if !inside {
            self.buf.resize(READ_AHEAD.max(len), 0);
            let got = read_up_to(&file, &mut self.buf, loc.off);
            self.buf.truncate(got);
            self.at = loc.off;
            self.file = Some(file);
        }
        let start = (loc.off - self.at) as usize;
        verified(self.buf.get(start..start + len)?, &hash)
    }
}

#[cfg(unix)]
fn read_some(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, off)
}

#[cfg(windows)]
fn read_some(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, off)
}

/// Fills as much of `buf` as the file has from `off`; returns how much.
fn read_up_to(f: &File, buf: &mut [u8], off: u64) -> usize {
    let mut got = 0;
    while got < buf.len() {
        match read_some(f, &mut buf[got..], off + got as u64) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    got
}

fn verified(line: &[u8], hash: &H256) -> Option<PowBlock> {
    let b: PowBlock = serde_json::from_slice(line).ok()?;
    (b.hash() == *hash && veylon_types::tx_root(&b.txs) == b.header.tx_root).then_some(b)
}

fn read_block(file: &File, loc: Loc, hash: &H256) -> Option<PowBlock> {
    let mut buf = vec![0u8; loc.len as usize];
    let got = read_up_to(file, &mut buf, loc.off);
    verified(buf.get(..got).filter(|b| b.len() == loc.len as usize)?, hash)
}

fn tx_key(h: &H256) -> u64 {
    u64::from_le_bytes(h[..8].try_into().expect("8 bytes"))
}

impl PowChain {
    /// Leave old block bodies in the log at `path` instead of memory. Call before blocks are loaded.
    /// `keep` newest blocks stay in memory (never fewer than a reorg can reach).
    pub fn use_body_log(&mut self, path: &Path, keep: u64) -> std::io::Result<()> {
        let keep = keep.max(self.pp.max_reorg_depth + 1);
        let file = Arc::new(File::open(path)?);
        self.body_log = Some(BodyLog { file, keep, at: HashMap::new(), cold: HashSet::new(), next: 1, txs: HashMap::new() });
        Ok(())
    }

    pub fn uses_body_log(&self) -> bool {
        self.body_log.is_some()
    }

    /// The line of block `hash` is at `off`, `len` bytes long (without the newline).
    pub fn body_stored(&mut self, hash: H256, off: u64, len: usize) {
        if let (Some(l), Ok(len)) = (self.body_log.as_mut(), u32::try_from(len)) {
            l.at.insert(hash, Loc { off, len });
        }
    }

    pub(crate) fn is_cold(&self, h: &H256) -> bool {
        self.body_log.as_ref().is_some_and(|l| l.cold.contains(h))
    }

    /// Bodies that are on disk only.
    pub fn cold_bodies(&self) -> u64 {
        self.body_log.as_ref().map_or(0, |l| l.cold.len() as u64)
    }

    /// Let go of the bodies that fell out of the hot window. Returns how many.
    pub fn cool(&mut self) -> u64 {
        let Some((keep, mut h)) = self.body_log.as_ref().map(|l| (l.keep, l.next)) else { return 0 };
        let to = self.height().saturating_sub(keep);
        let mut n = 0;
        while h <= to {
            let bh = self.best[h as usize];
            let stored = self.body_log.as_ref().is_some_and(|l| l.at.contains_key(&bh) && !l.cold.contains(&bh));
            if stored && !self.bodyless.contains(&bh) {
                // the note count must be known before the body goes: state views are built from it
                if self.cum_notes_at(h).is_none() {
                    break;
                }
                let Some(e) = self.entries.get_mut(&bh) else { break };
                let txs = std::mem::take(&mut e.block.txs);
                self.note_cold(bh, h, &txs);
                n += 1;
            }
            h += 1;
        }
        if let Some(l) = self.body_log.as_mut() {
            l.next = h;
        }
        n
    }

    fn note_cold(&mut self, hash: H256, height: u64, txs: &[Tx]) {
        if let Some(l) = self.body_log.as_mut() {
            l.cold.insert(hash);
            for t in txs {
                l.txs.insert(tx_key(&t.hash()), height as u32);
            }
        }
    }

    /// A header-only block (fast start) whose body is in the log and older than the hot window:
    /// check it and leave it on disk. False = not such a block; attach the body instead.
    pub fn adopt_cold(&mut self, b: &PowBlock, off: u64, len: usize) -> bool {
        let Some(keep) = self.body_log.as_ref().map(|l| l.keep) else { return false };
        let h = b.hash();
        if !self.bodyless.contains(&h) || !self.cum_notes.contains_key(&h) {
            return false;
        }
        let Some(height) = self.entries.get(&h).map(|e| e.height) else { return false };
        if height > self.height().saturating_sub(keep) || self.best.get(height as usize) != Some(&h) || veylon_types::tx_root(&b.txs) != b.header.tx_root {
            return false;
        }
        self.body_stored(h, off, len);
        self.note_cold(h, height, &b.txs);
        self.bodyless.remove(&h);
        true
    }

    /// A lost body came back: look at its height again.
    pub(crate) fn cool_again_from(&mut self, height: u64) {
        if let Some(l) = self.body_log.as_mut() {
            l.next = l.next.min(height);
        }
    }

    fn held_or_read(&self, h: &H256) -> Option<Cow<'_, PowBlock>> {
        if self.bodyless.contains(h) {
            return None;
        }
        let e = self.entries.get(h)?;
        match self.body_log.as_ref().filter(|l| l.cold.contains(h)) {
            Some(l) => read_block(&l.file, *l.at.get(h)?, h).map(Cow::Owned),
            None => Some(Cow::Borrowed(&e.block)),
        }
    }

    /// The best-chain block at `height`, body included (None: not held).
    pub fn block_at(&self, height: u64) -> Option<Cow<'_, PowBlock>> {
        self.held_or_read(self.best.get(height as usize)?)
    }

    /// Any stored block, best chain or side branch, body included.
    pub fn block_by_hash(&self, h: &H256) -> Option<Cow<'_, PowBlock>> {
        self.held_or_read(h)
    }

    /// Hash of the best-chain block at `height` whose body is held; never reads the disk.
    pub fn hash_at(&self, height: u64) -> Option<H256> {
        let h = *self.best.get(height as usize)?;
        (self.entries.contains_key(&h) && !self.bodyless.contains(&h)).then_some(h)
    }

    /// The best-chain block at `height`, to be read later (without the node lock).
    pub fn block_ref(&self, height: u64) -> Option<BlockRef> {
        let h = *self.best.get(height as usize)?;
        if self.bodyless.contains(&h) {
            return None;
        }
        let e = self.entries.get(&h)?;
        Some(match self.body_log.as_ref().filter(|l| l.cold.contains(&h)) {
            Some(l) => BlockRef::Stored { file: l.file.clone(), loc: *l.at.get(&h)?, hash: h },
            None => BlockRef::Held(Box::new(e.block.clone())),
        })
    }

    /// Height of the block on disk that holds transaction `txh`, if one does.
    pub(crate) fn cold_tx_height(&self, txh: &H256) -> Option<u64> {
        self.body_log.as_ref()?.txs.get(&tx_key(txh)).map(|h| *h as u64)
    }
}
