//! Committed-block store: compact on-disk log + bounded in-memory window.
//!
//! * `blocks.v2`: append-only records `[u32 LE length][deflate(JSON block)]` (≈ 2× smaller than the
//!   v0.1.0 `blocks.jsonl`, whose hex-encoded ML-DSA signatures dominate).
//! * Memory keeps only the most recent `window` blocks + a height→offset and hash→height index
//!   (≈ 48 bytes per block). Older blocks are read from disk on demand (explorer, P2P sync).
//! * Legacy `blocks.jsonl` is replayed once and renamed to `blocks.jsonl.migrated` (no data loss).
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use veylon_crypto::hash::H256;
use veylon_types::Block;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

pub struct BlockStore {
    path: PathBuf,
    window: usize,
    mem: VecDeque<Block>,
    offsets: Vec<u64>,          // index = height - 1
    by_hash: HashMap<H256, u64>, // hash -> height
    file_len: u64,
}

pub fn encode(b: &Block) -> Vec<u8> {
    let json = serde_json::to_vec(b).expect("block json");
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&json).expect("deflate");
    enc.finish().expect("deflate")
}

pub fn decode(bytes: &[u8]) -> Result<Block, String> {
    let mut json = Vec::new();
    DeflateDecoder::new(bytes).read_to_end(&mut json).map_err(|e| format!("inflate: {e}"))?;
    serde_json::from_slice(&json).map_err(|e| format!("block: {e}"))
}

impl BlockStore {
    pub fn new(path: PathBuf, window: usize) -> BlockStore {
        BlockStore { path, window: window.max(10), mem: VecDeque::new(), offsets: Vec::new(), by_hash: HashMap::new(), file_len: 0 }
    }

    /// Read all records of an existing log (for replay). Truncates a torn final record.
    pub fn read_log(path: &PathBuf) -> Result<Vec<Block>, String> {
        let Ok(mut f) = File::open(path) else { return Ok(vec![]) };
        let mut data = Vec::new();
        f.read_to_end(&mut data).map_err(|e| e.to_string())?;
        let mut out = vec![];
        let mut i = 0usize;
        while i + 4 <= data.len() {
            let n = u32::from_le_bytes(data[i..i + 4].try_into().unwrap()) as usize;
            if i + 4 + n > data.len() {
                break; // torn write at crash: ignore the partial record
            }
            out.push(decode(&data[i + 4..i + 4 + n])?);
            i += 4 + n;
        }
        if i < data.len() {
            let f = OpenOptions::new().write(true).open(path).map_err(|e| e.to_string())?;
            f.set_len(i as u64).map_err(|e| e.to_string())?;
        }
        Ok(out)
    }

    pub fn len(&self) -> u64 {
        self.offsets.len() as u64
    }

    /// Record a committed block (height must be len()+1). `persist=false` when the record is
    /// already on disk (replay); the offset is then taken from the running file length.
    pub fn push(&mut self, b: &Block, persist: bool) {
        let h = b.header.height;
        if h != self.len() + 1 {
            return;
        }
        let rec = encode(b);
        if persist {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
                let mut buf = Vec::with_capacity(rec.len() + 4);
                buf.extend_from_slice(&(rec.len() as u32).to_le_bytes());
                buf.extend_from_slice(&rec);
                let _ = f.write_all(&buf);
            }
        }
        self.offsets.push(self.file_len);
        self.file_len += 4 + rec.len() as u64;
        self.by_hash.insert(b.hash(), h);
        self.mem.push_back(b.clone());
        while self.mem.len() > self.window {
            self.mem.pop_front();
        }
    }

    fn first_mem_height(&self) -> u64 {
        self.mem.front().map(|b| b.header.height).unwrap_or(u64::MAX)
    }

    pub fn get(&self, height: u64) -> Option<Block> {
        if height == 0 || height > self.len() {
            return None;
        }
        let fm = self.first_mem_height();
        if height >= fm {
            return self.mem.get((height - fm) as usize).cloned();
        }
        let off = self.offsets[(height - 1) as usize];
        let mut f = File::open(&self.path).ok()?;
        f.seek(SeekFrom::Start(off)).ok()?;
        let mut lb = [0u8; 4];
        f.read_exact(&mut lb).ok()?;
        let mut rec = vec![0u8; u32::from_le_bytes(lb) as usize];
        f.read_exact(&mut rec).ok()?;
        decode(&rec).ok()
    }

    pub fn get_by_hash(&self, h: &H256) -> Option<Block> {
        self.by_hash.get(h).and_then(|height| self.get(*height))
    }

    pub fn range(&self, from: u64, limit: usize) -> Vec<Block> {
        let from = from.max(1);
        (from..=self.len()).take(limit).filter_map(|h| self.get(h)).collect()
    }

    pub fn latest(&self, n: usize) -> Vec<Block> {
        let top = self.len();
        (top.saturating_sub(n as u64) + 1..=top).rev().filter_map(|h| self.get(h)).collect()
    }

    pub fn disk_bytes(&self) -> u64 {
        self.file_len
    }
    pub fn mem_blocks(&self) -> usize {
        self.mem.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veylon_types::{BlockHeader, QC};

    fn blk(h: u64) -> Block {
        Block {
            header: BlockHeader { chain_id: "t".into(), protocol_version: 1, height: h, view: h, parent: [h as u8; 32], justify: QC::genesis([0; 32]), proposer: 0, tx_root: [0; 32], timestamp_ms: h },
            txs: vec![],
            proposer_sig: vec![7u8; 3309],
        }
    }

    #[test]
    fn window_disk_and_reload() {
        let dir = std::env::temp_dir().join(format!("qv-store-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("blocks.v2");
        let _ = std::fs::remove_file(&p);
        let mut s = BlockStore::new(p.clone(), 10);
        for h in 1..=50 {
            s.push(&blk(h), true);
        }
        assert_eq!(s.mem_blocks(), 10);
        assert_eq!(s.get(3).unwrap().header.height, 3); // from disk
        assert_eq!(s.get(45).unwrap().header.height, 45); // from memory
        assert_eq!(s.get_by_hash(&blk(7).hash()).unwrap().header.height, 7);
        assert_eq!(s.range(48, 10).len(), 3);
        assert_eq!(s.latest(2)[0].header.height, 50);
        // torn final record is dropped on reload
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(&[200, 0, 0, 0, 1, 2]).unwrap();
        let all = BlockStore::read_log(&p).unwrap();
        assert_eq!(all.len(), 50);
        let mut s2 = BlockStore::new(p.clone(), 10);
        for b in &all {
            s2.push(b, false);
        }
        assert_eq!(s2.get(1).unwrap().header.height, 1);
        assert!(s.disk_bytes() < 50 * 3309); // compressed
        let _ = std::fs::remove_dir_all(&dir);
    }
}
