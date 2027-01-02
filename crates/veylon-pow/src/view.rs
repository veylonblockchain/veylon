//! The QV-RAM state view on the wire: how a miner takes the note commitments from a node without
//! downloading the whole list again for every new view. Not a consensus rule: the miner checks the
//! list it holds against the id of the view, so it does not have to trust the node that sent it.
//!
//! The view only grows, so a miner that holds the first N entries asks for the entries from N on.
use crate::ram::H256;

/// A binary answer starts with this (a JSON answer starts with `{`).
const MAGIC: &[u8; 4] = b"VSV1";
const HEADER: usize = 4 + 32 + 4 + 4;
/// Entries one answer carries when the miner asks for the list in parts (1 MiB).
pub const CHUNK: usize = 32_768;

/// Short id of a state view.
pub fn state_id(state: &[H256]) -> H256 {
    let mut h = blake3::Hasher::new();
    h.update(b"qv-ram-state-view");
    for c in state {
        h.update(c);
    }
    *h.finalize().as_bytes()
}

/// The entries of one answer: `[after, after + limit)` of a view of `total` entries.
pub fn range(total: usize, after: usize, limit: usize) -> std::ops::Range<usize> {
    let from = after.min(total);
    from..from.saturating_add(limit.max(1)).min(total)
}

/// One binary answer: magic, id of the whole view, its length, the first entry sent, the entries.
pub fn encode(id: &H256, total: usize, after: usize, entries: &[H256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + entries.len() * 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(id);
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(&(after as u32).to_le_bytes());
    for e in entries {
        out.extend_from_slice(e);
    }
    out
}

pub struct Part {
    pub id: H256,
    pub total: usize,
    pub after: usize,
    pub entries: Vec<H256>,
}

/// `None`: not a binary answer (a node that does not know it sends JSON).
pub fn decode(b: &[u8]) -> Option<Part> {
    if b.len() < HEADER || &b[..4] != MAGIC || (b.len() - HEADER) % 32 != 0 {
        return None;
    }
    let number = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]) as usize;
    let mut id = [0u8; 32];
    id.copy_from_slice(&b[4..36]);
    let entries = b[HEADER..].chunks_exact(32).map(|c| {
        let mut e = [0u8; 32];
        e.copy_from_slice(c);
        e
    });
    Some(Part { id, total: number(36), after: number(40), entries: entries.collect() })
}

/// What a miner holds of the view between two answers.
#[derive(Default)]
pub struct ViewSync {
    have: Vec<H256>,
    started_over: bool,
}

impl ViewSync {
    pub fn with(have: Vec<H256>) -> ViewSync {
        ViewSync { have, started_over: false }
    }

    /// The entries held so far: ask the node for the ones after them.
    pub fn len(&self) -> usize {
        self.have.len()
    }

    pub fn is_empty(&self) -> bool {
        self.have.is_empty()
    }

    pub fn entries(&self) -> &[H256] {
        &self.have
    }

    /// The query of the next request (without the `?`).
    pub fn query(&self) -> String {
        format!("after={}&limit={CHUNK}&bin=1", self.have.len())
    }

    /// Take one part. `Ok(Some(list))`: the view with this id is complete and checked. `Ok(None)`: ask again.
    pub fn part(&mut self, p: Part) -> Result<Option<Vec<H256>>, String> {
        if p.total > (u32::MAX / 64) as usize || p.entries.len() > p.total {
            return Err("unreadable state from node".into());
        }
        // the part that continues what is held; a node behind us sends nothing and the start of our list is its view
        let continues = p.after == self.have.len();
        if continues {
            self.have.extend_from_slice(&p.entries);
        } else if !(p.after == p.total && p.total < self.have.len()) {
            return Err("the node sent another part of the state than asked".into());
        }
        if self.have.len() < p.total {
            if p.entries.is_empty() {
                return Err("the node sent no state".into());
            }
            return Ok(None);
        }
        if state_id(&self.have[..p.total]) == p.id {
            self.have.truncate(p.total);
            self.started_over = false;
            return Ok(Some(self.have.clone()));
        }
        // what we held is not the start of this view (or the node lied): once from the beginning
        self.have.clear();
        if std::mem::replace(&mut self.started_over, true) {
            self.started_over = false;
            return Err("the state from this node does not match its id".into());
        }
        Ok(None)
    }

    /// Take a whole list (a node that does not send parts).
    pub fn whole(&mut self, id: &H256, list: Vec<H256>) -> Result<Vec<H256>, String> {
        if state_id(&list) != *id {
            return Err("the state from this node does not match its id".into());
        }
        self.have = list.clone();
        self.started_over = false;
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(n: usize) -> Vec<H256> {
        (0..n).map(|i| *blake3::hash(&(i as u64).to_le_bytes()).as_bytes()).collect()
    }

    /// What an honest node answers for a view `v`.
    fn answer(v: &[H256], after: usize, limit: usize) -> Part {
        let r = range(v.len(), after, limit);
        let bytes = encode(&state_id(v), v.len(), r.start, &v[r]);
        decode(&bytes).expect("binary answer")
    }

    fn sync(s: &mut ViewSync, v: &[H256], limit: usize) -> (Vec<H256>, usize) {
        let mut sent = 0;
        for _ in 0..1000 {
            let p = answer(v, s.len(), limit);
            sent += p.entries.len();
            if let Some(out) = s.part(p).unwrap() {
                return (out, sent);
            }
        }
        panic!("never complete");
    }

    #[test]
    fn a_new_view_costs_only_the_new_entries() {
        let all = list(1000);
        let mut s = ViewSync::default();
        let (got, sent) = sync(&mut s, &all[..900], 128);
        assert_eq!((got.as_slice(), sent), (&all[..900], 900));
        let (got, sent) = sync(&mut s, &all, 128);
        assert_eq!((got.as_slice(), sent), (all.as_slice(), 100), "only the entries added since");
        // another node that is one view behind: nothing to download
        let (got, sent) = sync(&mut s, &all[..900], 128);
        assert_eq!((got.as_slice(), sent), (&all[..900], 0));
    }

    #[test]
    fn a_wrong_start_is_thrown_away_and_a_lying_node_is_refused() {
        let all = list(300);
        let mut s = ViewSync::with(list(1000)[700..900].to_vec()); // 200 entries of something else
        let (got, _) = sync(&mut s, &all, 64);
        assert_eq!(got, all);
        // a node whose entries never match the id it names
        let mut s = ViewSync::default();
        let lie = |s: &ViewSync| {
            let mut p = answer(&all, s.len(), 1000);
            p.id = [9; 32];
            p
        };
        assert!(s.part(lie(&s)).unwrap().is_none(), "first mismatch: once from the beginning");
        assert!(s.part(lie(&s)).is_err());
        // an answer that is not the part asked for, or one that brings nothing
        let mut s = ViewSync::default();
        assert!(s.part(answer(&all, 10, 10)).is_err());
        assert!(s.part(Part { id: state_id(&all), total: 300, after: 0, entries: vec![] }).is_err());
    }

    #[test]
    fn the_wire_format_and_a_whole_list() {
        let v = list(3);
        let b = encode(&state_id(&v), 3, 1, &v[1..]);
        assert_eq!(b.len(), 44 + 64);
        let p = decode(&b).unwrap();
        assert_eq!((p.id, p.total, p.after, p.entries.as_slice()), (state_id(&v), 3, 1, &v[1..]));
        assert!(decode(b"{\"state_id\":\"aa\",\"state\":[]}").is_none());
        assert!(decode(&b[..b.len() - 1]).is_none(), "cut short");
        assert_eq!(range(10, 4, 3), 4..7);
        assert_eq!(range(10, 20, 3), 10..10);
        assert_eq!(range(10, 0, usize::MAX), 0..10);
        let mut s = ViewSync::default();
        assert!(s.whole(&[0; 32], v.clone()).is_err());
        assert_eq!(s.whole(&state_id(&v), v.clone()).unwrap(), v);
    }
}
