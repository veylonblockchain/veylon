//! Strict structural pre-check of a serialized winterfell 0.13 proof, run BEFORE handing
//! untrusted bytes to winterfell's deserializer.
//!
//! winterfell's generic Vec<T> deserializer (and BatchMerkleProof::read_from) call
//! Vec::with_capacity(len) with a length read from the input, so a single flipped bit in a
//! length prefix can request terabytes and abort the whole node process (found by
//! stark_verifier_fuzz_every_byte). This walker checks every length prefix against the bytes
//! actually remaining, and that the proof is consumed exactly, so no attacker-controlled
//! length can reach an allocation.

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

type R<T> = Result<T, &'static str>;

impl<'a> Rd<'a> {
    fn new(b: &'a [u8], p: usize) -> Self {
        Rd { b, p }
    }
    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.p)
    }
    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if n > self.remaining() {
            return Err("length prefix exceeds proof size");
        }
        let s = &self.b[self.p..self.p + n];
        self.p += n;
        Ok(s)
    }
    fn u8(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> R<usize> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as usize)
    }
    fn u32(&mut self) -> R<usize> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// winter-utils vint64 'usize' encoding
    fn usize(&mut self) -> R<usize> {
        let first = *self.b.get(self.p).ok_or("unexpected end of proof")?;
        let len = first.trailing_zeros() as usize + 1;
        let v = if len == 9 {
            self.take(1)?;
            u64::from_le_bytes(self.take(8)?.try_into().unwrap())
        } else {
            let mut e = [0u8; 8];
            e[..len].copy_from_slice(self.take(len)?);
            u64::from_le_bytes(e) >> len
        };
        usize::try_from(v).map_err(|_| "length too large")
    }
    fn vec_u8(&mut self) -> R<&'a [u8]> {
        let n = self.usize()?;
        self.take(n)
    }
}

/// BatchMerkleProof<Blake3_256>: depth u8, usize #vectors, each Vec<[u8; 32]>.
fn check_batch_merkle_proof(b: &[u8]) -> R<()> {
    let mut r = Rd::new(b, 0);
    let depth = r.u8()?;
    if depth == 0 || depth > 32 {
        return Err("bad Merkle proof depth");
    }
    let nv = r.usize()?;
    if nv > r.remaining() {
        return Err("bad Merkle node vector count");
    }
    for _ in 0..nv {
        let n = r.usize()?;
        r.take(n.checked_mul(32).ok_or("overflow")?)?;
    }
    if r.remaining() != 0 {
        return Err("trailing bytes in Merkle proof");
    }
    Ok(())
}

/// Walk the full proof layout after the (already checked) fixed context prefix.
/// Salted multiproof (salted.rs): usize #salts, 32 bytes each, then a BatchMerkleProof.
fn check_vc_proof(b: &[u8], salted: bool) -> R<()> {
    if !salted {
        return check_batch_merkle_proof(b);
    }
    let mut r = Rd::new(b, 0);
    let n = r.usize()?;
    r.take(n.checked_mul(32).ok_or("overflow")?)?;
    check_batch_merkle_proof(&b[r.p..])
}

pub fn check_proof_framing(proof: &[u8], ctx_len: usize, max_queries: usize, salted: bool) -> R<()> {
    let mut r = Rd::new(proof, ctx_len);
    let nq = r.u8()? as usize;
    if nq == 0 || nq > max_queries {
        return Err("bad number of unique queries");
    }
    let n = r.u16()?; // commitments
    r.take(n)?;
    for _ in 0..2 {
        // main-trace queries, then constraint-evaluation queries
        r.vec_u8()?;
        check_vc_proof(r.vec_u8()?, salted)?;
    }
    for _ in 0..2 {
        // out-of-domain frame: trace states, quotient evaluations; each starts with
        // frame_size, which winterfell assert!s to be 2 (a panic, not an error)
        let n = r.u16()?;
        let blob = r.take(n)?;
        if blob.first() != Some(&2) {
            return Err("bad OOD frame size");
        }
    }
    let layers = r.u8()?;
    if layers > 16 {
        return Err("too many FRI layers");
    }
    for _ in 0..layers {
        let n = r.u32()?;
        r.take(n)?;
        let n = r.u32()?;
        check_vc_proof(r.take(n)?, salted)?;
    }
    let n = r.u16()?; // FRI remainder
    r.take(n)?;
    if r.u8()? != 0 {
        // log2(#partitions); veylon proofs use a single partition (winter-fri divides by the
        // partition count while remapping positions)
        return Err("unsupported FRI partitioning");
    }
    r.u64()?; // grinding nonce
    if r.remaining() != 0 {
        return Err("trailing bytes after proof");
    }
    Ok(())
}
