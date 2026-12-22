//! Rateless Holographic Fountain Coding (Random Linear Network Coding over `GF(2^8)`).
//!
//! Splits any payload into `K` source blocks and emits an unbounded stream of linear-combination
//! droplets using deterministic BLAKE3-derived `GF(2^8)` coefficients (AES/Rijndael polynomial
//! `x^8 + x^4 + x^3 + x + 1`, `0x11b`).
//!
//! Key properties:
//! - **Rateless:** an encoder can generate arbitrarily many droplets without a fixed `N-of-K` cap.
//! - **Peer-to-Peer Recoding (`recode_droplets`):** any relay or viewer holding `>= 2` droplets
//!   can recombine them into brand-new valid droplets without decoding the original payload.
//! - **Exact Reconstruction:** once any `K` linearly independent droplets arrive, Gaussian
//!   elimination over `GF(2^8)` recovers the exact original bytes and verifies the BLAKE3
//!   payload commitment.

use serde::{Deserialize, Serialize};

use crate::error::CapsuleError;
use crate::manifest::Hash;

const CTX_RLNC_PAYLOAD: &str = "Veylon/RLNC/Payload/v1";
const CTX_RLNC_COEFFS: &str = "Veylon/RLNC/Coeffs/v1";
const CTX_RLNC_RECODE: &str = "Veylon/RLNC/RecodeWeights/v1";

/// Maximum number of source blocks per RLNC fountain object.
pub const MAX_FOUNTAIN_BLOCKS: u16 = 256;

/// Multiplication in `GF(2^8)` modulo the AES/Rijndael irreducible polynomial `0x11b`.
#[inline]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    acc
}

/// Multiplicative inverse in `GF(2^8)` (`a^254`). Returns `0` for input `0`.
#[inline]
pub fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // In GF(2^8)*, |G| = 255, so a^(-1) = a^254 = a^(2 + 4 + 8 + 16 + 32 + 64 + 128).
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf256_mul(result, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Compute the canonical BLAKE3 commitment over an original payload for RLNC verification.
pub fn compute_fountain_commitment(data: &[u8]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key(CTX_RLNC_PAYLOAD);
    h.update(&(data.len() as u64).to_le_bytes());
    h.update(data);
    *h.finalize().as_bytes()
}

/// A single rateless RLNC droplet carrying a linear combination of `block_count` source blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FountainDroplet {
    /// Epoch identifier scoping this fountain coding session.
    pub epoch: u64,
    /// Number of equal-sized source blocks `K` (`1..=256`).
    pub block_count: u16,
    /// Exact original unpadded payload length in bytes.
    pub orig_len: u64,
    /// Length-`K` coefficient vector over `GF(2^8)`.
    pub coeffs: Vec<u8>,
    /// Encoded linear combination of the `K` source blocks.
    pub payload: Vec<u8>,
    /// BLAKE3 commitment to the original unpadded payload.
    pub commitment: Hash,
}

impl FountainDroplet {
    /// Approximate memory footprint of this droplet in bytes.
    pub fn approx_size_bytes(&self) -> usize {
        self.coeffs.len() + self.payload.len() + 64
    }
}

/// Rateless RLNC Fountain encoder over `GF(2^8)`.
#[derive(Debug, Clone)]
pub struct FountainEncoder {
    epoch: u64,
    block_count: u16,
    orig_len: u64,
    block_size: usize,
    blocks: Vec<Vec<u8>>,
    commitment: Hash,
}

impl FountainEncoder {
    /// Partition `data` into `block_count` equal-sized source blocks (zero-padded as needed).
    pub fn new(data: &[u8], block_count: u16, epoch: u64) -> Result<Self, CapsuleError> {
        if block_count == 0 || block_count > MAX_FOUNTAIN_BLOCKS {
            return Err(CapsuleError::InvalidParams(format!(
                "block_count {block_count} must be in 1..={MAX_FOUNTAIN_BLOCKS}"
            )));
        }
        let k = usize::from(block_count);
        let block_size = data.len().div_ceil(k).max(1);
        let mut blocks = Vec::with_capacity(k);
        for i in 0..k {
            let start = i.saturating_mul(block_size);
            let mut blk = vec![0u8; block_size];
            if start < data.len() {
                let end = (start + block_size).min(data.len());
                blk[..(end - start)].copy_from_slice(&data[start..end]);
            }
            blocks.push(blk);
        }
        let commitment = compute_fountain_commitment(data);
        Ok(Self {
            epoch,
            block_count,
            orig_len: data.len() as u64,
            block_size,
            blocks,
            commitment,
        })
    }

    /// Epoch identifier for this encoder.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Number of source blocks `K`.
    pub fn block_count(&self) -> u16 {
        self.block_count
    }

    /// Block size in bytes of every emitted droplet payload.
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// BLAKE3 commitment of the original payload.
    pub fn commitment(&self) -> Hash {
        self.commitment
    }

    /// Deterministically emit a `FountainDroplet` for any `droplet_id` (`0, 1, 2, ...`).
    pub fn emit_droplet(&self, droplet_id: u64) -> FountainDroplet {
        let k = usize::from(self.block_count);
        let mut coeffs = vec![0u8; k];
        let mut h = blake3::Hasher::new_derive_key(CTX_RLNC_COEFFS);
        h.update(&self.commitment);
        h.update(&self.epoch.to_le_bytes());
        h.update(&droplet_id.to_le_bytes());
        h.finalize_xof().fill(&mut coeffs);
        if coeffs.iter().all(|&c| c == 0) {
            coeffs[0] = 1;
        }

        let mut payload = vec![0u8; self.block_size];
        for (i, &c) in coeffs.iter().enumerate() {
            if c == 0 {
                continue;
            }
            let blk = &self.blocks[i];
            for (dst, &src) in payload.iter_mut().zip(blk.iter()) {
                *dst ^= gf256_mul(c, src);
            }
        }

        FountainDroplet {
            epoch: self.epoch,
            block_count: self.block_count,
            orig_len: self.orig_len,
            coeffs,
            payload,
            commitment: self.commitment,
        }
    }
}

/// Peer-to-peer RLNC recoding: combine `>= 2` droplets into a brand-new valid droplet
/// over `GF(2^8)` without decoding the original payload.
pub fn recode_droplets(
    droplets: &[&FountainDroplet],
    recode_seed: &[u8; 32],
) -> Result<FountainDroplet, CapsuleError> {
    if droplets.len() < 2 {
        return Err(CapsuleError::InvalidParams(
            "recode_droplets requires at least 2 input droplets".to_string(),
        ));
    }
    let first = droplets[0];
    let k = usize::from(first.block_count);
    let block_size = first.payload.len();
    if k == 0 || k > usize::from(MAX_FOUNTAIN_BLOCKS) || block_size == 0 {
        return Err(CapsuleError::InvalidParams(
            "invalid droplet dimensions".to_string(),
        ));
    }
    for d in droplets {
        if d.epoch != first.epoch
            || d.block_count != first.block_count
            || d.orig_len != first.orig_len
            || d.commitment != first.commitment
            || d.coeffs.len() != k
            || d.payload.len() != block_size
        {
            return Err(CapsuleError::InvalidParams(
                "all recoded droplets must belong to the same fountain object".to_string(),
            ));
        }
    }

    for attempt in 0u32..16 {
        let mut weights = vec![0u8; droplets.len()];
        let mut h = blake3::Hasher::new_derive_key(CTX_RLNC_RECODE);
        h.update(recode_seed);
        h.update(&first.commitment);
        h.update(&first.epoch.to_le_bytes());
        h.update(&attempt.to_le_bytes());
        h.finalize_xof().fill(&mut weights);
        for w in &mut weights {
            if *w == 0 {
                *w = 1;
            }
        }

        let mut new_coeffs = vec![0u8; k];
        let mut new_payload = vec![0u8; block_size];
        for (&w, d) in weights.iter().zip(droplets.iter()) {
            for (dst, &src) in new_coeffs.iter_mut().zip(d.coeffs.iter()) {
                *dst ^= gf256_mul(w, src);
            }
            for (dst, &src) in new_payload.iter_mut().zip(d.payload.iter()) {
                *dst ^= gf256_mul(w, src);
            }
        }

        if new_coeffs.iter().any(|&c| c != 0) {
            return Ok(FountainDroplet {
                epoch: first.epoch,
                block_count: first.block_count,
                orig_len: first.orig_len,
                coeffs: new_coeffs,
                payload: new_payload,
                commitment: first.commitment,
            });
        }
    }

    Err(CapsuleError::InvalidParams(
        "failed to produce non-zero recoded droplet (input droplets canceled out)".to_string(),
    ))
}

/// Incremental `GF(2^8)` Gaussian elimination decoder for rateless `FountainDroplet`s.
#[derive(Debug, Clone)]
pub struct FountainDecoder {
    epoch: u64,
    block_count: u16,
    orig_len: u64,
    block_size: usize,
    commitment: Hash,
    /// Pivot rows indexed by pivot column `0..K`.
    pivots: Vec<Option<(Vec<u8>, Vec<u8>)>>,
    rank: usize,
}

impl FountainDecoder {
    /// Create a decoder initialized with the expected fountain metadata.
    pub fn new(
        block_count: u16,
        orig_len: u64,
        block_size: usize,
        commitment: Hash,
        epoch: u64,
    ) -> Result<Self, CapsuleError> {
        if block_count == 0 || block_count > MAX_FOUNTAIN_BLOCKS || block_size == 0 {
            return Err(CapsuleError::InvalidParams(
                "invalid FountainDecoder parameters".to_string(),
            ));
        }
        Ok(Self {
            epoch,
            block_count,
            orig_len,
            block_size,
            commitment,
            pivots: vec![None; usize::from(block_count)],
            rank: 0,
        })
    }

    /// Create a decoder directly from the metadata of the first received `FountainDroplet`.
    pub fn from_droplet_header(d: &FountainDroplet) -> Result<Self, CapsuleError> {
        Self::new(d.block_count, d.orig_len, d.payload.len(), d.commitment, d.epoch)
    }

    /// Number of linearly independent droplets currently absorbed (`0..=K`).
    pub fn rank(&self) -> usize {
        self.rank
    }

    /// Returns true once `K` linearly independent droplets have been absorbed.
    pub fn is_ready(&self) -> bool {
        self.rank == usize::from(self.block_count)
    }

    /// Absorb a `FountainDroplet`. Returns `Ok(true)` if linearly independent and retained,
    /// or `Ok(false)` if linearly dependent and discarded.
    pub fn absorb(&mut self, droplet: &FountainDroplet) -> Result<bool, CapsuleError> {
        let k = usize::from(self.block_count);
        if droplet.epoch != self.epoch
            || droplet.block_count != self.block_count
            || droplet.orig_len != self.orig_len
            || droplet.commitment != self.commitment
            || droplet.coeffs.len() != k
            || droplet.payload.len() != self.block_size
        {
            return Err(CapsuleError::InvalidParams(
                "droplet header does not match FountainDecoder".to_string(),
            ));
        }
        if self.is_ready() {
            return Ok(false);
        }

        let mut row_c = droplet.coeffs.clone();
        let mut row_p = droplet.payload.clone();

        for col in 0..k {
            let factor = row_c[col];
            if factor == 0 {
                continue;
            }
            if let Some((piv_c, piv_p)) = &self.pivots[col] {
                for j in col..k {
                    row_c[j] ^= gf256_mul(factor, piv_c[j]);
                }
                for (dst, &src) in row_p.iter_mut().zip(piv_p.iter()) {
                    *dst ^= gf256_mul(factor, src);
                }
            } else {
                // Normalize pivot row so row_c[col] == 1
                let inv = gf256_inv(factor);
                for c in &mut row_c[col..k] {
                    *c = gf256_mul(*c, inv);
                }
                for b in &mut row_p {
                    *b = gf256_mul(*b, inv);
                }
                self.pivots[col] = Some((row_c, row_p));
                self.rank += 1;
                return Ok(true);
            }
        }

        // Linearly dependent droplet -> discard
        Ok(false)
    }

    /// Solve the full-rank `GF(2^8)` linear system via back-substitution and verify the
    /// BLAKE3 payload commitment.
    pub fn decode(&self) -> Result<Vec<u8>, CapsuleError> {
        let k = usize::from(self.block_count);
        if !self.is_ready() {
            return Err(CapsuleError::Storage(format!(
                "insufficient independent droplets: have {}, need {k}",
                self.rank
            )));
        }

        let mut coeffs: Vec<Vec<u8>> = Vec::with_capacity(k);
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(k);
        for slot in &self.pivots {
            let (c, p) = slot
                .as_ref()
                .ok_or_else(|| CapsuleError::Storage("missing pivot row".to_string()))?;
            coeffs.push(c.clone());
            payloads.push(p.clone());
        }

        // Back-substitution from row k-1 down to 0
        for col in (0..k).rev() {
            let piv_p = payloads[col].clone();
            for row in 0..col {
                let factor = coeffs[row][col];
                if factor == 0 {
                    continue;
                }
                coeffs[row][col] = 0;
                for (dst, &src) in payloads[row].iter_mut().zip(piv_p.iter()) {
                    *dst ^= gf256_mul(factor, src);
                }
            }
        }

        let mut out = Vec::with_capacity(k * self.block_size);
        for blk in payloads {
            out.extend_from_slice(&blk);
        }
        let target_len = usize::try_from(self.orig_len).map_err(|_| {
            CapsuleError::InvalidParams("orig_len exceeds usize::MAX".to_string())
        })?;
        if target_len > out.len() {
            return Err(CapsuleError::InvalidProof(
                "decoded buffer shorter than orig_len".to_string(),
            ));
        }
        out.truncate(target_len);

        if compute_fountain_commitment(&out) != self.commitment {
            return Err(CapsuleError::InvalidProof(
                "RLNC decoded payload failed BLAKE3 commitment check (tampered droplet)".to_string(),
            ));
        }

        Ok(out)
    }
}
