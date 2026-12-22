//! Rescue-Prime permutation over the 128-bit STARK field (p = 2^128 - 45*2^40 + 1).
//!
//! This is the arithmetization-friendly hash used for v1 note commitments, so that a
//! Winterfell STARK can prove "commitment cm opens to a 64-bit value v" inside the circuit
//! (see crates/veylon-proof/src/stark.rs).
//!
//! Parameters (documented, not independently cryptanalysed for this exact instantiation):
//! - state width m = 6 (rate 4, capacity 2), alpha = 3 (gcd(3, p-1) = 1), inverse alpha =
//!   3^-1 mod (p-1)
//! - 15 rounds; each round = S-box, MDS, constants, inverse S-box, MDS, constants
//!   (the Winterfell Rescue example uses 7 rounds for m = 4, alpha = 3; we use ~2x margin)
//! - MDS: 6x6 Cauchy matrix M[i][j] = 1 / (i - (6 + j)), which is MDS by construction
//! - round constants: BLAKE3 XOF (derive_key "veylon.rescue-prime.f128.w6.r15.v1"),
//!   126-bit chunks (nothing-up-my-sleeve)
//! - digest = first two state elements (2 x 128 bits) -> 32 bytes little-endian
//!
//! Collision resistance of the sponge is bounded by the 2-element capacity (~128 bits).
use std::sync::OnceLock;
pub use winter_math::fields::f128::BaseElement as Felt;
use winter_math::{FieldElement, StarkField};

pub const WIDTH: usize = 6;
pub const ROUNDS: usize = 15;
/// Trace rows per permutation in the STARK (15 round transitions + 1 boundary row).
pub const CYCLE: usize = 16;
/// Capacity domain separator for note commitments ("veylon.cm.v1" in ASCII).
pub const DOMAIN_NOTE_CM: u128 = 0x7665796c6f6e2e636d2e7631;

pub struct Params {
    pub mds: [[Felt; WIDTH]; WIDTH],
    pub mds_inv: [[Felt; WIDTH]; WIDTH],
    pub ark1: [[Felt; WIDTH]; ROUNDS],
    pub ark2: [[Felt; WIDTH]; ROUNDS],
    pub inv_alpha: u128,
}

pub fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(build)
}

fn invert(m: &[[Felt; WIDTH]; WIDTH]) -> [[Felt; WIDTH]; WIDTH] {
    let mut a = *m;
    let mut inv = [[Felt::ZERO; WIDTH]; WIDTH];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = Felt::ONE;
    }
    for col in 0..WIDTH {
        let piv = (col..WIDTH).find(|&r| a[r][col] != Felt::ZERO).expect("MDS matrix is invertible");
        a.swap(col, piv);
        inv.swap(col, piv);
        let f = a[col][col].inv();
        for j in 0..WIDTH {
            a[col][j] *= f;
            inv[col][j] *= f;
        }
        for r in 0..WIDTH {
            if r != col && a[r][col] != Felt::ZERO {
                let g = a[r][col];
                for j in 0..WIDTH {
                    let (x, y) = (a[col][j], inv[col][j]);
                    a[r][j] -= g * x;
                    inv[r][j] -= g * y;
                }
            }
        }
    }
    inv
}

#[allow(clippy::needless_range_loop)] // index loops mirror the spec layout; kept as-is for auditability
fn build() -> Params {
    let mut mds = [[Felt::ZERO; WIDTH]; WIDTH];
    for (i, row) in mds.iter_mut().enumerate() {
        for (j, e) in row.iter_mut().enumerate() {
            *e = (Felt::new(i as u128) - Felt::new((WIDTH + j) as u128)).inv();
        }
    }
    let mds_inv = invert(&mds);
    let mut xof = blake3::Hasher::new_derive_key("veylon.rescue-prime.f128.w6.r15.v1").finalize_xof();
    let mut next = || {
        let mut b = [0u8; 16];
        xof.fill(&mut b);
        Felt::new(u128::from_le_bytes(b) & ((1u128 << 126) - 1))
    };
    let mut ark1 = [[Felt::ZERO; WIDTH]; ROUNDS];
    let mut ark2 = [[Felt::ZERO; WIDTH]; ROUNDS];
    for r in 0..ROUNDS {
        for i in 0..WIDTH {
            ark1[r][i] = next();
        }
        for i in 0..WIDTH {
            ark2[r][i] = next();
        }
    }
    // p - 1 = 3q + 1  =>  3 * (2q + 1) = 2(p - 1) + 1  =>  inv_alpha = 2q + 1
    let pm1 = Felt::MODULUS - 1;
    assert_eq!(pm1 % 3, 1, "alpha = 3 must be a permutation");
    let inv_alpha = 2 * (pm1 / 3) + 1;
    Params { mds, mds_inv, ark1, ark2, inv_alpha }
}

pub fn mds_mul(m: &[[Felt; WIDTH]; WIDTH], s: &[Felt; WIDTH]) -> [Felt; WIDTH] {
    let mut out = [Felt::ZERO; WIDTH];
    for i in 0..WIDTH {
        for j in 0..WIDTH {
            out[i] += m[i][j] * s[j];
        }
    }
    out
}

/// One Rescue-Prime round (index k in 0..ROUNDS).
pub fn round(s: &mut [Felt; WIDTH], k: usize) {
    let p = params();
    for x in s.iter_mut() {
        *x = x.cube();
    }
    *s = mds_mul(&p.mds, s);
    for i in 0..WIDTH {
        s[i] += p.ark1[k][i];
    }
    for x in s.iter_mut() {
        *x = x.exp(p.inv_alpha);
    }
    *s = mds_mul(&p.mds, s);
    for i in 0..WIDTH {
        s[i] += p.ark2[k][i];
    }
}

pub fn permute(s: &mut [Felt; WIDTH]) {
    for k in 0..ROUNDS {
        round(s, k);
    }
}

/// Map a 32-byte value to two field elements (two 127-bit little-endian chunks; the top bit
/// of each 16-byte half is dropped so the map is canonical: every element is < 2^127 < p).
pub fn bytes_to_elements(b: &[u8; 32]) -> [Felt; 2] {
    let mask = (1u128 << 127) - 1;
    let lo = u128::from_le_bytes(b[..16].try_into().unwrap()) & mask;
    let hi = u128::from_le_bytes(b[16..].try_into().unwrap()) & mask;
    [Felt::new(lo), Felt::new(hi)]
}

pub fn digest_to_bytes(d: &[Felt; 2]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&d[0].as_int().to_le_bytes());
    out[16..].copy_from_slice(&d[1].as_int().to_le_bytes());
    out
}

/// Inverse of digest_to_bytes; None if either half is not a canonical field element.
pub fn bytes_to_digest(b: &[u8; 32]) -> Option<[Felt; 2]> {
    let lo = u128::from_le_bytes(b[..16].try_into().unwrap());
    let hi = u128::from_le_bytes(b[16..].try_into().unwrap());
    if lo >= Felt::MODULUS || hi >= Felt::MODULUS {
        return None;
    }
    Some([Felt::new(lo), Felt::new(hi)])
}

/// Initial sponge state for a note commitment: rate = [value, inner0, inner1, 0],
/// capacity = [DOMAIN_NOTE_CM, 0].
pub fn note_cm_state(value: u64, inner: &[u8; 32]) -> [Felt; WIDTH] {
    let [i0, i1] = felts(inner);
    [Felt::new(value as u128), i0, i1, Felt::ZERO, Felt::new(DOMAIN_NOTE_CM), Felt::ZERO]
}

/// v1 note commitment: Rescue-Prime(value, inner) -> 32 bytes.
pub fn note_commitment(value: u64, inner: &[u8; 32]) -> [u8; 32] {
    let mut s = note_cm_state(value, inner);
    permute(&mut s);
    digest_to_bytes(&[s[0], s[1]])
}

// ---------------------------------------------------------------------------------------
// Phase 2 (T5): every hash in a shielded spend is Rescue-Prime, so the STARK can open it.
// Domain separation: capacity element 0 carries a per-function ASCII tag, capacity 1 = 0.
// ---------------------------------------------------------------------------------------
/// "veylon.nf.v2"
pub const DOMAIN_NF: u128 = 0x7665796c6f6e2e6e662e7632;
/// "veylon.own.v2"
pub const DOMAIN_OWNER: u128 = 0x7665796c6f6e2e6f776e2e7632;
/// "veylon.inn.v2" (2-permutation sponge: absorb (owner_tag, rho), then r)
pub const DOMAIN_INNER: u128 = 0x7665796c6f6e2e696e6e2e7632;
/// "veylon.mkl.v2" (Merkle 2-to-1 compression)
pub const DOMAIN_MERKLE: u128 = 0x7665796c6f6e2e6d6b6c2e7632;
/// "veylon.rho.v2"
pub const DOMAIN_RHO: u128 = 0x7665796c6f6e2e72686f2e7632;
/// "veylon.emp.v2" (empty Merkle leaf)
pub const DOMAIN_EMPTY: u128 = 0x7665796c6f6e2e656d702e7632;

fn reduce(x: u128) -> Felt {
    Felt::new(if x >= Felt::MODULUS { x - Felt::MODULUS } else { x })
}

/// Map any 32 bytes to two field elements: each 16-byte little-endian half reduced mod p.
/// This is the identity on canonical digests (digest_to_bytes output), so digests can be fed
/// back into later hashes without loss; for arbitrary bytes it is 2^-82-close to injective.
pub fn felts(b: &[u8; 32]) -> [Felt; 2] {
    let lo = u128::from_le_bytes(b[..16].try_into().unwrap());
    let hi = u128::from_le_bytes(b[16..].try_into().unwrap());
    [reduce(lo), reduce(hi)]
}

/// One-permutation 4-to-2 hash with domain separation: RP([a0, a1, b0, b1 | dom, 0])[0..2].
pub fn hash4(dom: u128, a: [Felt; 2], b: [Felt; 2]) -> [Felt; 2] {
    let mut s = [a[0], a[1], b[0], b[1], Felt::new(dom), Felt::ZERO];
    permute(&mut s);
    [s[0], s[1]]
}

/// owner_tag = RP_own(ask, nk)
pub fn owner_tag(ask: &[u8; 32], nk: &[u8; 32]) -> [u8; 32] {
    digest_to_bytes(&hash4(DOMAIN_OWNER, felts(ask), felts(nk)))
}
/// nf = RP_nf(nk, rho)
pub fn nullifier(nk: &[u8; 32], rho: &[u8; 32]) -> [u8; 32] {
    digest_to_bytes(&hash4(DOMAIN_NF, felts(nk), felts(rho)))
}
/// inner = sponge_inner(owner_tag, rho ; r): perm([owner, rho | D, 0]), add r to rate[0..2], perm.
pub fn inner_elems(owner: [Felt; 2], rho: [Felt; 2], r: [Felt; 2]) -> [Felt; 2] {
    let mut s = [owner[0], owner[1], rho[0], rho[1], Felt::new(DOMAIN_INNER), Felt::ZERO];
    permute(&mut s);
    s[0] += r[0];
    s[1] += r[1];
    permute(&mut s);
    [s[0], s[1]]
}
pub fn inner(owner: &[u8; 32], rho: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    digest_to_bytes(&inner_elems(felts(owner), felts(rho), felts(r)))
}
/// Merkle node = RP_mkl(left, right)
pub fn merkle_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    digest_to_bytes(&hash4(DOMAIN_MERKLE, felts(l), felts(r)))
}
/// rho of output j = RP_rho(first_nf, (j, 0))
pub fn derive_rho(first_nf: &[u8; 32], idx: u32) -> [u8; 32] {
    digest_to_bytes(&hash4(DOMAIN_RHO, felts(first_nf), [Felt::from(idx as u64), Felt::ZERO]))
}
/// Empty Merkle leaf = RP_emp(0, 0)
pub fn empty_leaf() -> [u8; 32] {
    digest_to_bytes(&hash4(DOMAIN_EMPTY, [Felt::ZERO; 2], [Felt::ZERO; 2]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn felts_is_identity_on_digests_and_domains_separate() {
        let d = hash4(DOMAIN_NF, [Felt::new(1), Felt::new(2)], [Felt::new(3), Felt::new(4)]);
        assert_eq!(felts(&digest_to_bytes(&d)), d);
        assert_eq!(felts(&[0xff; 32])[0].as_int(), u128::MAX - Felt::MODULUS);
        let (a, b) = ([5u8; 32], [6u8; 32]);
        let all = [owner_tag(&a, &b), nullifier(&a, &b), merkle_node(&a, &b), inner(&a, &b, &[0; 32])];
        for i in 0..all.len() {
            for j in 0..i {
                assert_ne!(all[i], all[j]);
            }
        }
        assert_ne!(inner(&a, &b, &[0; 32]), inner(&a, &b, &[1; 32]));
        assert_ne!(derive_rho(&a, 0), derive_rho(&a, 1));
    }

    

    #[test]
    fn mds_inverse_and_inverse_sbox_are_correct() {
        let p = params();
        let x = [Felt::new(1), Felt::new(2), Felt::new(3), Felt::new(4), Felt::new(5), Felt::new(6)];
        assert_eq!(mds_mul(&p.mds_inv, &mds_mul(&p.mds, &x)), x);
        let y = Felt::new(0xdead_beef_1234_5678_9abc);
        assert_eq!(y.cube().exp(p.inv_alpha), y);
        assert_eq!(y.exp(p.inv_alpha).cube(), y);
    }

    #[test]
    fn commitment_binds_value_and_inner() {
        let inner = [7u8; 32];
        let a = note_commitment(100, &inner);
        assert_eq!(a, note_commitment(100, &inner));
        assert_ne!(a, note_commitment(101, &inner));
        assert_ne!(a, note_commitment(100, &[8u8; 32]));
        assert_eq!(digest_to_bytes(&bytes_to_digest(&a).unwrap()), a);
        assert!(bytes_to_digest(&[0xff; 32]).is_none());
    }
}
