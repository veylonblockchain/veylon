//! Zero-knowledge Winterfell STARK for Veylon shielded transfers (proof system
//! "veylon-stark-v3-zk"). Mainnet v2.0.0 genesis enables shielded transactions (owner decision 2026-12-12, no external audit).
//!
//! Same relation and same Rescue-Prime circuit as "veylon-stark-v2-rp128" (stark.rs), plus
//! witness hiding built INSIDE the AIR, because winterfell 0.13's Prover/verifier has no native
//! zero-knowledge mode (no trace randomizer rows, no composition / DEEP masking polynomial,
//! unsalted Merkle leaves). See docs/REAL-STARK-PLAN.md for the full argument and its limits.
//!
//! 1. Free randomizer rows: every constraint except the cycle wiring is multiplied by a public
//!    full-length selector 'act' that is 1 only on the active cycles 1..=164 (rows 16..2639).
//!    The 1472 padding rows (cycle 0 and cycles 165..255) are therefore unconstrained and are
//!    filled with fresh uniform field elements in EVERY column (except the 5 cells of row 2640
//!    that the last active transition pins: BAL and the 4 registers). The balance assertions
//!    move to rows 16 and 2640. For any set of k <= 1400 evaluation points outside the trace
//!    domain, the map (random cells) -> (column evaluations) is a Cauchy matrix, hence full rank,
//!    so trace openings (28 queries, OOD z and z*g, and the neighbour rows the composition
//!    openings depend on) are uniform and independent of the witness.
//! 2. Composition masking: columns M1..M4 are uniform random and W = sum_k a_k^4 * M_k row by
//!    row (a_k: public pseudo-random full-length periodic columns). The degree-5 constraint
//!    sum_k a_k^4 M_k - W = 0 adds alpha * Q(M) to the composition polynomial, where Q is a
//!    linear function of 4*4096 random field elements of degree <= 16380, i.e. it spans the
//!    whole 4-segment composition space: the opened segment values h_i(x_q), h_i(z) are masked.
//! 3. DEEP / FRI masking: column M0 is uniform random and unconstrained; its DEEP terms add a
//!    uniformly random polynomial of degree <= n-2 to the FRI input, so FRI layer values and the
//!    remainder are independent of the witness.
//! 4. Salted Merkle commitments (salted.rs): leaf = BLAKE3(row_digest || 32-byte OS-RNG salt).
//! 5. Every proof uses fresh OS randomness: proofs of the same statement never repeat.
//!
//! Honest limits: (2) and the extension-field part of (1) rest on generic full-rank arguments,
//! not on a machine-checked or peer-reviewed proof; the ZK is honest-verifier statistical ZK in
//! the random-oracle model as sketched in REAL-STARK-PLAN.md, pending the T12 external audit.
//! Public inputs (n_in, n_out, fee, public_out, nullifiers, anchor, output commitments) are
//! public by design and are not hidden.
use crate::{check_relation, InputWitness, ShieldedProofSystem, Statement, Witness, MAX_INPUTS, MAX_OUTPUTS};
pub use crate::stark::PubInputs;
use veylon_crypto::hash::random32;
use veylon_crypto::merkle::TREE_DEPTH;
use veylon_crypto::rescue::{
    self, felts, Felt, CYCLE, DOMAIN_INNER, DOMAIN_MERKLE, DOMAIN_NF, DOMAIN_NOTE_CM, DOMAIN_OWNER, DOMAIN_RHO, ROUNDS,
    WIDTH,
};
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin},
    math::FieldElement,
    matrix::ColMatrix,
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, FieldExtension, PartitionOptions,
    Proof, ProofOptions, Prover, StarkDomain, TraceInfo, TracePolyTable, TraceTable,
    TransitionConstraintDegree,
};

pub const STARK_ID: &str = "veylon-stark-v3-zk";
pub const NUM_CYCLES: usize = 256;
pub const TRACE_LEN: usize = NUM_CYCLES * CYCLE;
pub const TRACE_WIDTH: usize = 24;
/// First row after the last active cycle (165 cycles: 1 padding + 4 inputs + 4 outputs).
pub const ACTIVE_END: usize = (1 + MAX_INPUTS * IN_SLOT + MAX_OUTPUTS * OUT_SLOT) * CYCLE;
pub const M0: usize = 18; // DEEP/FRI mask column (unconstrained)
pub const M1: usize = 19; // M1..M4 composition mask columns
pub const WM: usize = 23; // W = sum a_k^4 M_k
pub const IN_SLOT: usize = 5 + TREE_DEPTH;
pub const OUT_SLOT: usize = 4;
const B: usize = WIDTH; // first nibble bit column
const ACC: usize = 10;
const V: usize = 11;
const BAL: usize = 12;
const BIT: usize = 13;
const R: usize = 14; // r0..r3
const NUM_CONSTRAINTS: usize = 27;
const NP16: usize = 3 + 2 * WIDTH; // number of period-16 periodic columns
// full-length selector indexes (after the period-16 columns)
const S_NF: usize = 0;
const S_OWN: usize = 1;
const S_IN1: usize = 2;
const S_IN1O: usize = 3;
const S_IN2: usize = 4;
const S_CM: usize = 5;
const S_MK: usize = 6;
const S_SGN: usize = 7;
const NSEL: usize = 8;
const ACT: usize = NP16 + NSEL; // index of the 'act' periodic column
const AM: usize = ACT + 1; // a_1..a_4

/// Public pseudo-random mask multipliers a_k(row) (fixed by the AIR, derived by hashing).
fn mask_multipliers() -> &'static Vec<Vec<Felt>> {
    static M: std::sync::OnceLock<Vec<Vec<Felt>>> = std::sync::OnceLock::new();
    M.get_or_init(|| {
        (0..4u64)
            .map(|k| {
                (0..TRACE_LEN as u64)
                    .map(|i| {
                        let h = veylon_crypto::hash::hash("veylon.stark.v3.zk.mask", &[&k.to_le_bytes(), &i.to_le_bytes()]);
                        Felt::new(u128::from_le_bytes(h[..16].try_into().unwrap()))
                    })
                    .collect()
            })
            .collect()
    })
}

fn rfe() -> Felt {
    Felt::new(u128::from_le_bytes(random32()[..16].try_into().unwrap()))
}

/// Security parameters (fixed; the verifier accepts ONLY this exact option set).
pub const NUM_QUERIES: usize = 28;
pub const BLOWUP: usize = 16;
pub const GRINDING_BITS: u32 = 16;
pub const FRI_FOLDING: usize = 8;
pub const FRI_REMAINDER_MAX_DEGREE: usize = 31;

pub fn proof_options() -> ProofOptions {
    ProofOptions::new(
        NUM_QUERIES,
        BLOWUP,
        GRINDING_BITS,
        FieldExtension::Quadratic,
        FRI_FOLDING,
        FRI_REMAINDER_MAX_DEGREE,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

type H = Blake3_256<Felt>;
type Coin = DefaultRandomCoin<H>;
type Vc = crate::salted::SaltedMerkle;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Pad,
    Nf,
    Own,
    In1,
    In1Out,
    In2,
    Cm,
    Mk(usize),
    Rho,
}

pub fn in_slot_start(i: usize) -> usize {
    1 + i * IN_SLOT
}
pub fn out_slot_start(j: usize) -> usize {
    1 + MAX_INPUTS * IN_SLOT + j * OUT_SLOT
}

/// Fixed cycle schedule (independent of the public inputs).
pub fn cycle_type(c: usize) -> Ty {
    if c == 0 {
        return Ty::Pad;
    }
    let ins = MAX_INPUTS * IN_SLOT;
    if c <= ins {
        return match (c - 1) % IN_SLOT {
            0 => Ty::Nf,
            1 => Ty::Own,
            2 => Ty::In1,
            3 => Ty::In2,
            4 => Ty::Cm,
            k => Ty::Mk(k - 5),
        };
    }
    let o = c - 1 - ins;
    if o < MAX_OUTPUTS * OUT_SLOT {
        return [Ty::Rho, Ty::In1Out, Ty::In2, Ty::Cm][o % OUT_SLOT];
    }
    Ty::Pad
}

pub struct TxAir {
    context: AirContext<Felt>,
    pi: PubInputs,
}

fn domain(d: u128) -> Felt {
    Felt::new(d)
}

impl Air for TxAir {
    type BaseField = Felt;
    type PublicInputs = PubInputs;

    fn new(trace_info: TraceInfo, pi: PubInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width());
        let f = |d: usize| TransitionConstraintDegree::with_cycles(d, vec![TRACE_LEN]);
        let mut degrees = Vec::with_capacity(NUM_CONSTRAINTS);
        for _ in 0..WIDTH {
            degrees.push(TransitionConstraintDegree::with_cycles(3, vec![CYCLE, TRACE_LEN])); // Rescue-Prime round (gated)
        }
        for _ in 0..5 {
            degrees.push(f(2)); // nibble bits + Merkle bit boolean (gated)
        }
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![CYCLE, TRACE_LEN])); // range recomposition (gated)
        }
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN, TRACE_LEN])); // balance (gated)
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN, TRACE_LEN])); // register hold (gated)
        }
        for _ in 0..4 {
            degrees.push(f(2)); // wiring s0..s3 (Merkle selection is degree 2)
        }
        for _ in 0..2 {
            degrees.push(f(1)); // wiring s4, s5
        }
        degrees.push(TransitionConstraintDegree::with_cycles(1, vec![TRACE_LEN; 4])); // composition mask
        assert_eq!(degrees.len(), NUM_CONSTRAINTS);
        let num_assertions = 2 + 4 * pi.n_in + 8 * pi.n_out;
        TxAir { context: AirContext::new(trace_info, degrees, num_assertions, options), pi }
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic: &[E],
        res: &mut [E],
    ) {
        let c = frame.current();
        let n = frame.next();
        let (f_round, f_first, f_last) = (periodic[0], periodic[1], periodic[2]);
        let ark1 = &periodic[3..3 + WIDTH];
        let ark2 = &periodic[3 + WIDTH..3 + 2 * WIDTH];
        let sel = &periodic[NP16..NP16 + NSEL];
        let act = periodic[ACT];
        let am = &periodic[AM..AM + 4];
        let prm = rescue::params();
        // Rescue-Prime round k (k < 15): MDS * cur^3 + ARK1 == (MDS^-1 * (next - ARK2))^3
        let mut cube = [E::ZERO; WIDTH];
        let mut t = [E::ZERO; WIDTH];
        for i in 0..WIDTH {
            cube[i] = c[i].cube();
            t[i] = n[i] - ark2[i];
        }
        for i in 0..WIDTH {
            let mut lhs = ark1[i];
            let mut u = E::ZERO;
            for j in 0..WIDTH {
                lhs += E::from(prm.mds[i][j]) * cube[j];
                u += E::from(prm.mds_inv[i][j]) * t[j];
            }
            res[i] = act * f_round * (lhs - u.cube());
        }
        for b in 0..4 {
            let x = c[B + b];
            res[WIDTH + b] = act * x * (x - E::ONE);
        }
        res[WIDTH + 4] = act * c[BIT] * (c[BIT] - E::ONE);
        let nib = |r: &[E]| r[B] * E::from(8u32) + r[B + 1] * E::from(4u32) + r[B + 2] * E::from(2u32) + r[B + 3];
        let k = WIDTH + 5;
        res[k] = act * f_round * (n[ACC] - E::from(16u32) * c[ACC] - nib(n));
        res[k + 1] = act * f_first * (c[ACC] - nib(c));
        res[k + 2] = act * f_round * (n[V] - c[V]);
        res[k + 3] = act * f_last * (c[ACC] - c[V]);
        // signed balance: sgn is +1 / -1 at row 15 of active input / output CM cycles
        res[k + 4] = act * (n[BAL] - c[BAL] - sel[S_SGN] * c[V]);
        // registers (nk, rho) may only change when the next cycle starts a new input slot
        let hold = act * (E::ONE - sel[S_NF]);
        for j in 0..4 {
            res[k + 5 + j] = hold * (n[R + j] - c[R + j]);
        }
        // wiring of the next cycle's initial state (evaluated at row 15 of the current cycle)
        let w = k + 9;
        let d = |x: u128| E::from(domain(x));
        let bit = n[BIT];
        let nb = E::ONE - bit;
        res[w] = sel[S_NF] * (n[0] - n[R])
            + sel[S_IN1] * (n[0] - c[0])
            + sel[S_CM] * (n[0] - n[V])
            + sel[S_MK] * nb * (n[0] - c[0]);
        res[w + 1] = sel[S_NF] * (n[1] - n[R + 1])
            + sel[S_IN1] * (n[1] - c[1])
            + sel[S_CM] * (n[1] - c[0])
            + sel[S_MK] * nb * (n[1] - c[1]);
        res[w + 2] = sel[S_NF] * (n[2] - n[R + 2])
            + sel[S_OWN] * (n[2] - n[R])
            + sel[S_IN1] * (n[2] - n[R + 2])
            + sel[S_IN1O] * (n[2] - c[0])
            + sel[S_IN2] * (n[2] - c[2])
            + sel[S_CM] * (n[2] - c[1])
            + sel[S_MK] * bit * (n[2] - c[0]);
        res[w + 3] = sel[S_NF] * (n[3] - n[R + 3])
            + sel[S_OWN] * (n[3] - n[R + 1])
            + sel[S_IN1] * (n[3] - n[R + 3])
            + sel[S_IN1O] * (n[3] - c[1])
            + sel[S_IN2] * (n[3] - c[3])
            + sel[S_CM] * n[3]
            + sel[S_MK] * bit * (n[3] - c[1]);
        res[w + 4] = sel[S_NF] * (n[4] - d(DOMAIN_NF))
            + sel[S_OWN] * (n[4] - d(DOMAIN_OWNER))
            + (sel[S_IN1] + sel[S_IN1O]) * (n[4] - d(DOMAIN_INNER))
            + sel[S_IN2] * (n[4] - c[4])
            + sel[S_CM] * (n[4] - d(DOMAIN_NOTE_CM))
            + sel[S_MK] * (n[4] - d(DOMAIN_MERKLE));
        res[w + 5] = (sel[S_NF] + sel[S_OWN] + sel[S_IN1] + sel[S_IN1O] + sel[S_CM] + sel[S_MK]) * n[5]
            + sel[S_IN2] * (n[5] - c[5]);
        // composition mask (always satisfied by construction, random off the trace domain)
        let mut m = -c[WM];
        for q in 0..4 {
            let a2 = am[q] * am[q];
            m += a2 * a2 * c[M1 + q];
        }
        res[w + 6] = m;
    }

    fn get_assertions(&self) -> Vec<Assertion<Felt>> {
        let mut a = vec![
            Assertion::single(BAL, CYCLE, Felt::ZERO),
            Assertion::single(BAL, ACTIVE_END, Felt::from(self.pi.fee) + Felt::from(self.pi.public_out)),
        ];
        for (i, nf) in self.pi.nfs.iter().enumerate() {
            let s = in_slot_start(i);
            let nf_row = s * CYCLE + CYCLE - 1;
            let root_row = (s + IN_SLOT - 1) * CYCLE + CYCLE - 1;
            a.push(Assertion::single(0, nf_row, nf[0]));
            a.push(Assertion::single(1, nf_row, nf[1]));
            a.push(Assertion::single(0, root_row, self.pi.anchor[0]));
            a.push(Assertion::single(1, root_row, self.pi.anchor[1]));
        }
        for (j, cm) in self.pi.out_cms.iter().enumerate() {
            let s = out_slot_start(j);
            let rho_row = s * CYCLE;
            let init = [self.pi.nfs[0][0], self.pi.nfs[0][1], Felt::from(j as u64), Felt::ZERO, domain(DOMAIN_RHO), Felt::ZERO];
            for (col, v) in init.iter().enumerate() {
                a.push(Assertion::single(col, rho_row, *v));
            }
            let cm_row = (s + OUT_SLOT - 1) * CYCLE + CYCLE - 1;
            a.push(Assertion::single(0, cm_row, cm[0]));
            a.push(Assertion::single(1, cm_row, cm[1]));
        }
        a
    }

    // Column i of the periodic table is the transpose of the round-constant rows.
    #[allow(clippy::needless_range_loop)]
    fn get_periodic_column_values(&self) -> Vec<Vec<Felt>> {
        let prm = rescue::params();
        let flag = |f: &dyn Fn(usize) -> bool| (0..CYCLE).map(|k| if f(k) { Felt::ONE } else { Felt::ZERO }).collect::<Vec<_>>();
        let mut cols = vec![flag(&|k| k < ROUNDS), flag(&|k| k == 0), flag(&|k| k == CYCLE - 1)];
        for i in 0..WIDTH {
            cols.push((0..CYCLE).map(|k| if k < ROUNDS { prm.ark1[k][i] } else { Felt::ZERO }).collect());
        }
        for i in 0..WIDTH {
            cols.push((0..CYCLE).map(|k| if k < ROUNDS { prm.ark2[k][i] } else { Felt::ZERO }).collect());
        }
        let mut sel = vec![vec![Felt::ZERO; TRACE_LEN]; NSEL];
        for cy in 1..NUM_CYCLES {
            let row = cy * CYCLE - 1; // wiring row = last row of the previous cycle
            let s = match cycle_type(cy) {
                Ty::Nf => Some(S_NF),
                Ty::Own => Some(S_OWN),
                Ty::In1 => Some(S_IN1),
                Ty::In1Out => Some(S_IN1O),
                Ty::In2 => Some(S_IN2),
                Ty::Cm => Some(S_CM),
                Ty::Mk(_) => Some(S_MK),
                Ty::Rho | Ty::Pad => None,
            };
            if let Some(s) = s {
                sel[s][row] = Felt::ONE;
            }
        }
        for i in 0..self.pi.n_in {
            sel[S_SGN][(in_slot_start(i) + 4) * CYCLE + CYCLE - 1] = Felt::ONE;
        }
        for j in 0..self.pi.n_out {
            sel[S_SGN][(out_slot_start(j) + 3) * CYCLE + CYCLE - 1] = -Felt::ONE;
        }
        cols.extend(sel);
        cols.push((0..TRACE_LEN).map(|r| if (CYCLE..ACTIVE_END).contains(&r) { Felt::ONE } else { Felt::ZERO }).collect());
        cols.extend(mask_multipliers().iter().cloned());
        cols
    }

    fn context(&self) -> &AirContext<Felt> {
        &self.context
    }
}

/// Private data of one input slot (honest, dummy or adversarial).
#[derive(Clone, Debug)]
pub struct InSlot {
    pub ask: [Felt; 2],
    pub nk: [Felt; 2],
    pub rho: [Felt; 2],
    pub r: [Felt; 2],
    pub value: u64,
    pub siblings: Vec<[Felt; 2]>,
    pub bits: Vec<u64>,
}

/// Private data of one output slot. 'range_src' feeds the nibble decomposition; honest traces
/// use range_src == value (tests use different ones to show out-of-range values fail).
#[derive(Clone, Debug)]
pub struct OutSlot {
    pub first_nf: [Felt; 2],
    pub owner: [Felt; 2],
    pub r: [Felt; 2],
    pub value: Felt,
    pub range_src: u64,
}

#[derive(Clone, Debug)]
pub struct TraceWitness {
    pub ins: Vec<InSlot>,
    pub outs: Vec<OutSlot>,
}

fn rf() -> [Felt; 2] {
    felts(&random32())
}
fn ru64() -> u64 {
    u64::from_le_bytes(random32()[..8].try_into().unwrap())
}

pub fn dummy_in() -> InSlot {
    InSlot { ask: rf(), nk: rf(), rho: rf(), r: rf(), value: ru64(), siblings: (0..TREE_DEPTH).map(|_| rf()).collect(), bits: (0..TREE_DEPTH).map(|_| ru64() & 1).collect() }
}
pub fn dummy_out() -> OutSlot {
    let v = ru64();
    OutSlot { first_nf: rf(), owner: rf(), r: rf(), value: Felt::from(v), range_src: v }
}

pub fn in_slot_from(iw: &InputWitness) -> InSlot {
    InSlot {
        ask: felts(&iw.ask),
        nk: felts(&iw.nk),
        rho: felts(&iw.note.rho),
        r: felts(&iw.note.r),
        value: iw.note.value,
        siblings: iw.path.siblings.iter().map(felts).collect(),
        bits: (0..TREE_DEPTH).map(|l| (iw.path.position >> l) & 1).collect(),
    }
}

/// Map a witness to the trace witness. Does NOT check the relation (that is the AIR's job);
/// used by honest proving and by the adversarial tests.
pub fn trace_witness(w: &Witness, first_nf: [Felt; 2]) -> TraceWitness {
    let mut ins: Vec<InSlot> = w.inputs.iter().map(in_slot_from).collect();
    while ins.len() < MAX_INPUTS {
        ins.push(dummy_in());
    }
    let mut outs: Vec<OutSlot> = w
        .outputs
        .iter()
        .map(|o| OutSlot { first_nf, owner: felts(&o.owner_tag), r: felts(&o.r), value: Felt::from(o.value), range_src: o.value })
        .collect();
    while outs.len() < MAX_OUTPUTS {
        outs.push(dummy_out());
    }
    TraceWitness { ins, outs }
}

/// Build the execution trace for the fixed schedule; the first n_in input slots and n_out
/// output slots are counted in the balance, the remaining slots are dummies.
pub fn build_trace(tw: &TraceWitness, n_in: usize, n_out: usize) -> TraceTable<Felt> {
    assert_eq!(tw.ins.len(), MAX_INPUTS);
    assert_eq!(tw.outs.len(), MAX_OUTPUTS);
    let mut cols = vec![vec![Felt::ZERO; TRACE_LEN]; TRACE_WIDTH];
    let mut bal = Felt::ZERO;
    let mut regs = [rf(), rf()].concat();
    let mut prev = [Felt::ZERO; WIDTH];
    for cy in 0..NUM_CYCLES {
        let ty = cycle_type(cy);
        let (slot_in, slot_out) = if (1..=MAX_INPUTS * IN_SLOT).contains(&cy) {
            (Some(&tw.ins[(cy - 1) / IN_SLOT]), None)
        } else if cy > MAX_INPUTS * IN_SLOT && cy <= MAX_INPUTS * IN_SLOT + MAX_OUTPUTS * OUT_SLOT {
            (None, Some(&tw.outs[(cy - 1 - MAX_INPUTS * IN_SLOT) / OUT_SLOT]))
        } else {
            (None, None)
        };
        let ru = ru64();
        let (mut v, mut range_src, mut bit) = (Felt::from(ru), ru, ru64() & 1);
        let z = Felt::ZERO;
        let s: [Felt; WIDTH] = match ty {
            Ty::Pad => [rf(), rf(), rf()].concat().try_into().unwrap(),
            Ty::Nf => {
                let x = slot_in.unwrap();
                regs = [x.nk[0], x.nk[1], x.rho[0], x.rho[1]].to_vec();
                [x.nk[0], x.nk[1], x.rho[0], x.rho[1], domain(DOMAIN_NF), z]
            }
            Ty::Own => {
                let x = slot_in.unwrap();
                [x.ask[0], x.ask[1], regs[0], regs[1], domain(DOMAIN_OWNER), z]
            }
            Ty::In1 => [prev[0], prev[1], regs[2], regs[3], domain(DOMAIN_INNER), z],
            Ty::In1Out => {
                let x = slot_out.unwrap();
                [x.owner[0], x.owner[1], prev[0], prev[1], domain(DOMAIN_INNER), z]
            }
            Ty::In2 => {
                let r = slot_in.map(|x| x.r).unwrap_or_else(|| slot_out.unwrap().r);
                [prev[0] + r[0], prev[1] + r[1], prev[2], prev[3], prev[4], prev[5]]
            }
            Ty::Cm => {
                if let Some(x) = slot_in {
                    v = Felt::from(x.value);
                    range_src = x.value;
                } else {
                    let x = slot_out.unwrap();
                    v = x.value;
                    range_src = x.range_src;
                }
                [v, prev[0], prev[1], z, domain(DOMAIN_NOTE_CM), z]
            }
            Ty::Mk(l) => {
                let x = slot_in.unwrap();
                bit = x.bits[l];
                let (cur, sib) = ([prev[0], prev[1]], x.siblings[l]);
                let (lft, rgt) = if bit == 0 { (cur, sib) } else { (sib, cur) };
                [lft[0], lft[1], rgt[0], rgt[1], domain(DOMAIN_MERKLE), z]
            }
            Ty::Rho => {
                let x = slot_out.unwrap();
                let j = (cy - 1 - MAX_INPUTS * IN_SLOT) / OUT_SLOT;
                [x.first_nf[0], x.first_nf[1], Felt::from(j as u64), z, domain(DOMAIN_RHO), z]
            }
        };
        let mut st = s;
        for k in 0..CYCLE {
            let row = cy * CYCLE + k;
            for i in 0..WIDTH {
                cols[i][row] = st[i];
            }
            let nib = (range_src >> (60 - 4 * k)) & 0xf;
            for b in 0..4 {
                cols[B + b][row] = Felt::from((nib >> (3 - b)) & 1);
            }
            cols[ACC][row] = Felt::from(range_src >> (60 - 4 * k));
            cols[V][row] = v;
            cols[BAL][row] = bal;
            // the Merkle bit is read at row 0 of an MK cycle; elsewhere random booleans
            cols[BIT][row] = Felt::from(if k == 0 { bit } else { ru64() & 1 });
            for j in 0..4 {
                cols[R + j][row] = regs[j];
            }
            if k < ROUNDS {
                rescue::round(&mut st, k);
            }
        }
        prev = st;
        let w = if (0..n_in).any(|i| cy == in_slot_start(i) + 4) {
            Felt::ONE
        } else if (0..n_out).any(|j| cy == out_slot_start(j) + 3) {
            -Felt::ONE
        } else {
            Felt::ZERO
        };
        bal += w * v;
    }
    // zero-knowledge randomizer rows: all padding cells become fresh uniform field elements,
    // except BAL and the registers at ACTIVE_END (pinned by the last active transition)
    for row in (0..CYCLE).chain(ACTIVE_END..TRACE_LEN) {
        for (col, c) in cols.iter_mut().enumerate().take(M0) {
            if row == ACTIVE_END && (col == BAL || (R..R + 4).contains(&col)) {
                continue;
            }
            c[row] = rfe();
        }
    }
    let am = mask_multipliers();
    for row in 0..TRACE_LEN {
        let mut wv = Felt::ZERO;
        for q in 0..4 {
            let m = rfe();
            cols[M1 + q][row] = m;
            let a2 = am[q][row] * am[q][row];
            wv += a2 * a2 * m;
        }
        cols[M0][row] = rfe();
        cols[WM][row] = wv;
    }
    TraceTable::init(cols)
}

pub struct TxProver {
    options: ProofOptions,
    pi: PubInputs,
}

impl Prover for TxProver {
    type BaseField = Felt;
    type Air = TxAir;
    type Trace = TraceTable<Felt>;
    type HashFn = H;
    type VC = Vc;
    type RandomCoin = Coin;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> = DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> PubInputs {
        self.pi.clone()
    }
    fn options(&self) -> &ProofOptions {
        &self.options
    }
    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }
    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(composition_poly_trace, num_constraint_composition_columns, domain, partition_options)
    }
    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

/// Prove a (possibly adversarial) trace against public inputs. Panics inside the prover
/// (debug-build trace validation) are turned into errors.
pub(crate) fn prove_trace(pi: PubInputs, trace: TraceTable<Felt>) -> Result<Vec<u8>, String> {
    let prover = TxProver { options: proof_options(), pi };
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prover.prove(trace)));
    match r {
        Ok(Ok(p)) => Ok(p.to_bytes()),
        Ok(Err(e)) => Err(format!("prover error: {e}")),
        Err(_) => Err("prover rejected the trace (constraint violation)".into()),
    }
}

/// Hard cap on a serialized proof (honest Phase 2 proofs are measured in the T5 Phase 2 report).
pub const MAX_PROOF_BYTES: usize = 192 * 1024;

/// Serialized winterfell proof context an honest proof for 'pi' must start with. Checking this
/// fixed prefix BEFORE deserializing stops hostile length fields in the context (trace size,
/// widths, option fields) from driving huge allocations inside winterfell's deserializer.
fn expected_context_bytes(pi: &PubInputs) -> Vec<u8> {
    use winter_utils::Serializable;
    let ti = TraceInfo::new(TRACE_WIDTH, TRACE_LEN);
    let air = TxAir::new(ti.clone(), pi.clone(), proof_options());
    let nc = air.context().num_assertions() + air.context().num_transition_constraints();
    winter_air::proof::Context::new::<Felt>(ti, proof_options(), nc).to_bytes()
}

pub fn verify_with_pub_inputs(pi: PubInputs, proof: &[u8]) -> Result<(), String> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err("proof too large".into());
    }
    let ctx = expected_context_bytes(&pi);
    if !proof.starts_with(&ctx) {
        return Err("proof context does not match veylon-stark-v3-zk parameters".into());
    }
    crate::framing::check_proof_framing(proof, ctx.len(), NUM_QUERIES, true).map_err(|e| format!("malformed proof: {e}"))?;
    let proof = Proof::from_bytes(proof).map_err(|e| format!("malformed proof: {e}"))?;
    if proof.context.trace_info().length() != TRACE_LEN || proof.context.trace_info().width() != TRACE_WIDTH {
        return Err("unexpected trace shape".into());
    }
    // defense in depth: any remaining assert! inside winterfell on hostile input becomes a
    // rejection instead of taking the node down
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        winterfell::verify::<TxAir, H, Coin, Vc>(proof, pi, &AcceptableOptions::OptionSet(vec![proof_options()]))
    }));
    match r {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("STARK verification failed: {e}")),
        Err(_) => Err("STARK verifier rejected malformed proof".into()),
    }
}

/// (conjectured, proven list-decoding, proven unique-decoding) security bits of a proof.
pub fn security_bits(proof: &[u8]) -> Option<(u32, u32, u32)> {
    let p = Proof::from_bytes(proof).ok()?;
    let pr = p.proven_security::<H>();
    Some((p.conjectured_security::<H>().bits(), pr.ldr_bits(), pr.udr_bits()))
}

/// The production proof system used by wallets (prove) and by consensus (verify).
pub struct StarkZkProofSystem;

impl ShieldedProofSystem for StarkZkProofSystem {
    fn id(&self) -> &'static str {
        STARK_ID
    }
    fn prove(&self, st: &Statement, w: &Witness) -> Result<Vec<u8>, String> {
        check_relation(st, w)?;
        prove_unchecked(st, w)
    }
    fn verify(&self, st: &Statement, proof: &[u8]) -> bool {
        match PubInputs::from_statement(st) {
            Ok(pi) => verify_with_pub_inputs(pi, proof).is_ok(),
            Err(_) => false,
        }
    }
}

/// Prove WITHOUT the wallet-side relation check. Exposed so adversarial tests (here and in
/// veylon-chain) can show that the STARK itself rejects forged witnesses; an honest wallet
/// uses StarkProofSystem::prove.
pub fn prove_unchecked(st: &Statement, w: &Witness) -> Result<Vec<u8>, String> {
    let pi = PubInputs::from_statement(st)?;
    let tw = trace_witness(w, pi.nfs[0]);
    let (n_in, n_out) = (pi.n_in, pi.n_out);
    prove_trace(pi, build_trace(&tw, n_in, n_out))
}
