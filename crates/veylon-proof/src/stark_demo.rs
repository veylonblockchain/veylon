//! A real (but toy) winterfell STARK: proves y = f^n(x) for f(t) = t^3 + 42 over the 128-bit
//! prime field, with x and y public. This demonstrates the hash-based, transparent proving
//! pipeline (FRI over BLAKE3 Merkle commitments, no trusted setup) inside the Veylon
//! workspace. It is NOT the shielded-transfer circuit and is NOT zero-knowledge
//! (winterfell does not provide ZK out of the box; see IMPLEMENTATION_PLAN.md).
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f128::BaseElement, FieldElement, StarkField, ToElements},
    matrix::ColMatrix,
    AcceptableOptions, Air, AirContext, Assertion, AuxRandElements, BatchingMethod, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, DefaultConstraintCommitment,
    DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame, FieldExtension, PartitionOptions,
    Proof, ProofOptions, Prover, StarkDomain, Trace, TraceInfo, TracePolyTable, TraceTable,
    TransitionConstraintDegree,
};

pub struct PublicInputs {
    start: BaseElement,
    result: BaseElement,
}

impl ToElements<BaseElement> for PublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![self.start, self.result]
    }
}

pub struct CubeAir {
    context: AirContext<BaseElement>,
    start: BaseElement,
    result: BaseElement,
}

impl Air for CubeAir {
    type BaseField = BaseElement;
    type PublicInputs = PublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: PublicInputs, options: ProofOptions) -> Self {
        assert_eq!(1, trace_info.width());
        let degrees = vec![TransitionConstraintDegree::new(3)];
        CubeAir {
            context: AirContext::new(trace_info, degrees, 2, options),
            start: pub_inputs.start,
            result: pub_inputs.result,
        }
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current()[0];
        let next = cur.exp(3u32.into()) + E::from(42u32);
        result[0] = frame.next()[0] - next;
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let last = self.trace_length() - 1;
        vec![Assertion::single(0, 0, self.start), Assertion::single(0, last, self.result)]
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }
}

struct CubeProver {
    options: ProofOptions,
}

impl Prover for CubeProver {
    type BaseField = BaseElement;
    type Air = CubeAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> = DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, trace: &Self::Trace) -> PublicInputs {
        let last = trace.length() - 1;
        PublicInputs { start: trace.get(0, 0), result: trace.get(0, last) }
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

fn options() -> ProofOptions {
    ProofOptions::new(32, 8, 0, FieldExtension::None, 8, 31, BatchingMethod::Linear, BatchingMethod::Linear)
}

/// Prove `steps` iterations (power of two, >= 8). Returns (result, proof bytes).
pub fn prove(start: u128, steps: usize) -> Result<(u128, Vec<u8>), String> {
    let s = BaseElement::new(start);
    let mut trace = TraceTable::new(1, steps);
    trace.fill(|st| st[0] = s, |_, st| st[0] = st[0].exp(3u32.into()) + BaseElement::new(42));
    let result = trace.get(0, steps - 1);
    let proof = CubeProver { options: options() }.prove(trace).map_err(|e| e.to_string())?;
    Ok((result.as_int(), proof.to_bytes()))
}

pub fn verify(start: u128, result: u128, proof: &[u8]) -> bool {
    let Ok(proof) = Proof::from_bytes(proof) else { return false };
    let pi = PublicInputs { start: BaseElement::new(start), result: BaseElement::new(result) };
    winterfell::verify::<CubeAir, Blake3_256<BaseElement>, DefaultRandomCoin<Blake3_256<BaseElement>>, MerkleTree<Blake3_256<BaseElement>>>(
        proof,
        pi,
        &AcceptableOptions::MinConjecturedSecurity(95),
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn toy_stark_prove_verify() {
        let (res, proof) = super::prove(3, 1024).unwrap();
        assert!(super::verify(3, res, &proof));
        assert!(!super::verify(3, res.wrapping_add(1), &proof));
        assert!(!super::verify(4, res, &proof));
        eprintln!("toy STARK proof size: {} bytes", proof.len());
    }
}
