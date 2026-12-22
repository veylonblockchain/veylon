//! Error types for the v3-zk shielded envelope and pool ledger.

use core::fmt;

/// Errors returned during shielded envelope construction, decoding, or verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShieldedError {
    /// Serialized envelope exceeds `MAX_ENVELOPE_BYTES`.
    PayloadTooLarge { size: usize, max: usize },
    /// Malformed or truncated serialized payload.
    MalformedPayload(String),
    /// Unsupported envelope version.
    UnsupportedVersion { expected: u8, actual: u8 },
    /// Input/output count violates `[1..=MAX_INPUTS]` or `[0..=MAX_OUTPUTS]`.
    InvalidArity { inputs: usize, outputs: usize },
    /// Value exceeds `MAX_SHIELDED_VALUE` or causes arithmetic overflow.
    ValueOverflow,
    /// Value conservation violated: `sum(inputs) != sum(outputs) + fee + public_out`.
    BalanceConservationViolation { total_in: u128, total_out: u128 },
    /// Duplicate nullifier within the same transaction.
    DuplicateNullifier([u8; 32]),
    /// Nullifier has already been spent in the shielded pool ledger (double-spend attempt).
    NullifierAlreadySpent([u8; 32]),
    /// Transaction domain does not match the verifier's network domain (cross-domain replay).
    DomainMismatch { expected: String, actual: String },
    /// Referenced note-commitment anchor is unknown to the ledger.
    UnknownAnchor([u8; 32]),
    /// Envelope `state_root` does not match the ledger's current state root.
    StateRootMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// Blinded conservation proof or Fiat-Shamir transcript tag is invalid.
    InvalidConservationProof,
    /// STARK proof payload exceeds `MAX_STARK_PROOF_BYTES`.
    StarkProofTooLarge { size: usize, max: usize },
    /// STARK proof required by policy, but envelope carried no STARK proof.
    MissingStarkProof,
    /// `veylon-stark-v3-zk` proving or verification failed.
    StarkProofInvalid(String),
    /// OS CSPRNG failed while sampling blinding randomness.
    RandomnessFailure(String),
}

impl fmt::Display for ShieldedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge { size, max } => {
                write!(f, "envelope size {size} exceeds maximum {max} bytes")
            }
            Self::MalformedPayload(msg) => write!(f, "malformed envelope payload: {msg}"),
            Self::UnsupportedVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported envelope version: expected {expected}, got {actual}"
                )
            }
            Self::InvalidArity { inputs, outputs } => {
                write!(
                    f,
                    "invalid shielded arity: inputs={inputs}, outputs={outputs}"
                )
            }
            Self::ValueOverflow => write!(f, "shielded value overflow or out of range"),
            Self::BalanceConservationViolation {
                total_in,
                total_out,
            } => write!(
                f,
                "balance conservation violated: total_in={total_in}, total_out={total_out}"
            ),
            Self::DuplicateNullifier(_) => write!(f, "duplicate nullifier in shielded envelope"),
            Self::NullifierAlreadySpent(_) => {
                write!(f, "nullifier already spent (double-spend replay rejected)")
            }
            Self::DomainMismatch { expected, actual } => {
                write!(
                    f,
                    "cross-domain replay rejected: expected {expected}, got {actual}"
                )
            }
            Self::UnknownAnchor(_) => write!(f, "unknown note-commitment anchor"),
            Self::StateRootMismatch { .. } => {
                write!(f, "envelope state_root does not match ledger state_root")
            }
            Self::InvalidConservationProof => {
                write!(f, "blinded conservation proof verification failed")
            }
            Self::StarkProofTooLarge { size, max } => {
                write!(f, "STARK proof size {size} exceeds maximum {max} bytes")
            }
            Self::MissingStarkProof => {
                write!(f, "strict STARK policy requires a veylon-stark-v3-zk proof")
            }
            Self::StarkProofInvalid(msg) => write!(f, "STARK proof invalid: {msg}"),
            Self::RandomnessFailure(msg) => write!(f, "CSPRNG failure: {msg}"),
        }
    }
}

impl std::error::Error for ShieldedError {}
