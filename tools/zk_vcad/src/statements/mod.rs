//! The two VCAD statements (Annex B.2 digital perimeter disclosures).
//!
//! Both follow one pattern: public checks (signatures, registry, completeness), a transcript that absorbs the
//! whole statement, then for every inequality `lhs <= rhs` a range proof of the slack `rhs - lhs` and a Schnorr
//! proof that the commitments satisfy `lhs + slack = rhs`.
//!
//! Each statement has an honest prover (`prove`, which refuses a false statement) and a cheating prover
//! (`forge`, which ignores the truth of the statement, wraps a negative slack into the range and otherwise runs
//! the honest algorithm). `forge` exists for the negative tests: its proofs of false statements must not verify.

pub mod lag;
pub mod quota;

use curve25519_dalek::scalar::Scalar;

pub(crate) fn push_scalar(out: &mut Vec<u8>, s: &Scalar) {
    out.extend_from_slice(s.as_bytes());
}

pub(crate) fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
