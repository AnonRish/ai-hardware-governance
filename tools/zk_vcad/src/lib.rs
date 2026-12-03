//! Zero-knowledge proofs for VCAD / Annex B.2 audits (hwgov Extension H, ARCHITECTURE.md §20).
//!
//! **`[PROTOTYPE_CRYPTO_REQUIRES_AUDIT]`.** No SNARK / STARK crate (ark-groth16, halo2, winterfell, plonky2/3)
//! is cached offline on the build host, so this crate implements the fallback the specification allows: Pedersen
//! commitments over Ristretto255 (`curve25519-dalek` 4.1.3, the version already vendored for the firmware) with
//! Schnorr / Sigma linear-sum proofs and bit-decomposition range proofs, made non-interactive by Fiat-Shamir over
//! a SHA-512 transcript that absorbs the whole public statement. There is no polynomial commitment, no FRI and no
//! circuit: every relation proved is a linear relation between commitments, plus "each bit commitment opens to 0
//! or 1".
//!
//! # Trust model
//!
//! * **Chips commit, operators prove.** A chip's secure processor (FlexHEG firmware) reads its silicon meters
//!   (the HMAC-authenticated RCP1 receipts), commits to each period delta with a fresh blinding, signs the
//!   commitments with its Ed25519 attestation key and hands the openings to its operator ([`receipts`]). A
//!   checkpoint notary does the same for a checkpoint's creation epoch and digest, and a chip for every internal
//!   R&D execution (the digest of the checkpoint it ran). The verifier sees only signed commitments.
//! * The committed values are what the issuer measured (64-bit meter deltas, unix seconds): the signature binds
//!   the commitment to the issuer, and Pedersen binding (discrete log of `H` to base `G` unknown: `H` is
//!   hash-to-group) stops the operator opening it to anything else. The operator chooses only the *slack* values,
//!   and those are range-proved.
//!
//! # Statements
//!
//! * [`statements::quota`] (**Statement 1, quota and completeness**): every registered chip reports exactly one
//!   signed period receipt, the capabilities-class active cycles summed over all chips are at most
//!   `capabilities_quota_cycles`, and active + whole-chip-idle cycles summed over all chips are within the
//!   tolerance of the contracted capacity. Per-chip, per-tenant and per-workload values stay hidden.
//! * [`statements::lag`] (**Statement 2, deployment lag**): every registered chip reports exactly one signed
//!   period receipt, every internal R&D execution receipt of the period is present (the chip-signed count),
//!   references a notarised checkpoint (equality of committed digests), and that checkpoint's committed creation
//!   epoch precedes the execution by at least `deployment_lag_days`. Checkpoint digests and creation epochs stay
//!   hidden; which notarised record an execution refers to is public. In both statements the verifier must
//!   compare the statement's registry with the authoritative one (the treaty's chip registry).
//!
//! # Soundness (sketch; the full argument is ARCHITECTURE.md §20)
//!
//! Each component is a Sigma protocol with special soundness: Schnorr for "P = x*H" and the Cramer-Damgard-
//! Schoenmakers OR-proof for "C = r*H or C - G = r*H" per bit. Two accepting transcripts with distinct challenges
//! yield the witness, so (forking lemma, random oracle) a prover that convinces the verifier knows openings with
//! `sum(committed) + slack = bound (mod l)` and every slack in `[0, 2^bits)`. All magnitudes are far below the
//! group order `l > 2^252` (issuer values below 2^64, at most 2^20 receipts, `bits <= 127`), so the congruence is
//! an equation over the integers and the inequality follows. Zero knowledge: every component is special
//! honest-verifier zero knowledge, and a Pedersen commitment with a uniformly random blinding is perfectly
//! hiding. The issuers here stand in for a chip's TRNG with a DRBG keyed by the issuer's secret seed and the
//! receipt's contents, so hiding is computational: it rests on the DRBG's pseudorandomness and the seed's secrecy.

#![forbid(unsafe_code)]

pub mod codec;
pub mod demo;
pub mod pedersen;
pub mod receipts;
pub mod sigma;
pub mod statements;
pub mod transcript;

use core::fmt;

/// Why a statement, witness, receipt or proof was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZkError(pub String);

impl fmt::Display for ZkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ZkError {}

/// Result type of this crate.
pub type Result<T> = core::result::Result<T, ZkError>;

pub(crate) fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(ZkError(message.into()))
}
