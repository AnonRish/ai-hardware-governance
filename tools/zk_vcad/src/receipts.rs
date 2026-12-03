//! Signed, committed hardware receipts: what the chip's secure processor (and a checkpoint notary) publish.
//!
//! The issuer commits to each value with a fresh blinding, signs the commitments with its Ed25519 attestation key
//! (`verify_strict`: no small-order keys, no malleable signatures) and hands the openings to the operator. Three
//! kinds:
//!
//! * [`PeriodReceipt`] - a chip's meter deltas over one disclosure period (capabilities-class active cycles,
//!   active cycles of every class, whole-chip idle cycles) plus the number of internal R&D execution receipts it
//!   issued in the period (public, so none can be withheld);
//! * [`CheckpointRecord`] - a notary's commitment to a checkpoint digest and to its creation epoch;
//! * [`ExecReceipt`] - a chip's record of one internal R&D execution: its epoch (public) and a commitment to the
//!   digest of the checkpoint it ran (the `wl_ckpt_digest` the cycle-lease gate saw).
//!
//! Issuer blindings come from [`Drbg`] keyed by the issuer's secret seed and the receipt fields (the firmware
//! would key it from its TRNG). A checkpoint digest is committed as the scalar `SHA-512(tag || digest) mod l`.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

use crate::pedersen::{commit, commit_u128, Drbg};
use crate::{fail, Result};

/// Signed-message tag of a period receipt.
pub const PERIOD_TAG: &[u8] = b"HWGOV-ZKVCAD-PERIOD-RECEIPT-v1";
/// Signed-message tag of a checkpoint record.
pub const CHECKPOINT_TAG: &[u8] = b"HWGOV-ZKVCAD-CHECKPOINT-RECORD-v1";
/// Signed-message tag of an execution receipt.
pub const EXEC_TAG: &[u8] = b"HWGOV-ZKVCAD-EXEC-RECEIPT-v1";
const DIGEST_TAG: &[u8] = b"HWGOV-ZKVCAD-CHECKPOINT-DIGEST-v1";

/// An issuer's Ed25519 key from its 32-byte secret seed.
#[must_use]
pub fn signing_key(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(seed)
}

/// The scalar a checkpoint digest is committed as.
#[must_use]
pub fn digest_scalar(digest: &[u8; 32]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(DIGEST_TAG);
    hasher.update(digest);
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&hasher.finalize());
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn verify_signature(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
    what: &str,
) -> Result<()> {
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return fail(format!("{what}: invalid issuer public key"));
    };
    if key
        .verify_strict(message, &Signature::from_bytes(signature))
        .is_err()
    {
        return fail(format!(
            "{what}: signature does not verify (forged or altered receipt)"
        ));
    }
    Ok(())
}

/// Decompress a published commitment.
pub fn point(c: &CompressedRistretto, what: &str) -> Result<RistrettoPoint> {
    match c.decompress() {
        Some(p) => Ok(p),
        None => fail(format!("{what}: commitment is not a group element")),
    }
}

/// A chip's meter deltas over one period, as the firmware reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodCounters {
    /// CAPABILITIES_RND active cycles.
    pub cap: u64,
    /// Active cycles of every class.
    pub active: u64,
    /// Whole-chip idle cycles.
    pub idle: u64,
    /// Internal R&D execution receipts issued in the period.
    pub exec_count: u32,
}

/// A chip-signed period receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodReceipt {
    /// The chip's Ed25519 attestation public key.
    pub chip: [u8; 32],
    /// Period start (unix seconds, inclusive).
    pub period_start: u64,
    /// Period end (unix seconds, exclusive).
    pub period_end: u64,
    /// Commitment to the capabilities-class active cycles.
    pub cap: CompressedRistretto,
    /// Commitment to the active cycles of every class.
    pub active: CompressedRistretto,
    /// Commitment to the whole-chip idle cycles.
    pub idle: CompressedRistretto,
    /// Internal R&D execution receipts issued in the period (public).
    pub exec_count: u32,
    /// Ed25519 signature over [`PeriodReceipt::message`].
    pub signature: [u8; 64],
}

impl PeriodReceipt {
    /// The signed message.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(PERIOD_TAG.len() + 32 + 16 + 96 + 4);
        m.extend_from_slice(PERIOD_TAG);
        m.extend_from_slice(&self.chip);
        m.extend_from_slice(&self.period_start.to_le_bytes());
        m.extend_from_slice(&self.period_end.to_le_bytes());
        m.extend_from_slice(self.cap.as_bytes());
        m.extend_from_slice(self.active.as_bytes());
        m.extend_from_slice(self.idle.as_bytes());
        m.extend_from_slice(&self.exec_count.to_le_bytes());
        m
    }

    /// Check the chip's signature and that every commitment is a group element.
    pub fn verify(&self) -> Result<()> {
        verify_signature(
            &self.chip,
            &self.message(),
            &self.signature,
            "period receipt",
        )?;
        for c in [&self.cap, &self.active, &self.idle] {
            point(c, "period receipt")?;
        }
        Ok(())
    }
}

/// The operator's openings of a period receipt (value, blinding) - never published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeriodOpening {
    /// Capabilities-class active cycles.
    pub cap: (u64, Scalar),
    /// Active cycles of every class.
    pub active: (u64, Scalar),
    /// Whole-chip idle cycles.
    pub idle: (u64, Scalar),
}

impl PeriodOpening {
    /// Do these openings open `receipt`'s commitments?
    #[must_use]
    pub fn opens(&self, receipt: &PeriodReceipt) -> bool {
        [
            (&self.cap, &receipt.cap),
            (&self.active, &receipt.active),
            (&self.idle, &receipt.idle),
        ]
        .iter()
        .all(|((v, r), c)| commit_u128(u128::from(*v), r).compress() == **c)
    }
}

/// The secure processor's issuing step for one period.
#[must_use]
pub fn issue_period(
    key: &SigningKey,
    period_start: u64,
    period_end: u64,
    counters: PeriodCounters,
    rng: &mut Drbg,
) -> (PeriodReceipt, PeriodOpening) {
    let (rc, ra, ri) = (rng.scalar(), rng.scalar(), rng.scalar());
    let mut receipt = PeriodReceipt {
        chip: key.verifying_key().to_bytes(),
        period_start,
        period_end,
        cap: commit_u128(u128::from(counters.cap), &rc).compress(),
        active: commit_u128(u128::from(counters.active), &ra).compress(),
        idle: commit_u128(u128::from(counters.idle), &ri).compress(),
        exec_count: counters.exec_count,
        signature: [0; 64],
    };
    receipt.signature = key.sign(&receipt.message()).to_bytes();
    let opening = PeriodOpening {
        cap: (counters.cap, rc),
        active: (counters.active, ra),
        idle: (counters.idle, ri),
    };
    (receipt, opening)
}

/// A notary-signed checkpoint record: commitments to the checkpoint digest and to its creation epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointRecord {
    /// The notary's Ed25519 public key.
    pub notary: [u8; 32],
    /// Commitment to `digest_scalar(checkpoint digest)`.
    pub digest: CompressedRistretto,
    /// Commitment to the creation epoch (unix seconds).
    pub epoch: CompressedRistretto,
    /// Ed25519 signature over [`CheckpointRecord::message`].
    pub signature: [u8; 64],
}

impl CheckpointRecord {
    /// The signed message.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(CHECKPOINT_TAG.len() + 96);
        m.extend_from_slice(CHECKPOINT_TAG);
        m.extend_from_slice(&self.notary);
        m.extend_from_slice(self.digest.as_bytes());
        m.extend_from_slice(self.epoch.as_bytes());
        m
    }

    /// Check the notary's signature and the commitments.
    pub fn verify(&self) -> Result<()> {
        verify_signature(
            &self.notary,
            &self.message(),
            &self.signature,
            "checkpoint record",
        )?;
        point(&self.digest, "checkpoint record")?;
        point(&self.epoch, "checkpoint record")?;
        Ok(())
    }
}

/// Openings of a checkpoint record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointOpening {
    /// (digest scalar, blinding).
    pub digest: (Scalar, Scalar),
    /// (creation epoch, blinding).
    pub epoch: (u64, Scalar),
}

impl CheckpointOpening {
    /// Do these openings open `record`'s commitments?
    #[must_use]
    pub fn opens(&self, record: &CheckpointRecord) -> bool {
        commit(&self.digest.0, &self.digest.1).compress() == record.digest
            && commit_u128(u128::from(self.epoch.0), &self.epoch.1).compress() == record.epoch
    }
}

/// The notary's issuing step at checkpoint creation.
#[must_use]
pub fn issue_checkpoint(
    key: &SigningKey,
    digest: &[u8; 32],
    epoch: u64,
    rng: &mut Drbg,
) -> (CheckpointRecord, CheckpointOpening) {
    let (rd, re) = (rng.scalar(), rng.scalar());
    let d = digest_scalar(digest);
    let mut record = CheckpointRecord {
        notary: key.verifying_key().to_bytes(),
        digest: commit(&d, &rd).compress(),
        epoch: commit_u128(u128::from(epoch), &re).compress(),
        signature: [0; 64],
    };
    record.signature = key.sign(&record.message()).to_bytes();
    (
        record,
        CheckpointOpening {
            digest: (d, rd),
            epoch: (epoch, re),
        },
    )
}

/// A chip-signed record of one internal R&D execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecReceipt {
    /// The chip's Ed25519 attestation public key.
    pub chip: [u8; 32],
    /// The disclosure period it belongs to (its start).
    pub period_start: u64,
    /// Sequence number within the period (0, 1, ...; the period receipt carries the count).
    pub seq: u32,
    /// Execution epoch (unix seconds, public).
    pub exec_epoch: u64,
    /// Commitment to `digest_scalar(checkpoint digest)`.
    pub digest: CompressedRistretto,
    /// Ed25519 signature over [`ExecReceipt::message`].
    pub signature: [u8; 64],
}

impl ExecReceipt {
    /// The signed message.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(EXEC_TAG.len() + 32 + 20 + 32);
        m.extend_from_slice(EXEC_TAG);
        m.extend_from_slice(&self.chip);
        m.extend_from_slice(&self.period_start.to_le_bytes());
        m.extend_from_slice(&self.seq.to_le_bytes());
        m.extend_from_slice(&self.exec_epoch.to_le_bytes());
        m.extend_from_slice(self.digest.as_bytes());
        m
    }

    /// Check the chip's signature and the commitment.
    pub fn verify(&self) -> Result<()> {
        verify_signature(
            &self.chip,
            &self.message(),
            &self.signature,
            "execution receipt",
        )?;
        point(&self.digest, "execution receipt")?;
        Ok(())
    }
}

/// Opening of an execution receipt: (digest scalar, blinding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOpening {
    /// (digest scalar, blinding).
    pub digest: (Scalar, Scalar),
}

impl ExecOpening {
    /// Does this opening open `receipt`'s commitment?
    #[must_use]
    pub fn opens(&self, receipt: &ExecReceipt) -> bool {
        commit(&self.digest.0, &self.digest.1).compress() == receipt.digest
    }
}

/// The chip's issuing step for one internal R&D execution.
#[must_use]
pub fn issue_exec(
    key: &SigningKey,
    period_start: u64,
    seq: u32,
    exec_epoch: u64,
    digest: &[u8; 32],
    rng: &mut Drbg,
) -> (ExecReceipt, ExecOpening) {
    let rd = rng.scalar();
    let d = digest_scalar(digest);
    let mut receipt = ExecReceipt {
        chip: key.verifying_key().to_bytes(),
        period_start,
        seq,
        exec_epoch,
        digest: commit(&d, &rd).compress(),
        signature: [0; 64],
    };
    receipt.signature = key.sign(&receipt.message()).to_bytes();
    (receipt, ExecOpening { digest: (d, rd) })
}

#[cfg(test)]
mod tests {
    use super::{issue_checkpoint, issue_exec, issue_period, signing_key, PeriodCounters};
    use crate::pedersen::Drbg;

    #[test]
    fn receipts_verify_and_any_alteration_is_caught() {
        let key = signing_key(&[9; 32]);
        let mut rng = Drbg::new(&[9; 32], b"receipts");
        let counters = PeriodCounters {
            cap: 10,
            active: 30,
            idle: 5,
            exec_count: 2,
        };
        let (receipt, opening) = issue_period(&key, 100, 200, counters, &mut rng);
        assert!(receipt.verify().is_ok() && opening.opens(&receipt));
        let mut bad = receipt.clone();
        bad.exec_count = 1;
        assert!(bad.verify().is_err());
        let mut bad = receipt.clone();
        bad.cap = receipt.active;
        assert!(bad.verify().is_err());
        let mut bad = receipt.clone();
        bad.signature[5] ^= 1;
        assert!(bad.verify().is_err());
        let other = signing_key(&[8; 32]);
        let mut bad = receipt.clone();
        bad.chip = other.verifying_key().to_bytes();
        assert!(bad.verify().is_err());

        let (record, ckpt) = issue_checkpoint(&key, &[1; 32], 1_000, &mut rng);
        assert!(record.verify().is_ok() && ckpt.opens(&record));
        let (exec, ex) = issue_exec(&key, 100, 0, 150, &[1; 32], &mut rng);
        assert!(exec.verify().is_ok() && ex.opens(&exec));
        assert_eq!(ex.digest.0, ckpt.digest.0);
        let mut bad = exec;
        bad.exec_epoch += 1;
        assert!(bad.verify().is_err());
    }
}
