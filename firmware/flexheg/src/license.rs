//! Offline operating licenses (MIRI pp. 28, 72): a FLOP budget and a clock-time window, signed by
//! k-of-n issuers, delivered air-gapped, and conditioned on the device's latest signed weight-shard
//! snapshot report (so a renewal certifies what the chip actually holds, MIRI p. 85).

use crate::crypto::ct_eq;
use crate::error::FwError;
use crate::quorum::{AuthoritySet, SignatureList};
use crate::wire::{split_signed, License, CTX_LICENSE};

/// The device's latest signed snapshot report that a renewal must reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotBinding {
    /// Nonce of the report.
    pub nonce: [u8; 16],
    /// Weight-shard digest in the report.
    pub digest: [u8; 32],
}

/// Context a license is checked against.
pub struct LicenseContext<'a> {
    /// License issuers and their threshold.
    pub issuers: &'a AuthoritySet,
    /// This device.
    pub device_id: [u8; 32],
    /// Secure clock.
    pub now: u64,
    /// Highest license sequence number already accepted.
    pub last_seq: u64,
    /// Running firmware version.
    pub fw_version: u32,
    /// Minimum policy version in force on the device.
    pub min_policy_version: u32,
    /// Latest snapshot report issued by the device, if any.
    pub snapshot: Option<SnapshotBinding>,
}

/// Verify a signed license message (`body || signature list`).
pub fn verify_license(ctx: &LicenseContext<'_>, message: &[u8]) -> Result<License, FwError> {
    let (body, sig_bytes) = split_signed(message, License::SIZE)?;
    let sigs = SignatureList::parse(sig_bytes)?;
    ctx.issuers.verify_quorum(CTX_LICENSE, body, &sigs)?;
    let lic = License::parse(body)?;
    if lic.device_id != ctx.device_id {
        return Err(FwError::WrongDevice);
    }
    if lic.license_seq <= ctx.last_seq {
        return Err(FwError::Replay);
    }
    if ctx.now < lic.not_before {
        return Err(FwError::NotYetValid);
    }
    if ctx.now >= lic.not_after {
        return Err(FwError::Expired);
    }
    if ctx.fw_version < lic.min_fw_version {
        return Err(FwError::Rollback);
    }
    if lic.policy_version < ctx.min_policy_version {
        return Err(FwError::PolicyVersion);
    }
    match ctx.snapshot {
        // Constant time (no early exit, no short circuit): checklist item #29.
        Some(snap)
            if ct_eq(&snap.nonce, &lic.snapshot_nonce)
                & ct_eq(&snap.digest, &lic.snapshot_digest) =>
        {
            Ok(lic)
        }
        _ => Err(FwError::SnapshotMismatch),
    }
}
