//! Multi-party quorum "continue" heartbeat (A40 App. T p. 59; HP §3.3.3).
//!
//! A heartbeat is accepted only if: t-of-n *distinct* treaty authorities signed it (default n-of-n,
//! "each of the great powers"), it names this fleet, its epoch strictly increases (no replay), it is
//! already issued and not yet expired, it does not extend the deadline by more than the configured
//! maximum period, and its policy version is not older than the device's. Signatures are verified
//! before any field is acted upon.

use crate::error::FwError;
use crate::quorum::{AuthoritySet, SignatureList};
use crate::wire::{split_signed, Heartbeat, CTX_HEARTBEAT};

/// Heartbeat acceptance policy.
#[derive(Clone)]
pub struct HeartbeatPolicy {
    /// Fleet this device belongs to.
    pub fleet_id: [u8; 32],
    /// Treaty authorities and quorum threshold.
    pub authorities: AuthoritySet,
    /// Longest validity a single heartbeat may grant (seconds).
    pub max_period: u64,
}

/// Verify a signed heartbeat message (`body || signature list`).
pub fn verify_heartbeat(
    policy: &HeartbeatPolicy,
    message: &[u8],
    now: u64,
    last_epoch: u64,
    min_policy_version: u32,
) -> Result<Heartbeat, FwError> {
    let (body, sig_bytes) = split_signed(message, Heartbeat::SIZE)?;
    let sigs = SignatureList::parse(sig_bytes)?;
    policy
        .authorities
        .verify_quorum(CTX_HEARTBEAT, body, &sigs)?;
    let hb = Heartbeat::parse(body)?;
    if hb.fleet_id != policy.fleet_id {
        return Err(FwError::WrongFleet);
    }
    if hb.epoch <= last_epoch {
        return Err(FwError::Replay);
    }
    if hb.issued_at > now {
        return Err(FwError::NotYetValid);
    }
    if hb.valid_until <= now {
        return Err(FwError::Expired);
    }
    if hb.valid_until.saturating_sub(hb.issued_at) > policy.max_period {
        return Err(FwError::Malformed);
    }
    if hb.policy_version < min_policy_version {
        return Err(FwError::PolicyVersion);
    }
    Ok(hb)
}
