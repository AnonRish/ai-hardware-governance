//! FLI Annex C clock-cycle-bound authorization: `ACL1` leases, `SUS1` suspension orders and the `ACG1`
//! gate-programming message (ARCHITECTURE.md §9; layouts: `specs/protocol_schema.json`).
//!
//! Annex C (pp. 25-26): chips need an authorization to operate, renewed periodically, cryptographically signed
//! by the State Party (C.1) or the Agency (C.2); the firmware checks the signature against a public key it
//! carries, stores each authorization's ID so it is never used twice, and refuses computations without a valid
//! authorization — reversibly. The commentary (p. 74) lists the contents: allowed clock cycles, target chip,
//! authorization ID. This module adds the multi-party profile of MIRI26 (Notes on Art. XV) and the VCAD
//! workload-class extensions (mask, capabilities quota, deployment-lag policy).
//!
//! [`CycleLease`] is the firmware's bit-exact mirror of the `cycle_lease_core` RTL counters, used by the
//! simulator and for cross-checking; on hardware the silicon counter is authoritative.
//!
//! Schema version 2 (Gate 3 audit findings 2-3): `ACL1` carries `not_after` (the lease is installed and runs
//! only while the secure clock is below it; the gate has no clock and only authenticates the field) and
//! `SUS1` carries `min_authorization_id` (every lease with a smaller ID is void from then on, persistently).

use crate::crypto::hmac_sha256;
use crate::error::FwError;
use crate::quorum::{AuthoritySet, SignatureList};
use crate::wire::{split_signed, Reader, Writer, CTX_LEASE, CTX_SUSPEND};

/// `ACL1` body size.
pub const ACL1_SIZE: usize = 112;
/// `ACG1` message size.
pub const ACG1_SIZE: usize = 148;
/// Bytes of `ACG1` covered by the MAC.
pub const ACG1_MAC_LEN: usize = 116;
/// `SUS1` body size.
pub const SUS1_SIZE: usize = 93;
/// Canonical workload mask of a mode-1 lease (every class).
pub const CANONICAL_MODE1_MASK: u8 = 0xFF;

/// Workload classes (3-bit codes shared with Python and the RTL).
pub mod workload {
    /// Serving external customers.
    pub const EXTERNAL_INFERENCE: u8 = 0;
    /// Running safeguard classifiers / monitors.
    pub const SAFEGUARD_MONITOR: u8 = 1;
    /// Internal inference for non-scientist staff.
    pub const INTERNAL_INFERENCE_NONCAP: u8 = 2;
    /// Narrow product development.
    pub const NARROW_PRODUCT_DEV: u8 = 3;
    /// Whitelisted narrow safety research.
    pub const NON_CAP_SAFETY_RND: u8 = 4;
    /// Capabilities R&D.
    pub const CAPABILITIES_RND: u8 = 5;
    /// Unknown or ambiguous (presumptively capabilities).
    pub const UNKNOWN_OR_AMBIGUOUS: u8 = 6;
    /// Number of class codes.
    pub const CLASSES: u8 = 8;

    /// PAI Supplement C default: classes 5..=7 are capabilities.
    pub fn is_capabilities(class: u8) -> bool {
        class >= CAPABILITIES_RND
    }

    /// PAI Supplement D internal deployment: every class except serving and safeguard monitors.
    pub fn is_internal(class: u8) -> bool {
        class >= INTERNAL_INFERENCE_NONCAP
    }
}

/// Enforcement mode (provisioning-time device configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnforcementMode {
    /// Original Module 2 behaviour: missed quorum heartbeat ⇒ zeroize and brick.
    LegacyQuorumBrick = 0,
    /// FLI Annex C: exhausted cycle lease ⇒ reversible stall; only tamper is irreversible.
    AnnexCCycleLease = 1,
    /// Annex C leases scoped by workload mask, capabilities quota and deployment-lag policy.
    VcadQuotaGated = 2,
}

impl EnforcementMode {
    /// Decode a mode code.
    pub fn from_u8(value: u8) -> Result<Self, FwError> {
        match value {
            0 => Ok(Self::LegacyQuorumBrick),
            1 => Ok(Self::AnnexCCycleLease),
            2 => Ok(Self::VcadQuotaGated),
            _ => Err(FwError::BadLease),
        }
    }

    /// True for the two lease-based modes.
    pub fn uses_leases(self) -> bool {
        self != Self::LegacyQuorumBrick
    }
}

/// Root-of-trust profile of the lease authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyProfile {
    /// FLI Annex C.1: the State Party's key.
    DomesticState = 1,
    /// FLI Annex C.2: the International Agency's key.
    InternationalAgency = 2,
    /// MIRI26 Notes on Art. XV: t-of-n distinct parties (mutual killswitch / multilateral licensing lock).
    MultiPartyQuorum = 3,
}

impl KeyProfile {
    /// Decode a profile code.
    pub fn from_u8(value: u8) -> Result<Self, FwError> {
        match value {
            1 => Ok(Self::DomesticState),
            2 => Ok(Self::InternationalAgency),
            3 => Ok(Self::MultiPartyQuorum),
            _ => Err(FwError::BadLease),
        }
    }
}

/// PAI Supplement D deployment-lag policy carried by a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LagPolicy {
    /// No checkpoint restriction.
    None = 0,
    /// Internal classes (2..=7) only on the cleared checkpoint.
    InternalLag = 1,
    /// Every class only on the cleared checkpoint (cold storage of newer models).
    UniformLag = 2,
    /// Internal classes except whitelisted safety research only on the cleared checkpoint.
    InternalLagSafetyCarveout = 3,
}

impl LagPolicy {
    /// Decode a lag-policy code.
    pub fn from_u8(value: u8) -> Result<Self, FwError> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::InternalLag),
            2 => Ok(Self::UniformLag),
            3 => Ok(Self::InternalLagSafetyCarveout),
            _ => Err(FwError::BadLease),
        }
    }

    /// Whether `class` may run on a checkpoint that does (`matches`) or does not match the cleared one.
    pub fn allows(self, class: u8, matches: bool) -> bool {
        match self {
            Self::None => true,
            Self::InternalLag => !workload::is_internal(class) || matches,
            Self::UniformLag => matches,
            Self::InternalLagSafetyCarveout => {
                !workload::is_internal(class) || class == workload::NON_CAP_SAFETY_RND || matches
            }
        }
    }
}

/// An Annex C cycle lease (`ACL1` body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// Chip the lease is for (the device ID).
    pub target_chip_id: [u8; 32],
    /// Unique authorization ID (anti-replay).
    pub authorization_id: u64,
    /// Root-of-trust profile of the issuer.
    pub key_profile: KeyProfile,
    /// Lease mode (1 or 2).
    pub mode: EnforcementMode,
    /// Workload classes allowed (bit `c` = class `c`).
    pub workload_mask: u8,
    /// Deployment-lag policy.
    pub lag_policy: LagPolicy,
    /// Clock cycles authorized.
    pub allowed_cycles: u64,
    /// Cycles of capabilities-class work authorized (at most `allowed_cycles`).
    pub cap_quota_cycles: u64,
    /// SHA-256 of the only checkpoint lag-restricted classes may run.
    pub cleared_ckpt_digest: [u8; 32],
    /// Ruleset version (never decreases on a device).
    pub ruleset_version: u32,
    /// Minimum firmware version that may run under this lease.
    pub min_fw_version: u32,
    /// Validity end on the guarantee processor's secure clock (exclusive).
    pub not_after: u64,
}

impl Lease {
    /// Parse and validate an exact `ACL1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        if r.array::<4>()? != *b"ACL1" {
            return Err(FwError::Malformed);
        }
        let lease = Self {
            target_chip_id: r.array()?,
            authorization_id: r.u64()?,
            key_profile: KeyProfile::from_u8(r.u8()?)?,
            mode: EnforcementMode::from_u8(r.u8()?)?,
            workload_mask: r.u8()?,
            lag_policy: LagPolicy::from_u8(r.u8()?)?,
            allowed_cycles: r.u64()?,
            cap_quota_cycles: r.u64()?,
            cleared_ckpt_digest: r.array()?,
            ruleset_version: r.u32()?,
            min_fw_version: r.u32()?,
            not_after: r.u64()?,
        };
        r.finish()?;
        lease.validate()?;
        Ok(lease)
    }

    /// Protocol constraints (identical in Python and in silicon; `not_after` is the firmware's alone).
    pub fn validate(&self) -> Result<(), FwError> {
        if self.authorization_id == 0
            || !self.mode.uses_leases()
            || self.allowed_cycles == 0
            || self.cap_quota_cycles > self.allowed_cycles
            || self.not_after == 0
        {
            return Err(FwError::BadLease);
        }
        if self.mode == EnforcementMode::AnnexCCycleLease
            && (self.workload_mask != CANONICAL_MODE1_MASK
                || self.cap_quota_cycles != self.allowed_cycles
                || self.lag_policy != LagPolicy::None)
        {
            return Err(FwError::BadLease);
        }
        Ok(())
    }

    /// Encode to the exact `ACL1` body.
    pub fn to_bytes(&self) -> [u8; ACL1_SIZE] {
        let mut w = Writer::<ACL1_SIZE>::default();
        w.put(b"ACL1")
            .put(&self.target_chip_id)
            .put(&self.authorization_id.to_be_bytes())
            .put(&[
                self.key_profile as u8,
                self.mode as u8,
                self.workload_mask,
                self.lag_policy as u8,
            ])
            .put(&self.allowed_cycles.to_be_bytes())
            .put(&self.cap_quota_cycles.to_be_bytes())
            .put(&self.cleared_ckpt_digest)
            .put(&self.ruleset_version.to_be_bytes())
            .put(&self.min_fw_version.to_be_bytes())
            .put(&self.not_after.to_be_bytes());
        w.finish()
    }
}

/// The authority set a device accepts leases and suspension orders from.
#[derive(Clone)]
pub struct LeaseAuthority {
    profile: KeyProfile,
    authorities: AuthoritySet,
}

impl LeaseAuthority {
    /// Single-issuer profiles (State, Agency) must use threshold 1; the quorum profile any t-of-n.
    pub fn new(profile: KeyProfile, authorities: AuthoritySet) -> Result<Self, FwError> {
        if profile != KeyProfile::MultiPartyQuorum && authorities.threshold() != 1 {
            return Err(FwError::BadConfig);
        }
        Ok(Self {
            profile,
            authorities,
        })
    }

    /// Provisioned profile.
    pub fn profile(&self) -> KeyProfile {
        self.profile
    }

    fn verify<'a>(
        &self,
        message: &'a [u8],
        size: usize,
        context: &[u8],
    ) -> Result<&'a [u8], FwError> {
        let (body, sig_bytes) = split_signed(message, size)?;
        let sigs = SignatureList::parse(sig_bytes)?;
        self.authorities.verify_quorum(context, body, &sigs)?;
        Ok(body)
    }
}

/// Verify a signed lease (`ACL1 body || signature list`) and its profile.
pub fn verify_lease(authority: &LeaseAuthority, message: &[u8]) -> Result<Lease, FwError> {
    let body = authority.verify(message, ACL1_SIZE, CTX_LEASE)?;
    let lease = Lease::parse(body)?;
    if lease.key_profile != authority.profile {
        return Err(FwError::WrongProfile);
    }
    Ok(lease)
}

/// `ACG1` = `"ACG1" || ACL1 body || HMAC-SHA256(K_gate, "ACG1" || ACL1 body)`.
pub fn gate_message(lease_body: &[u8; ACL1_SIZE], k_gate: &[u8; 32]) -> [u8; ACG1_SIZE] {
    let tag = hmac_sha256(k_gate, &[b"ACG1", lease_body]);
    let mut w = Writer::<ACG1_SIZE>::default();
    w.put(b"ACG1").put(lease_body).put(&tag);
    w.finish()
}

/// A signed suspension order (`SUS1` body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuspensionOrder {
    /// Chip the order applies to.
    pub target_chip_id: [u8; 32],
    /// Strictly increasing order ID.
    pub order_id: u64,
    /// FLI article: 6, 7 (Art. 7.11), 8 or 16.
    pub article: u8,
    /// Issue time (secure clock).
    pub issued_at: u64,
    /// Digest of the finding (administrative).
    pub reason_digest: [u8; 32],
    /// Every lease with a smaller authorization ID is void on this chip from now on (persisted).
    pub min_authorization_id: u64,
}

impl SuspensionOrder {
    /// Parse an exact `SUS1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        if r.array::<4>()? != *b"SUS1" {
            return Err(FwError::Malformed);
        }
        let order = Self {
            target_chip_id: r.array()?,
            order_id: r.u64()?,
            article: r.u8()?,
            issued_at: r.u64()?,
            reason_digest: r.array()?,
            min_authorization_id: r.u64()?,
        };
        r.finish()?;
        if order.order_id == 0
            || order.min_authorization_id == 0
            || !matches!(order.article, 6 | 7 | 8 | 16)
        {
            return Err(FwError::Malformed);
        }
        Ok(order)
    }

    /// Encode to the exact `SUS1` body.
    pub fn to_bytes(&self) -> [u8; SUS1_SIZE] {
        let mut w = Writer::<SUS1_SIZE>::default();
        w.put(b"SUS1")
            .put(&self.target_chip_id)
            .put(&self.order_id.to_be_bytes())
            .put(&[self.article])
            .put(&self.issued_at.to_be_bytes())
            .put(&self.reason_digest)
            .put(&self.min_authorization_id.to_be_bytes());
        w.finish()
    }
}

/// Verify a signed suspension order (`SUS1 body || signature list`).
pub fn verify_suspension(
    authority: &LeaseAuthority,
    message: &[u8],
) -> Result<SuspensionOrder, FwError> {
    SuspensionOrder::parse(authority.verify(message, SUS1_SIZE, CTX_SUSPEND)?)
}

/// Result of running a workload under a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOutcome {
    /// Cycles in which the workload's operations executed.
    pub executed: u64,
    /// Lease cycles that elapsed (every authorized cycle counts, executing or not).
    pub elapsed: u64,
}

/// Bit-exact software mirror of the `cycle_lease_core` counters for one lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CycleLease {
    /// Authorization ID of the lease.
    pub authorization_id: u64,
    /// Lease cycles left.
    pub remaining: u64,
    /// Capabilities-class cycles left.
    pub quota: u64,
    /// Allowed workload classes.
    pub mask: u8,
    /// Deployment-lag policy.
    pub lag: LagPolicy,
    /// Cleared checkpoint.
    pub cleared: [u8; 32],
    /// Validity end on the secure clock (the firmware closes the interlock at this time).
    pub not_after: u64,
}

impl CycleLease {
    /// Counters as loaded by the gate when it accepts `lease`.
    pub fn from_lease(lease: &Lease) -> Self {
        Self {
            authorization_id: lease.authorization_id,
            remaining: lease.allowed_cycles,
            quota: lease.cap_quota_cycles,
            mask: lease.workload_mask,
            lag: lease.lag_policy,
            cleared: lease.cleared_ckpt_digest,
            not_after: lease.not_after,
        }
    }

    /// Whether `class` on checkpoint `ckpt` may execute in the current cycle (the RTL's `class_en[class]`).
    pub fn class_enabled(&self, class: u8, ckpt: &[u8; 32]) -> bool {
        self.remaining != 0
            && class < workload::CLASSES
            && (self.mask >> class) & 1 == 1
            && (!workload::is_capabilities(class) || self.quota != 0)
            && self.lag.allows(class, *ckpt == self.cleared)
    }

    /// Run a single-class workload issuing an operation every cycle for up to `cycles` cycles, exactly as
    /// `cycle_lease_core` would: every authorized cycle consumes one lease cycle, an executed capabilities
    /// cycle also consumes one quota cycle, and nothing at all happens once the lease is exhausted.
    pub fn run(&mut self, class: u8, ckpt: &[u8; 32], cycles: u64) -> RunOutcome {
        let mut out = RunOutcome {
            executed: 0,
            elapsed: 0,
        };
        while out.elapsed < cycles && self.remaining != 0 {
            if self.class_enabled(class, ckpt) {
                out.executed += 1;
                if workload::is_capabilities(class) {
                    self.quota -= 1;
                }
            }
            self.remaining -= 1;
            out.elapsed += 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(mode: EnforcementMode, mask: u8, cycles: u64, quota: u64, lag: LagPolicy) -> Lease {
        Lease {
            target_chip_id: [3; 32],
            authorization_id: 9,
            key_profile: KeyProfile::InternationalAgency,
            mode,
            workload_mask: mask,
            lag_policy: lag,
            allowed_cycles: cycles,
            cap_quota_cycles: quota,
            cleared_ckpt_digest: [0xCC; 32],
            ruleset_version: 2,
            min_fw_version: 1,
            not_after: 1_000_000,
        }
    }

    #[test]
    fn acl1_roundtrip_and_constraints() {
        let good = lease(
            EnforcementMode::VcadQuotaGated,
            0b0011_0001,
            100,
            40,
            LagPolicy::InternalLag,
        );
        let bytes = good.to_bytes();
        assert_eq!(Lease::parse(&bytes).unwrap(), good);
        let mut bad = good;
        bad.cap_quota_cycles = 101;
        assert_eq!(Lease::parse(&bad.to_bytes()), Err(FwError::BadLease));
        let mode1 = lease(
            EnforcementMode::AnnexCCycleLease,
            0xFF,
            10,
            10,
            LagPolicy::None,
        );
        assert!(mode1.validate().is_ok());
        let noncanonical = lease(
            EnforcementMode::AnnexCCycleLease,
            0x01,
            10,
            10,
            LagPolicy::None,
        );
        assert_eq!(noncanonical.validate(), Err(FwError::BadLease));
        let mut legacy = bytes;
        legacy[45] = 0; // mode 0 never carries a lease
        assert_eq!(Lease::parse(&legacy), Err(FwError::BadLease));
        let mut timeless = good;
        timeless.not_after = 0; // every lease has a validity end
        assert_eq!(Lease::parse(&timeless.to_bytes()), Err(FwError::BadLease));
    }

    #[test]
    fn mirror_stalls_exactly_and_gates_quota_mask_and_lag() {
        let mut l = CycleLease::from_lease(&lease(
            EnforcementMode::VcadQuotaGated,
            (1 << workload::EXTERNAL_INFERENCE) | (1 << workload::CAPABILITIES_RND),
            10,
            3,
            LagPolicy::InternalLag,
        ));
        let cleared = [0xCC; 32];
        let young = [0x11; 32];
        // Capabilities work on the cleared checkpoint: 3 executed cycles, then quota exhausted.
        assert_eq!(
            l.run(workload::CAPABILITIES_RND, &cleared, 5),
            RunOutcome {
                executed: 3,
                elapsed: 5
            }
        );
        assert_eq!((l.remaining, l.quota), (5, 0));
        // Serving continues on any checkpoint (external class) while cycles remain.
        assert_eq!(
            l.run(workload::EXTERNAL_INFERENCE, &young, 2),
            RunOutcome {
                executed: 2,
                elapsed: 2
            }
        );
        // Masked class: cycles elapse, nothing executes.
        assert_eq!(
            l.run(workload::NON_CAP_SAFETY_RND, &cleared, 2),
            RunOutcome {
                executed: 0,
                elapsed: 2
            }
        );
        // Exactly one cycle left, then the lease stalls: zero trailing cycles.
        assert_eq!(
            l.run(workload::EXTERNAL_INFERENCE, &young, 9),
            RunOutcome {
                executed: 1,
                elapsed: 1
            }
        );
        assert_eq!(
            l.run(workload::EXTERNAL_INFERENCE, &young, 9),
            RunOutcome {
                executed: 0,
                elapsed: 0
            }
        );
    }

    #[test]
    fn lag_policies() {
        for class in 0..workload::CLASSES {
            assert!(LagPolicy::None.allows(class, false));
            assert!(!LagPolicy::UniformLag.allows(class, false));
            assert_eq!(LagPolicy::InternalLag.allows(class, false), class < 2);
            assert_eq!(
                LagPolicy::InternalLagSafetyCarveout.allows(class, false),
                class < 2 || class == workload::NON_CAP_SAFETY_RND
            );
        }
    }
}
