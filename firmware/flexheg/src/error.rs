//! Firmware error type. Every rejection is explicit and leaves the processor state unchanged unless
//! the error itself is a fail-closed trigger (documented on the operation).

use core::fmt;

/// Reasons an operation can be refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwError {
    /// A message does not match its byte-exact wire layout.
    Malformed,
    /// A signature or MAC did not verify.
    BadSignature,
    /// Fewer distinct authorities signed than the configured threshold.
    QuorumNotMet {
        /// Distinct valid signers found.
        valid: u8,
        /// Signers required.
        required: u8,
    },
    /// A sequence number, epoch or counter did not strictly increase (replay).
    Replay,
    /// The message validity window has ended.
    Expired,
    /// The message validity window has not started.
    NotYetValid,
    /// The message names a different device.
    WrongDevice,
    /// The message names a different fleet.
    WrongFleet,
    /// A license is not bound to this device's latest signed weight-shard snapshot.
    SnapshotMismatch,
    /// A firmware or policy version below the monotonic counter was presented.
    Rollback,
    /// The licensed FLOP budget is used up.
    BudgetExhausted,
    /// The device is bricked (keys zeroized); nothing is possible any more.
    Bricked,
    /// The device has not been provisioned yet.
    NotProvisioned,
    /// The device is already provisioned.
    AlreadyProvisioned,
    /// The accelerator interlock is closed (no fresh heartbeat or no valid license).
    InterlockClosed,
    /// The CPU-TEE classifier denied the batch.
    Denied,
    /// The batch names a model that is not whitelisted for this device.
    UnknownModel,
    /// The batch authorization was not produced by a registered classifier measurement.
    UnknownClassifier,
    /// The tokens supplied do not match the classifier's prompt digest or token count.
    PromptMismatch,
    /// The message's policy version is older than the device's.
    PolicyVersion,
    /// Key material has been zeroized.
    Zeroized,
    /// PUF reconstruction failed (response too noisy or helper data tampered).
    PufFailure,
    /// The monotonic counter has no fuses left for the requested version.
    CounterExhausted,
    /// Sensors were unhealthy when the operation required a sealed, healthy enclosure.
    SensorsUnhealthy,
    /// The secure clock moved backwards.
    ClockFault,
    /// A configuration parameter is out of range.
    BadConfig,
    /// The operation does not exist in the device's enforcement mode (Mode Reconciliation Matrix).
    WrongMode,
    /// The lease or order names a key profile the device is not provisioned for.
    WrongProfile,
    /// A lease field violates a protocol constraint (zero cycles, quota above cycles, non-canonical mode 1).
    BadLease,
    /// No Annex C lease cycles are left (or the lease was suspended): computation refused, reversibly.
    NotAuthorized,
    /// An exact-integer accounting operation would overflow.
    Overflow,
    /// The lease's authorization ID is below the floor raised by a suspension order (stockpiled lease).
    Revoked,
    /// The rollback-protected store refused or failed a commit (nothing was released).
    StorageFault,
}

impl fmt::Display for FwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FwError::QuorumNotMet { valid, required } => {
                write!(f, "QuorumNotMet({valid}/{required})")
            }
            other => write!(f, "{other:?}"),
        }
    }
}
