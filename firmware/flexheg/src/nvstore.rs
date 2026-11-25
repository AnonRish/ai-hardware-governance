//! Rollback-protected non-volatile store for the Annex C anti-replay and suspension state (Gate 3 audit
//! finding 2).
//!
//! FLI Annex C.1/C.2 require that each authorization's identification number be "securely stored in the
//! chip" so that it is never used twice. A power cycle must therefore not make a consumed lease usable again,
//! lift a suspension, or roll the ruleset back. The guarantee processor keeps, in storage that survives power
//! loss and cannot be rolled back (for example a replay-protected memory block bound to a monotonic counter):
//!
//! * its anti-replay window (high-water mark and 64-bit bitmap, bit-exact with [`crate::replay`]);
//! * the highest suspension-order ID applied;
//! * the ruleset floor;
//! * the authorization-ID floor raised by suspension orders (`SUS1.min_authorization_id`);
//! * whether a suspension is in force.
//!
//! Every change is committed *before* its effect is released (write-ahead): an `ACG1` gate message is returned
//! only once the window that consumed its ID is durable, so a power cut can lose a lease but never make one
//! replayable. A commit may never weaken the stored state ([`PersistedLeaseState::dominates`]); the RAM model
//! below enforces that exactly as the hardware's monotonic binding would. After every boot the firmware hands
//! the gate [`PersistedLeaseState::gate_floor`] and the ruleset floor before locking it.
//!
//! The physical store, its anti-rollback binding and its behaviour when power fails during a write are
//! `[REQUIRES_FOUNDRY_AND_PHYSICAL_LAB]`; this module fixes the contract and the record format.

use crate::crypto::sha256;
use crate::error::FwError;
use crate::replay::ReplayWindow;
use crate::wire::{Reader, Writer};

/// Size of the persisted record: `"LSN1" || body (41 bytes) || SHA-256(label || "LSN1" || body)`.
pub const RECORD_SIZE: usize = 4 + 8 + 8 + 8 + 4 + 8 + 1 + 32;
const BODY_END: usize = RECORD_SIZE - 32;
const DIGEST_LABEL: &[u8] = b"flexheg/lease-store-v1";

/// The Annex C state that must survive power loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PersistedLeaseState {
    /// Anti-replay window over authorization IDs.
    pub window: ReplayWindow,
    /// Highest `SUS1` order ID applied.
    pub last_order_id: u64,
    /// Lowest ruleset version still acceptable.
    pub ruleset_floor: u32,
    /// Leases with a smaller authorization ID are void (0 = no floor yet).
    pub min_authorization_id: u64,
    /// A suspension order is in force (cleared by the next accepted lease).
    pub suspended: bool,
}

impl PersistedLeaseState {
    /// Whether `self` is at least as strict as `older` everywhere it must never weaken: no used ID becomes
    /// fresh, and the order ID, ruleset floor and authorization floor never decrease. (`suspended` is not
    /// monotone: a fresh lease lifts a suspension, FLI Art. 6.3.)
    pub fn dominates(&self, older: &Self) -> bool {
        self.window.covers(&older.window)
            && self.last_order_id >= older.last_order_id
            && self.ruleset_floor >= older.ruleset_floor
            && self.min_authorization_id >= older.min_authorization_id
    }

    /// The replay floor the gate gets after a reset: every ID at or below it is used or void.
    pub fn gate_floor(&self) -> u64 {
        self.window
            .hwm()
            .max(self.min_authorization_id.saturating_sub(1))
    }

    /// Encode the record (magic, fields, integrity digest).
    pub fn to_record(&self) -> [u8; RECORD_SIZE] {
        let mut body = Writer::<BODY_END>::default();
        body.put(b"LSN1")
            .put(&self.window.hwm().to_be_bytes())
            .put(&self.window.seen().to_be_bytes())
            .put(&self.last_order_id.to_be_bytes())
            .put(&self.ruleset_floor.to_be_bytes())
            .put(&self.min_authorization_id.to_be_bytes())
            .put(&[u8::from(self.suspended)]);
        let body = body.finish();
        let mut record = Writer::<RECORD_SIZE>::default();
        record.put(&body).put(&sha256(&[DIGEST_LABEL, &body]));
        record.finish()
    }

    /// Decode and check a record; any inconsistency is `Malformed` (the device then refuses to boot).
    pub fn from_record(record: &[u8]) -> Result<Self, FwError> {
        if record.len() != RECORD_SIZE {
            return Err(FwError::Malformed);
        }
        let (body, digest) = record.split_at(BODY_END);
        if !crate::crypto::ct_eq(&sha256(&[DIGEST_LABEL, body]), digest) {
            return Err(FwError::Malformed);
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != *b"LSN1" {
            return Err(FwError::Malformed);
        }
        let hwm = r.u64()?;
        let seen = r.u64()?;
        let state = Self {
            window: ReplayWindow::from_parts(hwm, seen)?,
            last_order_id: r.u64()?,
            ruleset_floor: r.u32()?,
            min_authorization_id: r.u64()?,
            suspended: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(FwError::Malformed),
            },
        };
        r.finish()?;
        Ok(state)
    }
}

/// Rollback-protected non-volatile storage for [`PersistedLeaseState`].
pub trait LeaseStore {
    /// The last committed state (the all-zero state on a fresh device).
    fn load(&self) -> Result<PersistedLeaseState, FwError>;
    /// Durably and atomically replace the stored state. Must refuse any state that does not
    /// [dominate](PersistedLeaseState::dominates) the stored one; on error nothing changed.
    fn commit(&mut self, state: &PersistedLeaseState) -> Result<(), FwError>;
}

/// RAM-backed store for simulation and tests: it survives a simulated power cycle because the platform keeps
/// it ([`crate::SecureProcessor::power_off`] hands it back), stores the exact record format, and enforces the
/// no-rollback rule itself.
#[derive(Debug, Clone, Default)]
pub struct RamLeaseStore {
    record: Option<[u8; RECORD_SIZE]>,
    fail_next: bool,
}

impl RamLeaseStore {
    /// An empty store (fresh device).
    pub const fn new() -> Self {
        Self {
            record: None,
            fail_next: false,
        }
    }

    /// Fault injection for the simulator: the next commit fails as a worn or unpowered store would.
    pub fn fail_next_commit(&mut self) {
        self.fail_next = true;
    }

    /// The raw record (for inspection by tests).
    pub fn record(&self) -> Option<&[u8; RECORD_SIZE]> {
        self.record.as_ref()
    }
}

impl LeaseStore for RamLeaseStore {
    fn load(&self) -> Result<PersistedLeaseState, FwError> {
        match &self.record {
            None => Ok(PersistedLeaseState::default()),
            Some(record) => PersistedLeaseState::from_record(record),
        }
    }

    fn commit(&mut self, state: &PersistedLeaseState) -> Result<(), FwError> {
        if core::mem::take(&mut self.fail_next) {
            return Err(FwError::StorageFault);
        }
        if !state.dominates(&self.load()?) {
            return Err(FwError::StorageFault);
        }
        self.record = Some(state.to_record());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PersistedLeaseState {
        let mut window = ReplayWindow::new();
        for id in [3, 9, 5] {
            assert!(window.commit(id));
        }
        PersistedLeaseState {
            window,
            last_order_id: 2,
            ruleset_floor: 4,
            min_authorization_id: 7,
            suspended: true,
        }
    }

    #[test]
    fn record_roundtrip_and_corruption_is_refused() {
        let state = sample();
        let record = state.to_record();
        assert_eq!(PersistedLeaseState::from_record(&record).unwrap(), state);
        for index in [0, 5, 20, 40, BODY_END - 1, RECORD_SIZE - 1] {
            let mut bad = record;
            bad[index] ^= 1;
            assert_eq!(
                PersistedLeaseState::from_record(&bad),
                Err(FwError::Malformed),
                "{index}"
            );
        }
        assert_eq!(state.gate_floor(), 9);
        let revoked = PersistedLeaseState {
            min_authorization_id: 40,
            ..state
        };
        assert_eq!(revoked.gate_floor(), 39);
    }

    #[test]
    fn store_refuses_rollback_and_injected_faults() {
        let mut store = RamLeaseStore::new();
        assert_eq!(store.load().unwrap(), PersistedLeaseState::default());
        let state = sample();
        store.commit(&state).unwrap();
        // Every weakening is refused: an older window, order ID, ruleset or authorization floor.
        let mut older_window = state;
        older_window.window = ReplayWindow::from_parts(9, 0b1).unwrap(); // forgets IDs 5 and 3
        for weaker in [
            older_window,
            PersistedLeaseState {
                last_order_id: 1,
                ..state
            },
            PersistedLeaseState {
                ruleset_floor: 3,
                ..state
            },
            PersistedLeaseState {
                min_authorization_id: 6,
                ..state
            },
        ] {
            assert_eq!(store.commit(&weaker), Err(FwError::StorageFault));
            assert_eq!(store.load().unwrap(), state);
        }
        // Lifting the suspension is allowed (not monotone); a fault leaves the old record in place.
        let lifted = PersistedLeaseState {
            suspended: false,
            ..state
        };
        store.fail_next_commit();
        assert_eq!(store.commit(&lifted), Err(FwError::StorageFault));
        assert_eq!(store.load().unwrap(), state);
        store.commit(&lifted).unwrap();
        assert_eq!(store.load().unwrap(), lifted);
    }
}
