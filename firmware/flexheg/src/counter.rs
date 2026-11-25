//! Monotonic anti-rollback counter over one-time-programmable fuses (mirrors `rtl/flexheg/monotonic_counter.sv`).
//!
//! The counter equals the number of burned fuses. Version `v` is acceptable iff `counter <= v <= capacity`;
//! committing burns fuses up to `v`. Fuses never un-burn, so once version `v` ran, versions `< v` are
//! rejected forever (MIRI p. 70).

use crate::error::FwError;

/// One-time-programmable fuse bank in thermometer encoding.
pub trait FuseBank {
    /// Number of burned fuses.
    fn burned(&self) -> u32;
    /// Total number of fuses.
    fn capacity(&self) -> u32;
    /// Burn fuses until `count` are burned; must never decrease the burned count.
    fn burn_to(&mut self, count: u32) -> Result<(), FwError>;
}

/// RAM-backed fuse bank for simulation and tests (enforces burn-only semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RamFuseBank {
    burned: u32,
    capacity: u32,
}

impl RamFuseBank {
    /// A bank with `capacity` fuses of which `burned` are already burned.
    pub fn new(capacity: u32, burned: u32) -> Self {
        Self {
            burned: burned.min(capacity),
            capacity,
        }
    }
}

impl FuseBank for RamFuseBank {
    fn burned(&self) -> u32 {
        self.burned
    }

    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn burn_to(&mut self, count: u32) -> Result<(), FwError> {
        if count > self.capacity {
            return Err(FwError::CounterExhausted);
        }
        self.burned = self.burned.max(count); // burning can only add fuses
        Ok(())
    }
}

/// Rollback guard over a fuse bank.
pub struct RollbackGuard<F: FuseBank> {
    fuses: F,
}

impl<F: FuseBank> RollbackGuard<F> {
    /// Wrap a fuse bank.
    pub fn new(fuses: F) -> Self {
        Self { fuses }
    }

    /// Current counter (minimum acceptable version).
    pub fn current(&self) -> u32 {
        self.fuses.burned()
    }

    /// Check that `version` is not a rollback and fits in the fuse bank.
    pub fn check(&self, version: u32) -> Result<(), FwError> {
        if version < self.fuses.burned() {
            Err(FwError::Rollback)
        } else if version > self.fuses.capacity() {
            Err(FwError::CounterExhausted)
        } else {
            Ok(())
        }
    }

    /// Check and burn fuses up to `version`.
    pub fn commit(&mut self, version: u32) -> Result<(), FwError> {
        self.check(version)?;
        self.fuses.burn_to(version)
    }

    /// Access the underlying bank (read-only).
    pub fn fuses(&self) -> &F {
        &self.fuses
    }

    /// Give the bank back (power-off: the fuses outlive the running firmware).
    pub fn into_fuses(self) -> F {
        self.fuses
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_is_rejected_forever() {
        let mut guard = RollbackGuard::new(RamFuseBank::new(32, 0));
        guard.commit(3).unwrap();
        guard.commit(5).unwrap();
        for old in 0..5 {
            assert_eq!(guard.check(old), Err(FwError::Rollback));
            assert_eq!(guard.commit(old), Err(FwError::Rollback));
        }
        assert_eq!(guard.current(), 5);
        guard.commit(5).unwrap();
        assert_eq!(guard.commit(33), Err(FwError::CounterExhausted));
        assert_eq!(guard.current(), 5);
    }

    #[test]
    fn ram_fuses_never_unburn() {
        let mut bank = RamFuseBank::new(8, 6);
        bank.burn_to(2).unwrap();
        assert_eq!(bank.burned(), 6);
    }
}
