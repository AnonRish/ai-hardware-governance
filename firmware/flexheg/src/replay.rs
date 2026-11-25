//! Anti-replay store for Annex C authorization IDs (FLI Annex C.1/C.2: "the identification number of each
//! cryptographic signature will be securely stored in the chip").
//!
//! Bounded sliding window, bit-exact with `rtl/flexheg/auth_replay_window.sv` and `hwgov.annexc.lease.
//! ReplayWindow`: the highest accepted ID and a 64-bit bitmap of the 64 IDs ending at it (bit `i` = ID
//! `hwm - i` accepted). An ID is fresh iff it is non-zero and either above the high-water mark, or inside the
//! window and unmarked. IDs more than 63 below the high-water mark are always refused.

/// Window size in IDs (the bitmap width).
pub const REPLAY_WINDOW_BITS: u64 = 64;

/// Sliding-window anti-replay state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayWindow {
    hwm: u64,
    seen: u64,
}

impl ReplayWindow {
    /// An empty window (nothing accepted yet).
    pub const fn new() -> Self {
        Self { hwm: 0, seen: 0 }
    }

    /// Rebuild a window from its persisted parts. Refuses an inconsistent pair (corrupted record): once
    /// anything was accepted the bitmap marks the high-water mark itself; an empty window has an empty bitmap.
    pub fn from_parts(hwm: u64, seen: u64) -> Result<Self, crate::error::FwError> {
        if (hwm == 0 && seen != 0) || (hwm != 0 && seen & 1 == 0) {
            return Err(crate::error::FwError::Malformed);
        }
        Ok(Self { hwm, seen })
    }

    /// Highest accepted ID (0 = none). Persisted by the firmware and restored into the gate after a reset.
    pub fn hwm(&self) -> u64 {
        self.hwm
    }

    /// The bitmap (bit `i` = ID `hwm - i` used), for the persisted record.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Whether every ID that `older` refuses is refused here too, i.e. replacing `older` by `self` can never
    /// make a used ID fresh again (the rollback check of the persisted state).
    pub fn covers(&self, older: &ReplayWindow) -> bool {
        if self.hwm < older.hwm {
            return false;
        }
        let shift = self.hwm - older.hwm;
        if shift >= REPLAY_WINDOW_BITS {
            return true; // all of `older`'s window lies 64 or more below the new mark: always refused
        }
        // `older`'s bit i is ID older.hwm - i = self.hwm - (i + shift); bits shifted past 63 are too old here.
        (older.seen << shift) & !self.seen == 0
    }

    /// Whether `id` would be accepted.
    pub fn fresh(&self, id: u64) -> bool {
        if id == 0 {
            return false;
        }
        if id > self.hwm {
            return true;
        }
        let distance = self.hwm - id;
        distance < REPLAY_WINDOW_BITS && (self.seen >> distance) & 1 == 0
    }

    /// Record `id` if it is fresh; returns whether it was accepted.
    pub fn commit(&mut self, id: u64) -> bool {
        if !self.fresh(id) {
            return false;
        }
        if id > self.hwm {
            let shift = id - self.hwm;
            self.seen = if shift >= REPLAY_WINDOW_BITS {
                1
            } else {
                (self.seen << shift) | 1
            };
            self.hwm = id;
        } else {
            self.seen |= 1 << (self.hwm - id);
        }
        true
    }

    /// Raise the high-water mark to `floor` and mark the whole window used. Used right after a gate reset
    /// (empty window), where it makes every ID up to and including `floor` unacceptable; a floor at or below
    /// the current high-water mark has no effect (the mark never decreases).
    pub fn load_floor(&mut self, floor: u64) {
        if floor > self.hwm {
            self.hwm = floor;
            self.seen = u64::MAX;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_id_is_accepted_at_most_once_including_out_of_order() {
        let mut w = ReplayWindow::new();
        assert!(!w.commit(0), "ID 0 is never valid");
        assert!(w.commit(10));
        assert!(!w.commit(10));
        assert!(w.commit(7)); // late, inside the window
        assert!(!w.commit(7));
        assert!(w.commit(12));
        assert!(w.commit(11));
        for id in [7, 10, 11, 12] {
            assert!(!w.fresh(id), "{id}");
        }
        assert!(w.commit(12 + 100)); // jump beyond the window
        assert!(
            !w.fresh(12 + 100 - 64),
            "IDs 64 or more below the mark are too old"
        );
        assert!(w.fresh(12 + 100 - 63));
    }

    #[test]
    fn covers_detects_any_reenabled_id_and_parts_roundtrip() {
        let mut old = ReplayWindow::new();
        for id in [10, 7, 12] {
            assert!(old.commit(id));
        }
        let mut newer = old;
        assert!(newer.commit(20));
        assert!(newer.covers(&old) && !old.covers(&newer));
        // A bitmap that forgot ID 7 would re-enable it.
        let forgetful =
            ReplayWindow::from_parts(newer.hwm(), newer.seen() & !(1 << (20 - 7))).unwrap();
        assert!(!forgetful.covers(&old));
        let mut far = old;
        assert!(far.commit(12 + 64));
        assert!(far.covers(&old)); // everything of `old` is now out of the window
        assert_eq!(
            ReplayWindow::from_parts(old.hwm(), old.seen()).unwrap(),
            old
        );
        assert!(ReplayWindow::from_parts(0, 1).is_err());
        assert!(ReplayWindow::from_parts(5, 0b10).is_err());
    }

    #[test]
    fn floor_marks_everything_below_as_used_and_never_lowers() {
        let mut w = ReplayWindow::new();
        assert!(w.commit(500));
        w.load_floor(100); // lower floor: no effect
        assert_eq!(w.hwm(), 500);
        assert!(w.fresh(499));
        w.load_floor(1_000);
        assert_eq!(w.hwm(), 1_000);
        for id in [500, 999, 1_000, 937] {
            assert!(!w.fresh(id), "{id}");
        }
        assert!(w.commit(1_001));
    }
}
