//! Exact `u128` compute accounting: FLOP counters at the 10^22-10^24 scale, MIRI26 training tiers, TPP and
//! H100-equivalent hours. `u64` would overflow at ~1.8e19, five orders of magnitude below the Monitored
//! Threshold, so every accumulator here is `u128` and every operation is checked.

use crate::error::FwError;

/// MIRI26 Art. II.10: training above this is monitored (pre-approval, code and data audit).
pub const MONITORED_THRESHOLD: u128 = 10_000_000_000_000_000_000_000;
/// MIRI26 Art. II.9: post-training above this is prohibited.
pub const STRICT_POST_TRAINING_THRESHOLD: u128 = 100_000_000_000_000_000_000_000;
/// MIRI26 Art. II.8: any training above this is prohibited.
pub const STRICT_THRESHOLD: u128 = 1_000_000_000_000_000_000_000_000;
/// MIRI26 Art. II.15: TPP of one H100-equivalent (TFLOP-bit/s).
pub const H100E_TPP: u128 = 15_824;
/// MIRI26 Art. II.16: a cluster above 16 H100e (TPP 253,184) is a covered chip cluster.
pub const CCC_TPP_THRESHOLD: u128 = 16 * H100E_TPP;

/// MIRI26 training tier of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlopTier {
    /// At or below the Monitored Threshold: no approval needed (Art. IV.3).
    Unmonitored,
    /// Above the Monitored Threshold and allowed: requires Art. IV.2 approval and whitelist compliance.
    Monitored,
    /// A post-training run above the Strict Post-training Threshold (Art. IV.1).
    ProhibitedPostTraining,
    /// Any training run above the Strict Threshold (Art. IV.1).
    Prohibited,
}

/// MIRI26 Art. II.4: FLOP are counted as FP16-equivalent or native operations, whichever is higher.
pub fn counted_flop(fp16_equivalent: u128, native_ops: u128) -> u128 {
    fp16_equivalent.max(native_ops)
}

/// Classify a run (thresholds are exclusive: "above" the threshold).
pub fn classify(flop: u128, post_training: bool) -> FlopTier {
    if flop > STRICT_THRESHOLD {
        FlopTier::Prohibited
    } else if post_training && flop > STRICT_POST_TRAINING_THRESHOLD {
        FlopTier::ProhibitedPostTraining
    } else if flop > MONITORED_THRESHOLD {
        FlopTier::Monitored
    } else {
        FlopTier::Unmonitored
    }
}

/// FLOP executed in `cycles` cycles at `flop_per_cycle` (cannot overflow: a u64 product fits in u128).
pub fn flop_from_cycles(cycles: u64, flop_per_cycle: u64) -> u128 {
    u128::from(cycles) * u128::from(flop_per_cycle)
}

/// Checked FLOP accumulator for one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlopMeter {
    total: u128,
}

impl FlopMeter {
    /// Add `flop`; refuses instead of wrapping.
    pub fn add(&mut self, flop: u128) -> Result<u128, FwError> {
        self.total = self.total.checked_add(flop).ok_or(FwError::Overflow)?;
        Ok(self.total)
    }

    /// FLOP accumulated so far.
    pub fn total(&self) -> u128 {
        self.total
    }
}

/// `TPP = 2 x non-sparse MacTOPS x bit length` with `MacTOPS` given in milli-TOPS (exact integer arithmetic);
/// returns TFLOP-bit/s in milli units.
pub fn tpp_milli(mac_tops_milli: u128, bit_length: u128) -> Result<u128, FwError> {
    mac_tops_milli
        .checked_mul(bit_length)
        .and_then(|v| v.checked_mul(2))
        .ok_or(FwError::Overflow)
}

/// H100e-hours in hundredths (centi-H100e-hours) for `chip_hours` of a chip type whose published conversion
/// ratio is `ratio_centi` / 100 (PAI appendix: 2.5, 2.33, 0.66, 1 → 250, 233, 66, 100). Exact.
pub fn h100e_centi_hours(chip_hours: u128, ratio_centi: u128) -> Result<u128, FwError> {
    chip_hours.checked_mul(ratio_centi).ok_or(FwError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_boundaries_are_exact_at_ten_to_the_twenty_fourth() {
        assert_eq!(MONITORED_THRESHOLD, 10u128.pow(22));
        assert_eq!(STRICT_POST_TRAINING_THRESHOLD, 10u128.pow(23));
        assert_eq!(STRICT_THRESHOLD, 10u128.pow(24));
        assert_eq!(classify(MONITORED_THRESHOLD, false), FlopTier::Unmonitored);
        assert_eq!(
            classify(MONITORED_THRESHOLD + 1, false),
            FlopTier::Monitored
        );
        assert_eq!(
            classify(STRICT_POST_TRAINING_THRESHOLD, true),
            FlopTier::Monitored
        );
        assert_eq!(
            classify(STRICT_POST_TRAINING_THRESHOLD + 1, true),
            FlopTier::ProhibitedPostTraining
        );
        assert_eq!(
            classify(STRICT_POST_TRAINING_THRESHOLD + 1, false),
            FlopTier::Monitored
        );
        assert_eq!(classify(STRICT_THRESHOLD, false), FlopTier::Monitored);
        assert_eq!(classify(STRICT_THRESHOLD + 1, false), FlopTier::Prohibited);
        assert_eq!(classify(STRICT_THRESHOLD + 1, true), FlopTier::Prohibited);
        // A u64 cannot even hold the Monitored Threshold.
        assert!(MONITORED_THRESHOLD > u128::from(u64::MAX));
    }

    #[test]
    fn accumulation_is_exact_and_checked() {
        let mut meter = FlopMeter::default();
        let per_step = flop_from_cycles(u64::MAX, u64::MAX);
        assert_eq!(per_step, u128::from(u64::MAX) * u128::from(u64::MAX));
        meter.add(STRICT_THRESHOLD).unwrap();
        assert_eq!(meter.add(1).unwrap(), STRICT_THRESHOLD + 1);
        assert_eq!(meter.add(u128::MAX), Err(FwError::Overflow));
        assert_eq!(counted_flop(5, 7), 7);
        // 16 H100e is exactly the CCC threshold; one H100 at 989 TFLOP/s FP16 is TPP 15,824.
        assert_eq!(CCC_TPP_THRESHOLD, 253_184);
        assert_eq!(tpp_milli(494_500, 16).unwrap(), 15_824_000);
        // PAI appendix: 129k GB200 x 240 h x 2.5 = 77.4M H100e-hours.
        assert_eq!(
            h100e_centi_hours(129_000 * 240, 250).unwrap(),
            7_740_000_000
        );
    }
}
