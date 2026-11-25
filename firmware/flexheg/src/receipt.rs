//! `RCP1` hardware workload receipts (ARCHITECTURE.md §9.6): cumulative meter readings produced and
//! HMAC-authenticated by `vcad_hw_telemetry` (`K_tel`), verified and countersigned (Ed25519) by the guarantee processor.

use crate::crypto::{ct_eq, hmac_sha256};
use crate::error::FwError;
use crate::wire::Reader;

/// `RCP1` body size.
pub const RCP1_SIZE: usize = 176;

/// A parsed `RCP1` meter reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    /// Chip that produced the reading.
    pub chip_id: [u8; 32],
    /// Lease active when the reading was taken.
    pub authorization_id: u64,
    /// Strictly increasing receipt number (per power-on).
    pub receipt_seq: u64,
    /// Number of checkpoint changes so far.
    pub ckpt_epoch: u32,
    /// Checkpoint loaded when the reading was taken.
    pub ckpt_digest: [u8; 32],
    /// Executed cycles per workload class.
    pub active_cycles: [u64; 8],
    /// Whole-chip idle cycles (idle-window rule applied in silicon).
    pub whole_chip_idle_cycles: u64,
    /// Cycles without lease authorization.
    pub stalled_cycles: u64,
    /// All cycles since power-on.
    pub total_cycles: u64,
}

impl Receipt {
    /// Parse an exact `RCP1` body and check the silicon partition invariants.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        if r.array::<4>()? != *b"RCP1" {
            return Err(FwError::Malformed);
        }
        let chip_id = r.array()?;
        let authorization_id = r.u64()?;
        let receipt_seq = r.u64()?;
        let ckpt_epoch = r.u32()?;
        let ckpt_digest = r.array()?;
        let mut active_cycles = [0u64; 8];
        for slot in &mut active_cycles {
            *slot = r.u64()?;
        }
        let receipt = Self {
            chip_id,
            authorization_id,
            receipt_seq,
            ckpt_epoch,
            ckpt_digest,
            active_cycles,
            whole_chip_idle_cycles: r.u64()?,
            stalled_cycles: r.u64()?,
            total_cycles: r.u64()?,
        };
        r.finish()?;
        // sum(active) + idle <= total, computed in u128 so no meter value can overflow the check.
        let accounted: u128 = receipt
            .active_cycles
            .iter()
            .map(|&c| u128::from(c))
            .sum::<u128>()
            + u128::from(receipt.whole_chip_idle_cycles);
        if accounted > u128::from(receipt.total_cycles)
            || receipt.stalled_cycles > receipt.total_cycles
        {
            return Err(FwError::Malformed);
        }
        Ok(receipt)
    }
}

/// Constant-time check of the silicon MAC over a receipt body.
pub fn verify_receipt_mac(k_tel: &[u8; 32], body: &[u8], tag: &[u8; 32]) -> bool {
    ct_eq(&hmac_sha256(k_tel, &[body]), tag)
}
