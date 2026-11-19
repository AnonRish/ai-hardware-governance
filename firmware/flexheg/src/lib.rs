//! Reference firmware for a `FlexHEG` (Flexible Hardware-Enabled Guarantee) secure processor.
//!
//! The secure processor sits inside a tamper-responsive enclosure next to an inference-only
//! accelerator (AWIC) and enforces, independently of the host:
//!
//! * a multi-party quorum "continue" heartbeat whose expiry irreversibly zeroizes all keys
//!   ([`heartbeat`], [`state`]);
//! * offline FLOP-budget / clock-time licenses conditioned on signed weight-shard snapshots ([`license`]);
//! * monotonic anti-rollback of firmware/policy versions over OTP fuses ([`counter`]);
//! * PUF-bound key derivation ([`puf`], [`hsm`]) — reference construction, physical PUF IP requires lab
//!   validation;
//! * fail-closed tamper and power-integrity response ([`tamper`]);
//! * per-batch AWIC execution tickets derived from CPU-TEE classifier signatures ([`ticket`]);
//! * a hash-chained event log ([`log`]).
//!
//! The library core is `no_std` and allocation-free; the `std` feature only adds the host simulator.
//! Nothing in this crate has been evaluated against physical attacks: see `THREAT_MODEL_AND_ASSUMPTIONS.md`.

#![cfg_attr(not(feature = "std"), no_std)]

pub mod counter;
pub mod crypto;
pub mod error;
pub mod heartbeat;
pub mod hsm;
pub mod license;
pub mod log;
pub mod puf;
pub mod quorum;
pub mod state;
pub mod tamper;
pub mod ticket;
pub mod wire;

pub use error::FwError;
pub use state::{DeviceConfig, Lifecycle, SecureProcessor, Status};
