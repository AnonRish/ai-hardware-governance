//! `FlexHEG` secure-processor state machine (A27 App. S; HP §3.3.3; A40 App. T; MIRI pp. 27-28, 68-72).
//!
//! ```text
//!  Uninitialized --provision (PUF ok, sensors healthy, fw not rolled back)--> Provisioned
//!  Provisioned/Suspended --fresh heartbeat AND valid license with budget--> Operational
//!  Operational --license expired / budget exhausted / heartbeat lapsed--> Suspended (interlock closed)
//!  any provisioned state --tamper trip | clock fault | heartbeat deadline passed--> Bricked (keys zeroized)
//! ```
//!
//! `Bricked` is absorbing and irreversible: every key is zeroized and every operation fails with
//! [`FwError::Bricked`]. The heartbeat deadline is armed by the first accepted heartbeat; from then on,
//! missing the quorum "continue" deadline bricks the device ("these chips become bricks", A40 p. 59).
//! The hardware zeroization FSM (`rtl/flexheg/flexheg_zeroize_fsm.sv`) enforces the same triggers
//! independently of this firmware.

use zeroize::Zeroize;

use crate::counter::{FuseBank, RollbackGuard};
use crate::crypto::sha256;
use crate::error::FwError;
use crate::heartbeat::{verify_heartbeat, HeartbeatPolicy};
use crate::hsm::KeyManager;
use crate::license::{verify_license, LicenseContext, SnapshotBinding};
use crate::log::{EventKind, EventLog};
use crate::puf::{reconstruct, HelperData, PufSource};
use crate::quorum::{AuthoritySet, SignatureList};
use crate::tamper::{evaluate, SensorLimits, SensorReadings, CAUSE_CLOCK, CAUSE_HEARTBEAT};
use crate::ticket::{authorize_batch, BatchRequest, BatchTicket, ClassifierRegistry};
use crate::wire::{
    split_signed, FirmwareUpdate, License, LocationResponse, SnapshotReport, WindowTicket,
    CTX_FWUPDATE, CTX_LOCATION, CTX_SNAPSHOT, CTX_WINDOW,
};

/// Lifecycle states (numeric codes are reported in snapshots and the simulator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Lifecycle {
    /// Fresh device, no keys.
    Uninitialized = 0,
    /// Keys derived; waiting for heartbeat and license.
    Provisioned = 1,
    /// Interlock may be open.
    Operational = 2,
    /// Keys retained, interlock closed (license or budget problem).
    Suspended = 3,
    /// Keys zeroized; absorbing.
    Bricked = 4,
}

/// Static device configuration (fixed at manufacture / provisioning).
#[derive(Clone)]
pub struct DeviceConfig {
    /// Heartbeat policy (fleet, treaty authorities, max period).
    pub heartbeat: HeartbeatPolicy,
    /// License issuers.
    pub license_issuers: AuthoritySet,
    /// Firmware release authorities.
    pub release_authorities: AuthoritySet,
    /// Registered CPU-TEE classifiers.
    pub classifiers: ClassifierRegistry,
    /// Whitelisted model (weight-image hash) this device may serve.
    pub model_id: [u8; 32],
    /// Pod whose interconnect limiter this device controls; WIN1 tickets must name it.
    pub pod_id: [u8; 16],
    /// Sensor limits.
    pub limits: SensorLimits,
    /// Boot counter (fresh AWIC session key per boot).
    pub boot_counter: u64,
    /// Version of the firmware image that is running (measured by secure boot).
    pub fw_version: u32,
    /// Minimum policy version accepted.
    pub min_policy_version: u32,
}

/// Snapshot of externally visible status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Lifecycle state.
    pub lifecycle: Lifecycle,
    /// Accelerator interlock open.
    pub interlock: bool,
    /// Remaining licensed budget (10^15 FLOP).
    pub remaining_pflop: u64,
    /// Heartbeat deadline, once armed.
    pub deadline: Option<u64>,
    /// Last accepted heartbeat epoch.
    pub epoch: u64,
    /// Running firmware version.
    pub fw_version: u32,
    /// Monotonic anti-rollback counter.
    pub counter: u32,
    /// Accumulated trip causes.
    pub cause: u16,
    /// All key material destroyed.
    pub zeroized: bool,
    /// Event-log head digest.
    pub log_head: [u8; 32],
    /// Next AWIC batch counter.
    pub awic_ctr: u32,
}

/// The secure processor.
pub struct SecureProcessor<F: FuseBank> {
    cfg: DeviceConfig,
    guard: RollbackGuard<F>,
    keys: Option<KeyManager>,
    lifecycle: Lifecycle,
    now: u64,
    readings: SensorReadings,
    cause: u16,
    hb_epoch: u64,
    hb_deadline: Option<u64>,
    license: Option<License>,
    last_license_seq: u64,
    remaining_pflop: u64,
    flops_used: u64,
    snapshot: Option<SnapshotBinding>,
    snapshot_seq: u64,
    location_seq: u64,
    window_seq: u32,
    awic_ctr: u32,
    fw_version: u32,
    policy_version: u32,
    log: EventLog,
}

impl<F: FuseBank> SecureProcessor<F> {
    /// Secure boot: refuses to run a firmware image older than the anti-rollback counter.
    pub fn boot(cfg: DeviceConfig, fuses: F, now: u64) -> Result<Self, FwError> {
        let guard = RollbackGuard::new(fuses);
        guard.check(cfg.fw_version)?;
        let fw_version = cfg.fw_version;
        let policy_version = cfg.min_policy_version;
        Ok(Self {
            cfg,
            guard,
            keys: None,
            lifecycle: Lifecycle::Uninitialized,
            now,
            readings: SensorReadings::NOMINAL,
            cause: 0,
            hb_epoch: 0,
            hb_deadline: None,
            license: None,
            last_license_seq: 0,
            remaining_pflop: 0,
            flops_used: 0,
            snapshot: None,
            snapshot_seq: 0,
            location_seq: 0,
            window_seq: 0,
            awic_ctr: 0,
            fw_version,
            policy_version,
            log: EventLog::default(),
        })
    }

    fn alive(&self) -> Result<(), FwError> {
        match self.lifecycle {
            Lifecycle::Bricked => Err(FwError::Bricked),
            Lifecycle::Uninitialized => Err(FwError::NotProvisioned),
            _ => Ok(()),
        }
    }

    fn keys(&self) -> Result<&KeyManager, FwError> {
        self.keys.as_ref().ok_or(FwError::NotProvisioned)
    }

    fn reject(&mut self, err: FwError) -> FwError {
        let mut data = [0u8; 32];
        data[0] = error_code(err);
        self.log.append(self.now, EventKind::Rejected, data);
        err
    }

    /// Irreversibly zeroize every key and enter `Bricked`.
    fn brick(&mut self, cause: u16) {
        if let Some(keys) = self.keys.as_mut() {
            keys.zeroize();
        }
        self.lifecycle = Lifecycle::Bricked;
        self.cause |= cause;
        self.license = None;
        self.remaining_pflop = 0;
        let mut data = [0u8; 32];
        data[..2].copy_from_slice(&cause.to_be_bytes());
        self.log.append(self.now, EventKind::Bricked, data);
    }

    fn license_valid(&self) -> bool {
        self.license
            .is_some_and(|lic| self.now >= lic.not_before && self.now < lic.not_after)
            && self.remaining_pflop > 0
    }

    fn heartbeat_fresh(&self) -> bool {
        self.hb_deadline.is_some_and(|deadline| self.now < deadline)
    }

    /// Recompute Operational / Suspended after any change.
    fn refresh(&mut self) {
        if matches!(
            self.lifecycle,
            Lifecycle::Provisioned | Lifecycle::Operational | Lifecycle::Suspended
        ) {
            let next = if self.license_valid() && self.heartbeat_fresh() {
                Lifecycle::Operational
            } else if self.lifecycle == Lifecycle::Provisioned {
                Lifecycle::Provisioned
            } else {
                Lifecycle::Suspended
            };
            if next == Lifecycle::Suspended && self.lifecycle == Lifecycle::Operational {
                self.log.append(self.now, EventKind::Suspended, [0; 32]);
            }
            self.lifecycle = next;
        }
    }

    /// Provision: reconstruct the PUF seed, derive keys, record the running firmware in the fuses.
    pub fn provision(
        &mut self,
        puf: &mut impl PufSource,
        helper: &HelperData,
    ) -> Result<[u8; 32], FwError> {
        match self.lifecycle {
            Lifecycle::Uninitialized => {}
            Lifecycle::Bricked => return Err(FwError::Bricked),
            _ => return Err(self.reject(FwError::AlreadyProvisioned)),
        }
        if evaluate(&self.readings, &self.cfg.limits) != 0 {
            return Err(self.reject(FwError::SensorsUnhealthy));
        }
        let mut seed = reconstruct(puf, helper).map_err(|e| self.reject(e))?;
        let keys = KeyManager::from_seed(&seed);
        seed.zeroize();
        self.guard
            .commit(self.fw_version)
            .map_err(|e| self.reject(e))?;
        let device_id = keys.device_id();
        self.keys = Some(keys);
        self.lifecycle = Lifecycle::Provisioned;
        self.log.append(self.now, EventKind::Provisioned, device_id);
        Ok(device_id)
    }

    /// Advance the secure clock. Time moving backwards is a clock fault and bricks the device.
    pub fn set_time(&mut self, now: u64) -> Result<(), FwError> {
        if now < self.now {
            if self.lifecycle != Lifecycle::Uninitialized && self.lifecycle != Lifecycle::Bricked {
                self.brick(CAUSE_CLOCK);
            }
            return Err(FwError::ClockFault);
        }
        self.now = now;
        Ok(())
    }

    /// Latch new sensor readings (evaluated on the next `tick`).
    pub fn update_sensors(&mut self, readings: SensorReadings) {
        self.readings = readings;
    }

    /// Periodic enforcement: tamper/power trips and heartbeat deadline brick; license/budget suspend.
    pub fn tick(&mut self) -> Lifecycle {
        if matches!(
            self.lifecycle,
            Lifecycle::Bricked | Lifecycle::Uninitialized
        ) {
            return self.lifecycle;
        }
        let trip = evaluate(&self.readings, &self.cfg.limits);
        if trip != 0 {
            self.brick(trip);
            return self.lifecycle;
        }
        if self
            .hb_deadline
            .is_some_and(|deadline| self.now >= deadline)
        {
            self.brick(CAUSE_HEARTBEAT);
            return self.lifecycle;
        }
        self.refresh();
        self.lifecycle
    }

    /// Accept a quorum-signed "continue" heartbeat.
    pub fn accept_heartbeat(&mut self, message: &[u8]) -> Result<(), FwError> {
        self.alive()?;
        let hb = verify_heartbeat(
            &self.cfg.heartbeat,
            message,
            self.now,
            self.hb_epoch,
            self.policy_version,
        )
        .map_err(|e| self.reject(e))?;
        self.hb_epoch = hb.epoch;
        self.hb_deadline = Some(hb.valid_until);
        self.policy_version = self.policy_version.max(hb.policy_version);
        self.log.append(
            self.now,
            EventKind::Heartbeat,
            sha256(&[&message[..crate::wire::Heartbeat::SIZE]]),
        );
        self.refresh();
        Ok(())
    }

    /// Produce a signed weight-shard snapshot report for the given authority challenge nonce.
    pub fn snapshot_report(
        &mut self,
        nonce: [u8; 16],
        shard_digest: [u8; 32],
    ) -> Result<([u8; 105], [u8; 64]), FwError> {
        self.alive()?;
        let seq = self
            .snapshot_seq
            .checked_add(1)
            .ok_or(FwError::CounterExhausted)?;
        let report = SnapshotReport {
            device_id: self.keys()?.device_id(),
            report_nonce: nonce,
            report_seq: seq,
            shard_digest,
            flops_used_pflop: self.flops_used,
            fw_version: self.fw_version,
            state: self.lifecycle as u8,
        };
        let body = report.to_bytes();
        let sig = self.keys()?.sign(CTX_SNAPSHOT, &body)?;
        self.snapshot_seq = seq;
        self.snapshot = Some(SnapshotBinding {
            nonce,
            digest: shard_digest,
        });
        self.log.append(self.now, EventKind::Snapshot, shard_digest);
        Ok((body, sig))
    }

    /// Install an offline license bound to the latest snapshot report.
    pub fn install_license(&mut self, message: &[u8]) -> Result<(), FwError> {
        self.alive()?;
        let ctx = LicenseContext {
            issuers: &self.cfg.license_issuers,
            device_id: self.keys()?.device_id(),
            now: self.now,
            last_seq: self.last_license_seq,
            fw_version: self.fw_version,
            min_policy_version: self.policy_version,
            snapshot: self.snapshot,
        };
        let lic = verify_license(&ctx, message).map_err(|e| self.reject(e))?;
        self.last_license_seq = lic.license_seq;
        self.remaining_pflop = lic.flop_budget_pflop;
        self.license = Some(lic);
        self.log.append(
            self.now,
            EventKind::License,
            sha256(&[&message[..License::SIZE]]),
        );
        self.refresh();
        Ok(())
    }

    /// Apply a quorum-signed firmware update header; rejects rollbacks below the fuse counter.
    pub fn apply_firmware_update(&mut self, message: &[u8]) -> Result<u32, FwError> {
        self.alive()?;
        let (body, sig_bytes) =
            split_signed(message, FirmwareUpdate::SIZE).map_err(|e| self.reject(e))?;
        let sigs = SignatureList::parse(sig_bytes).map_err(|e| self.reject(e))?;
        self.cfg
            .release_authorities
            .verify_quorum(CTX_FWUPDATE, body, &sigs)
            .map_err(|e| self.reject(e))?;
        let update = FirmwareUpdate::parse(body).map_err(|e| self.reject(e))?;
        self.guard
            .commit(update.fw_version)
            .map_err(|e| self.reject(e))?;
        self.fw_version = update.fw_version;
        self.log
            .append(self.now, EventKind::Firmware, update.image_digest);
        Ok(update.fw_version)
    }

    /// Authorize one AWIC batch from a CPU-TEE classifier verdict (requires an open interlock).
    pub fn authorize_batch(
        &mut self,
        classifier_body: &[u8],
        signature: &[u8; 64],
        tokens: &[u8],
    ) -> Result<BatchTicket, FwError> {
        self.alive()?;
        self.refresh();
        if !self.interlock_open() {
            return Err(self.reject(FwError::InterlockClosed));
        }
        let session_key = self.keys()?.awic_session_key(self.cfg.boot_counter)?;
        let request = BatchRequest {
            classifier_body,
            signature,
            tokens,
        };
        let ticket = authorize_batch(
            &self.cfg.classifiers,
            &self.cfg.model_id,
            self.awic_ctr,
            &session_key,
            &request,
        )
        .map_err(|e| self.reject(e))?;
        self.awic_ctr = self
            .awic_ctr
            .checked_add(1)
            .ok_or(FwError::CounterExhausted)?;
        self.log
            .append(self.now, EventKind::Batch, sha256(&[tokens]));
        Ok(ticket)
    }

    /// Meter compute against the license budget (10^15 FLOP units, from accelerator counters).
    pub fn consume_flops(&mut self, pflop: u64) -> Result<u64, FwError> {
        self.alive()?;
        if self.lifecycle != Lifecycle::Operational {
            return Err(self.reject(FwError::InterlockClosed));
        }
        self.flops_used = self.flops_used.saturating_add(pflop);
        if pflop > self.remaining_pflop {
            self.remaining_pflop = 0;
            self.refresh();
            return Err(self.reject(FwError::BudgetExhausted));
        }
        self.remaining_pflop -= pflop;
        self.refresh();
        Ok(self.remaining_pflop)
    }

    /// Sign a latency-attestation response to an anchor challenge.
    pub fn respond_location(
        &mut self,
        anchor_id: [u8; 16],
        nonce: [u8; 32],
    ) -> Result<([u8; 92], [u8; 64]), FwError> {
        self.alive()?;
        let seq = self
            .location_seq
            .checked_add(1)
            .ok_or(FwError::CounterExhausted)?;
        let body = LocationResponse {
            anchor_id,
            nonce,
            device_id: self.keys()?.device_id(),
            response_seq: seq,
        }
        .to_bytes();
        let sig = self.keys()?.sign(CTX_LOCATION, &body)?;
        self.location_seq = seq;
        Ok((body, sig))
    }

    /// Verify a quorum-signed high-bandwidth window ticket for this device's pod interconnect limiter
    /// (a ticket naming another pod is refused before its sequence number is consumed).
    pub fn authorize_window(&mut self, message: &[u8]) -> Result<WindowTicket, FwError> {
        self.alive()?;
        let (body, sig_bytes) =
            split_signed(message, WindowTicket::SIZE).map_err(|e| self.reject(e))?;
        let sigs = SignatureList::parse(sig_bytes).map_err(|e| self.reject(e))?;
        self.cfg
            .heartbeat
            .authorities
            .verify_quorum(CTX_WINDOW, body, &sigs)
            .map_err(|e| self.reject(e))?;
        let ticket = WindowTicket::parse(body).map_err(|e| self.reject(e))?;
        if ticket.pod_id != self.cfg.pod_id {
            return Err(self.reject(FwError::WrongDevice));
        }
        if ticket.window_seq <= self.window_seq {
            return Err(self.reject(FwError::Replay));
        }
        let end = ticket.start.saturating_add(u64::from(ticket.duration_s));
        if self.now < ticket.start {
            return Err(self.reject(FwError::NotYetValid));
        }
        if self.now >= end {
            return Err(self.reject(FwError::Expired));
        }
        self.window_seq = ticket.window_seq;
        Ok(ticket)
    }

    /// The accelerator interlock: open only when fully compliant and healthy.
    pub fn interlock_open(&self) -> bool {
        self.lifecycle == Lifecycle::Operational
            && self.license_valid()
            && self.heartbeat_fresh()
            && evaluate(&self.readings, &self.cfg.limits) == 0
    }

    /// AWIC session MAC key for the in-enclosure key bus (never exposed to the host).
    pub fn awic_session_key(&self) -> Result<[u8; 32], FwError> {
        self.alive()?;
        self.keys()?.awic_session_key(self.cfg.boot_counter)
    }

    /// Attestation public key (for verifiers).
    pub fn attestation_public(&self) -> Result<[u8; 32], FwError> {
        self.alive()?;
        self.keys()?.attestation_public()
    }

    /// Device identifier (available until zeroization).
    pub fn device_id(&self) -> Result<[u8; 32], FwError> {
        self.alive()?;
        Ok(self.keys()?.device_id())
    }

    /// Status snapshot.
    pub fn status(&self) -> Status {
        Status {
            lifecycle: self.lifecycle,
            interlock: self.interlock_open(),
            remaining_pflop: self.remaining_pflop,
            deadline: self.hb_deadline,
            epoch: self.hb_epoch,
            fw_version: self.fw_version,
            counter: self.guard.current(),
            cause: self.cause,
            zeroized: self.keys.as_ref().is_some_and(KeyManager::is_zeroized),
            log_head: self.log.head(),
            awic_ctr: self.awic_ctr,
        }
    }

    /// Verify the event log's chain integrity.
    pub fn log_intact(&self) -> bool {
        self.log.verify_ring()
    }
}

/// Stable numeric code for an error (event-log payload).
pub fn error_code(err: FwError) -> u8 {
    match err {
        FwError::Malformed => 1,
        FwError::BadSignature => 2,
        FwError::QuorumNotMet { .. } => 3,
        FwError::Replay => 4,
        FwError::Expired => 5,
        FwError::NotYetValid => 6,
        FwError::WrongDevice => 7,
        FwError::WrongFleet => 8,
        FwError::SnapshotMismatch => 9,
        FwError::Rollback => 10,
        FwError::BudgetExhausted => 11,
        FwError::Bricked => 12,
        FwError::NotProvisioned => 13,
        FwError::AlreadyProvisioned => 14,
        FwError::InterlockClosed => 15,
        FwError::Denied => 16,
        FwError::UnknownModel => 17,
        FwError::UnknownClassifier => 18,
        FwError::PromptMismatch => 19,
        FwError::PolicyVersion => 20,
        FwError::Zeroized => 21,
        FwError::PufFailure => 22,
        FwError::CounterExhausted => 23,
        FwError::SensorsUnhealthy => 24,
        FwError::ClockFault => 25,
        FwError::BadConfig => 26,
    }
}
