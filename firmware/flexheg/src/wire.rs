//! Byte-exact wire formats (ARCHITECTURE.md §3.1), identical to `hwgov.wire` in Python.
//!
//! All integers are big-endian. Signed messages are `body || count u8 || (signer u8 || sig[64])*` and
//! every signature covers `context || body`.

use crate::error::FwError;

/// Signature domain for CPU-TEE classifier authorizations.
pub const CTX_CLASSIFIER: &[u8] = b"FLEXHEG-CLASSIFIER-v1";
/// Signature domain for quorum "continue" heartbeats.
pub const CTX_HEARTBEAT: &[u8] = b"FLEXHEG-HEARTBEAT-v1";
/// Signature domain for offline licenses.
pub const CTX_LICENSE: &[u8] = b"FLEXHEG-LICENSE-v1";
/// Signature domain for device weight-shard snapshot reports.
pub const CTX_SNAPSHOT: &[u8] = b"FLEXHEG-SNAPSHOT-v1";
/// Signature domain for firmware update headers.
pub const CTX_FWUPDATE: &[u8] = b"FLEXHEG-FWUPDATE-v1";
/// Signature domain for location-attestation responses.
pub const CTX_LOCATION: &[u8] = b"FLEXHEG-LOCATION-v1";
/// Signature domain for high-bandwidth maintenance-window tickets.
pub const CTX_WINDOW: &[u8] = b"HWGOV-BWWINDOW-v1";
/// Signature domain for Annex C cycle leases (`ACL1`).
pub const CTX_LEASE: &[u8] = b"HWGOV-ANNEXC-LEASE-v1";
/// Signature domain for suspension orders (`SUS1`).
pub const CTX_SUSPEND: &[u8] = b"HWGOV-ANNEXC-SUSPEND-v1";
/// Signature domain for countersigned hardware receipts (`RCP1`).
pub const CTX_RECEIPT: &[u8] = b"HWGOV-VCAD-RECEIPT-v1";
/// Domain separator of the AWIC batch MAC.
pub const AWIC_BATCH_MAGIC: &[u8; 4] = b"AWB1";

/// Big-endian cursor that refuses to read past the end and must consume the input exactly.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Start reading `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Read a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], FwError> {
        let end = self.pos.checked_add(N).ok_or(FwError::Malformed)?;
        let slice = self.buf.get(self.pos..end).ok_or(FwError::Malformed)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        self.pos = end;
        Ok(out)
    }

    /// Read one byte.
    pub fn u8(&mut self) -> Result<u8, FwError> {
        Ok(self.array::<1>()?[0])
    }

    /// Read a big-endian u32.
    pub fn u32(&mut self) -> Result<u32, FwError> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
    }

    /// Read a big-endian u64.
    pub fn u64(&mut self) -> Result<u64, FwError> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    /// Require that every byte was consumed.
    pub fn finish(self) -> Result<(), FwError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(FwError::Malformed)
        }
    }
}

/// Fixed-capacity big-endian writer (no allocation).
pub struct Writer<const N: usize> {
    buf: [u8; N],
    pos: usize,
}

impl<const N: usize> Default for Writer<N> {
    fn default() -> Self {
        Self {
            buf: [0u8; N],
            pos: 0,
        }
    }
}

impl<const N: usize> Writer<N> {
    /// Append bytes.
    ///
    /// # Panics
    /// Only on a programming error: every layout in this module writes exactly `N` bytes, which the
    /// unit tests check for every message type.
    pub fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        self
    }

    /// Finish; the layout must have filled the buffer exactly.
    ///
    /// # Panics
    /// If the layout wrote fewer than `N` bytes (a programming error caught by the unit tests).
    pub fn finish(self) -> [u8; N] {
        assert_eq!(self.pos, N, "wire layout size mismatch");
        self.buf
    }
}

fn expect_magic(reader: &mut Reader<'_>, magic: [u8; 4]) -> Result<(), FwError> {
    if reader.array::<4>()? == magic {
        Ok(())
    } else {
        Err(FwError::Malformed)
    }
}

/// CPU-TEE inference-classifier verdict for one batch (`CLS1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifierAuthorization {
    /// SHA-256 of the whitelisted model's weight image.
    pub model_id: [u8; 32],
    /// Batch counter the verdict is bound to.
    pub batch_ctr: u32,
    /// Number of prompt tokens.
    pub n_tokens: u8,
    /// SHA-256 over the prompt token bytes.
    pub prompt_digest: [u8; 32],
    /// 1 = permitted, 0 = denied.
    pub verdict: u8,
    /// Measurement of the classifier running in the CPU TEE.
    pub tee_measurement: [u8; 32],
}

impl ClassifierAuthorization {
    /// Encoded size in bytes.
    pub const SIZE: usize = 106;

    /// Parse an exact `CLS1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        expect_magic(&mut r, *b"CLS1")?;
        let value = Self {
            model_id: r.array()?,
            batch_ctr: r.u32()?,
            n_tokens: r.u8()?,
            prompt_digest: r.array()?,
            verdict: r.u8()?,
            tee_measurement: r.array()?,
        };
        r.finish()?;
        Ok(value)
    }

    /// Encode to the exact `CLS1` body.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::<{ Self::SIZE }>::default();
        w.put(b"CLS1")
            .put(&self.model_id)
            .put(&self.batch_ctr.to_be_bytes())
            .put(&[self.n_tokens])
            .put(&self.prompt_digest)
            .put(&[self.verdict])
            .put(&self.tee_measurement);
        w.finish()
    }
}

/// Quorum-signed "continue" heartbeat (`HBT1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Heartbeat {
    /// Fleet the heartbeat applies to.
    pub fleet_id: [u8; 32],
    /// Strictly increasing epoch.
    pub epoch: u64,
    /// Secure-clock time of issue.
    pub issued_at: u64,
    /// New execution deadline.
    pub valid_until: u64,
    /// Policy version in force.
    pub policy_version: u32,
    /// Freshness nonce.
    pub nonce: [u8; 16],
}

impl Heartbeat {
    /// Encoded size in bytes.
    pub const SIZE: usize = 80;

    /// Parse an exact `HBT1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        expect_magic(&mut r, *b"HBT1")?;
        let value = Self {
            fleet_id: r.array()?,
            epoch: r.u64()?,
            issued_at: r.u64()?,
            valid_until: r.u64()?,
            policy_version: r.u32()?,
            nonce: r.array()?,
        };
        r.finish()?;
        Ok(value)
    }

    /// Encode to the exact `HBT1` body.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::<{ Self::SIZE }>::default();
        w.put(b"HBT1")
            .put(&self.fleet_id)
            .put(&self.epoch.to_be_bytes())
            .put(&self.issued_at.to_be_bytes())
            .put(&self.valid_until.to_be_bytes())
            .put(&self.policy_version.to_be_bytes())
            .put(&self.nonce);
        w.finish()
    }
}

/// Offline FLOP-budget / clock-time operating license (`LIC1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct License {
    /// Device the license is issued to.
    pub device_id: [u8; 32],
    /// Strictly increasing license sequence number.
    pub license_seq: u64,
    /// Start of validity (secure clock).
    pub not_before: u64,
    /// End of validity (secure clock).
    pub not_after: u64,
    /// FLOP budget in units of 10^15 FLOP.
    pub flop_budget_pflop: u64,
    /// Policy version in force.
    pub policy_version: u32,
    /// Minimum firmware version allowed to run under this license.
    pub min_fw_version: u32,
    /// Nonce of the device snapshot report this renewal is conditioned on.
    pub snapshot_nonce: [u8; 16],
    /// Weight-shard digest of that snapshot report.
    pub snapshot_digest: [u8; 32],
}

impl License {
    /// Encoded size in bytes.
    pub const SIZE: usize = 124;

    /// Parse an exact `LIC1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        expect_magic(&mut r, *b"LIC1")?;
        let value = Self {
            device_id: r.array()?,
            license_seq: r.u64()?,
            not_before: r.u64()?,
            not_after: r.u64()?,
            flop_budget_pflop: r.u64()?,
            policy_version: r.u32()?,
            min_fw_version: r.u32()?,
            snapshot_nonce: r.array()?,
            snapshot_digest: r.array()?,
        };
        r.finish()?;
        Ok(value)
    }

    /// Encode to the exact `LIC1` body.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::<{ Self::SIZE }>::default();
        w.put(b"LIC1")
            .put(&self.device_id)
            .put(&self.license_seq.to_be_bytes())
            .put(&self.not_before.to_be_bytes())
            .put(&self.not_after.to_be_bytes())
            .put(&self.flop_budget_pflop.to_be_bytes())
            .put(&self.policy_version.to_be_bytes())
            .put(&self.min_fw_version.to_be_bytes())
            .put(&self.snapshot_nonce)
            .put(&self.snapshot_digest);
        w.finish()
    }
}

/// Device-signed weight-shard memory snapshot report (`SNP1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotReport {
    /// Reporting device.
    pub device_id: [u8; 32],
    /// Challenge nonce supplied by the authorities.
    pub report_nonce: [u8; 16],
    /// Strictly increasing report sequence number.
    pub report_seq: u64,
    /// Digest of the on-chip weight shard captured in this snapshot.
    pub shard_digest: [u8; 32],
    /// Cumulative FLOPs used (10^15 units).
    pub flops_used_pflop: u64,
    /// Running firmware version.
    pub fw_version: u32,
    /// Lifecycle state code.
    pub state: u8,
}

impl SnapshotReport {
    /// Encoded size in bytes.
    pub const SIZE: usize = 105;

    /// Parse an exact `SNP1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        expect_magic(&mut r, *b"SNP1")?;
        let value = Self {
            device_id: r.array()?,
            report_nonce: r.array()?,
            report_seq: r.u64()?,
            shard_digest: r.array()?,
            flops_used_pflop: r.u64()?,
            fw_version: r.u32()?,
            state: r.u8()?,
        };
        r.finish()?;
        Ok(value)
    }

    /// Encode to the exact `SNP1` body.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::<{ Self::SIZE }>::default();
        w.put(b"SNP1")
            .put(&self.device_id)
            .put(&self.report_nonce)
            .put(&self.report_seq.to_be_bytes())
            .put(&self.shard_digest)
            .put(&self.flops_used_pflop.to_be_bytes())
            .put(&self.fw_version.to_be_bytes())
            .put(&[self.state]);
        w.finish()
    }
}

/// Quorum-signed firmware update header (`FWU1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareUpdate {
    /// Version of the new image.
    pub fw_version: u32,
    /// SHA-256 of the new image.
    pub image_digest: [u8; 32],
}

impl FirmwareUpdate {
    /// Encoded size in bytes.
    pub const SIZE: usize = 40;

    /// Parse an exact `FWU1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        expect_magic(&mut r, *b"FWU1")?;
        let value = Self {
            fw_version: r.u32()?,
            image_digest: r.array()?,
        };
        r.finish()?;
        Ok(value)
    }
}

/// Device-signed latency-attestation response (`LOC1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocationResponse {
    /// Anchor that issued the challenge.
    pub anchor_id: [u8; 16],
    /// Anchor's fresh challenge nonce.
    pub nonce: [u8; 32],
    /// Responding device.
    pub device_id: [u8; 32],
    /// Strictly increasing response counter.
    pub response_seq: u64,
}

impl LocationResponse {
    /// Encoded size in bytes.
    pub const SIZE: usize = 92;

    /// Encode to the exact `LOC1` body.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut w = Writer::<{ Self::SIZE }>::default();
        w.put(b"LOC1")
            .put(&self.anchor_id)
            .put(&self.nonce)
            .put(&self.device_id)
            .put(&self.response_seq.to_be_bytes());
        w.finish()
    }
}

/// Quorum-signed high-bandwidth maintenance-window ticket (`WIN1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowTicket {
    /// Pod the window applies to.
    pub pod_id: [u8; 16],
    /// Strictly increasing window sequence number.
    pub window_seq: u32,
    /// Window start (secure clock).
    pub start: u64,
    /// Window length in seconds.
    pub duration_s: u32,
}

impl WindowTicket {
    /// Encoded size in bytes.
    pub const SIZE: usize = 36;

    /// Parse an exact `WIN1` body.
    pub fn parse(body: &[u8]) -> Result<Self, FwError> {
        let mut r = Reader::new(body);
        expect_magic(&mut r, *b"WIN1")?;
        let value = Self {
            pod_id: r.array()?,
            window_seq: r.u32()?,
            start: r.u64()?,
            duration_s: r.u32()?,
        };
        r.finish()?;
        Ok(value)
    }
}

/// Split a signed message into its fixed-size body and the trailing signature list.
pub fn split_signed(message: &[u8], body_len: usize) -> Result<(&[u8], &[u8]), FwError> {
    if message.len() < body_len + 1 {
        return Err(FwError::Malformed);
    }
    Ok(message.split_at(body_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_roundtrip_and_exactness() {
        let hb = Heartbeat {
            fleet_id: [7; 32],
            epoch: 9,
            issued_at: 100,
            valid_until: 200,
            policy_version: 3,
            nonce: [1; 16],
        };
        let bytes = hb.to_bytes();
        assert_eq!(Heartbeat::parse(&bytes).unwrap(), hb);
        assert_eq!(Heartbeat::parse(&bytes[..79]), Err(FwError::Malformed));
        let mut longer = [0u8; 81];
        longer[..80].copy_from_slice(&bytes);
        assert_eq!(Heartbeat::parse(&longer), Err(FwError::Malformed));
        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        assert_eq!(Heartbeat::parse(&bad_magic), Err(FwError::Malformed));
    }

    #[test]
    fn license_and_classifier_roundtrip() {
        let lic = License {
            device_id: [2; 32],
            license_seq: 4,
            not_before: 1,
            not_after: 5,
            flop_budget_pflop: 1000,
            policy_version: 2,
            min_fw_version: 3,
            snapshot_nonce: [9; 16],
            snapshot_digest: [8; 32],
        };
        assert_eq!(License::parse(&lic.to_bytes()).unwrap(), lic);
        let cls = ClassifierAuthorization {
            model_id: [1; 32],
            batch_ctr: 77,
            n_tokens: 3,
            prompt_digest: [4; 32],
            verdict: 1,
            tee_measurement: [5; 32],
        };
        assert_eq!(
            ClassifierAuthorization::parse(&cls.to_bytes()).unwrap(),
            cls
        );
    }
}
