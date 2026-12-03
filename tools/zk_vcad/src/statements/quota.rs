//! Statement 1 - quota and completeness.
//!
//! Public: the registry of chips that must report, one chip-signed [`PeriodReceipt`] per chip for the period,
//! `capabilities_quota_cycles` (`quota`), the contracted capacity in cycles and its tolerance, and the slack
//! width `bits`. Proved: `sum(cap) <= quota` and `capacity - tolerance <= sum(active + idle) <= capacity +
//! tolerance`, where the sums run over every receipt. The per-chip values, and so any per-tenant or per-workload
//! detail, stay hidden.
//!
//! Integer soundness: issuer values are below 2^64 and there are at most 2^20 receipts, so every sum is below
//! 2^86; slacks are below 2^bits <= 2^127; the group order exceeds 2^252, so `lhs + slack = rhs (mod l)` holds
//! over the integers.

use std::collections::BTreeSet;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;

use super::{push_scalar, push_u64};
use crate::pedersen::Drbg;
use crate::receipts::{point, PeriodOpening, PeriodReceipt};
use crate::sigma::{
    prove_dl, prove_range, verify_dl, verify_range, RangeProof, SchnorrProof, MAX_RANGE_BITS,
};
use crate::transcript::Transcript;
use crate::{fail, Result, ZkError};

/// Transcript domain of Statement 1.
pub const DOMAIN: &[u8] = b"HWGOV-ZKVCAD-STATEMENT-1-QUOTA-v1";
/// Largest number of receipts in one statement.
pub const MAX_RECEIPTS: usize = 1 << 20;

/// The public statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaStatement {
    /// Disclosure context (company, period, disclosure id) bound into every challenge.
    pub context: Vec<u8>,
    /// Period start (unix seconds, inclusive).
    pub period_start: u64,
    /// Period end (unix seconds, exclusive).
    pub period_end: u64,
    /// Every chip that must report for the period (Ed25519 attestation public keys).
    pub registry: Vec<[u8; 32]>,
    /// The chips' signed period receipts.
    pub receipts: Vec<PeriodReceipt>,
    /// `capabilities_quota_cycles`, summed over the registry.
    pub quota: u128,
    /// Contracted capacity in cycles.
    pub capacity: u128,
    /// Allowed deviation of active + idle cycles from the contracted capacity.
    pub tolerance: u128,
    /// Width of every slack range proof.
    pub bits: usize,
}

/// The operator's witness: the openings of every receipt, index-aligned with `receipts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaWitness {
    /// One opening per receipt.
    pub openings: Vec<PeriodOpening>,
}

/// The proof: three slack range proofs, each with its linear-sum proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaProof {
    /// `quota - sum(cap)` is in range.
    pub quota_slack: RangeProof,
    /// `sum(cap) + slack = quota`.
    pub quota_link: SchnorrProof,
    /// `sum(active + idle) - (capacity - tolerance)` is in range.
    pub low_slack: RangeProof,
    /// `sum(active + idle) - slack = capacity - tolerance`.
    pub low_link: SchnorrProof,
    /// `capacity + tolerance - sum(active + idle)` is in range.
    pub high_slack: RangeProof,
    /// `sum(active + idle) + slack = capacity + tolerance`.
    pub high_link: SchnorrProof,
}

impl QuotaProof {
    /// Encoded size in bytes for a slack width.
    #[must_use]
    pub const fn bytes_for(bits: usize) -> usize {
        3 * (RangeProof::bytes_for(bits) + SchnorrProof::BYTES)
    }
}

impl QuotaStatement {
    /// The public checks: well-formed bounds; every registered chip reports exactly once, for this period, with
    /// a valid signature (a forged, altered, foreign, duplicated or missing receipt is rejected here).
    pub fn check(&self) -> Result<()> {
        if self.bits == 0 || self.bits > MAX_RANGE_BITS {
            return fail(format!(
                "slack width {} outside 1..={MAX_RANGE_BITS}",
                self.bits
            ));
        }
        let Some(high) = self.capacity.checked_add(self.tolerance) else {
            return fail("capacity + tolerance overflows");
        };
        if self.quota >> self.bits != 0 || high >> self.bits != 0 {
            return fail("quota or capacity + tolerance does not fit the slack width");
        }
        if self.tolerance > self.capacity || self.period_end <= self.period_start {
            return fail("malformed statement: tolerance above capacity or empty period");
        }
        if self.registry.is_empty() || self.receipts.len() > MAX_RECEIPTS {
            return fail("empty registry or too many receipts");
        }
        let registry: BTreeSet<[u8; 32]> = self.registry.iter().copied().collect();
        if registry.len() != self.registry.len() {
            return fail("duplicate chip in the registry");
        }
        let mut seen = BTreeSet::new();
        for (i, r) in self.receipts.iter().enumerate() {
            if !registry.contains(&r.chip) {
                return fail(format!(
                    "receipt {i}: chip not in the registry (forged hardware receipt)"
                ));
            }
            if !seen.insert(r.chip) {
                return fail(format!("receipt {i}: second receipt from the same chip"));
            }
            if (r.period_start, r.period_end) != (self.period_start, self.period_end) {
                return fail(format!("receipt {i}: receipt for another period"));
            }
            r.verify()
                .map_err(|e| ZkError(format!("receipt {i}: {e}")))?;
        }
        if seen.len() != registry.len() {
            return fail("a registered chip has no receipt for the period (incomplete disclosure)");
        }
        Ok(())
    }

    fn bounds(&self) -> (u128, u128) {
        (
            self.capacity - self.tolerance,
            self.capacity + self.tolerance,
        )
    }

    fn transcript(&self) -> Transcript {
        let mut t = Transcript::new(DOMAIN);
        t.append(b"context", &self.context);
        t.append_u64(b"period-start", self.period_start);
        t.append_u64(b"period-end", self.period_end);
        t.append_u64(b"registry", self.registry.len() as u64);
        for chip in &self.registry {
            t.append(b"chip", chip);
        }
        t.append_u64(b"receipts", self.receipts.len() as u64);
        for r in &self.receipts {
            t.append(b"receipt", &r.message());
            t.append(b"signature", &r.signature);
        }
        t.append_u128(b"quota", self.quota);
        t.append_u128(b"capacity", self.capacity);
        t.append_u128(b"tolerance", self.tolerance);
        t.append_u64(b"bits", self.bits as u64);
        t
    }

    /// `sum(C_cap)` and `sum(C_active + C_idle)` over the receipts.
    fn sums(&self) -> Result<(RistrettoPoint, RistrettoPoint)> {
        let mut cap = RistrettoPoint::identity();
        let mut util = RistrettoPoint::identity();
        for r in &self.receipts {
            cap += point(&r.cap, "period receipt")?;
            util += point(&r.active, "period receipt")? + point(&r.idle, "period receipt")?;
        }
        Ok((cap, util))
    }
}

fn g_times(value: u128) -> RistrettoPoint {
    RistrettoPoint::mul_base(&Scalar::from(value))
}

/// Prove Statement 1; refuses a false statement or a witness that does not open the receipts.
pub fn prove(st: &QuotaStatement, w: &QuotaWitness, seed: &[u8; 32]) -> Result<QuotaProof> {
    prove_inner(st, w, seed, false)
}

/// The cheating prover (negative tests only): its proofs of false statements must not verify.
pub fn forge(st: &QuotaStatement, w: &QuotaWitness, seed: &[u8; 32]) -> Result<QuotaProof> {
    prove_inner(st, w, seed, true)
}

fn prove_inner(
    st: &QuotaStatement,
    w: &QuotaWitness,
    seed: &[u8; 32],
    cheat: bool,
) -> Result<QuotaProof> {
    st.check()?;
    if w.openings.len() != st.receipts.len() {
        return fail("the witness needs exactly one opening per receipt");
    }
    let mut cap_sum = 0u128;
    let mut util = 0u128;
    let mut cap_blind = Scalar::ZERO;
    let mut util_blind = Scalar::ZERO;
    let mut binding = Vec::new();
    for (i, (o, r)) in w.openings.iter().zip(&st.receipts).enumerate() {
        if !o.opens(r) {
            return fail(format!("opening {i} does not open receipt {i}"));
        }
        cap_sum += u128::from(o.cap.0);
        util += u128::from(o.active.0) + u128::from(o.idle.0);
        cap_blind += o.cap.1;
        util_blind += o.active.1 + o.idle.1;
        for (v, b) in [&o.cap, &o.active, &o.idle] {
            push_u64(&mut binding, *v);
            push_scalar(&mut binding, b);
        }
    }
    let (low, high) = st.bounds();
    let (quota_slack, low_slack, high_slack) = if cheat {
        let mask = (1u128 << st.bits) - 1;
        (
            st.quota.wrapping_sub(cap_sum) & mask,
            util.wrapping_sub(low) & mask,
            high.wrapping_sub(util) & mask,
        )
    } else {
        if cap_sum > st.quota {
            return fail(
                "statement false: capabilities-class cycles exceed capabilities_quota_cycles",
            );
        }
        if util < low || util > high {
            return fail("statement false: active + idle cycles do not reconcile with the contracted capacity");
        }
        (st.quota - cap_sum, util - low, high - util)
    };
    let mut t = st.transcript();
    let mut key = t.digest().to_vec();
    key.extend_from_slice(&binding);
    let mut rng = Drbg::new(seed, &key);
    let (cap_c, util_c) = st.sums()?;

    let (quota_range, q) = prove_range(&mut t, b"quota-slack", quota_slack, st.bits, &mut rng)?;
    let p = cap_c + q.commitment - g_times(st.quota);
    let quota_link = prove_dl(
        &mut t,
        b"quota-link",
        &p,
        &(cap_blind + q.blinding),
        &mut rng,
    );

    let (low_range, lo) = prove_range(&mut t, b"low-slack", low_slack, st.bits, &mut rng)?;
    let p = util_c - lo.commitment - g_times(low);
    let low_link = prove_dl(
        &mut t,
        b"low-link",
        &p,
        &(util_blind - lo.blinding),
        &mut rng,
    );

    let (high_range, hi) = prove_range(&mut t, b"high-slack", high_slack, st.bits, &mut rng)?;
    let p = util_c + hi.commitment - g_times(high);
    let high_link = prove_dl(
        &mut t,
        b"high-link",
        &p,
        &(util_blind + hi.blinding),
        &mut rng,
    );

    Ok(QuotaProof {
        quota_slack: quota_range,
        quota_link,
        low_slack: low_range,
        low_link,
        high_slack: high_range,
        high_link,
    })
}

/// Verify Statement 1.
pub fn verify(st: &QuotaStatement, proof: &QuotaProof) -> Result<()> {
    st.check()?;
    let mut t = st.transcript();
    let (cap_c, util_c) = st.sums()?;
    let (low, high) = st.bounds();
    let s = verify_range(&mut t, b"quota-slack", &proof.quota_slack, st.bits)?;
    verify_dl(
        &mut t,
        b"quota-link",
        &(cap_c + s - g_times(st.quota)),
        &proof.quota_link,
    )
    .map_err(|e| ZkError(format!("capabilities quota: {e}")))?;
    let s = verify_range(&mut t, b"low-slack", &proof.low_slack, st.bits)?;
    verify_dl(
        &mut t,
        b"low-link",
        &(util_c - s - g_times(low)),
        &proof.low_link,
    )
    .map_err(|e| ZkError(format!("capacity (lower bound): {e}")))?;
    let s = verify_range(&mut t, b"high-slack", &proof.high_slack, st.bits)?;
    verify_dl(
        &mut t,
        b"high-link",
        &(util_c + s - g_times(high)),
        &proof.high_link,
    )
    .map_err(|e| ZkError(format!("capacity (upper bound): {e}")))?;
    Ok(())
}
