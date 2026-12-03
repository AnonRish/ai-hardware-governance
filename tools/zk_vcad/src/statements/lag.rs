//! Statement 2 - deployment-lag compliance.
//!
//! Public: the registry of chips that must report, the registered checkpoint notaries and their signed
//! [`CheckpointRecord`]s, one chip-signed period receipt per registered chip (each carries the number of internal
//! R&D executions the chip recorded), the chips' signed [`ExecReceipt`]s, which record each execution refers to
//! (`links`), and `deployment_lag_days`. Proved, for every execution `i` with record `j = links[i]`: the committed
//! digests are equal (the execution ran that checkpoint) and `creation_epoch_j + lag_days * 86,400 <=
//! exec_epoch_i`. Checkpoint digests and creation epochs stay hidden; the linkage between executions and notarised
//! records is public (hiding it needs a one-of-many proof, not implemented).
//!
//! Completeness: every registered chip reports exactly one signed period receipt, and its execution receipts are
//! exactly sequence numbers `0 .. exec_count - 1` of that receipt, so neither a chip nor an execution can be
//! withheld. The verifier must hold the authoritative registry (the treaty's chip registry) and compare it with
//! the statement's, as for Statement 1.
//!
//! Integer soundness: epochs are below 2^64 and slacks below 2^bits <= 2^64, so `t_c + slack = target (mod l)`
//! holds over the integers.

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;

use super::quota::MAX_RECEIPTS;
use super::{push_scalar, push_u64};
use crate::pedersen::Drbg;
use crate::receipts::{
    point, CheckpointOpening, CheckpointRecord, ExecOpening, ExecReceipt, PeriodReceipt,
};
use crate::sigma::{prove_dl, prove_range, verify_dl, verify_range, RangeProof, SchnorrProof};
use crate::transcript::Transcript;
use crate::{fail, Result, ZkError};

/// Transcript domain of Statement 2.
pub const DOMAIN: &[u8] = b"HWGOV-ZKVCAD-STATEMENT-2-LAG-v2";
/// Seconds per day.
pub const SECONDS_PER_DAY: u64 = 86_400;
/// Widest slack (epochs are unix seconds in a `u64`).
pub const MAX_LAG_BITS: usize = 64;

/// The public statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagStatement {
    /// Disclosure context bound into every challenge.
    pub context: Vec<u8>,
    /// Period start (unix seconds, inclusive).
    pub period_start: u64,
    /// Period end (unix seconds, exclusive).
    pub period_end: u64,
    /// Every chip that must report for the period (Ed25519 attestation public keys).
    pub registry: Vec<[u8; 32]>,
    /// Registered checkpoint notaries (Ed25519 public keys).
    pub notaries: Vec<[u8; 32]>,
    /// Notarised checkpoint records.
    pub checkpoints: Vec<CheckpointRecord>,
    /// The chips' signed period receipts (for the execution counts).
    pub period_receipts: Vec<PeriodReceipt>,
    /// Every internal R&D execution receipt of the period.
    pub executions: Vec<ExecReceipt>,
    /// For each execution, the index of the checkpoint record it ran.
    pub links: Vec<u32>,
    /// `deployment_lag_days`.
    pub lag_days: u64,
    /// Width of every slack range proof.
    pub bits: usize,
}

/// The operator's witness, index-aligned with `checkpoints` and `executions`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagWitness {
    /// Openings of the checkpoint records.
    pub checkpoints: Vec<CheckpointOpening>,
    /// Openings of the execution receipts.
    pub executions: Vec<ExecOpening>,
}

/// Proof for one execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagItemProof {
    /// The execution's and the record's digest commitments open to the same digest.
    pub same_checkpoint: SchnorrProof,
    /// `exec_epoch - lag - creation_epoch` is in range.
    pub slack: RangeProof,
    /// `creation_epoch + slack = exec_epoch - lag`.
    pub lag_link: SchnorrProof,
}

/// The proof: one item per execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LagProof {
    /// One item per execution receipt, in order.
    pub items: Vec<LagItemProof>,
}

impl LagProof {
    /// Encoded size in bytes.
    #[must_use]
    pub const fn bytes_for(bits: usize, executions: usize) -> usize {
        executions * (2 * SchnorrProof::BYTES + RangeProof::bytes_for(bits))
    }
}

impl LagStatement {
    /// `lag_days` in seconds.
    pub fn lag_seconds(&self) -> Result<u64> {
        match self.lag_days.checked_mul(SECONDS_PER_DAY) {
            Some(s) => Ok(s),
            None => fail("deployment_lag_days overflows"),
        }
    }

    /// The public checks: signatures, registered notaries, exactly one period receipt per registered chip,
    /// complete execution sequences inside the period, valid links.
    pub fn check(&self) -> Result<()> {
        if self.bits == 0 || self.bits > MAX_LAG_BITS {
            return fail(format!(
                "slack width {} outside 1..={MAX_LAG_BITS}",
                self.bits
            ));
        }
        if self.period_end <= self.period_start || self.notaries.is_empty() {
            return fail("malformed statement: empty period or no notary");
        }
        if self.registry.is_empty() || self.period_receipts.len() > MAX_RECEIPTS {
            return fail("empty registry or too many receipts");
        }
        let lag = self.lag_seconds()?;
        let notaries: BTreeSet<[u8; 32]> = self.notaries.iter().copied().collect();
        if notaries.len() != self.notaries.len() {
            return fail("duplicate notary");
        }
        let registry: BTreeSet<[u8; 32]> = self.registry.iter().copied().collect();
        if registry.len() != self.registry.len() {
            return fail("duplicate chip in the registry");
        }
        for (j, c) in self.checkpoints.iter().enumerate() {
            if !notaries.contains(&c.notary) {
                return fail(format!(
                    "checkpoint record {j}: notary not registered (forged record)"
                ));
            }
            c.verify()
                .map_err(|e| ZkError(format!("checkpoint record {j}: {e}")))?;
        }
        let mut expected: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        for (k, r) in self.period_receipts.iter().enumerate() {
            if !registry.contains(&r.chip) {
                return fail(format!(
                    "period receipt {k}: chip not in the registry (forged hardware receipt)"
                ));
            }
            if (r.period_start, r.period_end) != (self.period_start, self.period_end) {
                return fail(format!("period receipt {k}: receipt for another period"));
            }
            r.verify()
                .map_err(|e| ZkError(format!("period receipt {k}: {e}")))?;
            if expected.insert(r.chip, r.exec_count).is_some() {
                return fail(format!(
                    "period receipt {k}: second receipt from the same chip"
                ));
            }
        }
        if expected.len() != registry.len() {
            return fail(
                "a registered chip has no period receipt (incomplete disclosure: a withheld chip)",
            );
        }
        if self.links.len() != self.executions.len() {
            return fail("one checkpoint link per execution");
        }
        let mut seen: BTreeSet<([u8; 32], u32)> = BTreeSet::new();
        for (i, e) in self.executions.iter().enumerate() {
            e.verify()
                .map_err(|err| ZkError(format!("execution {i}: {err}")))?;
            let Some(&count) = expected.get(&e.chip) else {
                return fail(format!(
                    "execution {i}: chip has no period receipt (forged hardware receipt)"
                ));
            };
            if e.period_start != self.period_start
                || e.seq >= count
                || !seen.insert((e.chip, e.seq))
            {
                return fail(format!(
                    "execution {i}: outside the chip's signed execution sequence"
                ));
            }
            if e.exec_epoch < self.period_start || e.exec_epoch >= self.period_end {
                return fail(format!("execution {i}: epoch outside the period"));
            }
            if e.exec_epoch < lag {
                return fail(format!(
                    "execution {i}: epoch precedes any checkpoint lagged by {lag} s"
                ));
            }
            if self.links[i] as usize >= self.checkpoints.len() {
                return fail(format!(
                    "execution {i}: link to a missing checkpoint record"
                ));
            }
        }
        let total: u64 = expected.values().map(|&c| u64::from(c)).sum();
        if total != self.executions.len() as u64 {
            return fail("an internal R&D execution receipt is missing (incomplete disclosure)");
        }
        Ok(())
    }

    fn transcript(&self) -> Transcript {
        let mut t = Transcript::new(DOMAIN);
        t.append(b"context", &self.context);
        t.append_u64(b"period-start", self.period_start);
        t.append_u64(b"period-end", self.period_end);
        t.append_u64(b"lag-days", self.lag_days);
        t.append_u64(b"bits", self.bits as u64);
        t.append_u64(b"registry", self.registry.len() as u64);
        for chip in &self.registry {
            t.append(b"chip", chip);
        }
        t.append_u64(b"notaries", self.notaries.len() as u64);
        for n in &self.notaries {
            t.append(b"notary", n);
        }
        t.append_u64(b"checkpoints", self.checkpoints.len() as u64);
        for c in &self.checkpoints {
            t.append(b"checkpoint", &c.message());
            t.append(b"signature", &c.signature);
        }
        t.append_u64(b"period-receipts", self.period_receipts.len() as u64);
        for r in &self.period_receipts {
            t.append(b"period-receipt", &r.message());
            t.append(b"signature", &r.signature);
        }
        t.append_u64(b"executions", self.executions.len() as u64);
        for (e, link) in self.executions.iter().zip(&self.links) {
            t.append(b"execution", &e.message());
            t.append(b"signature", &e.signature);
            t.append_u64(b"link", u64::from(*link));
        }
        t
    }
}

fn g_times(value: u64) -> RistrettoPoint {
    RistrettoPoint::mul_base(&Scalar::from(value))
}

/// Prove Statement 2; refuses a false statement or a witness that does not open the records.
pub fn prove(st: &LagStatement, w: &LagWitness, seed: &[u8; 32]) -> Result<LagProof> {
    prove_inner(st, w, seed, false)
}

/// The cheating prover (negative tests only): its proofs of false statements must not verify.
pub fn forge(st: &LagStatement, w: &LagWitness, seed: &[u8; 32]) -> Result<LagProof> {
    prove_inner(st, w, seed, true)
}

struct Item {
    link: usize,
    target: u64,
    slack: u64,
}

fn prove_inner(
    st: &LagStatement,
    w: &LagWitness,
    seed: &[u8; 32],
    cheat: bool,
) -> Result<LagProof> {
    st.check()?;
    if w.checkpoints.len() != st.checkpoints.len() || w.executions.len() != st.executions.len() {
        return fail("the witness needs one opening per checkpoint record and per execution");
    }
    let mut binding = Vec::new();
    for (j, (o, c)) in w.checkpoints.iter().zip(&st.checkpoints).enumerate() {
        if !o.opens(c) {
            return fail(format!("opening {j} does not open checkpoint record {j}"));
        }
        push_scalar(&mut binding, &o.digest.0);
        push_scalar(&mut binding, &o.digest.1);
        push_u64(&mut binding, o.epoch.0);
        push_scalar(&mut binding, &o.epoch.1);
    }
    let lag = st.lag_seconds()?;
    let mask = if st.bits == 64 {
        u64::MAX
    } else {
        (1u64 << st.bits) - 1
    };
    let mut items = Vec::with_capacity(st.executions.len());
    for (i, (o, e)) in w.executions.iter().zip(&st.executions).enumerate() {
        if !o.opens(e) {
            return fail(format!("opening {i} does not open execution receipt {i}"));
        }
        push_scalar(&mut binding, &o.digest.0);
        push_scalar(&mut binding, &o.digest.1);
        let link = st.links[i] as usize;
        let ckpt = &w.checkpoints[link];
        let target = e.exec_epoch - lag;
        let slack = if cheat {
            target.wrapping_sub(ckpt.epoch.0) & mask
        } else {
            if o.digest.0 != ckpt.digest.0 {
                return fail(format!(
                    "statement false: execution {i} did not run checkpoint {link}"
                ));
            }
            if ckpt.epoch.0 > target {
                return fail(format!(
                    "statement false: checkpoint {link} was created less than deployment_lag_days before execution {i}"
                ));
            }
            target - ckpt.epoch.0
        };
        items.push(Item {
            link,
            target,
            slack,
        });
    }
    let mut t = st.transcript();
    let mut key = t.digest().to_vec();
    key.extend_from_slice(&binding);
    let mut rng = Drbg::new(seed, &key);
    let mut proofs = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let (e, record) = (&st.executions[i], &st.checkpoints[item.link]);
        let (eo, co) = (&w.executions[i], &w.checkpoints[item.link]);
        let p_eq =
            point(&e.digest, "execution receipt")? - point(&record.digest, "checkpoint record")?;
        let same_checkpoint = prove_dl(
            &mut t,
            b"same-checkpoint",
            &p_eq,
            &(eo.digest.1 - co.digest.1),
            &mut rng,
        );
        let (slack, s) = prove_range(
            &mut t,
            b"lag-slack",
            u128::from(item.slack),
            st.bits,
            &mut rng,
        )?;
        let p_lag =
            point(&record.epoch, "checkpoint record")? + s.commitment - g_times(item.target);
        let lag_link = prove_dl(
            &mut t,
            b"lag-link",
            &p_lag,
            &(co.epoch.1 + s.blinding),
            &mut rng,
        );
        proofs.push(LagItemProof {
            same_checkpoint,
            slack,
            lag_link,
        });
    }
    Ok(LagProof { items: proofs })
}

/// Verify Statement 2.
pub fn verify(st: &LagStatement, proof: &LagProof) -> Result<()> {
    st.check()?;
    if proof.items.len() != st.executions.len() {
        return fail("one proof item per execution");
    }
    let lag = st.lag_seconds()?;
    let mut t = st.transcript();
    for (i, (item, e)) in proof.items.iter().zip(&st.executions).enumerate() {
        let record = &st.checkpoints[st.links[i] as usize];
        let p_eq =
            point(&e.digest, "execution receipt")? - point(&record.digest, "checkpoint record")?;
        verify_dl(&mut t, b"same-checkpoint", &p_eq, &item.same_checkpoint)
            .map_err(|err| ZkError(format!("execution {i}: not the linked checkpoint: {err}")))?;
        let s = verify_range(&mut t, b"lag-slack", &item.slack, st.bits)?;
        let p_lag = point(&record.epoch, "checkpoint record")? + s - g_times(e.exec_epoch - lag);
        verify_dl(&mut t, b"lag-link", &p_lag, &item.lag_link)
            .map_err(|err| ZkError(format!("execution {i}: deployment lag: {err}")))?;
    }
    Ok(())
}
