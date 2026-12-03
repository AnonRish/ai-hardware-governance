//! Synthetic disclosure periods for the benchmarks and tests: a fleet of chips (each with its own Ed25519
//! attestation key) reporting one fortnight at 1 GHz, a checkpoint notary, and internal R&D executions on
//! notarised checkpoints. Every receipt is issued by the real issuing code of [`crate::receipts`].

use sha2::{Digest, Sha512};

use crate::pedersen::Drbg;
use crate::receipts::{issue_checkpoint, issue_exec, issue_period, signing_key, PeriodCounters};
use crate::statements::lag::{LagStatement, LagWitness, SECONDS_PER_DAY};
use crate::statements::quota::{QuotaStatement, QuotaWitness};

/// Start of the synthetic period (2026-09-21T13:46:40Z).
pub const PERIOD_START: u64 = 1_790_000_000;
/// The period: 14 days.
pub const PERIOD_SECONDS: u64 = 14 * SECONDS_PER_DAY;
/// Cycles per chip per period at 1 GHz.
pub const CYCLES_PER_CHIP: u64 = PERIOD_SECONDS * 1_000_000_000;
/// `deployment_lag_days` of the synthetic lease policy.
pub const LAG_DAYS: u64 = 30;

/// A deterministic 32-byte secret for issuer `index` of `role`.
#[must_use]
pub fn seed(role: &str, index: usize) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(b"HWGOV-ZKVCAD-DEMO-SEED-v1");
    hasher.update((role.len() as u64).to_le_bytes());
    hasher.update(role.as_bytes());
    hasher.update((index as u64).to_le_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize()[..32]);
    out
}

/// A plausible fleet: chip `i` is active 60-89 % of the period, 30-49 % of that capabilities work, and stalled
/// up to 0.9 % (neither active nor idle).
#[must_use]
pub fn fleet(chips: usize, executions_per_chip: u32) -> Vec<PeriodCounters> {
    (0..chips)
        .map(|i| {
            let i = i as u64;
            let active = CYCLES_PER_CHIP / 100 * (60 + i % 30);
            let stalled = CYCLES_PER_CHIP / 1000 * (i % 10);
            let idle = CYCLES_PER_CHIP - active - stalled;
            let cap = active / 100 * (30 + i % 20);
            PeriodCounters {
                cap,
                active,
                idle,
                exec_count: executions_per_chip,
            }
        })
        .collect()
}

/// Statement 1 over `fleet`, with the given quota, contracted capacity and tolerance.
#[must_use]
pub fn quota_statement(
    fleet: &[PeriodCounters],
    quota: u128,
    capacity: u128,
    tolerance: u128,
    bits: usize,
) -> (QuotaStatement, QuotaWitness) {
    let end = PERIOD_START + PERIOD_SECONDS;
    let mut registry = Vec::new();
    let mut receipts = Vec::new();
    let mut openings = Vec::new();
    for (i, counters) in fleet.iter().enumerate() {
        let key = signing_key(&seed("chip", i));
        let mut rng = Drbg::new(&seed("chip-trng", i), &PERIOD_START.to_le_bytes());
        let (receipt, opening) = issue_period(&key, PERIOD_START, end, *counters, &mut rng);
        registry.push(receipt.chip);
        receipts.push(receipt);
        openings.push(opening);
    }
    let st = QuotaStatement {
        context: b"hwgov-demo/period-2026-09-21".to_vec(),
        period_start: PERIOD_START,
        period_end: end,
        registry,
        receipts,
        quota,
        capacity,
        tolerance,
        bits,
    };
    (st, QuotaWitness { openings })
}

/// The honest bounds for `fleet`: quota = capabilities cycles + `quota_margin`, capacity = chips x cycles per
/// chip, tolerance 1 % of capacity.
#[must_use]
pub fn honest_bounds(fleet: &[PeriodCounters], quota_margin: u128) -> (u128, u128, u128) {
    let cap: u128 = fleet.iter().map(|c| u128::from(c.cap)).sum();
    let capacity = u128::from(CYCLES_PER_CHIP) * fleet.len() as u128;
    (cap + quota_margin, capacity, capacity / 100)
}

/// Statement 2 over `fleet`: one notarised record per entry of `extra_age_days`, created `LAG_DAYS +
/// extra_age_days[j]` days before the period (a negative entry is a checkpoint younger than the lag), and
/// `exec_count` executions per chip, execution `s` of chip `i` running record `(i + s) mod n` within the
/// period's first day.
#[must_use]
pub fn lag_statement(
    fleet: &[PeriodCounters],
    extra_age_days: &[i64],
    bits: usize,
) -> (LagStatement, LagWitness) {
    let end = PERIOD_START + PERIOD_SECONDS;
    let notary = signing_key(&seed("notary", 0));
    let mut notary_rng = Drbg::new(&seed("notary-trng", 0), b"checkpoints");
    let mut checkpoints = Vec::new();
    let mut checkpoint_openings = Vec::new();
    let mut digests = Vec::new();
    for (j, extra) in extra_age_days.iter().enumerate() {
        let digest = seed("checkpoint-digest", j);
        let age_seconds = (i128::from(LAG_DAYS) + i128::from(*extra)) * i128::from(SECONDS_PER_DAY);
        let epoch = u64::try_from(i128::from(PERIOD_START) - age_seconds).unwrap_or(0);
        let (record, opening) = issue_checkpoint(&notary, &digest, epoch, &mut notary_rng);
        checkpoints.push(record);
        checkpoint_openings.push(opening);
        digests.push(digest);
    }
    let mut registry = Vec::new();
    let mut period_receipts = Vec::new();
    let mut executions = Vec::new();
    let mut execution_openings = Vec::new();
    let mut links = Vec::new();
    for (i, counters) in fleet.iter().enumerate() {
        let key = signing_key(&seed("chip", i));
        let mut rng = Drbg::new(&seed("chip-trng", i), &PERIOD_START.to_le_bytes());
        let (receipt, _) = issue_period(&key, PERIOD_START, end, *counters, &mut rng);
        registry.push(receipt.chip);
        period_receipts.push(receipt);
        for s in 0..counters.exec_count {
            let link = (i + s as usize) % digests.len();
            let epoch = PERIOD_START + 3_600 * (u64::from(s) + 1) + i as u64;
            let (receipt, opening) =
                issue_exec(&key, PERIOD_START, s, epoch, &digests[link], &mut rng);
            executions.push(receipt);
            execution_openings.push(opening);
            links.push(u32::try_from(link).unwrap_or(u32::MAX));
        }
    }
    let st = LagStatement {
        context: b"hwgov-demo/period-2026-09-21".to_vec(),
        period_start: PERIOD_START,
        period_end: end,
        registry,
        notaries: vec![notary.verifying_key().to_bytes()],
        checkpoints,
        period_receipts,
        executions,
        links,
        lag_days: LAG_DAYS,
        bits,
    };
    (
        st,
        LagWitness {
            checkpoints: checkpoint_openings,
            executions: execution_openings,
        },
    )
}
