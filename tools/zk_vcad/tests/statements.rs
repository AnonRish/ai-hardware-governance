//! Statements 1 and 2 end to end: honest proofs verify and round-trip through the codec; false statements are
//! refused by the honest prover and the cheating prover's proofs fail verification; forged, altered, foreign,
//! duplicated or withheld receipts are rejected; proofs are bound to their statement.

use zk_vcad::codec;
use zk_vcad::demo;
use zk_vcad::pedersen::Drbg;
use zk_vcad::receipts::{issue_period, signing_key, PeriodCounters};
use zk_vcad::statements::lag::{self, LagProof, LagStatement, LagWitness};
use zk_vcad::statements::quota::{self, QuotaProof, QuotaStatement, QuotaWitness};

const SEED: [u8; 32] = [42; 32];

fn quota_case(
    chips: usize,
    quota_delta: i128,
    capacity_delta: i128,
) -> (QuotaStatement, QuotaWitness) {
    let fleet = demo::fleet(chips, 2);
    let (q, capacity, tolerance) = demo::honest_bounds(&fleet, 0);
    let q = u128::try_from(q as i128 + quota_delta).unwrap();
    let capacity = u128::try_from(capacity as i128 + capacity_delta).unwrap();
    demo::quota_statement(&fleet, q, capacity, tolerance, 64)
}

fn lag_case(extra_age_days: &[i64]) -> (LagStatement, LagWitness) {
    demo::lag_statement(&demo::fleet(3, 2), extra_age_days, 40)
}

fn rejected_with(st: &QuotaStatement, proof: &QuotaProof, needle: &str) {
    let err = quota::verify(st, proof).expect_err("must not verify");
    assert!(err.0.contains(needle), "expected {needle:?}, got {err}");
}

fn lag_rejected_with(st: &LagStatement, proof: &LagProof, needle: &str) {
    let err = lag::verify(st, proof).expect_err("must not verify");
    assert!(err.0.contains(needle), "expected {needle:?}, got {err}");
}

#[test]
fn statement1_honest_proof_verifies_round_trips_and_is_deterministic() {
    let (st, w) = quota_case(4, 0, 0); // the quota is met exactly: zero slack
    let proof = quota::prove(&st, &w, &SEED).unwrap();
    quota::verify(&st, &proof).unwrap();
    let bytes = codec::quota_proof_bytes(&proof);
    assert_eq!(bytes.len(), QuotaProof::bytes_for(64));
    assert_eq!(
        codec::decode_quota_statement(&codec::encode_quota_statement(&st)).unwrap(),
        st
    );
    assert_eq!(
        codec::decode_quota_witness(&codec::encode_quota_witness(&w)).unwrap(),
        w
    );
    let doc = codec::encode_proof("quota", &bytes);
    let back =
        codec::quota_proof_from_bytes(&codec::decode_proof(&doc, "quota").unwrap(), 64).unwrap();
    assert_eq!(back, proof);
    assert_eq!(quota::prove(&st, &w, &SEED).unwrap(), proof);
    assert_ne!(quota::prove(&st, &w, &[43; 32]).unwrap(), proof);
}

#[test]
fn statement1_one_cycle_quota_overflow_is_refused_and_a_forged_proof_fails() {
    let (st, w) = quota_case(4, -1, 0);
    assert!(quota::prove(&st, &w, &SEED)
        .unwrap_err()
        .0
        .contains("exceed capabilities_quota_cycles"));
    let forged = quota::forge(&st, &w, &SEED).unwrap();
    rejected_with(&st, &forged, "capabilities quota");
}

#[test]
fn statement1_capacity_outside_the_tolerance_is_refused_and_forged_proofs_fail() {
    // The fleet's active + idle cycles are 4 x CYCLES_PER_CHIP minus the stalled cycles (0 + 1 + 2 + 3 per mille).
    let (_, _, tolerance) = demo::honest_bounds(&demo::fleet(4, 2), 0);
    let tolerance = i128::try_from(tolerance).unwrap();
    let stalls = i128::from(demo::CYCLES_PER_CHIP) / 1000 * 6;
    // Contracted capacity one cycle beyond the tolerance above what was used: the lower bound fails.
    let (st, w) = quota_case(4, 0, tolerance + 1 - stalls);
    assert!(quota::prove(&st, &w, &SEED)
        .unwrap_err()
        .0
        .contains("reconcile"));
    rejected_with(&st, &quota::forge(&st, &w, &SEED).unwrap(), "lower bound");
    // ... and one cycle beyond the tolerance below it: the upper bound fails.
    let (st, w) = quota_case(4, 0, -(tolerance + 1 + stalls));
    assert!(quota::prove(&st, &w, &SEED)
        .unwrap_err()
        .0
        .contains("reconcile"));
    rejected_with(&st, &quota::forge(&st, &w, &SEED).unwrap(), "upper bound");
    // Exactly at either edge of the tolerance the statement is true and proves.
    for delta in [tolerance - stalls, -(tolerance + stalls)] {
        let (st, w) = quota_case(4, 0, delta);
        quota::verify(&st, &quota::prove(&st, &w, &SEED).unwrap()).unwrap();
    }
}

#[test]
fn statement1_forged_altered_foreign_duplicate_and_missing_receipts_are_rejected() {
    let (st, w) = quota_case(4, 10, 0);
    let proof = quota::prove(&st, &w, &SEED).unwrap();

    let mut altered = st.clone();
    altered.receipts[1].cap = altered.receipts[1].active; // a lower capabilities count, re-using a real point
    rejected_with(&altered, &proof, "signature does not verify");

    let mut resigned = st.clone();
    let foreign = signing_key(&[7; 32]);
    let counters = PeriodCounters {
        cap: 0,
        active: 1,
        idle: 1,
        exec_count: 2,
    };
    let mut rng = Drbg::new(&[7; 32], b"foreign");
    resigned.receipts[2] =
        issue_period(&foreign, st.period_start, st.period_end, counters, &mut rng).0;
    rejected_with(&resigned, &proof, "not in the registry");

    let mut duplicated = st.clone();
    duplicated.receipts[3] = duplicated.receipts[0].clone();
    rejected_with(&duplicated, &proof, "second receipt");

    let mut missing = st.clone();
    missing.receipts.pop();
    rejected_with(&missing, &proof, "incomplete");

    let mut other_period = st.clone();
    let key = signing_key(&demo::seed("chip", 0));
    let mut rng = Drbg::new(&[1; 32], b"other");
    other_period.receipts[0] =
        issue_period(&key, st.period_start + 1, st.period_end, counters, &mut rng).0;
    rejected_with(&other_period, &proof, "another period");
}

#[test]
fn statement1_proof_is_bound_to_its_statement_and_bytes() {
    let (st, w) = quota_case(3, 1_000, 0);
    let proof = quota::prove(&st, &w, &SEED).unwrap();
    for change in 0..3 {
        let mut other = st.clone();
        match change {
            0 => other.quota += 1, // still true, but not the statement that was proved
            1 => other.context.push(b'!'),
            _ => other.tolerance += 1,
        }
        assert!(quota::verify(&other, &proof).is_err());
    }
    let bytes = codec::quota_proof_bytes(&proof);
    for at in [0, 40, 32 + 128 * 63 + 100, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[at] ^= 1;
        let decoded = codec::quota_proof_from_bytes(&bad, 64);
        assert!(
            decoded.map_or(true, |p| quota::verify(&st, &p).is_err()),
            "byte {at}"
        );
    }
    assert!(codec::quota_proof_from_bytes(&bytes[..bytes.len() - 1], 64).is_err());
}

#[test]
fn statement1_witness_must_open_the_receipts() {
    let (st, mut w) = quota_case(3, 10, 0);
    w.openings[0].cap.0 -= 1;
    assert!(quota::prove(&st, &w, &SEED)
        .unwrap_err()
        .0
        .contains("does not open"));
}

#[test]
fn statement2_honest_proof_verifies_and_round_trips() {
    let (st, w) = lag_case(&[0, 5]);
    let proof = lag::prove(&st, &w, &SEED).unwrap();
    lag::verify(&st, &proof).unwrap();
    let bytes = codec::lag_proof_bytes(&proof);
    assert_eq!(bytes.len(), LagProof::bytes_for(40, st.executions.len()));
    assert_eq!(
        codec::decode_lag_statement(&codec::encode_lag_statement(&st)).unwrap(),
        st
    );
    assert_eq!(
        codec::decode_lag_witness(&codec::encode_lag_witness(&w)).unwrap(),
        w
    );
    let back = codec::lag_proof_from_bytes(&bytes, 40, st.executions.len()).unwrap();
    assert_eq!(back, proof);
}

#[test]
fn statement2_checkpoint_younger_than_the_lag_is_refused_and_a_forged_proof_fails() {
    let (st, w) = lag_case(&[0, -1]); // record 1 is 29 days old at the period start
    assert!(lag::prove(&st, &w, &SEED)
        .unwrap_err()
        .0
        .contains("less than deployment_lag_days"));
    lag_rejected_with(&st, &lag::forge(&st, &w, &SEED).unwrap(), "deployment lag");
}

#[test]
fn statement2_a_wrong_checkpoint_link_is_refused_and_a_forged_proof_fails() {
    let (mut st, w) = lag_case(&[0, 5]);
    st.links[0] = 1 - st.links[0];
    assert!(lag::prove(&st, &w, &SEED)
        .unwrap_err()
        .0
        .contains("did not run"));
    lag_rejected_with(
        &st,
        &lag::forge(&st, &w, &SEED).unwrap(),
        "not the linked checkpoint",
    );
}

#[test]
fn statement2_withheld_forged_and_foreign_receipts_are_rejected() {
    let (st, w) = lag_case(&[0, 5]);
    let proof = lag::prove(&st, &w, &SEED).unwrap();

    let mut withheld = st.clone();
    withheld.executions.pop();
    withheld.links.pop();
    let mut shorter = proof.clone();
    shorter.items.pop();
    lag_rejected_with(&withheld, &shorter, "missing");

    let mut altered = st.clone();
    altered.executions[0].exec_epoch += 86_400;
    lag_rejected_with(&altered, &proof, "signature does not verify");

    let mut duplicated = st.clone();
    duplicated.executions[1] = duplicated.executions[0].clone();
    lag_rejected_with(&duplicated, &proof, "execution sequence");

    let mut foreign_notary = st.clone();
    foreign_notary.notaries = vec![signing_key(&[5; 32]).verifying_key().to_bytes()];
    lag_rejected_with(&foreign_notary, &proof, "notary not registered");

    let mut no_period_receipt = st.clone();
    no_period_receipt.period_receipts.remove(0);
    lag_rejected_with(&no_period_receipt, &proof, "no period receipt");

    let mut other = st.clone();
    other.lag_days -= 1; // still true, but not the statement that was proved
    assert!(lag::verify(&other, &proof).is_err());
}

#[test]
fn statement2_a_withheld_chip_or_an_empty_disclosure_is_rejected() {
    // A whole chip left out - its period receipt and every execution it recorded - and the rest proved afresh:
    // the registry still names the chip, so the disclosure is incomplete (the audit's finding F1).
    let (st, w) = lag_case(&[0, 5]);
    let chip = st.period_receipts[0].chip;
    let mut trimmed = st.clone();
    let mut trimmed_w = w.clone();
    trimmed.period_receipts.retain(|r| r.chip != chip);
    let keep: Vec<bool> = st.executions.iter().map(|e| e.chip != chip).collect();
    let mut kept = keep.iter();
    trimmed.executions.retain(|_| *kept.next().unwrap());
    let mut kept = keep.iter();
    trimmed.links.retain(|_| *kept.next().unwrap());
    let mut kept = keep.iter();
    trimmed_w.executions.retain(|_| *kept.next().unwrap());
    assert!(trimmed.executions.len() < st.executions.len());
    assert!(lag::prove(&trimmed, &trimmed_w, &SEED)
        .unwrap_err()
        .0
        .contains("withheld chip"));
    // Dropping the chip from the statement's registry as well makes a different statement: it checks, and only
    // the comparison with the authoritative (treaty) registry exposes it.
    let mut unregistered = trimmed.clone();
    unregistered.registry.retain(|c| *c != chip);
    assert!(unregistered.check().is_ok());
    assert_ne!(unregistered.registry, st.registry);
    // An empty disclosure, with and without the registry.
    let mut empty = st.clone();
    empty.period_receipts.clear();
    empty.executions.clear();
    empty.links.clear();
    assert!(empty.check().unwrap_err().0.contains("withheld chip"));
    empty.registry.clear();
    assert!(empty.check().unwrap_err().0.contains("empty registry"));
}
