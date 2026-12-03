//! `zk-vcad` command line: issue receipts (the chip / notary role), prove, forge (negative tests), verify, bench.
//!
//! ```text
//! zk-vcad keygen <seed>
//! zk-vcad issue-period <key-seed> <start> <end> <cap> <active> <idle> <exec-count>
//! zk-vcad issue-checkpoint <notary-seed> <digest> <epoch>
//! zk-vcad issue-exec <chip-seed> <period-start> <seq> <epoch> <digest> <link>
//! zk-vcad prove <statement> <witness> <seed> <proof-out>    exit 0 PROVED, 2 REFUSED (false statement)
//! zk-vcad forge <statement> <witness> <seed> <proof-out>    the cheating prover (negative tests)
//! zk-vcad verify <statement> <proof>                         exit 0 VALID, 1 INVALID
//! zk-vcad bench <chips> <executions-per-chip> <quota-bits> <lag-bits> <repeats>
//! ```
//! Seeds and digests are 32 bytes of lower-case hex; issuing prints the statement record, then the witness
//! record. Usage and I/O errors exit 64.

use std::process::ExitCode;
use std::time::Instant;

use zk_vcad::codec::{self, to_hex};
use zk_vcad::demo;
use zk_vcad::pedersen::Drbg;
use zk_vcad::receipts::{issue_checkpoint, issue_exec, issue_period, signing_key, PeriodCounters};
use zk_vcad::statements::{lag, quota};
use zk_vcad::{Result, ZkError};

fn usage() -> ZkError {
    ZkError(
        "usage: zk-vcad keygen | issue-period | issue-checkpoint | issue-exec | prove | forge | verify | bench"
            .to_owned(),
    )
}

fn hex32(text: &str) -> Result<[u8; 32]> {
    let bytes = codec::from_hex(text)?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| ZkError("expected 32 bytes of hex".to_owned()))
}

fn int<T: core::str::FromStr>(text: &str) -> Result<T> {
    text.parse::<T>()
        .map_err(|_| ZkError(format!("not an integer: {text}")))
}

fn read(path: &str) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| ZkError(format!("{path}: {e}")))
}

fn write(path: &str, text: &str) -> Result<()> {
    std::fs::write(path, text).map_err(|e| ZkError(format!("{path}: {e}")))
}

fn kind_of(statement: &str) -> Result<&'static str> {
    match statement
        .lines()
        .nth(1)
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
    {
        Some("statement quota") => Ok("quota"),
        Some("statement lag") => Ok("lag"),
        _ => Err(ZkError("not a statement document".to_owned())),
    }
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1e3
}

/// Exit 0 when proved (or forged), 2 when the honest prover refuses a false statement; `Err` for usage and
/// format errors.
fn prove(args: &[String], cheat: bool) -> Result<ExitCode> {
    let [statement, witness, seed, out] = args else {
        return Err(usage());
    };
    let (text, wtext, seed) = (read(statement)?, read(witness)?, hex32(seed)?);
    let kind = kind_of(&text)?;
    let start = Instant::now();
    let result = match kind {
        "quota" => {
            let st = codec::decode_quota_statement(&text)?;
            let w = codec::decode_quota_witness(&wtext)?;
            let proof = if cheat {
                quota::forge(&st, &w, &seed)
            } else {
                quota::prove(&st, &w, &seed)
            };
            proof.map(|p| codec::quota_proof_bytes(&p))
        }
        _ => {
            let st = codec::decode_lag_statement(&text)?;
            let w = codec::decode_lag_witness(&wtext)?;
            let proof = if cheat {
                lag::forge(&st, &w, &seed)
            } else {
                lag::prove(&st, &w, &seed)
            };
            proof.map(|p| codec::lag_proof_bytes(&p))
        }
    };
    let elapsed = ms(start);
    match result {
        Ok(bytes) => {
            write(out, &codec::encode_proof(kind, &bytes))?;
            let verb = if cheat { "FORGED" } else { "PROVED" };
            println!("{verb} {kind} bytes={} prove_ms={elapsed:.3}", bytes.len());
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("REFUSED: {e}");
            Ok(ExitCode::from(2))
        }
    }
}

fn verify_text(text: &str, proof: &str) -> Result<(&'static str, Result<()>)> {
    let kind = kind_of(text)?;
    // The statement's public checks first (registry, receipts, completeness), so a statement that is itself
    // invalid is reported as such rather than as a proof of the wrong length.
    let outcome = match kind {
        "quota" => {
            let st = codec::decode_quota_statement(text)?;
            st.check()
                .and_then(|()| codec::decode_proof(proof, kind))
                .and_then(|data| codec::quota_proof_from_bytes(&data, st.bits))
                .and_then(|p| quota::verify(&st, &p))
        }
        _ => {
            let st = codec::decode_lag_statement(text)?;
            st.check()
                .and_then(|()| codec::decode_proof(proof, kind))
                .and_then(|data| codec::lag_proof_from_bytes(&data, st.bits, st.executions.len()))
                .and_then(|p| lag::verify(&st, &p))
        }
    };
    Ok((kind, outcome))
}

fn verify(args: &[String]) -> Result<ExitCode> {
    let [statement, proof] = args else {
        return Err(usage());
    };
    let (text, ptext) = (read(statement)?, read(proof)?);
    let start = Instant::now();
    let (kind, outcome) = verify_text(&text, &ptext)?;
    let elapsed = ms(start);
    match outcome {
        Ok(()) => {
            println!("VALID {kind} verify_ms={elapsed:.3}");
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("INVALID: {e}");
            Ok(ExitCode::from(1))
        }
    }
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(f64::total_cmp);
    xs[xs.len() / 2]
}

fn bench(args: &[String]) -> Result<ExitCode> {
    let [chips, per_chip, qbits, lbits, repeats] = args else {
        return Err(usage());
    };
    let (chips, per_chip, qbits, lbits, repeats): (usize, u32, usize, usize, usize) = (
        int(chips)?,
        int(per_chip)?,
        int(qbits)?,
        int(lbits)?,
        int(repeats)?,
    );
    if chips == 0 || repeats == 0 {
        return Err(usage());
    }
    let fleet = demo::fleet(chips, per_chip);
    let (q, capacity, tolerance) = demo::honest_bounds(&fleet, 1);
    let (st, w) = demo::quota_statement(&fleet, q, capacity, tolerance, qbits);
    let (mut prove_ms, mut verify_ms, mut bytes) = (Vec::new(), Vec::new(), 0);
    for r in 0..repeats {
        let seed = demo::seed("bench-prover", r);
        let start = Instant::now();
        let proof = quota::prove(&st, &w, &seed)?;
        prove_ms.push(ms(start));
        bytes = codec::quota_proof_bytes(&proof).len();
        let start = Instant::now();
        quota::verify(&st, &proof)?;
        verify_ms.push(ms(start));
    }
    println!(
        "BENCH quota receipts={chips} bits={qbits} proof_bytes={bytes} prove_ms={:.3} verify_ms={:.3}",
        median(prove_ms),
        median(verify_ms)
    );
    let ages: Vec<i64> = (0..chips.div_ceil(2)).map(|j| 1 + j as i64).collect();
    let (st, w) = demo::lag_statement(&fleet, &ages, lbits);
    let (mut prove_ms, mut verify_ms) = (Vec::new(), Vec::new());
    for r in 0..repeats {
        let seed = demo::seed("bench-prover", r);
        let start = Instant::now();
        let proof = lag::prove(&st, &w, &seed)?;
        prove_ms.push(ms(start));
        bytes = codec::lag_proof_bytes(&proof).len();
        let start = Instant::now();
        lag::verify(&st, &proof)?;
        verify_ms.push(ms(start));
    }
    println!(
        "BENCH lag executions={} bits={lbits} proof_bytes={bytes} prove_ms={:.3} verify_ms={:.3}",
        st.executions.len(),
        median(prove_ms),
        median(verify_ms)
    );
    Ok(ExitCode::SUCCESS)
}

fn issue(command: &str, args: &[String]) -> Result<ExitCode> {
    match (command, args) {
        ("keygen", [seed]) => {
            println!(
                "public {}",
                to_hex(&signing_key(&hex32(seed)?).verifying_key().to_bytes())
            );
        }
        ("issue-period", [seed, start, end, cap, active, idle, count]) => {
            let seed = hex32(seed)?;
            let (start, end): (u64, u64) = (int(start)?, int(end)?);
            let counters = PeriodCounters {
                cap: int(cap)?,
                active: int(active)?,
                idle: int(idle)?,
                exec_count: int(count)?,
            };
            let binding = format!("period {start} {end} {counters:?}");
            let mut rng = Drbg::new(&seed, binding.as_bytes());
            let (receipt, opening) =
                issue_period(&signing_key(&seed), start, end, counters, &mut rng);
            println!(
                "{}\n{}",
                codec::period_receipt_line(&receipt),
                codec::period_opening_line(&opening)
            );
        }
        ("issue-checkpoint", [seed, digest, epoch]) => {
            let (seed, digest, epoch): ([u8; 32], [u8; 32], u64) =
                (hex32(seed)?, hex32(digest)?, int(epoch)?);
            let mut rng = Drbg::new(
                &seed,
                format!("checkpoint {} {epoch}", to_hex(&digest)).as_bytes(),
            );
            let (record, opening) = issue_checkpoint(&signing_key(&seed), &digest, epoch, &mut rng);
            println!(
                "{}\n{}",
                codec::checkpoint_line(&record),
                codec::checkpoint_opening_line(&opening)
            );
        }
        ("issue-exec", [seed, start, seq, epoch, digest, link]) => {
            let seed = hex32(seed)?;
            let (start, seq, epoch, link): (u64, u32, u64, u32) =
                (int(start)?, int(seq)?, int(epoch)?, int(link)?);
            let digest = hex32(digest)?;
            let mut rng = Drbg::new(
                &seed,
                format!("exec {start} {seq} {epoch} {}", to_hex(&digest)).as_bytes(),
            );
            let (receipt, opening) =
                issue_exec(&signing_key(&seed), start, seq, epoch, &digest, &mut rng);
            println!(
                "{}\n{}",
                codec::execution_line(&receipt, link),
                codec::execution_opening_line(&opening)
            );
        }
        _ => return Err(usage()),
    }
    Ok(ExitCode::SUCCESS)
}

fn run(args: &[String]) -> Result<ExitCode> {
    let Some((command, rest)) = args.split_first() else {
        return Err(usage());
    };
    match command.as_str() {
        "prove" => prove(rest, false),
        "forge" => prove(rest, true),
        "verify" => verify(rest),
        "bench" => bench(rest),
        other => issue(other, rest),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(64)
        }
    }
}
