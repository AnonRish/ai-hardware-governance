//! Strict line format for statements, witnesses and proofs (no serde offline).
//!
//! ```text
//! hwgov-zk-vcad 1
//! statement quota | statement lag | witness quota | witness lag | proof quota | proof lag
//! <record> <field> ...           one record per line, lower-case hex, decimal integers
//! end
//! ```
//!
//! Statement 1 records: `context <hex>`, `period <start> <end>`, `quota <n>`, `capacity <n>`, `tolerance <n>`,
//! `bits <n>`, `chip <key>` (repeated), `receipt <chip> <start> <end> <cap> <active> <idle> <exec_count> <sig>`
//! (repeated). Statement 2: `context`, `period`, `lag_days <n>`, `bits`, `notary <key>`, `checkpoint <notary>
//! <digest> <epoch> <sig>`, `receipt ...`, `execution <chip> <period_start> <seq> <epoch> <digest> <sig> <link>`.
//! Witness 1: `opening <cap> <r> <active> <r> <idle> <r>`; witness 2: `checkpoint <d> <r> <epoch> <r>`,
//! `execution <d> <r>`. Proofs: `data <hex>` - the binary encoding (32-byte points and canonical scalars; a
//! range proof is its challenge then `C c0 s0 s1` per bit, a Schnorr proof `R s`).

use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;

use crate::receipts::{
    CheckpointOpening, CheckpointRecord, ExecOpening, ExecReceipt, PeriodOpening, PeriodReceipt,
};
use crate::sigma::{BitProof, RangeProof, SchnorrProof};
use crate::statements::lag::{LagItemProof, LagProof, LagStatement, LagWitness};
use crate::statements::quota::{QuotaProof, QuotaStatement, QuotaWitness};
use crate::{fail, Result};

/// First line of every document.
pub const MAGIC: &str = "hwgov-zk-vcad 1";

// ------------------------------------------------------------------------------------------------ primitives

/// Lower-case hex.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Parse lower-case hex.
pub fn from_hex(text: &str) -> Result<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.len() % 2 != 0 {
        return fail("odd-length hex");
    }
    raw.chunks(2)
        .map(|pair| match (nibble(pair[0]), nibble(pair[1])) {
            (Some(hi), Some(lo)) => Ok(hi << 4 | lo),
            _ => fail("invalid hex digit (lower-case hex only)"),
        })
        .collect()
}

fn fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    let bytes = from_hex(text)?;
    match <[u8; N]>::try_from(bytes.as_slice()) {
        Ok(a) => Ok(a),
        Err(_) => fail(format!("expected {N} bytes of hex")),
    }
}

fn scalar_from(bytes: [u8; 32]) -> Result<Scalar> {
    match Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)) {
        Some(s) => Ok(s),
        None => fail("non-canonical scalar"),
    }
}

fn scalar_hex(text: &str) -> Result<Scalar> {
    scalar_from(fixed::<32>(text)?)
}

fn point_hex(text: &str) -> Result<CompressedRistretto> {
    Ok(CompressedRistretto(fixed::<32>(text)?))
}

fn num<T: core::str::FromStr>(text: &str) -> Result<T> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return fail(format!("not a canonical decimal integer: {text:?}"));
    }
    match text.parse::<T>() {
        Ok(v) => Ok(v),
        Err(_) => fail(format!("integer out of range: {text}")),
    }
}

// ------------------------------------------------------------------------------------------------ documents

struct Doc<'a> {
    records: Vec<(usize, Vec<&'a str>)>,
}

fn parse_doc<'a>(text: &'a str, header: &str) -> Result<Doc<'a>> {
    let mut lines = text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .enumerate();
    if lines.next().map(|(_, l)| l) != Some(MAGIC) {
        return fail(format!("not a {MAGIC} document"));
    }
    if lines.next().map(|(_, l)| l) != Some(header) {
        return fail(format!("expected a `{header}` document"));
    }
    let mut records = Vec::new();
    let mut ended = false;
    for (n, line) in lines {
        if ended {
            if !line.is_empty() {
                return fail(format!("line {}: content after `end`", n + 1));
            }
            continue;
        }
        if line == "end" {
            ended = true;
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.iter().any(|f| f.is_empty()) {
            return fail(format!(
                "line {}: fields are separated by exactly one space",
                n + 1
            ));
        }
        records.push((n + 1, fields));
    }
    if !ended {
        return fail("missing `end`");
    }
    Ok(Doc { records })
}

fn arity(line: usize, fields: &[&str], n: usize) -> Result<()> {
    if fields.len() == n + 1 {
        Ok(())
    } else {
        fail(format!("line {line}: `{}` takes {n} field(s)", fields[0]))
    }
}

fn once<T>(slot: &mut Option<T>, value: T, line: usize, name: &str) -> Result<()> {
    if slot.replace(value).is_some() {
        return fail(format!("line {line}: duplicate `{name}`"));
    }
    Ok(())
}

fn need<T>(slot: Option<T>, name: &str) -> Result<T> {
    match slot {
        Some(v) => Ok(v),
        None => fail(format!("missing `{name}`")),
    }
}

fn render(header: &str, body: &[String]) -> String {
    let mut out = format!("{MAGIC}\n{header}\n");
    for line in body {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("end\n");
    out
}

/// The `receipt` record of a period receipt.
#[must_use]
pub fn period_receipt_line(r: &PeriodReceipt) -> String {
    format!(
        "receipt {} {} {} {} {} {} {} {}",
        to_hex(&r.chip),
        r.period_start,
        r.period_end,
        to_hex(r.cap.as_bytes()),
        to_hex(r.active.as_bytes()),
        to_hex(r.idle.as_bytes()),
        r.exec_count,
        to_hex(&r.signature)
    )
}

fn parse_period_receipt(line: usize, f: &[&str]) -> Result<PeriodReceipt> {
    arity(line, f, 8)?;
    Ok(PeriodReceipt {
        chip: fixed(f[1])?,
        period_start: num(f[2])?,
        period_end: num(f[3])?,
        cap: point_hex(f[4])?,
        active: point_hex(f[5])?,
        idle: point_hex(f[6])?,
        exec_count: num(f[7])?,
        signature: fixed(f[8])?,
    })
}

/// The `opening` record of a period opening.
#[must_use]
pub fn period_opening_line(o: &PeriodOpening) -> String {
    format!(
        "opening {} {} {} {} {} {}",
        o.cap.0,
        to_hex(o.cap.1.as_bytes()),
        o.active.0,
        to_hex(o.active.1.as_bytes()),
        o.idle.0,
        to_hex(o.idle.1.as_bytes())
    )
}

/// The `checkpoint` record of a checkpoint record (statement 2).
#[must_use]
pub fn checkpoint_line(c: &CheckpointRecord) -> String {
    format!(
        "checkpoint {} {} {} {}",
        to_hex(&c.notary),
        to_hex(c.digest.as_bytes()),
        to_hex(c.epoch.as_bytes()),
        to_hex(&c.signature)
    )
}

/// The `checkpoint` record of a checkpoint opening (witness 2).
#[must_use]
pub fn checkpoint_opening_line(o: &CheckpointOpening) -> String {
    format!(
        "checkpoint {} {} {} {}",
        to_hex(o.digest.0.as_bytes()),
        to_hex(o.digest.1.as_bytes()),
        o.epoch.0,
        to_hex(o.epoch.1.as_bytes())
    )
}

/// The `execution` record of an execution receipt and its link (statement 2).
#[must_use]
pub fn execution_line(e: &ExecReceipt, link: u32) -> String {
    format!(
        "execution {} {} {} {} {} {} {link}",
        to_hex(&e.chip),
        e.period_start,
        e.seq,
        e.exec_epoch,
        to_hex(e.digest.as_bytes()),
        to_hex(&e.signature)
    )
}

/// The `execution` record of an execution opening (witness 2).
#[must_use]
pub fn execution_opening_line(o: &ExecOpening) -> String {
    format!(
        "execution {} {}",
        to_hex(o.digest.0.as_bytes()),
        to_hex(o.digest.1.as_bytes())
    )
}

// ------------------------------------------------------------------------------------------------ statement 1

/// Encode Statement 1.
#[must_use]
pub fn encode_quota_statement(st: &QuotaStatement) -> String {
    let mut body = vec![
        format!("context {}", to_hex(&st.context)),
        format!("period {} {}", st.period_start, st.period_end),
        format!("quota {}", st.quota),
        format!("capacity {}", st.capacity),
        format!("tolerance {}", st.tolerance),
        format!("bits {}", st.bits),
    ];
    body.extend(st.registry.iter().map(|c| format!("chip {}", to_hex(c))));
    body.extend(st.receipts.iter().map(period_receipt_line));
    render("statement quota", &body)
}

/// Decode Statement 1.
pub fn decode_quota_statement(text: &str) -> Result<QuotaStatement> {
    let doc = parse_doc(text, "statement quota")?;
    let (mut context, mut period, mut quota, mut capacity, mut tolerance, mut bits) =
        (None, None, None, None, None, None);
    let (mut registry, mut receipts) = (Vec::new(), Vec::new());
    for (line, f) in &doc.records {
        let line = *line;
        match f[0] {
            "context" => {
                arity(line, f, 1)?;
                once(&mut context, from_hex(f[1])?, line, "context")?;
            }
            "period" => {
                arity(line, f, 2)?;
                once(
                    &mut period,
                    (num::<u64>(f[1])?, num::<u64>(f[2])?),
                    line,
                    "period",
                )?;
            }
            "quota" => {
                arity(line, f, 1)?;
                once(&mut quota, num::<u128>(f[1])?, line, "quota")?;
            }
            "capacity" => {
                arity(line, f, 1)?;
                once(&mut capacity, num::<u128>(f[1])?, line, "capacity")?;
            }
            "tolerance" => {
                arity(line, f, 1)?;
                once(&mut tolerance, num::<u128>(f[1])?, line, "tolerance")?;
            }
            "bits" => {
                arity(line, f, 1)?;
                once(&mut bits, num::<usize>(f[1])?, line, "bits")?;
            }
            "chip" => {
                arity(line, f, 1)?;
                registry.push(fixed::<32>(f[1])?);
            }
            "receipt" => receipts.push(parse_period_receipt(line, f)?),
            other => return fail(format!("line {line}: unknown record `{other}`")),
        }
    }
    let (period_start, period_end) = need(period, "period")?;
    Ok(QuotaStatement {
        context: need(context, "context")?,
        period_start,
        period_end,
        registry,
        receipts,
        quota: need(quota, "quota")?,
        capacity: need(capacity, "capacity")?,
        tolerance: need(tolerance, "tolerance")?,
        bits: need(bits, "bits")?,
    })
}

/// Encode witness 1.
#[must_use]
pub fn encode_quota_witness(w: &QuotaWitness) -> String {
    let body: Vec<String> = w.openings.iter().map(period_opening_line).collect();
    render("witness quota", &body)
}

/// Decode witness 1.
pub fn decode_quota_witness(text: &str) -> Result<QuotaWitness> {
    let doc = parse_doc(text, "witness quota")?;
    let mut openings = Vec::new();
    for (line, f) in &doc.records {
        if f[0] != "opening" {
            return fail(format!("line {line}: unknown record `{}`", f[0]));
        }
        arity(*line, f, 6)?;
        openings.push(PeriodOpening {
            cap: (num(f[1])?, scalar_hex(f[2])?),
            active: (num(f[3])?, scalar_hex(f[4])?),
            idle: (num(f[5])?, scalar_hex(f[6])?),
        });
    }
    Ok(QuotaWitness { openings })
}

// ------------------------------------------------------------------------------------------------ statement 2

/// Encode Statement 2.
#[must_use]
pub fn encode_lag_statement(st: &LagStatement) -> String {
    let mut body = vec![
        format!("context {}", to_hex(&st.context)),
        format!("period {} {}", st.period_start, st.period_end),
        format!("lag_days {}", st.lag_days),
        format!("bits {}", st.bits),
    ];
    body.extend(st.registry.iter().map(|c| format!("chip {}", to_hex(c))));
    body.extend(st.notaries.iter().map(|n| format!("notary {}", to_hex(n))));
    body.extend(st.checkpoints.iter().map(checkpoint_line));
    body.extend(st.period_receipts.iter().map(period_receipt_line));
    body.extend(
        st.executions
            .iter()
            .zip(&st.links)
            .map(|(e, l)| execution_line(e, *l)),
    );
    render("statement lag", &body)
}

/// Decode Statement 2.
pub fn decode_lag_statement(text: &str) -> Result<LagStatement> {
    let doc = parse_doc(text, "statement lag")?;
    let (mut context, mut period, mut lag_days, mut bits) = (None, None, None, None);
    let (mut registry, mut notaries, mut checkpoints, mut period_receipts) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut executions, mut links) = (Vec::new(), Vec::new());
    for (line, f) in &doc.records {
        let line = *line;
        match f[0] {
            "context" => {
                arity(line, f, 1)?;
                once(&mut context, from_hex(f[1])?, line, "context")?;
            }
            "period" => {
                arity(line, f, 2)?;
                once(
                    &mut period,
                    (num::<u64>(f[1])?, num::<u64>(f[2])?),
                    line,
                    "period",
                )?;
            }
            "lag_days" => {
                arity(line, f, 1)?;
                once(&mut lag_days, num::<u64>(f[1])?, line, "lag_days")?;
            }
            "bits" => {
                arity(line, f, 1)?;
                once(&mut bits, num::<usize>(f[1])?, line, "bits")?;
            }
            "chip" => {
                arity(line, f, 1)?;
                registry.push(fixed::<32>(f[1])?);
            }
            "notary" => {
                arity(line, f, 1)?;
                notaries.push(fixed::<32>(f[1])?);
            }
            "checkpoint" => {
                arity(line, f, 4)?;
                checkpoints.push(CheckpointRecord {
                    notary: fixed(f[1])?,
                    digest: point_hex(f[2])?,
                    epoch: point_hex(f[3])?,
                    signature: fixed(f[4])?,
                });
            }
            "receipt" => period_receipts.push(parse_period_receipt(line, f)?),
            "execution" => {
                arity(line, f, 7)?;
                executions.push(ExecReceipt {
                    chip: fixed(f[1])?,
                    period_start: num(f[2])?,
                    seq: num(f[3])?,
                    exec_epoch: num(f[4])?,
                    digest: point_hex(f[5])?,
                    signature: fixed(f[6])?,
                });
                links.push(num::<u32>(f[7])?);
            }
            other => return fail(format!("line {line}: unknown record `{other}`")),
        }
    }
    let (period_start, period_end) = need(period, "period")?;
    Ok(LagStatement {
        context: need(context, "context")?,
        period_start,
        period_end,
        registry,
        notaries,
        checkpoints,
        period_receipts,
        executions,
        links,
        lag_days: need(lag_days, "lag_days")?,
        bits: need(bits, "bits")?,
    })
}

/// Encode witness 2.
#[must_use]
pub fn encode_lag_witness(w: &LagWitness) -> String {
    let mut body: Vec<String> = w.checkpoints.iter().map(checkpoint_opening_line).collect();
    body.extend(w.executions.iter().map(execution_opening_line));
    render("witness lag", &body)
}

/// Decode witness 2.
pub fn decode_lag_witness(text: &str) -> Result<LagWitness> {
    let doc = parse_doc(text, "witness lag")?;
    let (mut checkpoints, mut executions) = (Vec::new(), Vec::new());
    for (line, f) in &doc.records {
        match f[0] {
            "checkpoint" => {
                arity(*line, f, 4)?;
                checkpoints.push(CheckpointOpening {
                    digest: (scalar_hex(f[1])?, scalar_hex(f[2])?),
                    epoch: (num(f[3])?, scalar_hex(f[4])?),
                });
            }
            "execution" => {
                arity(*line, f, 2)?;
                executions.push(ExecOpening {
                    digest: (scalar_hex(f[1])?, scalar_hex(f[2])?),
                });
            }
            other => return fail(format!("line {line}: unknown record `{other}`")),
        }
    }
    Ok(LagWitness {
        checkpoints,
        executions,
    })
}

// ------------------------------------------------------------------------------------------------ proofs

fn put_range(out: &mut Vec<u8>, p: &RangeProof) {
    out.extend_from_slice(p.challenge.as_bytes());
    for b in &p.bits {
        out.extend_from_slice(b.commitment.as_bytes());
        out.extend_from_slice(b.c0.as_bytes());
        out.extend_from_slice(b.s0.as_bytes());
        out.extend_from_slice(b.s1.as_bytes());
    }
}

fn put_schnorr(out: &mut Vec<u8>, p: &SchnorrProof) {
    out.extend_from_slice(p.r.as_bytes());
    out.extend_from_slice(p.s.as_bytes());
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self) -> Result<[u8; 32]> {
        let Some(chunk) = self.data.get(self.at..self.at + 32) else {
            return fail("proof too short");
        };
        self.at += 32;
        let mut out = [0u8; 32];
        out.copy_from_slice(chunk);
        Ok(out)
    }

    fn scalar(&mut self) -> Result<Scalar> {
        scalar_from(self.take()?)
    }

    fn range(&mut self, nbits: usize) -> Result<RangeProof> {
        let challenge = self.scalar()?;
        let mut bits = Vec::with_capacity(nbits);
        for _ in 0..nbits {
            bits.push(BitProof {
                commitment: CompressedRistretto(self.take()?),
                c0: self.scalar()?,
                s0: self.scalar()?,
                s1: self.scalar()?,
            });
        }
        Ok(RangeProof { challenge, bits })
    }

    fn schnorr(&mut self) -> Result<SchnorrProof> {
        Ok(SchnorrProof {
            r: CompressedRistretto(self.take()?),
            s: self.scalar()?,
        })
    }

    fn finish(&self) -> Result<()> {
        if self.at == self.data.len() {
            Ok(())
        } else {
            fail("trailing bytes after the proof")
        }
    }
}

/// Binary encoding of a Statement 1 proof.
#[must_use]
pub fn quota_proof_bytes(p: &QuotaProof) -> Vec<u8> {
    let mut out = Vec::new();
    put_range(&mut out, &p.quota_slack);
    put_schnorr(&mut out, &p.quota_link);
    put_range(&mut out, &p.low_slack);
    put_schnorr(&mut out, &p.low_link);
    put_range(&mut out, &p.high_slack);
    put_schnorr(&mut out, &p.high_link);
    out
}

/// Decode a Statement 1 proof of slack width `bits`.
pub fn quota_proof_from_bytes(data: &[u8], bits: usize) -> Result<QuotaProof> {
    if bits > crate::sigma::MAX_RANGE_BITS {
        return fail("slack width too large");
    }
    let mut r = Reader { data, at: 0 };
    let proof = QuotaProof {
        quota_slack: r.range(bits)?,
        quota_link: r.schnorr()?,
        low_slack: r.range(bits)?,
        low_link: r.schnorr()?,
        high_slack: r.range(bits)?,
        high_link: r.schnorr()?,
    };
    r.finish()?;
    Ok(proof)
}

/// Binary encoding of a Statement 2 proof.
#[must_use]
pub fn lag_proof_bytes(p: &LagProof) -> Vec<u8> {
    let mut out = Vec::new();
    for item in &p.items {
        put_schnorr(&mut out, &item.same_checkpoint);
        put_range(&mut out, &item.slack);
        put_schnorr(&mut out, &item.lag_link);
    }
    out
}

/// Decode a Statement 2 proof of `items` executions and slack width `bits`.
pub fn lag_proof_from_bytes(data: &[u8], bits: usize, items: usize) -> Result<LagProof> {
    if bits > crate::statements::lag::MAX_LAG_BITS {
        return fail("slack width too large");
    }
    let mut r = Reader { data, at: 0 };
    let mut out = Vec::with_capacity(items);
    for _ in 0..items {
        out.push(LagItemProof {
            same_checkpoint: r.schnorr()?,
            slack: r.range(bits)?,
            lag_link: r.schnorr()?,
        });
    }
    r.finish()?;
    Ok(LagProof { items: out })
}

/// Encode a proof document (`kind` is `quota` or `lag`).
#[must_use]
pub fn encode_proof(kind: &str, data: &[u8]) -> String {
    render(
        &format!("proof {kind}"),
        &[format!("data {}", to_hex(data))],
    )
}

/// Decode a proof document of the given kind; returns the binary encoding.
pub fn decode_proof(text: &str, kind: &str) -> Result<Vec<u8>> {
    let doc = parse_doc(text, &format!("proof {kind}"))?;
    match doc.records.as_slice() {
        [(line, f)] if f[0] == "data" => {
            arity(*line, f, 1)?;
            from_hex(f[1])
        }
        _ => fail("a proof document holds exactly one `data` record"),
    }
}

#[cfg(test)]
mod tests {
    use super::{from_hex, num, to_hex};

    #[test]
    fn hex_and_decimal_are_strict() {
        assert_eq!(to_hex(&[0, 171, 255]), "00abff");
        assert_eq!(from_hex("00abff").unwrap(), vec![0, 171, 255]);
        assert!(from_hex("00ABFF").is_err() && from_hex("0").is_err() && from_hex("zz").is_err());
        assert_eq!(num::<u64>("120").unwrap(), 120);
        assert!(num::<u64>("012").is_err() && num::<u64>("-1").is_err() && num::<u64>("").is_err());
        assert!(num::<u8>("256").is_err());
    }
}
