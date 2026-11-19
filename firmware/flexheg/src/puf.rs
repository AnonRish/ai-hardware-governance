//! PUF-bound key derivation: physical unclonable function interface + code-offset fuzzy extractor.
//!
//! **Reference construction only.** Enrollment takes a bitwise-majority reference over several PUF
//! reads; a repetition code (length 11, majority decoding) with a SHA-256 check value demonstrates the
//! enroll/reconstruct flow and its fail-closed behaviour. Real deployments need a characterized PUF
//! (bit-error rate, bias, temperature/voltage/ageing drift), a stronger code (BCH / polar /
//! concatenated), helper-data leakage analysis, and anti-decapping / probing evaluation — all of which
//! require foundry and physical-lab validation (`FOUNDRY_AND_LAB_HANDOFF.md`).

use crate::crypto::{ct_eq, sha256};
use crate::error::FwError;

/// Bytes of key seed recovered from the PUF.
pub const SEED_BYTES: usize = 32;
/// Repetition-code length (odd).
pub const REPETITION: usize = 11;
/// Raw PUF response size: every seed bit is protected by `REPETITION` response bits.
pub const RESPONSE_BYTES: usize = SEED_BYTES * REPETITION;
/// PUF reads majority-voted into the enrollment reference (odd).
pub const ENROLL_READS: usize = 9;

/// A physical unclonable function evaluated on a fixed challenge.
pub trait PufSource {
    /// Read one (noisy) response.
    fn response(&mut self) -> [u8; RESPONSE_BYTES];
}

/// Public helper data stored at enrollment (code offset + check value). Not secret, but integrity
/// matters: tampered helper data makes reconstruction fail closed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HelperData {
    /// `response XOR encode(seed)`.
    pub offset: [u8; RESPONSE_BYTES],
    /// `SHA-256("flexheg/puf-check" || seed)`.
    pub check: [u8; 32],
}

fn get_bit(bytes: &[u8], index: usize) -> u8 {
    (bytes[index / 8] >> (7 - index % 8)) & 1
}

fn set_bit(bytes: &mut [u8], index: usize, bit: u8) {
    let mask = 1u8 << (7 - index % 8);
    if bit == 1 {
        bytes[index / 8] |= mask;
    } else {
        bytes[index / 8] &= !mask;
    }
}

fn encode(seed: &[u8; SEED_BYTES]) -> [u8; RESPONSE_BYTES] {
    let mut out = [0u8; RESPONSE_BYTES];
    for bit in 0..SEED_BYTES * 8 {
        let value = get_bit(seed, bit);
        for rep in 0..REPETITION {
            set_bit(&mut out, bit * REPETITION + rep, value);
        }
    }
    out
}

fn decode(codeword: &[u8; RESPONSE_BYTES]) -> [u8; SEED_BYTES] {
    let mut out = [0u8; SEED_BYTES];
    for bit in 0..SEED_BYTES * 8 {
        let ones: usize = (0..REPETITION)
            .map(|rep| usize::from(get_bit(codeword, bit * REPETITION + rep)))
            .sum();
        set_bit(&mut out, bit, u8::from(ones * 2 > REPETITION));
    }
    out
}

fn check_value(seed: &[u8; SEED_BYTES]) -> [u8; 32] {
    sha256(&[b"flexheg/puf-check", seed])
}

/// Bitwise majority over `ENROLL_READS` responses (suppresses enrollment-time noise).
fn reference_response(puf: &mut impl PufSource) -> [u8; RESPONSE_BYTES] {
    let mut counts = [0u8; RESPONSE_BYTES * 8];
    for _ in 0..ENROLL_READS {
        let read = puf.response();
        for (bit, count) in counts.iter_mut().enumerate() {
            *count += get_bit(&read, bit);
        }
    }
    let mut reference = [0u8; RESPONSE_BYTES];
    for (bit, &count) in counts.iter().enumerate() {
        set_bit(
            &mut reference,
            bit,
            u8::from(usize::from(count) * 2 > ENROLL_READS),
        );
    }
    reference
}

/// Enroll: bind a fresh random `seed` (from a TRNG) to the PUF; returns public helper data.
pub fn enroll(puf: &mut impl PufSource, seed: &[u8; SEED_BYTES]) -> HelperData {
    let response = reference_response(puf);
    let codeword = encode(seed);
    let mut offset = [0u8; RESPONSE_BYTES];
    for (o, (r, c)) in offset.iter_mut().zip(response.iter().zip(codeword.iter())) {
        *o = r ^ c;
    }
    HelperData {
        offset,
        check: check_value(seed),
    }
}

/// Reconstruct the enrolled seed from a fresh noisy response; fails closed on a check mismatch.
pub fn reconstruct(
    puf: &mut impl PufSource,
    helper: &HelperData,
) -> Result<[u8; SEED_BYTES], FwError> {
    let response = puf.response();
    let mut noisy = [0u8; RESPONSE_BYTES];
    for (n, (r, o)) in noisy
        .iter_mut()
        .zip(response.iter().zip(helper.offset.iter()))
    {
        *n = r ^ o;
    }
    let seed = decode(&noisy);
    if ct_eq(&check_value(&seed), &helper.check) {
        Ok(seed)
    } else {
        Err(FwError::PufFailure)
    }
}

/// Deterministic *simulated* PUF for tests and the host simulator (NOT a security component).
///
/// The device-unique response is SHA-256 expanded from `identity`; every read flips each bit
/// independently with probability `noise_ppm / 1e6` using a xorshift PRNG.
pub struct SimulatedPuf {
    base: [u8; RESPONSE_BYTES],
    state: u64,
    noise_ppm: u32,
}

impl SimulatedPuf {
    /// Create a simulated PUF instance.
    pub fn new(identity: &[u8; 32], noise_ppm: u32, noise_seed: u64) -> Self {
        let mut base = [0u8; RESPONSE_BYTES];
        for (i, chunk) in base.chunks_mut(32).enumerate() {
            let block = sha256(&[
                b"flexheg/sim-puf",
                identity,
                &[u8::try_from(i).unwrap_or(u8::MAX)],
            ]);
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Self {
            base,
            state: noise_seed | 1,
            noise_ppm,
        }
    }

    fn next(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }
}

impl PufSource for SimulatedPuf {
    fn response(&mut self) -> [u8; RESPONSE_BYTES] {
        let mut out = self.base;
        for bit in 0..RESPONSE_BYTES * 8 {
            if self.next() % 1_000_000 < u64::from(self.noise_ppm) {
                let current = get_bit(&out, bit);
                set_bit(&mut out, bit, current ^ 1);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconstructs_through_realistic_noise() {
        let mut puf = SimulatedPuf::new(&[42; 32], 30_000, 7); // 3 % bit-error rate
        let seed = [0xA5; 32];
        let helper = enroll(&mut puf, &seed);
        for _ in 0..20 {
            assert_eq!(reconstruct(&mut puf, &helper).unwrap(), seed);
        }
    }

    #[test]
    fn different_device_or_tampered_helper_fails_closed() {
        let mut puf = SimulatedPuf::new(&[1; 32], 10_000, 3);
        let helper = enroll(&mut puf, &[9; 32]);
        let mut other = SimulatedPuf::new(&[2; 32], 10_000, 3);
        assert_eq!(reconstruct(&mut other, &helper), Err(FwError::PufFailure));
        let mut tampered = helper;
        tampered.check[0] ^= 1;
        assert_eq!(reconstruct(&mut puf, &tampered), Err(FwError::PufFailure));
    }

    #[test]
    fn excessive_noise_fails_closed_instead_of_returning_a_wrong_key() {
        let mut puf = SimulatedPuf::new(&[3; 32], 0, 11);
        let helper = enroll(&mut puf, &[0x3C; 32]);
        let mut noisy = SimulatedPuf::new(&[3; 32], 400_000, 11); // 40 % BER: beyond the code
        assert_eq!(reconstruct(&mut noisy, &helper), Err(FwError::PufFailure));
    }
}
