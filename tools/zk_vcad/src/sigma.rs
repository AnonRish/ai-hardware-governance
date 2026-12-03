//! Sigma protocols: Schnorr proof of knowledge of `x` with `P = x*H`, and bit-decomposition range proofs.
//!
//! **Linear-sum proofs.** A linear relation `sum(a_i * C_i) - b*G = rho*H` between commitments says that the
//! committed values satisfy `sum(a_i * v_i) = b (mod l)` - provided the prover can show it knows `rho`, i.e. a
//! Schnorr proof for `P = rho*H` (with `log_G H` unknown, knowing `rho` for a `P` with a non-zero `G` component
//! would give `log_G H`).
//!
//! **Range proofs.** `v in [0, 2^n)`: `v` is committed bit by bit, `C_j = b_j*G + r_j*H`, and every `C_j` carries
//! a Cramer-Damgard-Schoenmakers OR-proof that `C_j` or `C_j - G` is a multiple of `H` (the bit is 0 or 1). All
//! `n` OR-proofs share one Fiat-Shamir challenge `c` (parallel composition): bit `j` splits it as
//! `c = c0_j + c1_j`, the prover simulating the false branch. The value commitment is `sum(2^j * C_j)`, which the
//! verifier computes itself. Size: 32 + 128*n bytes.
//!
//! **Prover side channels.** A secret bit never steers the prover's control flow or chooses which group
//! operations run: every bit-dependent value is computed for both bits and one is taken with `subtle`'s
//! constant-time select (the bit travels as a `Choice`); point and scalar arithmetic is curve25519-dalek's
//! constant-time code, and `vartime_*` appears only in the verifier, on public data.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, VartimeMultiscalarMul};
use subtle::{Choice, ConditionallySelectable};

use crate::pedersen::{commit, g, h, Drbg};
use crate::transcript::Transcript;
use crate::{fail, Result};

/// Widest supported range: `[0, 2^127)` (values are `u128`, and the bound keeps sums far below the group order).
pub const MAX_RANGE_BITS: usize = 127;

/// Schnorr proof of knowledge of `x` with `P = x*H`: commitment `R = k*H`, response `s = k + c*x`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrProof {
    /// `R = k*H`.
    pub r: CompressedRistretto,
    /// `s = k + c*x`.
    pub s: Scalar,
}

impl SchnorrProof {
    /// Encoded size in bytes.
    pub const BYTES: usize = 64;
}

fn absorb_schnorr(
    t: &mut Transcript,
    label: &[u8],
    p: &RistrettoPoint,
    r: &CompressedRistretto,
) -> Scalar {
    t.append(b"schnorr", label);
    t.append_point(b"P", &p.compress());
    t.append_point(b"R", r);
    t.challenge(b"schnorr")
}

/// Prove knowledge of `x` with `p = x*H`.
pub fn prove_dl(
    t: &mut Transcript,
    label: &[u8],
    p: &RistrettoPoint,
    x: &Scalar,
    rng: &mut Drbg,
) -> SchnorrProof {
    let k = rng.scalar();
    let r = (h() * k).compress();
    let c = absorb_schnorr(t, label, p, &r);
    SchnorrProof { r, s: k + c * x }
}

/// Verify a Schnorr proof for `p` (`s*H == R + c*P`).
pub fn verify_dl(
    t: &mut Transcript,
    label: &[u8],
    p: &RistrettoPoint,
    proof: &SchnorrProof,
) -> Result<()> {
    let c = absorb_schnorr(t, label, p, &proof.r);
    let Some(r) = proof.r.decompress() else {
        return fail(format!(
            "{}: Schnorr commitment is not a group element",
            show(label)
        ));
    };
    let lhs = RistrettoPoint::vartime_multiscalar_mul([proof.s, -c], [h(), *p]);
    if lhs == r {
        Ok(())
    } else {
        fail(format!("{}: linear-sum proof does not verify", show(label)))
    }
}

/// One bit of a range proof: `C_j` and the branch-0 challenge and both responses (`c1 = c - c0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitProof {
    /// `C_j = b_j*G + r_j*H`.
    pub commitment: CompressedRistretto,
    /// Challenge of the "bit is 0" branch.
    pub c0: Scalar,
    /// Response of the "bit is 0" branch.
    pub s0: Scalar,
    /// Response of the "bit is 1" branch.
    pub s1: Scalar,
}

/// Range proof that the committed value lies in `[0, 2^n)`, `n = bits.len()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeProof {
    /// The shared Fiat-Shamir challenge.
    pub challenge: Scalar,
    /// One OR-proof per bit, least significant first.
    pub bits: Vec<BitProof>,
}

impl RangeProof {
    /// Encoded size in bytes for an `n`-bit range.
    #[must_use]
    pub const fn bytes_for(nbits: usize) -> usize {
        32 + 128 * nbits
    }
}

/// The value commitment `sum(2^j * C_j)` of a range proof and its blinding (prover side).
pub struct RangeOpening {
    /// `value*G + blinding*H`.
    pub commitment: RistrettoPoint,
    /// `sum(2^j * r_j)`.
    pub blinding: Scalar,
}

fn check_width(nbits: usize) -> Result<()> {
    if nbits == 0 || nbits > MAX_RANGE_BITS {
        return fail(format!("range width {nbits} outside 1..={MAX_RANGE_BITS}"));
    }
    Ok(())
}

struct PendingBit {
    commitment: RistrettoPoint,
    blinding: Scalar,
    nonce: Scalar,
    fake_c: Scalar,
    fake_s: Scalar,
    bit: Choice,
}

/// Commit to `value` bit by bit and prove every bit is 0 or 1. Refuses a value outside `[0, 2^nbits)`.
pub fn prove_range(
    t: &mut Transcript,
    label: &[u8],
    value: u128,
    nbits: usize,
    rng: &mut Drbg,
) -> Result<(RangeProof, RangeOpening)> {
    check_width(nbits)?;
    if value >> nbits != 0 {
        return fail(format!("{}: value outside [0, 2^{nbits})", show(label)));
    }
    t.append(b"range", label);
    t.append_u64(b"nbits", nbits as u64);
    let mut pending = Vec::with_capacity(nbits);
    for j in 0..nbits {
        let bit = Choice::from(u8::from((value >> j) & 1 == 1));
        let blinding = rng.scalar();
        let commitment = commit(&Scalar::from(bit.unwrap_u8()), &blinding);
        let (nonce, fake_c, fake_s) = (rng.scalar(), rng.scalar(), rng.scalar());
        // The simulated (false) branch: "C_j - G is a multiple of H" for a 0-bit, "C_j is" for a 1-bit. Both
        // targets are computed and one selected, so the group operations are the same for either bit.
        let fake_target = RistrettoPoint::conditional_select(&(commitment - g()), &commitment, bit);
        let real = h() * nonce;
        let simulated = h() * fake_s - fake_target * fake_c;
        let r0 = RistrettoPoint::conditional_select(&real, &simulated, bit);
        let r1 = RistrettoPoint::conditional_select(&simulated, &real, bit);
        t.append_point(b"C", &commitment.compress());
        t.append_point(b"R0", &r0.compress());
        t.append_point(b"R1", &r1.compress());
        pending.push(PendingBit {
            commitment,
            blinding,
            nonce,
            fake_c,
            fake_s,
            bit,
        });
    }
    let challenge = t.challenge(b"range");
    let mut bits = Vec::with_capacity(nbits);
    let mut blinding = Scalar::ZERO;
    let mut weight = Scalar::ONE;
    let two = Scalar::from(2u8);
    for p in &pending {
        let real_c = challenge - p.fake_c;
        let real_s = p.nonce + real_c * p.blinding;
        let c0 = Scalar::conditional_select(&real_c, &p.fake_c, p.bit);
        let s0 = Scalar::conditional_select(&real_s, &p.fake_s, p.bit);
        let s1 = Scalar::conditional_select(&p.fake_s, &real_s, p.bit);
        bits.push(BitProof {
            commitment: p.commitment.compress(),
            c0,
            s0,
            s1,
        });
        blinding += weight * p.blinding;
        weight *= two;
    }
    let commitment = commit(&Scalar::from(value), &blinding);
    Ok((
        RangeProof { challenge, bits },
        RangeOpening {
            commitment,
            blinding,
        },
    ))
}

/// Verify a range proof of width `nbits`; returns the value commitment `sum(2^j * C_j)`.
pub fn verify_range(
    t: &mut Transcript,
    label: &[u8],
    proof: &RangeProof,
    nbits: usize,
) -> Result<RistrettoPoint> {
    check_width(nbits)?;
    if proof.bits.len() != nbits {
        return fail(format!(
            "{}: range proof has {} bits, expected {nbits}",
            show(label),
            proof.bits.len()
        ));
    }
    t.append(b"range", label);
    t.append_u64(b"nbits", nbits as u64);
    let mut points = Vec::with_capacity(nbits);
    for (j, bit) in proof.bits.iter().enumerate() {
        let Some(c) = bit.commitment.decompress() else {
            return fail(format!(
                "{}: bit {j} commitment is not a group element",
                show(label)
            ));
        };
        let c1 = proof.challenge - bit.c0;
        let r0 = RistrettoPoint::vartime_multiscalar_mul([bit.s0, -bit.c0], [h(), c]);
        let r1 = RistrettoPoint::vartime_multiscalar_mul([bit.s1, -c1], [h(), c - g()]);
        t.append_point(b"C", &bit.commitment);
        t.append_point(b"R0", &r0.compress());
        t.append_point(b"R1", &r1.compress());
        points.push(c);
    }
    if t.challenge(b"range") != proof.challenge {
        return fail(format!("{}: range proof does not verify", show(label)));
    }
    let mut acc = RistrettoPoint::identity();
    for c in points.iter().rev() {
        acc = acc + acc + c;
    }
    Ok(acc)
}

fn show(label: &[u8]) -> String {
    String::from_utf8_lossy(label).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{prove_dl, prove_range, verify_dl, verify_range, RangeProof};
    use crate::pedersen::{commit_u128, h, Drbg};
    use crate::transcript::Transcript;
    use curve25519_dalek::scalar::Scalar;

    fn rng() -> Drbg {
        Drbg::new(&[3; 32], b"sigma-tests")
    }

    #[test]
    fn schnorr_roundtrip_and_rejections() {
        let mut r = rng();
        let x = r.scalar();
        let p = h() * x;
        let proof = prove_dl(&mut Transcript::new(b"t"), b"link", &p, &x, &mut r);
        assert!(verify_dl(&mut Transcript::new(b"t"), b"link", &p, &proof).is_ok());
        assert!(verify_dl(&mut Transcript::new(b"u"), b"link", &p, &proof).is_err());
        assert!(verify_dl(&mut Transcript::new(b"t"), b"other", &p, &proof).is_err());
        let wrong = h() * (x + Scalar::ONE);
        assert!(verify_dl(&mut Transcript::new(b"t"), b"link", &wrong, &proof).is_err());
        let mut bad = proof.clone();
        bad.s += Scalar::ONE;
        assert!(verify_dl(&mut Transcript::new(b"t"), b"link", &p, &bad).is_err());
    }

    #[test]
    fn range_roundtrip_edges_and_size() {
        for (value, nbits) in [
            (0u128, 1usize),
            (1, 1),
            (5, 3),
            (7, 3),
            ((1 << 64) - 1, 64),
            ((1 << 127) - 1, 127),
        ] {
            let mut r = rng();
            let (proof, opening) =
                prove_range(&mut Transcript::new(b"t"), b"v", value, nbits, &mut r).unwrap();
            assert_eq!(opening.commitment, commit_u128(value, &opening.blinding));
            let c = verify_range(&mut Transcript::new(b"t"), b"v", &proof, nbits).unwrap();
            assert_eq!(c, opening.commitment);
            assert_eq!(32 + 128 * proof.bits.len(), RangeProof::bytes_for(nbits));
        }
    }

    #[test]
    fn range_refuses_and_rejects() {
        let mut r = rng();
        assert!(prove_range(&mut Transcript::new(b"t"), b"v", 8, 3, &mut r).is_err());
        assert!(prove_range(&mut Transcript::new(b"t"), b"v", 0, 0, &mut r).is_err());
        assert!(prove_range(&mut Transcript::new(b"t"), b"v", 0, 128, &mut r).is_err());
        let (proof, _) = prove_range(&mut Transcript::new(b"t"), b"v", 6, 3, &mut r).unwrap();
        assert!(verify_range(&mut Transcript::new(b"t"), b"v", &proof, 4).is_err());
        assert!(verify_range(&mut Transcript::new(b"t"), b"w", &proof, 3).is_err());
        for j in 0..3 {
            let mut bad = proof.clone();
            bad.bits[j].c0 += Scalar::ONE;
            assert!(verify_range(&mut Transcript::new(b"t"), b"v", &bad, 3).is_err());
            let mut bad = proof.clone();
            bad.bits[j].s1 += Scalar::ONE;
            assert!(verify_range(&mut Transcript::new(b"t"), b"v", &bad, 3).is_err());
            let mut bad = proof.clone();
            bad.bits.swap(j, (j + 1) % 3);
            assert!(verify_range(&mut Transcript::new(b"t"), b"v", &bad, 3).is_err());
        }
    }

    #[test]
    fn a_bit_committed_as_two_cannot_be_proved() {
        // A cheating prover that commits to 2 in one bit position and runs the honest algorithm for bit 1 (or
        // 0) produces a proof the verifier rejects: neither branch is a multiple of H.
        let mut r = rng();
        let mut t = Transcript::new(b"t");
        let (mut proof, _) = prove_range(&mut t, b"v", 1, 1, &mut r).unwrap();
        let blinding = r.scalar();
        proof.bits[0].commitment = commit_u128(2, &blinding).compress();
        assert!(verify_range(&mut Transcript::new(b"t"), b"v", &proof, 1).is_err());
    }
}
