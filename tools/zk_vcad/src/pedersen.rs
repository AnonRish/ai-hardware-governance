//! Pedersen commitments `C = v*G + r*H` over Ristretto255 and the prover's deterministic randomness.
//!
//! `G` is the Ristretto255 base point; `H` is `hash_from_bytes::<Sha512>` of a fixed domain string (Elligator
//! applied to both halves of a SHA-512 output), so nobody knows `log_G H`. With a uniformly random blinding a
//! commitment is perfectly hiding; the blindings here come from [`Drbg`], so hiding is computational (`lib.rs`).
//! Binding is computational.

use std::sync::OnceLock;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

/// Domain string hashed to the second generator `H`.
pub const H_DOMAIN: &[u8] = b"HWGOV-ZKVCAD-PEDERSEN-H-v1";

/// The value generator `G` (the Ristretto255 base point).
#[must_use]
pub fn g() -> RistrettoPoint {
    RISTRETTO_BASEPOINT_POINT
}

/// The blinding generator `H` (hash-to-group; unknown discrete log to base `G`).
#[must_use]
pub fn h() -> RistrettoPoint {
    static H: OnceLock<RistrettoPoint> = OnceLock::new();
    *H.get_or_init(|| RistrettoPoint::hash_from_bytes::<Sha512>(H_DOMAIN))
}

/// `value * G + blinding * H`.
#[must_use]
pub fn commit(value: &Scalar, blinding: &Scalar) -> RistrettoPoint {
    RistrettoPoint::mul_base(value) + h() * blinding
}

/// Commitment to an integer value.
#[must_use]
pub fn commit_u128(value: u128, blinding: &Scalar) -> RistrettoPoint {
    commit(&Scalar::from(value), blinding)
}

/// Deterministic randomness for a prover or an issuer: SHA-512 in counter mode keyed by a 32-byte secret seed
/// and by everything the output must depend on (the statement and witness for a prover, the message for an
/// issuer). Reusing a seed is safe: different statements or witnesses give independent nonces, identical ones
/// give the identical proof (the EdDSA / RFC 6979 discipline against nonce reuse).
pub struct Drbg {
    key: [u8; 64],
    counter: u64,
}

impl Drbg {
    /// Key the generator with a secret seed and a binding string.
    #[must_use]
    pub fn new(seed: &[u8; 32], binding: &[u8]) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(b"HWGOV-ZKVCAD-DRBG-v1");
        hasher.update(seed);
        hasher.update((binding.len() as u64).to_le_bytes());
        hasher.update(binding);
        let mut key = [0u8; 64];
        key.copy_from_slice(&hasher.finalize());
        Self { key, counter: 0 }
    }

    /// The next uniformly distributed scalar (512 bits reduced modulo the group order).
    pub fn scalar(&mut self) -> Scalar {
        let mut hasher = Sha512::new();
        hasher.update(self.key);
        hasher.update(self.counter.to_le_bytes());
        self.counter += 1;
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&hasher.finalize());
        let out = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        out
    }
}

impl Drop for Drbg {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::{commit, commit_u128, g, h, Drbg};
    use curve25519_dalek::scalar::Scalar;

    #[test]
    fn generators_are_independent_and_commitments_add() {
        assert_ne!(g(), h());
        let mut rng = Drbg::new(&[7; 32], b"t");
        let (r1, r2) = (rng.scalar(), rng.scalar());
        assert_eq!(
            commit_u128(5, &r1) + commit_u128(9, &r2),
            commit(&Scalar::from(14u8), &(r1 + r2))
        );
    }

    #[test]
    fn drbg_is_deterministic_and_bound() {
        let a = Drbg::new(&[1; 32], b"x").scalar();
        assert_eq!(a, Drbg::new(&[1; 32], b"x").scalar());
        assert_ne!(a, Drbg::new(&[1; 32], b"y").scalar());
        assert_ne!(a, Drbg::new(&[2; 32], b"x").scalar());
    }
}
