//! Fiat-Shamir transcript: SHA-512 over length-framed, labelled messages.
//!
//! Every message is framed as `len(label) || label || len(data) || data` (lengths as 8-byte little-endian), so
//! no two different message sequences hash the same. A challenge hashes the transcript so far plus a framed
//! challenge label, is reduced wide (512 bits) modulo the group order, and is itself appended, so successive
//! challenges depend on each other. The statement layer absorbs the *entire* public statement before any proof
//! message ("strong" Fiat-Shamir: a proof cannot be replayed against a different statement).

use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};

const PROTOCOL: &[u8] = b"HWGOV-ZKVCAD-TRANSCRIPT-v1";

/// A running Fiat-Shamir transcript.
#[derive(Clone)]
pub struct Transcript {
    hasher: Sha512,
}

impl Transcript {
    /// A transcript for one protocol domain.
    #[must_use]
    pub fn new(domain: &[u8]) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(PROTOCOL);
        let mut transcript = Self { hasher };
        transcript.append(b"domain", domain);
        transcript
    }

    /// Absorb one labelled message.
    pub fn append(&mut self, label: &[u8], data: &[u8]) {
        self.hasher.update((label.len() as u64).to_le_bytes());
        self.hasher.update(label);
        self.hasher.update((data.len() as u64).to_le_bytes());
        self.hasher.update(data);
    }

    /// Absorb a 64-bit integer (little-endian).
    pub fn append_u64(&mut self, label: &[u8], value: u64) {
        self.append(label, &value.to_le_bytes());
    }

    /// Absorb a 128-bit integer (little-endian).
    pub fn append_u128(&mut self, label: &[u8], value: u128) {
        self.append(label, &value.to_le_bytes());
    }

    /// Absorb a compressed group element.
    pub fn append_point(&mut self, label: &[u8], point: &CompressedRistretto) {
        self.append(label, point.as_bytes());
    }

    /// A challenge scalar bound to everything absorbed so far; the challenge is absorbed too.
    pub fn challenge(&mut self, label: &[u8]) -> Scalar {
        let mut fork = self.clone();
        fork.append(b"challenge", label);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&fork.hasher.finalize());
        let challenge = Scalar::from_bytes_mod_order_wide(&wide);
        self.append(b"challenge-value", challenge.as_bytes());
        challenge
    }

    /// The SHA-512 state so far (binds the prover's randomness to the statement).
    #[must_use]
    pub fn digest(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(&self.hasher.clone().finalize());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::Transcript;

    #[test]
    fn framing_separates_messages_and_domains() {
        let mut a = Transcript::new(b"d");
        a.append(b"ab", b"c");
        let mut b = Transcript::new(b"d");
        b.append(b"a", b"bc");
        assert_ne!(a.challenge(b"x"), b.challenge(b"x"));
        let mut c = Transcript::new(b"e");
        c.append(b"ab", b"c");
        let mut a2 = Transcript::new(b"d");
        a2.append(b"ab", b"c");
        assert_ne!(a2.clone().challenge(b"x"), c.challenge(b"x"));
        assert_eq!(a2.clone().challenge(b"x"), a2.challenge(b"x"));
    }

    #[test]
    fn successive_challenges_differ() {
        let mut t = Transcript::new(b"d");
        let first = t.challenge(b"x");
        assert_ne!(first, t.challenge(b"x"));
    }
}
