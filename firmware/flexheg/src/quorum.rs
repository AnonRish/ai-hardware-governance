//! t-of-n authority quorums over Ed25519 signature lists.
//!
//! Wire format of a signature list: `count u8 || (signer_index u8 || signature[64])*`. Each signer index
//! counts at most once, unknown indices are ignored, and only signatures that verify over
//! `context || body` count toward the threshold.

use crate::crypto::verify_ed25519;
use crate::error::FwError;

/// Maximum number of authorities / signatures handled (fixed capacity, no allocation).
pub const MAX_SIGNERS: usize = 16;

/// A parsed signature list.
#[derive(Clone)]
pub struct SignatureList {
    len: usize,
    signer: [u8; MAX_SIGNERS],
    sigs: [[u8; 64]; MAX_SIGNERS],
}

impl SignatureList {
    /// Parse an exact signature list.
    pub fn parse(data: &[u8]) -> Result<Self, FwError> {
        let (&count, rest) = data.split_first().ok_or(FwError::Malformed)?;
        let count = usize::from(count);
        if count > MAX_SIGNERS || rest.len() != count * 65 {
            return Err(FwError::Malformed);
        }
        let mut list = Self {
            len: count,
            signer: [0; MAX_SIGNERS],
            sigs: [[0; 64]; MAX_SIGNERS],
        };
        for (i, entry) in rest.chunks_exact(65).enumerate() {
            list.signer[i] = entry[0];
            list.sigs[i].copy_from_slice(&entry[1..]);
        }
        Ok(list)
    }

    /// Number of entries (including duplicates/unknown signers).
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if the list has no entries.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A set of authority public keys with a signing threshold.
#[derive(Clone)]
pub struct AuthoritySet {
    keys: [[u8; 32]; MAX_SIGNERS],
    len: usize,
    threshold: usize,
}

impl AuthoritySet {
    /// Build a set of `keys` requiring `threshold` distinct valid signatures (1 <= threshold <= n). Signers
    /// are counted by index, so the same key listed twice would let one party count twice: refused.
    pub fn new(keys: &[[u8; 32]], threshold: usize) -> Result<Self, FwError> {
        if keys.is_empty() || keys.len() > MAX_SIGNERS || threshold == 0 || threshold > keys.len() {
            return Err(FwError::BadConfig);
        }
        for (i, key) in keys.iter().enumerate() {
            if keys[i + 1..].contains(key) {
                return Err(FwError::BadConfig);
            }
        }
        let mut stored = [[0u8; 32]; MAX_SIGNERS];
        stored[..keys.len()].copy_from_slice(keys);
        Ok(Self {
            keys: stored,
            len: keys.len(),
            threshold,
        })
    }

    /// Number of authorities.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if no authority is configured (never true for a constructed set).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Required number of distinct signers.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Public key of authority `index`.
    pub fn key(&self, index: usize) -> Option<&[u8; 32]> {
        self.keys[..self.len].get(index)
    }

    /// Count distinct authorities with a valid signature over `context || body`.
    pub fn count_valid(&self, context: &[u8], body: &[u8], sigs: &SignatureList) -> usize {
        let mut seen = [false; MAX_SIGNERS];
        let mut valid = 0;
        for i in 0..sigs.len {
            let index = usize::from(sigs.signer[i]);
            if index >= self.len || seen[index] {
                continue;
            }
            if verify_ed25519(&self.keys[index], context, body, &sigs.sigs[i]) {
                seen[index] = true;
                valid += 1;
            }
        }
        valid
    }

    /// Require a quorum of distinct valid signatures.
    pub fn verify_quorum(
        &self,
        context: &[u8],
        body: &[u8],
        sigs: &SignatureList,
    ) -> Result<(), FwError> {
        let valid = self.count_valid(context, body, sigs);
        if valid >= self.threshold {
            Ok(())
        } else {
            Err(FwError::QuorumNotMet {
                valid: u8::try_from(valid).unwrap_or(u8::MAX),
                required: u8::try_from(self.threshold).unwrap_or(u8::MAX),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sign_ed25519;
    use ed25519_dalek::SigningKey;

    fn keys(n: u8) -> ([SigningKey; 4], [[u8; 32]; 4]) {
        let sks = [1u8, 2, 3, 4].map(|s| SigningKey::from_bytes(&[s.wrapping_mul(n); 32]));
        let pks = [0, 1, 2, 3].map(|i| sks[i].verifying_key().to_bytes());
        (sks, pks)
    }

    fn list(entries: &[(u8, [u8; 64])]) -> SignatureList {
        let mut raw = [0u8; 1 + 65 * MAX_SIGNERS];
        raw[0] = u8::try_from(entries.len()).unwrap();
        for (i, (idx, sig)) in entries.iter().enumerate() {
            raw[1 + 65 * i] = *idx;
            raw[2 + 65 * i..=65 * (i + 1)].copy_from_slice(sig);
        }
        SignatureList::parse(&raw[..=65 * entries.len()]).unwrap()
    }

    #[test]
    fn quorum_counts_distinct_valid_signers_only() {
        let (sks, pks) = keys(3);
        let set = AuthoritySet::new(&pks[..3], 3).unwrap();
        let body = b"continue";
        let s: [[u8; 64]; 3] = [0, 1, 2].map(|i| sign_ed25519(&sks[i], b"CTX", body).unwrap());
        assert!(set
            .verify_quorum(b"CTX", body, &list(&[(0, s[0]), (1, s[1]), (2, s[2])]))
            .is_ok());
        // Two of three is not a 3-of-3 quorum.
        assert_eq!(
            set.verify_quorum(b"CTX", body, &list(&[(0, s[0]), (1, s[1])])),
            Err(FwError::QuorumNotMet {
                valid: 2,
                required: 3
            })
        );
        // The same authority signing twice counts once.
        assert_eq!(
            set.count_valid(b"CTX", body, &list(&[(0, s[0]), (0, s[0]), (1, s[1])])),
            2
        );
        // A non-member key (index 3 is outside the set) and a wrong-context signature do not count.
        let foreign = sign_ed25519(&sks[3], b"CTX", body).unwrap();
        let wrong_ctx = sign_ed25519(&sks[2], b"OTHER", body).unwrap();
        assert_eq!(
            set.count_valid(b"CTX", body, &list(&[(3, foreign), (2, wrong_ctx)])),
            0
        );
        // A valid signature filed under the wrong signer index does not count either.
        assert_eq!(set.count_valid(b"CTX", body, &list(&[(1, s[0])])), 0);
    }

    #[test]
    fn malformed_lists_and_configs_rejected() {
        assert!(SignatureList::parse(&[]).is_err());
        assert!(SignatureList::parse(&[1, 0]).is_err());
        let (_, pks) = keys(5);
        assert_eq!(AuthoritySet::new(&pks, 0).err(), Some(FwError::BadConfig));
        assert_eq!(AuthoritySet::new(&pks, 5).err(), Some(FwError::BadConfig));
        assert_eq!(AuthoritySet::new(&[], 1).err(), Some(FwError::BadConfig));
        // One party listed twice could reach a 2-of-n threshold alone.
        let twice = [pks[0], pks[1], pks[0]];
        assert_eq!(AuthoritySet::new(&twice, 2).err(), Some(FwError::BadConfig));
    }
}
