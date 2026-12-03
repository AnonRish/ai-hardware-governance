//! Cryptographic primitives (all from vetted `RustCrypto` / `dalek` crates; nothing hand-rolled).
//!
//! * SHA-256, HMAC-SHA256, HKDF-SHA256 (FIPS 180-4, RFC 2104, RFC 5869)
//! * Ed25519 with `verify_strict` (rejects non-canonical and small-order encodings, RFC 8032)
//! * constant-time byte comparison (`subtle`)

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::FwError;

/// Largest `context || body` that is ever signed (context <= 32 bytes, body <= 176 bytes for `RCP1`).
const MAX_SIGNED: usize = 256;

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// HMAC-SHA256 over the concatenation of `parts` with a 32-byte key.
///
/// # Panics
/// Never: HMAC accepts keys of any length, so key setup cannot fail.
pub fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-SHA256 extract-and-expand to 32 bytes.
///
/// # Panics
/// Never: 32 bytes is far below the HKDF-SHA256 output limit of 255 * 32 bytes.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    hk.expand_multi_info(info, &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

/// Constant-time equality of two byte strings (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn join(context: &[u8], body: &[u8], buf: &mut [u8; MAX_SIGNED]) -> Result<usize, FwError> {
    let len = context.len() + body.len();
    if len > MAX_SIGNED {
        return Err(FwError::Malformed);
    }
    buf[..context.len()].copy_from_slice(context);
    buf[context.len()..len].copy_from_slice(body);
    Ok(len)
}

/// Strict Ed25519 verification of `signature` over `context || body`.
pub fn verify_ed25519(
    public: &[u8; 32],
    context: &[u8],
    body: &[u8],
    signature: &[u8; 64],
) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let mut buf = [0u8; MAX_SIGNED];
    let Ok(len) = join(context, body, &mut buf) else {
        return false;
    };
    key.verify_strict(&buf[..len], &Signature::from_bytes(signature))
        .is_ok()
}

/// Ed25519 signature over `context || body`.
pub fn sign_ed25519(key: &SigningKey, context: &[u8], body: &[u8]) -> Result<[u8; 64], FwError> {
    let mut buf = [0u8; MAX_SIGNED];
    let len = join(context, body, &mut buf)?;
    Ok(key.sign(&buf[..len]).to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            out[i] = u8::from_str_radix(core::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        out
    }

    #[test]
    fn sha256_nist_vector() {
        assert_eq!(
            sha256(&[b"ab", b"c"]),
            unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe"); // zero padding is equivalent for keys shorter than the block
        assert_eq!(
            hmac_sha256(&key, &[b"what do ya want ", b"for nothing?"]),
            unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn ed25519_rfc8032_test1_and_domain_separation() {
        // RFC 8032 §7.1 TEST 1: empty message.
        let sk = SigningKey::from_bytes(&unhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        ));
        let pk = sk.verifying_key().to_bytes();
        assert_eq!(
            pk,
            unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let sig = sign_ed25519(&sk, b"", b"").unwrap();
        assert!(verify_ed25519(&pk, b"", b"", &sig));
        let sig2 = sign_ed25519(&sk, b"CTX-A", b"body").unwrap();
        assert!(verify_ed25519(&pk, b"CTX-A", b"body", &sig2));
        assert!(!verify_ed25519(&pk, b"CTX-B", b"body", &sig2));
        let mut tampered = sig2;
        tampered[10] ^= 1;
        assert!(!verify_ed25519(&pk, b"CTX-A", b"body", &tampered));
    }

    #[test]
    fn constant_time_compare_semantics() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
