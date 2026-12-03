//! HSM-style key manager: every device key is derived from the PUF-reconstructed root seed by
//! HKDF-SHA256 with an explicit label, and `zeroize` irreversibly destroys all of them.
//!
//! Keys: the attestation signing key (`flexheg/attest`, Ed25519), the per-boot AWIC session MAC key
//! (`flexheg/awic-mac` || boot counter) delivered over the in-enclosure key bus, and the device id
//! (hash of the attestation public key). Zeroization overwrites the root seed and drops the signing
//! key (which zeroizes itself on drop) and is verified (`is_zeroized`).

use ed25519_dalek::SigningKey;
use zeroize::Zeroize;

use crate::crypto::{hkdf_sha256, sha256, sign_ed25519};
use crate::error::FwError;

const SALT: &[u8] = b"flexheg-kdf-v1";

/// Device key manager.
pub struct KeyManager {
    root: [u8; 32],
    attest: Option<SigningKey>,
    device_id: [u8; 32],
    zeroized: bool,
}

impl KeyManager {
    /// Derive all device keys from the PUF-reconstructed `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut attest_seed = hkdf_sha256(seed, SALT, &[b"flexheg/attest"]);
        let attest = SigningKey::from_bytes(&attest_seed);
        attest_seed.zeroize();
        let public = attest.verifying_key().to_bytes();
        let device_id = sha256(&[b"flexheg/device-id", &public]);
        Self {
            root: *seed,
            attest: Some(attest),
            device_id,
            zeroized: false,
        }
    }

    /// Public, stable device identifier.
    pub fn device_id(&self) -> [u8; 32] {
        self.device_id
    }

    /// Attestation public key.
    pub fn attestation_public(&self) -> Result<[u8; 32], FwError> {
        self.attest
            .as_ref()
            .map(|k| k.verifying_key().to_bytes())
            .ok_or(FwError::Zeroized)
    }

    /// Sign `context || body` with the attestation key.
    pub fn sign(&self, context: &[u8], body: &[u8]) -> Result<[u8; 64], FwError> {
        let key = self.attest.as_ref().ok_or(FwError::Zeroized)?;
        sign_ed25519(key, context, body)
    }

    /// Per-boot AWIC session MAC key (delivered over the in-enclosure key bus, never to the host).
    pub fn awic_session_key(&self, boot_counter: u64) -> Result<[u8; 32], FwError> {
        if self.zeroized {
            return Err(FwError::Zeroized);
        }
        Ok(hkdf_sha256(
            &self.root,
            SALT,
            &[b"flexheg/awic-mac", &boot_counter.to_be_bytes()],
        ))
    }

    /// Per-boot `cycle_auth_gate` MAC key `K_gate` (`flexheg/acg-mac` || boot counter), in-enclosure bus only.
    pub fn gate_key(&self, boot_counter: u64) -> Result<[u8; 32], FwError> {
        self.labelled(b"flexheg/acg-mac", boot_counter)
    }

    /// Per-boot `vcad_hw_telemetry` MAC key `K_tel` (`flexheg/vcad-tel` || boot counter).
    pub fn telemetry_key(&self, boot_counter: u64) -> Result<[u8; 32], FwError> {
        self.labelled(b"flexheg/vcad-tel", boot_counter)
    }

    fn labelled(&self, label: &[u8], boot_counter: u64) -> Result<[u8; 32], FwError> {
        if self.zeroized {
            return Err(FwError::Zeroized);
        }
        Ok(hkdf_sha256(
            &self.root,
            SALT,
            &[label, &boot_counter.to_be_bytes()],
        ))
    }

    /// Irreversibly destroy all key material.
    pub fn zeroize(&mut self) {
        self.root.zeroize();
        self.attest = None; // SigningKey is ZeroizeOnDrop
        self.zeroized = true;
    }

    /// True once `zeroize` ran and the root seed reads back as all zero.
    pub fn is_zeroized(&self) -> bool {
        self.zeroized && self.root.iter().all(|&b| b == 0) && self.attest.is_none()
    }
}

impl Drop for KeyManager {
    fn drop(&mut self) {
        self.root.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_ed25519;

    #[test]
    fn keys_are_deterministic_labelled_and_zeroizable() {
        let mut km = KeyManager::from_seed(&[7; 32]);
        let km2 = KeyManager::from_seed(&[7; 32]);
        assert_eq!(km.device_id(), km2.device_id());
        assert_ne!(
            km.awic_session_key(1).unwrap(),
            km.awic_session_key(2).unwrap()
        );
        let pk = km.attestation_public().unwrap();
        let sig = km.sign(b"CTX", b"msg").unwrap();
        assert!(verify_ed25519(&pk, b"CTX", b"msg", &sig));
        km.zeroize();
        assert!(km.is_zeroized());
        assert_eq!(km.sign(b"CTX", b"msg"), Err(FwError::Zeroized));
        assert_eq!(km.awic_session_key(1), Err(FwError::Zeroized));
        assert_eq!(km.attestation_public(), Err(FwError::Zeroized));
    }
}
