//! AWIC batch authorization (MIRI pp. 112, 117: "AI chips are restricted to only perform computations
//! when such a signature is present").
//!
//! The CPU-TEE classifier signs a `CLS1` verdict; this module verifies it (registered key *and* the
//! measurement sealed to that key), checks the model, verdict, token count, prompt digest and batch
//! counter, and only then issues the AWIC ticket
//! `tag = HMAC-SHA256(K_session, "AWB1" || ctr || n || tokens)` that `rtl/awic/awic_batch_gate.sv`
//! re-verifies in silicon over the tokens it actually receives.

use crate::crypto::{ct_eq, hmac_sha256, sha256, verify_ed25519};
use crate::error::FwError;
use crate::wire::{ClassifierAuthorization, AWIC_BATCH_MAGIC, CTX_CLASSIFIER};

/// Maximum number of registered classifier instances.
pub const MAX_CLASSIFIERS: usize = 4;

/// Registered classifier keys and the TEE measurement each key is sealed to.
#[derive(Clone)]
pub struct ClassifierRegistry {
    keys: [[u8; 32]; MAX_CLASSIFIERS],
    measurements: [[u8; 32]; MAX_CLASSIFIERS],
    len: usize,
}

impl ClassifierRegistry {
    /// Register `(public key, measurement)` pairs.
    pub fn new(entries: &[([u8; 32], [u8; 32])]) -> Result<Self, FwError> {
        if entries.is_empty() || entries.len() > MAX_CLASSIFIERS {
            return Err(FwError::BadConfig);
        }
        let mut keys = [[0u8; 32]; MAX_CLASSIFIERS];
        let mut measurements = [[0u8; 32]; MAX_CLASSIFIERS];
        for (i, (key, measurement)) in entries.iter().enumerate() {
            keys[i] = *key;
            measurements[i] = *measurement;
        }
        Ok(Self {
            keys,
            measurements,
            len: entries.len(),
        })
    }
}

/// Ticket handed to the AWIC over the in-enclosure compliance bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchTicket {
    /// Batch counter (must equal the AWIC's expected counter).
    pub batch_ctr: u32,
    /// HMAC-SHA256 tag over the AWB1 message.
    pub tag: [u8; 32],
}

/// Inputs to one batch authorization.
pub struct BatchRequest<'a> {
    /// Encoded `CLS1` body.
    pub classifier_body: &'a [u8],
    /// Classifier signature over `CTX_CLASSIFIER || body`.
    pub signature: &'a [u8; 64],
    /// Prompt tokens forwarded to the AWIC (one byte each).
    pub tokens: &'a [u8],
}

/// Verify a classifier authorization and compute the AWIC ticket.
pub fn authorize_batch(
    registry: &ClassifierRegistry,
    whitelisted_model: &[u8; 32],
    expected_ctr: u32,
    session_key: &[u8; 32],
    request: &BatchRequest<'_>,
) -> Result<BatchTicket, FwError> {
    let auth = ClassifierAuthorization::parse(request.classifier_body)?;
    let signer = (0..registry.len)
        .find(|&i| {
            verify_ed25519(
                &registry.keys[i],
                CTX_CLASSIFIER,
                request.classifier_body,
                request.signature,
            )
        })
        .ok_or(FwError::BadSignature)?;
    if !ct_eq(&auth.tee_measurement, &registry.measurements[signer]) {
        return Err(FwError::UnknownClassifier);
    }
    if auth.model_id != *whitelisted_model {
        return Err(FwError::UnknownModel);
    }
    if auth.verdict != 1 {
        return Err(FwError::Denied);
    }
    let n = request.tokens.len();
    if n == 0
        || n != usize::from(auth.n_tokens)
        || !ct_eq(&sha256(&[request.tokens]), &auth.prompt_digest)
    {
        return Err(FwError::PromptMismatch);
    }
    if auth.batch_ctr != expected_ctr {
        return Err(FwError::Replay);
    }
    let tag = hmac_sha256(
        session_key,
        &[
            AWIC_BATCH_MAGIC,
            &auth.batch_ctr.to_be_bytes(),
            &[auth.n_tokens],
            request.tokens,
        ],
    );
    Ok(BatchTicket {
        batch_ctr: auth.batch_ctr,
        tag,
    })
}
