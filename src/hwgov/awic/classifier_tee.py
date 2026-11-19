"""Reference CPU-TEE inference classifier that authorizes each AWIC batch (MIRI pp. 112, 117).

An internationally approved classifier runs on every prompt inside a CPU TEE; the TEE attests (via a
signing key sealed to the classifier's measurement) that the approved classifier produced the
verdict; AI chips only compute when such a signature is present. Here:

* the *policy* is deliberately simple and transparent (token n-gram deny-list + length bound) — it is a
  placeholder for a real content classifier, which is out of scope;
* the *measurement* is SHA-256 over the canonical policy encoding and the classifier code version, so
  any policy change changes the measurement and invalidates previously approved keys;
* only ``PERMITTED``/``DENIED`` plus digests leave the TEE (no prompt text).

The TEE itself is modelled, not real: hardware isolation, sealing and remote attestation of the CPU
TEE are assumptions documented in THREAT_MODEL_AND_ASSUMPTIONS.md.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.wire import (
    CTX_CLASSIFIER,
    VERDICT_DENIED,
    VERDICT_PERMITTED,
    ClassifierAuthorization,
    public_bytes,
    sign,
)

CLASSIFIER_CODE_VERSION = "hwgov-classifier-1.0.0"


@dataclass(frozen=True)
class ClassifierPolicy:
    """Deterministic, auditable placeholder policy over token ids."""

    version: str = "toy-policy-1"
    denied_ngrams: tuple[tuple[int, ...], ...] = ((13, 13), (0, 15, 0))
    max_tokens: int = 8

    def permits(self, tokens: Sequence[int]) -> bool:
        if not 1 <= len(tokens) <= self.max_tokens:
            return False
        seq = tuple(tokens)
        for gram in self.denied_ngrams:
            n = len(gram)
            if any(seq[i : i + n] == gram for i in range(len(seq) - n + 1)):
                return False
        return True

    def canonical(self) -> bytes:
        """Injective encoding (sorted-key JSON): distinct policies always yield distinct measurements."""
        grams = [list(gram) for gram in self.denied_ngrams]
        doc = {"version": self.version, "max_tokens": self.max_tokens, "denied_ngrams": grams}
        return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def prompt_digest(tokens: Sequence[int]) -> bytes:
    return hashlib.sha256(bytes(tokens)).digest()


class CpuTeeClassifier:
    """A classifier instance whose signing key is (modelled as) sealed to its measurement."""

    def __init__(self, signing_key: Ed25519PrivateKey, policy: ClassifierPolicy, model_id: bytes) -> None:
        if len(model_id) != 32:
            raise ValueError("model_id must be a 32-byte model hash")
        self._key = signing_key
        self.policy = policy
        self.model_id = model_id

    @property
    def measurement(self) -> bytes:
        return hashlib.sha256(CLASSIFIER_CODE_VERSION.encode() + b"\x00" + self.policy.canonical()).digest()

    @property
    def public_key(self) -> bytes:
        return public_bytes(self._key)

    def classify(self, batch_ctr: int, tokens: Sequence[int]) -> tuple[ClassifierAuthorization, bytes]:
        """Return the signed verdict for one batch. Only the verdict and digests leave the TEE."""
        verdict = VERDICT_PERMITTED if self.policy.permits(tokens) else VERDICT_DENIED
        auth = ClassifierAuthorization(
            model_id=self.model_id,
            batch_ctr=batch_ctr,
            n_tokens=len(tokens),
            prompt_digest=prompt_digest(tokens),
            verdict=verdict,
            tee_measurement=self.measurement,
        )
        return auth, sign(self._key, CTX_CLASSIFIER, auth.body())
