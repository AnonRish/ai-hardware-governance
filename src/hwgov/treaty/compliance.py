"""Provider eligibility for compute authorizations (FLI Draft Articles + PAI VCAD).

A provider is eligible for an Annex C authorization on a given day only if all of the following hold:

* **Art. 7.4-7.5** — a certificate of compliance from a licensed third-party evaluator, renewed every six
  months (``certificate_validity_days``; 183 chosen), is valid that day (signature checked against the
  licensed-evaluator keys);
* **Art. 6, 7.10-7.11, 8, 16** — no active suspension (enforcement action, Dispute Settlement Panel
  certificate suspension, emergency deactivation, provisional measures). Suspensions are reversible: a
  lifted suspension stops counting (Art. 6.3: the burden reverts to the Agency);
* **Art. 10.4-10.5** — a signed attestation that the AI-gains tax was paid at **>= 5 %** (500 bps; the floor
  is not configurable) for the current tax year; evaders are ineligible;
* **VCAD (PAI)** — for capabilities-capable authorizations only: the provider's latest biweekly disclosure
  validated at the required verification tier and covers a period that ended no more than one disclosure
  period ago (a lapse stops capabilities R&D, not verified external inference).
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.schema import SuspensionArticle
from hwgov.vcad.params import PolicyParams, load_params
from hwgov.wire import sign, verify

CTX_CERTIFICATE = b"HWGOV-FLI-CERTIFICATE-v1"
CTX_TAX = b"HWGOV-FLI-TAX-ATTESTATION-v1"
MIN_TAX_BPS = 500
ARTICLE_LABELS = {
    SuspensionArticle.ART_6_ENFORCEMENT: "6",
    SuspensionArticle.ART_7_11_CERTIFICATE_SUSPENSION: "7.11",
    SuspensionArticle.ART_8_EMERGENCY: "8",
    SuspensionArticle.ART_16_PROVISIONAL_MEASURE: "16",
}


def _name(value: str) -> bytes:
    raw = value.encode()
    if not 0 < len(raw) < 256:
        raise ValueError("names are 1-255 bytes")
    return bytes([len(raw)]) + raw


class AnnexARiskFlag(Enum):
    """FLI Annex A categories as **administrative flags only**: a label on an Agency case file that drives
    suspension and revocation. The repository holds no technical content about any of these risks."""

    CBRN = "cbrn"
    CYBER_OFFENSIVE_AGENTS = "cyber_offensive_agents"
    LOSS_OF_CONTROL = "loss_of_control"  # Annex A (3)(a)-(e); the sub-item is recorded in the case reference
    EPISTEMIC_MANIPULATION = "epistemic_manipulation"


@dataclass(frozen=True)
class RiskFinding:
    """An Agency case (FLI Art. 3, 6): ``verified`` after investigation; ``emergency`` lets the Agency act
    before investigating (Art. 6.2) through the Art. 8 emergency measures."""

    provider: str
    flag: AnnexARiskFlag
    day: int
    case_reference: str
    verified: bool
    emergency: bool = False

    def article(self) -> SuspensionArticle | None:
        """The suspension the finding warrants (an open, unverified, non-emergency case: none yet)."""
        if self.emergency:
            return SuspensionArticle.ART_8_EMERGENCY
        if self.verified:
            return SuspensionArticle.ART_6_ENFORCEMENT
        return None


@dataclass(frozen=True)
class Certificate:
    provider: str
    evaluator: str
    issued_day: int
    signature: bytes

    def body(self) -> bytes:
        return _name(self.provider) + _name(self.evaluator) + struct.pack(">q", self.issued_day)


def issue_certificate(
    evaluator_key: Ed25519PrivateKey, provider: str, evaluator: str, issued_day: int
) -> Certificate:
    unsigned = Certificate(provider, evaluator, issued_day, b"")
    return Certificate(provider, evaluator, issued_day, sign(evaluator_key, CTX_CERTIFICATE, unsigned.body()))


@dataclass(frozen=True)
class TaxAttestation:
    provider: str
    tax_year: int
    rate_bps: int
    signature: bytes

    def body(self) -> bytes:
        return _name(self.provider) + struct.pack(">II", self.tax_year, self.rate_bps)


def attest_tax(
    authority_key: Ed25519PrivateKey, provider: str, tax_year: int, rate_bps: int
) -> TaxAttestation:
    unsigned = TaxAttestation(provider, tax_year, rate_bps, b"")
    return TaxAttestation(provider, tax_year, rate_bps, sign(authority_key, CTX_TAX, unsigned.body()))


@dataclass(frozen=True)
class Suspension:
    provider: str
    article: SuspensionArticle
    start_day: int
    reason: str
    lifted_day: int | None = None

    def active(self, day: int) -> bool:
        return self.start_day <= day and (self.lifted_day is None or day < self.lifted_day)


@dataclass
class SuspensionRegister:
    entries: list[Suspension] = field(default_factory=list)

    def suspend(self, provider: str, article: SuspensionArticle, day: int, reason: str) -> Suspension:
        entry = Suspension(provider, article, day, reason)
        self.entries.append(entry)
        return entry

    def lift(self, provider: str, article: SuspensionArticle, day: int) -> bool:
        for i, entry in enumerate(self.entries):
            if entry.provider == provider and entry.article == article and entry.lifted_day is None:
                if day < entry.start_day:
                    raise ValueError("a suspension cannot be lifted before it starts")
                self.entries[i] = Suspension(
                    entry.provider, entry.article, entry.start_day, entry.reason, day
                )
                return True
        return False

    def active(self, provider: str, day: int) -> list[Suspension]:
        return [e for e in self.entries if e.provider == provider and e.active(day)]


@dataclass(frozen=True)
class DisclosureRecord:
    """Outcome of validating a provider's latest VCAD disclosure (``hwgov.vcad.disclosure``)."""

    provider: str
    period_end_day: int
    tier_achieved: int


@dataclass(frozen=True)
class ProviderStanding:
    provider: str
    certificate: Certificate | None
    tax: TaxAttestation | None
    disclosure: DisclosureRecord | None


@dataclass(frozen=True)
class EligibilityDecision:
    """``eligible``: the FLI conditions (certificate, suspensions, tax) that gate *any* authorization.
    ``vcad_current``: the PAI condition that gates *capabilities-capable* authorizations only, so a lapsed
    disclosure stops capabilities R&D while verified external inference keeps running."""

    eligible: bool
    vcad_current: bool
    reasons: tuple[str, ...]
    vcad_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class EligibilityPolicy:
    evaluator_keys: frozenset[bytes]
    tax_authority_keys: frozenset[bytes]
    required_disclosure_tier: int
    params: PolicyParams = field(default_factory=load_params)


def evaluate_eligibility(
    standing: ProviderStanding,
    day: int,
    tax_year: int,
    suspensions: SuspensionRegister,
    policy: EligibilityPolicy,
) -> EligibilityDecision:
    reasons: list[str] = []
    validity = policy.params["certificate_validity_days"].integer()
    cert = standing.certificate
    if cert is None:
        reasons.append("Art. 7.5: no certificate of compliance")
    elif cert.provider != standing.provider or not any(
        verify(k, CTX_CERTIFICATE, cert.body(), cert.signature) for k in policy.evaluator_keys
    ):
        reasons.append("Art. 7.4: certificate not issued by a licensed evaluator")
    elif not cert.issued_day <= day < cert.issued_day + validity:
        reasons.append(f"Art. 7.4: certificate not valid on day {day} (six-month renewal)")
    for s in suspensions.active(standing.provider, day):
        reasons.append(f"Art. {ARTICLE_LABELS[s.article]}: active suspension ({s.reason})")
    tax = standing.tax
    if tax is None or tax.provider != standing.provider or tax.tax_year != tax_year:
        reasons.append("Art. 10.5: no AI-gains tax attestation for the current tax year")
    elif not any(verify(k, CTX_TAX, tax.body(), tax.signature) for k in policy.tax_authority_keys):
        reasons.append("Art. 10.4: tax attestation not signed by a recognised tax authority")
    elif tax.rate_bps < MIN_TAX_BPS:
        reasons.append(f"Art. 10.4: AI-gains tax {tax.rate_bps} bps below the 500 bps floor")
    period = policy.params["disclosure_period_days"].integer()
    disc = standing.disclosure
    vcad: list[str] = []
    if disc is None or disc.provider != standing.provider:
        vcad.append("VCAD: no validated compute allocation disclosure")
    elif disc.tier_achieved < policy.required_disclosure_tier:
        vcad.append(
            f"VCAD: disclosure verified at tier {disc.tier_achieved} < required "
            f"{policy.required_disclosure_tier}"
        )
    elif not 0 <= day - disc.period_end_day <= period:
        vcad.append(
            f"VCAD: latest disclosure period ended {day - disc.period_end_day} days ago (cadence {period})"
        )
    return EligibilityDecision(not reasons, not vcad, tuple(reasons), tuple(vcad))


def active_articles(suspensions: Iterable[Suspension]) -> set[SuspensionArticle]:
    return {s.article for s in suspensions}
