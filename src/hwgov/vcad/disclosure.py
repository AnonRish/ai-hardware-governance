"""Biweekly Verified Compute Allocation Disclosures (PAI Step 3) and validators for the five verification
tiers (AIF "implementation pathways").

A disclosure is a canonical-JSON document (``specs/vcad_disclosure.schema.json``) signed with Ed25519 over
``"HWGOV-VCAD-DISCLOSURE-v1/<role>" || canonical body`` by the company, and — depending on the tier — by an
executive officer and a third-party auditor. Exact rationals travel as ``"n/d"`` strings, so the allocation
sums to exactly 1 and every derived number can be recomputed bit-for-bit by any verifier.

Tiers (cumulative; each includes all lower-tier requirements):

1. ``SB53_FRAMEWORK`` — self-reported in the company's frontier AI framework: allocation, methodology,
   errors and error-rate estimate, chip-conversion ratios, N projects sampled **in proportion to compute**
   with a seed derived from a public randomness beacon published after the period, the verifier-anchored
   company identity and a commitment to the sampling population published *before* the beacon — so neither
   the population nor any free-text field can be ground against the beacon (Gate 3 audit finding 7) —
   and explicit statements that the company is not running attacks 5a, 5b and 7 (PAI Step 3 residual risks).
2. ``FINANCIAL_DISCLOSURE`` — plus an executive attestation signed by an officer key (liability channel).
3. ``EMBEDDED_BASELINE_AUDIT`` — plus an embedded third-party auditor with employee-level access, log
   inspection, job submission and classifier red-teaming; completeness / integrity / classification /
   Goodharting checks; an error bound recomputed from Supplements A/B for the measures actually implemented,
   under the scenario the *verifier* fixes (finding 14); auditor signature.
4. ``EMBEDDED_ROBUST_AUDIT`` — plus all 17 Supplement B measures and >= 100 published compute-weighted
   projects (measure 2).
5. ``HARDWARE_ZK`` — plus silicon-attested meter receipts (RCP1, countersigned by registered chips) from
   *every* registered chip, each interval chained to an anchored opening receipt (the commissioning receipt
   in the first period) and weighted with verifier-anchored conversion ratios (finding 6), reconciled against
   the disclosed allocation, and a zero-knowledge committed ledger (``hwgov.vcad.zk``) proving that every
   disclosed bucket total equals the sum of committed non-negative per-workload values.
"""

from __future__ import annotations

import bisect
import hashlib
import itertools
import json
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from enum import IntEnum
from fractions import Fraction
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.lease import (
    LeaseError,
    Receipt,
    ReceiptDelta,
    is_capabilities_class,
    receipt_delta,
    verify_receipt_signature,
)
from hwgov.sim.toolchain import repo_root
from hwgov.vcad import zk
from hwgov.vcad.accounting import Bucket, VcadLedger
from hwgov.vcad.auditing import AttackModel, error_budget, load_attack_model, whole_percent
from hwgov.vcad.params import PolicyParams, load_params
from hwgov.wire import verify

FORMAT = "HWGOV-VCAD-DISCLOSURE-v1"
CTX_DISCLOSURE = b"HWGOV-VCAD-DISCLOSURE-v1/"
CTX_SAMPLE = b"HWGOV-VCAD-SAMPLE-v1"
CTX_POPULATION = b"HWGOV-VCAD-POPULATION-v1"
CTX_LEDGER = b"HWGOV-VCAD-ZK-LEDGER-v1"
SCHEMA_PATH = Path("specs") / "vcad_disclosure.schema.json"
ROLES = ("company", "executive", "auditor")
REQUIRED_NON_GOODHARTING = frozenset({"5a", "5b", "7"})
ACCESS_GRANTS = ("employee_level_access", "log_inspection", "job_submission", "classifier_red_teaming")
CHECKS = ("completeness", "integrity", "classification_accuracy", "goodharting")
ALL_MEASURES = frozenset(range(1, 18))
SECONDS_PER_HOUR = 3_600
_FRACTION = re.compile(r"^(0|[1-9][0-9]*)/([1-9][0-9]*)$")


class DisclosureError(ValueError):
    """Malformed disclosure content."""


class VerificationTier(IntEnum):
    SB53_FRAMEWORK = 1
    FINANCIAL_DISCLOSURE = 2
    EMBEDDED_BASELINE_AUDIT = 3
    EMBEDDED_ROBUST_AUDIT = 4
    HARDWARE_ZK = 5


# ---------------------------------------------------------------------------------------------------
# Canonical encoding and signatures
# ---------------------------------------------------------------------------------------------------


def frac(value: Fraction | int) -> str:
    value = Fraction(value)
    if value < 0:
        raise DisclosureError("negative quantities are not disclosed")
    return f"{value.numerator}/{value.denominator}"


def parse_frac(text: object) -> Fraction:
    """Parse ``"n/d"`` in lowest terms (one canonical spelling per value)."""
    match = _FRACTION.match(text) if isinstance(text, str) else None
    if match is None:
        raise DisclosureError(f"not an exact fraction: {text!r}")
    num, den = int(match.group(1)), int(match.group(2))
    if math.gcd(num, den) != 1 or (num == 0 and den != 1):
        raise DisclosureError(f"fraction not in lowest terms: {text}")
    return Fraction(num, den)


def _reject_floats(obj: object) -> None:
    if isinstance(obj, float):
        raise DisclosureError("floating-point values are not allowed in disclosures")
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise DisclosureError("object keys must be strings")
            _reject_floats(value)
    elif isinstance(obj, list):
        for value in obj:
            _reject_floats(value)


def canonical_json(obj: object) -> bytes:
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def signing_body(doc: Mapping[str, Any]) -> bytes:
    return canonical_json({k: v for k, v in doc.items() if k != "signatures"})


def sign_disclosure(doc: dict[str, Any], role: str, key: Ed25519PrivateKey) -> None:
    if role not in ROLES:
        raise DisclosureError(f"unknown signer role {role}")
    doc.setdefault("signatures", {})[role] = key.sign(
        CTX_DISCLOSURE + role.encode() + signing_body(doc)
    ).hex()


def signature_valid(doc: Mapping[str, Any], role: str, public_keys: Iterable[bytes]) -> bool:
    sig_hex = doc.get("signatures", {}).get(role)
    if not isinstance(sig_hex, str):
        return False
    try:
        signature = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    body = signing_body(doc)
    return any(verify(pk, CTX_DISCLOSURE + role.encode(), body, signature) for pk in public_keys)


# ---------------------------------------------------------------------------------------------------
# Beacon-seeded, compute-weighted project sampling (PAI Step 3 item 5; Supplement B measure 2)
# ---------------------------------------------------------------------------------------------------


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def population_commitment(company: str, period_start: str, population: Mapping[str, Fraction]) -> bytes:
    """Commitment to the sampling population (project -> H100e-hours), published when the period closes and
    before the beacon pulse that seeds the sample: the population cannot be chosen after the beacon."""
    rows = [[project, frac(hours)] for project, hours in sorted(population.items())]
    return hashlib.sha256(
        CTX_POPULATION + _lp(company.encode()) + _lp(period_start.encode()) + _lp(canonical_json(rows))
    ).digest()


def sample_seed(beacon: bytes, company: str, period_start: str, commitment: bytes) -> bytes:
    """Seed from a public randomness beacon value published after the period closes, the anchored company
    identity, the period and the pre-beacon population commitment: no input is free for the company."""
    return hashlib.sha256(
        CTX_SAMPLE + _lp(beacon) + _lp(company.encode()) + _lp(period_start.encode()) + _lp(commitment)
    ).digest()


def _uniform_below(seed: bytes, index: int, bound: int) -> int:
    """Exactly uniform integer in [0, bound) by rejection sampling over a SHA-256 stream."""
    nbits = bound.bit_length()
    nbytes = (nbits + 7) // 8
    attempt = 0
    while True:
        stream = b""
        block = 0
        while len(stream) < nbytes:
            stream += hashlib.sha256(
                CTX_SAMPLE
                + seed
                + index.to_bytes(4, "big")
                + attempt.to_bytes(4, "big")
                + block.to_bytes(4, "big")
            ).digest()
            block += 1
        candidate = int.from_bytes(stream[:nbytes], "big") & ((1 << nbits) - 1)
        if candidate < bound:
            return candidate
        attempt += 1


def compute_weighted_draws(population: Mapping[str, Fraction], seed: bytes, n: int) -> list[str]:
    """``n`` draws with replacement, each with probability exactly proportional to project compute."""
    items = sorted((p, h) for p, h in population.items() if h > 0)
    if not items:
        return []
    scale = math.lcm(*(h.denominator for _, h in items))
    cumulative = list(itertools.accumulate(int(h * scale) for _, h in items))
    total = cumulative[-1]
    return [items[bisect.bisect_right(cumulative, _uniform_below(seed, i, total))][0] for i in range(n)]


# ---------------------------------------------------------------------------------------------------
# Building a disclosure
# ---------------------------------------------------------------------------------------------------


def allocation_section(hours: Mapping[Bucket, Fraction]) -> dict[str, Any]:
    total = sum(hours.values(), Fraction(0))
    if total <= 0:
        raise DisclosureError("no compute in the period")
    shares = {b: hours.get(b, Fraction(0)) / total for b in Bucket}
    return {
        "h100e_hours": {b.value: frac(hours.get(b, Fraction(0))) for b in Bucket},
        "shares": {b.value: frac(shares[b]) for b in Bucket},
        "capabilities_share": frac(sum((s for b, s in shares.items() if b.capabilities), Fraction(0))),
    }


def period_bounds(period_start: date, days: int) -> tuple[int, int]:
    start = int(datetime(period_start.year, period_start.month, period_start.day, tzinfo=UTC).timestamp())
    return start, start + days * 86_400


@dataclass(frozen=True)
class ProjectDescription:
    summary: str
    public_plan: str | None = None
    public_report: str | None = None

    def to_json(self) -> dict[str, str]:
        out = {"summary": self.summary}
        if self.public_plan is not None:
            out["public_plan"] = self.public_plan
        if self.public_report is not None:
            out["public_report"] = self.public_report
        return out


def disclosure_from_ledger(
    ledger: VcadLedger,
    *,
    company: str,
    tier: VerificationTier,
    period_start: date,
    beacon: bytes,
    methodology: str,
    descriptions: Mapping[str, ProjectDescription],
    non_goodharting: Mapping[str, str],
    error_rate_estimate: Fraction,
    possible_mistakes: Sequence[str] = (),
    unresolved_discrepancies: Sequence[str] = (),
    capabilities_cap: Fraction | None = None,
    sample_n: int | None = None,
    params: PolicyParams | None = None,
) -> dict[str, Any]:
    """Assemble the tier-1 core of a disclosure from the workload ledger (unsigned)."""
    params = params or load_params()
    days = params["disclosure_period_days"].integer()
    start_s, end_s = period_bounds(period_start, days)
    hours = ledger.h100e_hours(start_s, end_s)
    population = ledger.project_hours(start_s, end_s, Bucket.NON_CAPABILITIES_RND)
    n = sample_n if sample_n is not None else params["sampled_projects_n"].integer()
    start_iso = period_start.isoformat()
    commitment = population_commitment(company, start_iso, population)
    seed = sample_seed(beacon, company, start_iso, commitment)
    draws = compute_weighted_draws(population, seed, n)
    missing = sorted(set(draws) - set(descriptions))
    if missing:
        raise DisclosureError(f"sampled projects need descriptions: {missing}")
    return {
        "format": FORMAT,
        "company": company,
        "tier": int(tier),
        "period": {"start": start_iso, "end": (period_start + timedelta(days=days)).isoformat()},
        "allocation": allocation_section(hours),
        "capabilities_cap": None if capabilities_cap is None else frac(capabilities_cap),
        "conversion_ratios": {g: frac(r) for g, r in sorted(ledger.ratios().items())},
        "methodology": methodology,
        "errors": {
            "possible_mistakes": list(possible_mistakes),
            "unresolved_discrepancies": list(unresolved_discrepancies),
            "error_rate_estimate": frac(error_rate_estimate),
        },
        "non_goodharting_statements": [
            {"attack": a, "statement": s} for a, s in sorted(non_goodharting.items())
        ],
        "sample": {
            "beacon": beacon.hex(),
            "population_commitment": commitment.hex(),
            "seed": seed.hex(),
            "n": n,
            "population": [{"project": p, "h100e_hours": frac(h)} for p, h in sorted(population.items())],
            "draws": draws,
            "descriptions": {p: descriptions[p].to_json() for p in sorted(set(draws))},
        },
        "signatures": {},
    }


def audit_section(
    *,
    auditor: str,
    scenario: str,
    measures: Iterable[int],
    checks: Mapping[str, str],
    access: Mapping[str, bool] | None = None,
    model: AttackModel | None = None,
) -> dict[str, Any]:
    implemented = sorted(set(measures))
    budget = error_budget(model or load_attack_model(), scenario, implemented)
    return {
        "auditor": auditor,
        "scenario": scenario,
        "access": dict(access) if access is not None else dict.fromkeys(ACCESS_GRANTS, True),
        "checks": {name: checks[name] for name in CHECKS},
        "measures_implemented": implemented,
        "error_bound_whole_percent": whole_percent(budget.pnorm2),
    }


def hardware_section(receipts: Iterable[tuple[bytes, bytes, bytes]]) -> dict[str, Any]:
    """``receipts`` = (chip attestation public key, RCP1 body, Ed25519 countersignature)."""
    return {
        "receipts": [
            {"chip_public_key": pk.hex(), "body": body.hex(), "signature": sig.hex()}
            for pk, body, sig in receipts
        ]
    }


def ledger_context(company: str, period_start: str) -> bytes:
    return CTX_LEDGER + _lp(company.encode()) + _lp(period_start.encode())


def ledger_units(ledger: VcadLedger, start_s: int, end_s: int) -> tuple[list[tuple[str, str, int]], int]:
    """ZK-ledger units per workload: H100e-chip-seconds x D, with D = lcm of ratio denominators."""
    ratios = ledger.ratios()
    denominator = math.lcm(*(r.denominator for r in ratios.values()))
    entries = []
    for row in ledger.period_rows(start_s, end_s):
        units = row.chip_seconds * ratios[row.gpu_type] * denominator
        if units.denominator != 1:
            raise DisclosureError("unit conversion is not integral")
        entries.append((row.workload_id, row.bucket.value, int(units)))
    return entries, denominator


def zk_section(
    entries: Sequence[tuple[str, str, int]],
    unit_denominator: int,
    company: str,
    period_start: str,
    *,
    nbits: int | None = None,
    params: PolicyParams | None = None,
) -> tuple[dict[str, Any], zk.LedgerSecrets]:
    """Committed ledger section; the range width defaults to ``zk_range_bits`` (policy parameters)."""
    if nbits is None:
        nbits = (params or load_params())["zk_range_bits"].integer()
    workloads, openings, secrets = zk.prove_ledger(entries, nbits, ledger_context(company, period_start))
    section = {
        "scheme": zk.SCHEME,
        "range_bits": nbits,
        "unit_denominator": unit_denominator,
        "workloads": [zk.workload_to_json(w) for w in workloads],
        "openings": [zk.opening_to_json(o) for o in openings],
    }
    return section, secrets


# ---------------------------------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedChip:
    gpu_type: str
    clock_hz: int


@dataclass(frozen=True)
class TrustAnchors:
    """What a verifier trusts independently of the disclosure (none of it is taken from the disclosure)."""

    company: str  # the registered company identity the disclosure must name (an input of the sample seed)
    company_keys: frozenset[bytes]
    beacons: Mapping[str, bytes]  # period start (ISO date) -> beacon output published after the period
    # Period start -> population commitment the company published when the period closed, before the beacon.
    population_commitments: Mapping[str, bytes] = field(default_factory=dict)
    executive_keys: frozenset[bytes] = frozenset()
    auditor_keys: frozenset[bytes] = frozenset()
    chips: Mapping[bytes, TrustedChip] = field(default_factory=dict)  # attestation public key -> chip
    # Opening anchor of each chip: the closing RCP1 body accepted for it in the previous period, or its
    # commissioning receipt in its first period. Mandatory for every chip at tier 5.
    previous_closing: Mapping[bytes, bytes] = field(default_factory=dict)
    # Registered chips the verifier accepts as producing no receipts this period (registry evidence, e.g.
    # decommissioned or in transfer); every other registered chip must report.
    excluded_chips: frozenset[bytes] = frozenset()
    # Chip-conversion ratios (H100e per chip) fixed by the verifier; tier 5 weighs receipts with these.
    conversion_ratios: Mapping[str, Fraction] = field(default_factory=dict)
    audit_scenario: str = "S2"  # Supplement A/B scenario the verifier applies to the audit error bound


@dataclass(frozen=True)
class Verdict:
    claimed: int
    achieved: int  # highest tier whose cumulative requirements all hold (0: not even tier 1)
    problems: tuple[tuple[int, str], ...]
    error_bound_whole_percent: int | None = None
    meets_trust_target: bool | None = None  # error bound within AIF's ~5 % target (audited tiers only)

    @property
    def valid(self) -> bool:
        return self.achieved >= self.claimed and not self.problems


@cache
def _schema_validator() -> jsonschema.Draft202012Validator:
    schema = json.loads((repo_root() / SCHEMA_PATH).read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


@dataclass
class _Ctx:
    doc: Mapping[str, Any]
    anchors: TrustAnchors
    params: PolicyParams
    model: AttackModel
    hours: dict[str, Fraction] = field(default_factory=dict)
    error_bound: int | None = None


def _tier1(c: _Ctx) -> list[str]:
    doc, problems = c.doc, []
    start, end = date.fromisoformat(doc["period"]["start"]), date.fromisoformat(doc["period"]["end"])
    if (end - start).days != c.params["disclosure_period_days"].integer():
        problems.append(f"period is {(end - start).days} days, not the disclosure cadence")
    alloc = doc["allocation"]
    c.hours = {b.value: parse_frac(alloc["h100e_hours"][b.value]) for b in Bucket}
    total = sum(c.hours.values(), Fraction(0))
    shares = {b.value: parse_frac(alloc["shares"][b.value]) for b in Bucket}
    if total <= 0:
        problems.append("no compute disclosed")
    elif any(shares[b] != c.hours[b] / total for b in shares):
        problems.append("shares are not the exact quotient of bucket hours by total hours")
    if sum(shares.values(), Fraction(0)) != 1:
        problems.append("shares do not sum to exactly 1")
    cap_share = sum((shares[b.value] for b in Bucket if b.capabilities), Fraction(0))
    if parse_frac(alloc["capabilities_share"]) != cap_share:
        problems.append("capabilities_share differs from capabilities_rnd + trained_on")
    if doc["capabilities_cap"] is not None and cap_share > parse_frac(doc["capabilities_cap"]):
        problems.append("capabilities share exceeds the declared cap")
    for gpu, ratio in doc["conversion_ratios"].items():
        if parse_frac(ratio) <= 0:
            problems.append(f"conversion ratio for {gpu} must be positive")
    if parse_frac(doc["errors"]["error_rate_estimate"]) > 1:
        problems.append("error-rate estimate above 100%")
    claimed = {s["attack"] for s in doc["non_goodharting_statements"]}
    if not claimed >= REQUIRED_NON_GOODHARTING:
        problems.append(
            f"missing explicit non-Goodharting statements for {sorted(REQUIRED_NON_GOODHARTING - claimed)}"
        )
    problems += _check_sample(c)
    if not signature_valid(doc, "company", c.anchors.company_keys):
        problems.append("company signature missing or invalid")
    return problems


def _check_sample(c: _Ctx) -> list[str]:
    sample, problems = c.doc["sample"], []
    start = c.doc["period"]["start"]
    if c.doc["company"] != c.anchors.company:
        problems.append("disclosure names a company other than the anchored company identity")
    beacon = c.anchors.beacons.get(start)
    if beacon is None:
        return [*problems, f"no trusted beacon value for the period starting {start}"]
    committed = c.anchors.population_commitments.get(start)
    if committed is None:
        return [*problems, f"no population commitment published before the beacon for {start}"]
    if bytes.fromhex(sample["beacon"]) != beacon:
        problems.append("sample beacon is not the published beacon value for this period")
    disclosed = {p["project"]: parse_frac(p["h100e_hours"]) for p in sample["population"]}
    if population_commitment(c.anchors.company, start, disclosed) != committed or (
        bytes.fromhex(sample["population_commitment"]) != committed
    ):
        problems.append("sampling population differs from the commitment published before the beacon")
    seed = sample_seed(beacon, c.anchors.company, start, committed)
    if bytes.fromhex(sample["seed"]) != seed:
        problems.append("sample seed does not derive from the beacon and the committed population")
    if sample["n"] < c.params["sampled_projects_n"].integer():
        problems.append("fewer sampled projects than required")
    ids = [p["project"] for p in sample["population"]]
    if len(set(ids)) != len(ids):
        problems.append("duplicate project in the sampling population")
    population = {p["project"]: parse_frac(p["h100e_hours"]) for p in sample["population"]}
    if sum(population.values(), Fraction(0)) != c.hours.get(Bucket.NON_CAPABILITIES_RND.value, Fraction(0)):
        problems.append("sampling population does not add up to the non-capabilities R&D compute")
    if sample["draws"] != compute_weighted_draws(population, seed, sample["n"]):
        problems.append("sampled projects are not the beacon-determined compute-weighted draws")
    if set(sample["draws"]) - set(sample["descriptions"]):
        problems.append("a sampled project has no description")
    return problems


def _tier2(c: _Ctx) -> list[str]:
    if "attestation" not in c.doc:
        return ["executive attestation missing"]
    if not signature_valid(c.doc, "executive", c.anchors.executive_keys):
        return ["executive signature missing or invalid"]
    return []


def _tier3(c: _Ctx) -> list[str]:
    audit = c.doc.get("audit")
    if audit is None:
        return ["third-party audit section missing"]
    problems = [f"auditor lacks {grant}" for grant in ACCESS_GRANTS if not audit["access"][grant]]
    for name in CHECKS:
        status = audit["checks"][name]
        if status == "fail":
            problems.append(f"audit check {name} failed")
        elif status == "unresolved" and not c.doc["errors"]["unresolved_discrepancies"]:
            problems.append(f"audit check {name} unresolved but no discrepancy is disclosed")
    if audit["scenario"] != c.anchors.audit_scenario:
        problems.append(
            f"audit applies scenario {audit['scenario']}; the verifier requires {c.anchors.audit_scenario}"
        )
    budget = error_budget(c.model, c.anchors.audit_scenario, audit["measures_implemented"])
    c.error_bound = whole_percent(budget.pnorm2)
    if audit["error_bound_whole_percent"] != c.error_bound:
        problems.append(
            f"declared error bound {audit['error_bound_whole_percent']}% != recomputed {c.error_bound}%"
        )
    if not signature_valid(c.doc, "auditor", c.anchors.auditor_keys):
        problems.append("auditor signature missing or invalid")
    return problems


def _tier4(c: _Ctx) -> list[str]:
    audit, problems = c.doc["audit"], []
    missing = ALL_MEASURES - set(audit["measures_implemented"])
    if missing:
        problems.append(f"robust audit requires all 17 measures; missing {sorted(missing)}")
    if c.doc["sample"]["n"] < c.params["robust_published_projects_n"].integer():
        problems.append("robust audit requires the larger published compute-weighted project sample")
    return problems


def _tier5(c: _Ctx) -> list[str]:
    problems = []
    if "hardware" not in c.doc:
        problems.append("hardware receipts missing")
    else:
        problems += _check_receipts(c)
    if "zk_ledger" not in c.doc:
        problems.append("zero-knowledge committed ledger missing")
    else:
        problems += _check_zk(c)
    return problems


def _chip_delta(c: _Ctx, pk: bytes, entries: list[tuple[Receipt, bytes]], days: int) -> ReceiptDelta:
    """One chip's interval: ordered, monotonic, chained to its anchored opening, spanning this period."""
    name = pk.hex()[:16]
    if len(entries) < 2:
        raise DisclosureError(f"chip {name}: need opening and closing receipts for the period")
    entries.sort(key=lambda e: e[0].receipt_seq)
    try:
        for (older, _), (newer, _) in itertools.pairwise(entries):
            receipt_delta(older, newer)
        delta = receipt_delta(entries[0][0], entries[-1][0])
    except LeaseError as exc:
        raise DisclosureError(f"chip {name}: {exc}") from exc
    previous = c.anchors.previous_closing.get(pk)
    if previous is None:
        raise DisclosureError(
            f"chip {name}: no anchored opening receipt (previous closing or commissioning receipt)"
        )
    if entries[0][1] != previous:
        raise DisclosureError(f"chip {name}: opening receipt does not continue the previous period's closing")
    # Receipts carry no timestamps: the interval must span the period (total counts every clock cycle).
    period_cycles = days * 86_400 * c.anchors.chips[pk].clock_hz
    tolerance = c.params["hardware_reconciliation_tolerance"].fraction()
    if abs(delta.total_cycles - period_cycles) > tolerance * period_cycles:
        raise DisclosureError(
            f"chip {name}: receipts span {delta.total_cycles} cycles, not the {period_cycles}-cycle period"
        )
    return delta


def _chip_deltas(c: _Ctx) -> tuple[list[str], dict[bytes, ReceiptDelta]]:
    """Verify every receipt's countersignature, that every registered chip reports, then each chip's
    interval. A disclosure cannot leave out a chip (say, one that ran capabilities work all period)."""
    by_chip: dict[bytes, list[tuple[Receipt, bytes]]] = {}
    for entry in c.doc["hardware"]["receipts"]:
        pk = bytes.fromhex(entry["chip_public_key"])
        if pk not in c.anchors.chips:
            return [f"receipt from an unregistered chip {entry['chip_public_key'][:16]}"], {}
        if pk in c.anchors.excluded_chips:
            return [f"receipt from chip {entry['chip_public_key'][:16]}, excluded for this period"], {}
        body = bytes.fromhex(entry["body"])
        try:
            receipt = verify_receipt_signature(pk, body, bytes.fromhex(entry["signature"]))
        except LeaseError as exc:
            return [f"hardware receipt rejected: {exc}"], {}
        by_chip.setdefault(pk, []).append((receipt, body))
    missing = sorted(
        pk.hex()[:16] for pk in c.anchors.chips if pk not in by_chip and pk not in c.anchors.excluded_chips
    )
    if missing:
        return [f"registered chip {name} has no receipts for the period" for name in missing], {}
    days = (date.fromisoformat(c.doc["period"]["end"]) - date.fromisoformat(c.doc["period"]["start"])).days
    try:
        return [], {pk: _chip_delta(c, pk, entries, days) for pk, entries in by_chip.items()}
    except DisclosureError as exc:
        return [str(exc)], {}


def _check_receipts(c: _Ctx) -> list[str]:
    problems, deltas = _chip_deltas(c)
    if problems:
        return problems
    # The weights come from the verifier, never from the prover; the disclosed ratios must agree with them.
    ratios = dict(c.anchors.conversion_ratios)
    for gpu, ratio in c.doc["conversion_ratios"].items():
        if gpu in ratios and parse_frac(ratio) != ratios[gpu]:
            problems.append(f"disclosed conversion ratio for {gpu} differs from the anchored ratio")
    if problems:
        return problems
    attested_total = attested_cap = attested_idle = Fraction(0)
    for pk, delta in deltas.items():
        chip = c.anchors.chips[pk]
        if chip.gpu_type not in ratios:
            return [f"no verifier-anchored conversion ratio for registered chip type {chip.gpu_type}"]
        weight = ratios[chip.gpu_type] / (chip.clock_hz * SECONDS_PER_HOUR)
        attested_total += delta.total_cycles * weight
        attested_cap += (
            sum(n for cls, n in enumerate(delta.active_cycles) if is_capabilities_class(cls)) * weight
        )
        attested_idle += delta.whole_chip_idle_cycles * weight
    disclosed_total = sum(c.hours.values(), Fraction(0))
    slack = c.params["hardware_reconciliation_tolerance"].fraction() * disclosed_total
    problems = []
    if abs(attested_total - disclosed_total) > slack:
        problems.append("hardware-attested compute does not cover the disclosed total")
    disclosed_cap = c.hours[Bucket.CAPABILITIES_RND.value] + c.hours[Bucket.TRAINED_ON.value]
    if attested_cap > disclosed_cap + slack:
        problems.append("silicon meters attest more capabilities-class compute than disclosed")
    if c.hours[Bucket.IDLE.value] > attested_idle + slack:
        problems.append("disclosed idle compute exceeds silicon-attested whole-chip idle")
    return problems


def _check_zk(c: _Ctx) -> list[str]:
    section = c.doc["zk_ledger"]
    context = ledger_context(c.doc["company"], c.doc["period"]["start"])
    try:
        workloads = [zk.workload_from_json(w) for w in section["workloads"]]
        openings = [zk.opening_from_json(o) for o in section["openings"]]
        totals = zk.verify_ledger(workloads, openings, section["range_bits"], context)
    except (zk.ZkError, ValueError) as exc:
        return [f"zero-knowledge ledger rejected: {exc}"]
    scale = section["unit_denominator"] * SECONDS_PER_HOUR
    return [
        f"ZK ledger total for {b.value} does not match the disclosed hours"
        for b in Bucket
        if Fraction(totals.get(b.value, 0), scale) != c.hours[b.value]
    ]


_TIER_CHECKS = (_tier1, _tier2, _tier3, _tier4, _tier5)


def validate_disclosure(
    doc: Mapping[str, Any],
    anchors: TrustAnchors,
    params: PolicyParams | None = None,
    model: AttackModel | None = None,
) -> Verdict:
    """Check the schema, then each tier's cumulative requirements up to the claimed tier."""
    tier_raw = doc.get("tier")
    claimed = tier_raw if isinstance(tier_raw, int) and not isinstance(tier_raw, bool) else 0
    errors = sorted(_schema_validator().iter_errors(doc), key=lambda e: [str(p) for p in e.path])
    if errors:
        return Verdict(claimed, 0, tuple((1, f"schema: {e.message}") for e in errors[:20]))
    ctx = _Ctx(doc, anchors, params or load_params(), model or load_attack_model())
    problems: list[tuple[int, str]] = []
    achieved = 0
    for tier, check in enumerate(_TIER_CHECKS[:claimed], start=1):
        try:
            found = check(ctx)
        except (DisclosureError, ValueError, KeyError) as exc:
            found = [f"malformed content: {exc}"]
        problems += [(tier, p) for p in found]
        if not problems:
            achieved = tier
    meets: bool | None = None
    if ctx.error_bound is not None:
        target = ctx.params["disclosure_trust_target_fraction"].fraction()
        meets = Fraction(ctx.error_bound, 100) <= target
    return Verdict(claimed, achieved, tuple(problems), ctx.error_bound, meets)
