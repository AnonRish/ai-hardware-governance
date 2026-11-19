"""Fab production attestation (HP §5.3: monitored lithography, "laser pulse counts ... account for each chip
printed on each wafer, along with excess silicon"; sampling 2400 chips per line per year so that "a
diversion of 1% of production in that line would be recognized within six months with 95% probability").

* :class:`WaferRecord` — one exposure-tool log entry per wafer, canonical JSON, Ed25519-signed by the
  treaty monitoring module on the tool (context ``HWGOV-FAB-WAFER-v1``); JSON Schema in :data:`WAFER_SCHEMA`.
* Records form a per-line hash chain (``prev`` = SHA-256 of the previous record); inspectors read the
  tool's chain head on site, so withheld recent records, reordering and edits are detectable.
* :func:`reconcile_line` — line identity, chain integrity up to the inspected head, wafer sequence
  continuity, die-grid accounting (printed = good + rejected),
  laser-pulse budget per exposure field, monitored destruction of rejects, licensed shipments.
* Sampling: exact binomial-thinning and Poisson detection probabilities, the inverse (samples needed) and a
  hypergeometric Monte-Carlo over a finite production line.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import asdict, dataclass, replace

import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.wire import sign, verify

CTX_WAFER = b"HWGOV-FAB-WAFER-v1"
GENESIS = "0" * 64

WAFER_SCHEMA: dict[str, object] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "hwgov signed wafer exposure record",
    "type": "object",
    "additionalProperties": False,
    "required": ["record", "signature"],
    "properties": {
        "signature": {"type": "string", "pattern": "^[0-9a-f]{128}$"},
        "record": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "fab_id",
                "line_id",
                "lot_id",
                "wafer_seq",
                "die_type",
                "exposure_fields",
                "laser_pulses",
                "dies_printed",
                "dies_good",
                "dies_rejected",
                "timestamp",
                "prev",
            ],
            "properties": {
                "fab_id": {"type": "string", "minLength": 1},
                "line_id": {"type": "string", "minLength": 1},
                "lot_id": {"type": "string", "minLength": 1},
                "wafer_seq": {"type": "integer", "minimum": 0},
                "die_type": {"type": "string", "minLength": 1},
                "exposure_fields": {"type": "integer", "minimum": 1},
                "laser_pulses": {"type": "integer", "minimum": 0},
                "dies_printed": {"type": "integer", "minimum": 0},
                "dies_good": {"type": "integer", "minimum": 0},
                "dies_rejected": {"type": "integer", "minimum": 0},
                "timestamp": {"type": "integer", "minimum": 0},
                "prev": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        },
    },
}


@dataclass(frozen=True)
class WaferRecord:
    fab_id: str
    line_id: str
    lot_id: str
    wafer_seq: int
    die_type: str
    exposure_fields: int
    laser_pulses: int
    dies_printed: int
    dies_good: int
    dies_rejected: int
    timestamp: int
    prev: str = GENESIS  # SHA-256 (hex) of the previous record on this line: the log is a hash chain

    def canonical(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()

    def digest(self) -> str:
        return hashlib.sha256(self.canonical()).hexdigest()


@dataclass(frozen=True)
class SignedWaferRecord:
    record: WaferRecord
    signature: bytes

    def to_json(self) -> dict[str, object]:
        return {"record": asdict(self.record), "signature": self.signature.hex()}

    @staticmethod
    def from_json(doc: dict[str, object]) -> SignedWaferRecord:
        rec = doc["record"]
        sig = doc["signature"]
        if not isinstance(rec, dict) or not isinstance(sig, str):
            raise ValueError("malformed wafer record document")
        return SignedWaferRecord(WaferRecord(**rec), bytes.fromhex(sig))


def sign_record(tool_key: Ed25519PrivateKey, record: WaferRecord) -> SignedWaferRecord:
    return SignedWaferRecord(record, sign(tool_key, CTX_WAFER, record.canonical()))


def sign_chain(
    tool_key: Ed25519PrivateKey, records: list[WaferRecord], prev: str = GENESIS
) -> list[SignedWaferRecord]:
    """Link ``records`` (in wafer order) into the line's hash chain and sign each, as the tool's
    monitoring module does when it logs a wafer."""
    out = []
    for rec in records:
        linked = replace(rec, prev=prev)
        out.append(sign_record(tool_key, linked))
        prev = linked.digest()
    return out


@dataclass(frozen=True)
class DieRecipe:
    die_type: str
    dies_per_wafer: int  # gross dies on the exposure grid (all printed sites)
    fields_per_wafer: int
    pulses_per_field: tuple[int, int]  # allowed laser-pulse range per exposure field (dose control)


@dataclass(frozen=True)
class LineEvidence:
    """Inputs to reconciliation besides the tool logs (gathered by inspectors on site)."""

    destroyed_rejects: int  # monitored destruction certificates
    licensed_shipments: int  # chips entered into the licence registry
    inventory: int = 0  # good dies still in the fab's monitored store
    prev_head: str = GENESIS  # chain head recorded at the previous inspection
    tool_head: str = ""  # chain head read from the tool's monitoring module at this inspection


def _wafer_findings(r: WaferRecord, recipe: DieRecipe) -> list[str]:
    """Per-wafer recipe and mass-balance checks."""
    tag = f"wafer {r.lot_id}/{r.wafer_seq}"
    out = []
    if r.die_type != recipe.die_type:
        out.append(f"{tag}: die type {r.die_type} not licensed on this line")
    if r.dies_printed != recipe.dies_per_wafer:
        out.append(f"{tag}: {r.dies_printed} dies printed, recipe grid has {recipe.dies_per_wafer}")
    if r.dies_good + r.dies_rejected != r.dies_printed:
        out.append(f"{tag}: good + rejected != printed (unaccounted dies)")
    if r.exposure_fields != recipe.fields_per_wafer:
        out.append(f"{tag}: {r.exposure_fields} exposure fields, recipe has {recipe.fields_per_wafer}")
    lo, hi = recipe.pulses_per_field
    if not lo * r.exposure_fields <= r.laser_pulses <= hi * r.exposure_fields:
        out.append(f"{tag}: laser pulses {r.laser_pulses} outside the dose budget (extra exposures)")
    return out


def _chain_findings(chained: list[WaferRecord], evidence: LineEvidence) -> list[str]:
    """Sequence continuity and hash-chain integrity from the previous inspection's head to the tool's head."""
    out = []
    seqs = [r.wafer_seq for r in chained]
    if seqs:
        missing = sorted(set(range(min(seqs), max(seqs) + 1)) - set(seqs))
        if missing:
            out.append(f"wafer sequence gaps (unlogged wafers): {missing}")
        if len(seqs) != len(set(seqs)):
            out.append("duplicate wafer sequence numbers")
    head = evidence.prev_head
    for r in sorted(chained, key=lambda rec: rec.wafer_seq):
        if r.prev != head:
            out.append(f"hash chain broken at wafer {r.lot_id}/{r.wafer_seq}")
        head = r.digest()
    if not evidence.tool_head:
        out.append("no tool chain head recorded by inspectors (withheld records cannot be excluded)")
    elif head != evidence.tool_head:
        out.append("log ends before the tool's chain head (recent records withheld or substituted)")
    return out


def reconcile_line(
    records: list[SignedWaferRecord],
    tool_public_key: bytes,
    recipe: DieRecipe,
    evidence: LineEvidence,
    *,
    fab_id: str,
    line_id: str,
) -> list[str]:
    """Findings for one production line (empty list = reconciled)."""
    findings: list[str] = []
    chained: list[WaferRecord] = []
    for s in records:
        r = s.record
        tag = f"wafer {r.lot_id}/{r.wafer_seq}"
        if not verify(tool_public_key, CTX_WAFER, r.canonical(), s.signature):
            findings.append(f"{tag}: bad tool signature")
        elif (r.fab_id, r.line_id) != (fab_id, line_id):
            findings.append(f"{tag}: record belongs to {r.fab_id}/{r.line_id}, not {fab_id}/{line_id}")
        else:
            chained.append(r)
            findings += _wafer_findings(r, recipe)
    findings += _chain_findings(chained, evidence)
    good = sum(r.dies_good for r in chained)
    rejected = sum(r.dies_rejected for r in chained)
    if evidence.destroyed_rejects != rejected:
        findings.append(
            f"rejects: {rejected} logged, {evidence.destroyed_rejects} destroyed under monitoring"
        )
    if evidence.licensed_shipments + evidence.inventory != good:
        findings.append(
            f"good dies: {good} logged, {evidence.licensed_shipments} licensed"
            f" + {evidence.inventory} in store"
        )
    return findings


# --- sampling inspection -------------------------------------------------------------------------------


def detection_probability(samples: int, diversion: float, recognition: float) -> float:
    """P(at least one illicit chip recognised): each sampled chip is illicit w.p. ``diversion`` and then
    recognised w.p. ``recognition`` -> 1 - (1 - diversion * recognition)^samples."""
    return 1.0 - (1.0 - diversion * recognition) ** samples


def detection_probability_poisson(samples: int, diversion: float, recognition: float) -> float:
    """HP fn. 52 approximation: Binom(n, f p) ~ Pois(n f p)."""
    return 1.0 - math.exp(-samples * diversion * recognition)


def samples_needed(target: float, diversion: float, recognition: float) -> int:
    return math.ceil(math.log(1.0 - target) / math.log(1.0 - diversion * recognition))


def monte_carlo_detection(
    production: int, samples: int, diversion: float, recognition: float, *, trials: int, seed: int
) -> float:
    """Finite-line simulation: ``production`` dies of which round(diversion x production) are illicit;
    ``samples`` drawn without replacement; each illicit sampled die recognised w.p. ``recognition``."""
    rng = np.random.default_rng(seed)
    illicit = round(diversion * production)
    drawn = rng.hypergeometric(illicit, production - illicit, samples, size=trials)
    recognised = rng.binomial(drawn, recognition)
    return float(np.mean(recognised > 0))
