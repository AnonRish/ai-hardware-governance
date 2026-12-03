"""MIRI26 Article V chip registry and Appendix D consolidation / power screening.

* V.3 / V.5 — within **120 days** of entry into force every CCC is located, inventoried and registered
  (location, type, quantity, unique IDs, interconnects); the register is updated **at least every 90 days**.
* App. D.3.1 — staged consolidation: Day 1 clusters > 10,000 H100e, Day 10 > 1,000, Day 100 > 100, Year 2
  all CCCs (> 16 H100e). V.3 itself requires consolidation within 120 days; ``ConsolidationSchedule`` applies
  the staged targets and, by default, bounds every deadline by the Article V.3 120 days (the normative text).
* V.6 — planned transfers need **>= 14 days'** notice and CTB approval before they proceed; emergency
  transfers notify the CTB as soon as practicable (24 h configured) and are verified afterwards.
* V.7 — decommissioned chips remain "functional" until CTB-certified destruction (destruction certificate).
* App. D.3 — one H100 draws about **700 W**: metered facility power beyond what the registered chips can
  draw indicates undeclared chips.

Days are integers counted from entry into force (day 0); H100e quantities are exact ``Fraction``.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from fractions import Fraction

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.wire import sign, verify

CTX_TRANSFER_APPROVAL = b"HWGOV-REGISTRY-TRANSFER-APPROVAL-v1"
CTX_DESTRUCTION = b"HWGOV-REGISTRY-DESTRUCTION-v1"
BASELINE_DAYS = 120
UPDATE_DAYS = 90
TRANSFER_NOTICE_DAYS = 14
WATTS_PER_H100E = 700


class ChipStatus(Enum):
    ACTIVE = "active"
    IN_TRANSFER = "in_transfer"
    DECOMMISSIONED = "decommissioned"  # still "functional" for treaty purposes (V.7)
    DESTROYED = "destroyed"


@dataclass
class ChipEntry:
    """One registered chip. ``device_id`` is the chip's FlexHEG device ID (SHA-256 of its attestation key,
    ``hwgov.annexc.lease.device_id_of``): the unique ID V.3 asks for, and the only value an Annex C lease may
    name as its target (Gate 3 audit finding 4). Chips registered without one cannot receive leases."""

    serial: str
    model: str
    h100e: Fraction
    facility: str
    interconnect: str | None
    status: ChipStatus = ChipStatus.ACTIVE
    device_id: bytes | None = None


@dataclass(frozen=True)
class Finding:
    rule: str
    detail: str


@dataclass(frozen=True)
class ConsolidationSchedule:
    stages: tuple[tuple[Fraction, int], ...] = (
        (Fraction(10_000), 1),
        (Fraction(1_000), 10),
        (Fraction(100), 100),
        (Fraction(16), 730),
    )
    article_v3_bound_days: int | None = BASELINE_DAYS

    def deadline(self, cluster_h100e: Fraction) -> int | None:
        """Day by which a cluster must be in a declared facility; ``None`` below the CCC threshold (V.2)."""
        for threshold, day in self.stages:
            if cluster_h100e > threshold:
                return day if self.article_v3_bound_days is None else min(day, self.article_v3_bound_days)
        return None


@dataclass(frozen=True)
class Transfer:
    transfer_id: int
    serials: tuple[str, ...]
    destination: str
    notified_day: int
    planned_day: int
    emergency: bool
    notified_hours_after: int = 0

    def body(self) -> bytes:
        serials = hashlib.sha256("\n".join(sorted(self.serials)).encode()).digest()
        dest = self.destination.encode()
        return (
            struct.pack(">QqqB", self.transfer_id, self.notified_day, self.planned_day, int(self.emergency))
            + serials
            + bytes([len(dest)])
            + dest
        )


@dataclass(frozen=True)
class DestructionCertificate:
    serials: tuple[str, ...]
    facility: str
    day: int
    method: str
    signature: bytes

    def body(self) -> bytes:
        payload = "\n".join([*sorted(self.serials), self.facility, self.method]).encode()
        return struct.pack(">q", self.day) + hashlib.sha256(payload).digest()


def certify_destruction(
    ctb: Ed25519PrivateKey, serials: Iterable[str], facility: str, day: int, method: str
) -> DestructionCertificate:
    unsigned = DestructionCertificate(tuple(sorted(serials)), facility, day, method, b"")
    return DestructionCertificate(
        unsigned.serials, facility, day, method, sign(ctb, CTX_DESTRUCTION, unsigned.body())
    )


def approve_transfer(ctb: Ed25519PrivateKey, transfer: Transfer) -> bytes:
    return sign(ctb, CTX_TRANSFER_APPROVAL, transfer.body())


@dataclass
class ChipRegistry:
    ctb_public: bytes
    emergency_notice_hours: int = 24
    schedule: ConsolidationSchedule = field(default_factory=ConsolidationSchedule)
    chips: dict[str, ChipEntry] = field(default_factory=dict)
    declared_facilities: set[str] = field(default_factory=set)
    baseline_day: int | None = None
    last_update_day: int | None = None
    transfers: dict[int, Transfer] = field(default_factory=dict)
    approved: set[int] = field(default_factory=set)
    findings: list[Finding] = field(default_factory=list)

    # ---- registration (V.3, V.5) -----------------------------------------------------------------
    def register(self, day: int, entries: Iterable[ChipEntry], facilities: Iterable[str]) -> None:
        self.declared_facilities |= set(facilities)
        known_ids = {c.device_id for c in self.chips.values() if c.device_id is not None}
        for entry in entries:
            if entry.serial in self.chips:
                self.findings.append(Finding("V.5", f"duplicate serial {entry.serial}"))
                continue
            if entry.device_id is not None:
                if len(entry.device_id) != 32 or entry.device_id in known_ids:
                    self.findings.append(Finding("V.5", f"invalid or duplicate device ID for {entry.serial}"))
                    continue
                known_ids.add(entry.device_id)
            self.chips[entry.serial] = entry
        if self.baseline_day is None:
            self.baseline_day = day
            if day > BASELINE_DAYS:
                self.findings.append(
                    Finding("V.5", f"baseline register filed on day {day} (> {BASELINE_DAYS})")
                )
        self.last_update_day = day

    def overdue(self, day: int) -> list[Finding]:
        out = []
        if self.baseline_day is None and day > BASELINE_DAYS:
            out.append(Finding("V.5", "no baseline register after 120 days"))
        if self.last_update_day is not None and day - self.last_update_day > UPDATE_DAYS:
            out.append(
                Finding(
                    "V.5", f"register not updated for {day - self.last_update_day} days (> {UPDATE_DAYS})"
                )
            )
        return out

    # ---- consolidation (V.3, App. D.3.1) ---------------------------------------------------------
    def consolidation_findings(
        self, day: int, clusters: Iterable[tuple[str, Fraction, str]]
    ) -> list[Finding]:
        """``clusters`` = (id, H100e, facility); late clusters outside declared facilities are findings."""
        out = []
        for cluster_id, h100e, facility in clusters:
            deadline = self.schedule.deadline(h100e)
            if deadline is not None and day > deadline and facility not in self.declared_facilities:
                out.append(
                    Finding(
                        "V.3/App.D.3.1",
                        f"cluster {cluster_id} ({h100e} H100e) not consolidated by day {deadline}",
                    )
                )
        return out

    # ---- transfers (V.6) -------------------------------------------------------------------------
    def notify_transfer(self, transfer: Transfer) -> list[Finding]:
        missing = [s for s in transfer.serials if s not in self.chips]
        if missing:
            return [Finding("V.6", f"transfer of unregistered chips {missing}")]
        if transfer.transfer_id in self.transfers:
            return [Finding("V.6", "duplicate transfer id")]
        if transfer.emergency:
            if transfer.notified_hours_after > self.emergency_notice_hours:
                self.findings.append(
                    Finding(
                        "V.6", f"emergency transfer notified {transfer.notified_hours_after} h after the move"
                    )
                )
        elif transfer.planned_day - transfer.notified_day < TRANSFER_NOTICE_DAYS:
            return [
                Finding(
                    "V.6",
                    f"only {transfer.planned_day - transfer.notified_day} days' notice "
                    f"(>= {TRANSFER_NOTICE_DAYS} required)",
                )
            ]
        self.transfers[transfer.transfer_id] = transfer
        for s in transfer.serials:
            self.chips[s].status = ChipStatus.IN_TRANSFER
        return []

    def record_approval(self, transfer_id: int, signature: bytes) -> bool:
        transfer = self.transfers.get(transfer_id)
        if transfer is None or not verify(self.ctb_public, CTX_TRANSFER_APPROVAL, transfer.body(), signature):
            return False
        self.approved.add(transfer_id)
        return True

    def execute_transfer(self, transfer_id: int, day: int) -> list[Finding]:
        transfer = self.transfers.get(transfer_id)
        if transfer is None:
            return [Finding("V.6", "transfer was never notified")]
        if not transfer.emergency:
            if transfer_id not in self.approved:
                return [Finding("V.6", "planned transfer executed without CTB approval")]
            if day < transfer.planned_day:
                return [Finding("V.6", "transfer executed before its notified date")]
        for s in transfer.serials:
            self.chips[s].facility = transfer.destination
            self.chips[s].status = ChipStatus.ACTIVE
        if transfer.emergency and transfer_id not in self.approved:
            self.findings.append(
                Finding("V.6", f"emergency transfer {transfer_id} awaiting CTB verification")
            )
        return []

    # ---- decommissioning and destruction (V.7) ----------------------------------------------------
    def decommission(self, serial: str) -> None:
        self.chips[serial].status = ChipStatus.DECOMMISSIONED

    def destroy(self, cert: DestructionCertificate) -> list[Finding]:
        if not verify(self.ctb_public, CTX_DESTRUCTION, cert.body(), cert.signature):
            return [Finding("V.7", "destruction certificate not signed by the CTB")]
        out = []
        for s in cert.serials:
            entry = self.chips.get(s)
            if entry is None:
                out.append(Finding("V.7", f"certificate names unregistered chip {s}"))
            elif entry.facility != cert.facility:
                out.append(Finding("V.7", f"chip {s} is registered at {entry.facility}, not {cert.facility}"))
            else:
                entry.status = ChipStatus.DESTROYED
        return out

    def by_device_id(self, device_id: bytes) -> ChipEntry | None:
        """The registered chip with this FlexHEG device ID, if any."""
        for chip in self.chips.values():
            if chip.device_id == device_id:
                return chip
        return None

    def functional_h100e(self, facility: str | None = None) -> Fraction:
        """V.7: everything not certified destroyed counts, including decommissioned chips."""
        return sum(
            (
                c.h100e
                for c in self.chips.values()
                if c.status != ChipStatus.DESTROYED and (facility is None or c.facility == facility)
            ),
            Fraction(0),
        )


@dataclass(frozen=True)
class PowerScreen:
    facility: str
    metered_kw: Fraction
    registered_h100e: Fraction
    pue: Fraction
    undeclared_h100e_estimate: Fraction
    suspicious: bool


def power_screen(
    facility: str,
    *,
    metered_kw: Fraction,
    registered_h100e: Fraction,
    pue: Fraction,
    tolerance: Fraction,
    watts_per_h100e: int = WATTS_PER_H100E,
) -> PowerScreen:
    """App. D.3: metered IT power beyond what the registered chips can draw suggests undeclared chips."""
    if pue < 1:
        raise ValueError("PUE is at least 1")
    it_kw = metered_kw / pue
    expected_kw = registered_h100e * watts_per_h100e / 1000
    excess = max(Fraction(0), it_kw - expected_kw)
    undeclared = excess * 1000 / watts_per_h100e
    return PowerScreen(
        facility, metered_kw, registered_h100e, pue, undeclared, it_kw > expected_kw * (1 + tolerance)
    )
