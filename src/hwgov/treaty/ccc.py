"""MIRI26 Art. II.15-II.16: H100-equivalents, Total Processing Performance and covered chip clusters (CCC).

* II.15 — one H100-equivalent (H100e) = one H100 SXM: 989 TFLOP/s FP16, i.e. **TPP 15,824**, where
  ``TPP = 2 x non-sparse MacTOPS x bit length of the multiply input`` (the highest value over the precisions a
  chip supports).
* II.16 — a CCC is any set of AI chips or *networked* cluster whose aggregate TPP **or** accelerator memory is
  **greater than** 16 H100e (TPP 253,184; 1,280 GB). *Networked*: physically co-located, **or** inter-node
  aggregate bandwidth (sum over links between distinct hosts/chassis) above 25 Gbit/s, **or** networked to
  perform workloads together. The aggregate is taken over each connected set of linked hosts — not per host
  pair — so a star or chain of links that are each below 25 Gbit/s still networks its hosts once their sum
  exceeds it (Gate 3 audit finding 11).

All arithmetic is exact: MacTOPS in thousandths (``mac_tops_milli``), memory in whole GB, bandwidth in Mbit/s.
The admission controller refuses any change that would create or alter a CCC outside a declared facility
(Art. V.2-V.3: no disaggregation to evade the definition, no unregistered aggregation); groups are compared by
their exact chip sets, never by a rounded description (finding 12).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from fractions import Fraction

H100E_FP16_TFLOPS = 989
H100E_TPP = 15_824
CCC_H100E = 16
CCC_TPP_THRESHOLD = CCC_H100E * H100E_TPP  # 253,184
CCC_MEMORY_THRESHOLD_GB = 1_280
NETWORK_THRESHOLD_MBPS = 25_000  # 25 Gbit/s, exclusive


@dataclass(frozen=True)
class PrecisionMode:
    multiply_bits: int
    mac_tops_milli: int  # non-sparse MacTOPS x 1000

    def tpp_milli(self) -> int:
        return 2 * self.mac_tops_milli * self.multiply_bits


@dataclass(frozen=True)
class ChipSpec:
    model: str
    modes: tuple[PrecisionMode, ...]
    memory_gb: int

    def __post_init__(self) -> None:
        if not self.modes or self.memory_gb < 0:
            raise ValueError("a chip needs at least one precision mode")

    def tpp_milli(self) -> int:
        """II.15: the highest TPP over supported precisions (exact, in thousandths)."""
        return max(m.tpp_milli() for m in self.modes)

    def tpp(self) -> Fraction:
        return Fraction(self.tpp_milli(), 1000)

    def h100e(self) -> Fraction:
        return self.tpp() / H100E_TPP


# 989 TFLOP/s FP16 dense = 494.5 MacTOPS x 2 -> TPP = 2 x 494.5 x 16 = 15,824.
H100_SXM = ChipSpec("H100-SXM", (PrecisionMode(16, 494_500), PrecisionMode(8, 989_000)), 80)


@dataclass(frozen=True)
class Chip:
    serial: str
    spec: ChipSpec
    host: str
    site: str


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != root:
            self.parent[x], x = root, self.parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


@dataclass(frozen=True)
class ClusterGroup:
    hosts: frozenset[str]
    chips: tuple[Chip, ...]
    tpp_milli: int
    memory_gb: int

    @property
    def is_ccc(self) -> bool:
        return self.tpp_milli > CCC_TPP_THRESHOLD * 1000 or self.memory_gb > CCC_MEMORY_THRESHOLD_GB

    @property
    def h100e(self) -> Fraction:
        return Fraction(self.tpp_milli, 1000 * H100E_TPP)


@dataclass
class Topology:
    chips: list[Chip] = field(default_factory=list)
    links_mbps: dict[frozenset[str], int] = field(default_factory=dict)  # host pair -> aggregate bandwidth
    workload_groups: list[frozenset[str]] = field(default_factory=list)  # hosts running workloads together

    def add_link(self, a: str, b: str, mbps: int) -> None:
        if a == b or mbps <= 0:
            raise ValueError("a link joins two distinct hosts with positive bandwidth")
        key = frozenset((a, b))
        self.links_mbps[key] = self.links_mbps.get(key, 0) + mbps

    def link_components(self) -> list[tuple[frozenset[str], int]]:
        """Connected sets of linked hosts and the aggregate bandwidth (Mbit/s) of the links inside each."""
        linked = _UnionFind()
        for pair in self.links_mbps:
            a, b = sorted(pair)
            linked.union(a, b)
        hosts: dict[str, set[str]] = {}
        aggregate: dict[str, int] = {}
        for pair, mbps in self.links_mbps.items():
            root = linked.find(min(pair))
            hosts.setdefault(root, set()).update(pair)
            aggregate[root] = aggregate.get(root, 0) + mbps
        return sorted(((frozenset(h), aggregate[r]) for r, h in hosts.items()), key=lambda c: sorted(c[0]))

    def groups(self) -> list[ClusterGroup]:
        """Networked groups per II.16 (co-location, > 25 Gbit/s aggregate bandwidth across a connected set of
        linked hosts, joint workloads)."""
        uf = _UnionFind()
        by_site: dict[str, str] = {}
        for chip in self.chips:
            uf.find(chip.host)
            first = by_site.setdefault(chip.site, chip.host)
            uf.union(first, chip.host)
        for component, mbps in self.link_components():
            if mbps > NETWORK_THRESHOLD_MBPS:
                ordered = sorted(component)
                for other in ordered[1:]:
                    uf.union(ordered[0], other)
        for group in self.workload_groups:
            hosts = sorted(group)
            for other in hosts[1:]:
                uf.union(hosts[0], other)
        members: dict[str, list[Chip]] = {}
        for chip in self.chips:
            members.setdefault(uf.find(chip.host), []).append(chip)
        out = []
        for chips in members.values():
            out.append(
                ClusterGroup(
                    frozenset(c.host for c in chips),
                    tuple(chips),
                    sum(c.spec.tpp_milli() for c in chips),
                    sum(c.spec.memory_gb for c in chips),
                )
            )
        return sorted(out, key=lambda g: sorted(g.hosts))


def classify_set(chips: Sequence[ChipSpec]) -> tuple[Fraction, int, bool]:
    """Aggregate TPP, memory and CCC status of an explicit set of chips (II.16 'any set of AI chips')."""
    tpp_milli = sum(c.tpp_milli() for c in chips)
    memory = sum(c.memory_gb for c in chips)
    return (
        Fraction(tpp_milli, 1000),
        memory,
        tpp_milli > CCC_TPP_THRESHOLD * 1000 or memory > CCC_MEMORY_THRESHOLD_GB,
    )


@dataclass(frozen=True)
class AdmissionDecision:
    allowed: bool
    reason: str


class AdmissionController:
    """Refuses changes that would form or alter a CCC outside a declared (registered, monitored) facility.

    A CCC outside the declared sites that already existed when the controller started (to be consolidated
    under Art. V.3) is tolerated only while its chip set stays exactly the same."""

    def __init__(self, topology: Topology, declared_sites: Iterable[str]) -> None:
        self.topology = topology
        self.declared_sites = frozenset(declared_sites)

    def _violations(self, topo: Topology) -> dict[frozenset[str], str]:
        """Exact chip-serial set of every CCC that spans an undeclared site -> its description."""
        bad = {}
        for group in topo.groups():
            if group.is_ccc:
                outside = sorted({c.site for c in group.chips} - self.declared_sites)
                if outside:
                    bad[frozenset(c.serial for c in group.chips)] = (
                        f"CCC of {group.h100e} H100e ({len(group.chips)} chips, {group.memory_gb} GB) "
                        f"spans undeclared site(s) {outside}"
                    )
        return bad

    def _trial(self) -> Topology:
        return Topology(
            list(self.topology.chips), dict(self.topology.links_mbps), list(self.topology.workload_groups)
        )

    def request_chip(self, chip: Chip) -> AdmissionDecision:
        trial = self._trial()
        trial.chips.append(chip)
        return self._commit(trial)

    def request_link(self, a: str, b: str, mbps: int) -> AdmissionDecision:
        trial = self._trial()
        trial.add_link(a, b, mbps)
        return self._commit(trial)

    def request_joint_workload(self, hosts: Iterable[str]) -> AdmissionDecision:
        trial = self._trial()
        trial.workload_groups.append(frozenset(hosts))
        return self._commit(trial)

    def _commit(self, trial: Topology) -> AdmissionDecision:
        before = self._violations(self.topology)
        new = [text for chips, text in self._violations(trial).items() if chips not in before]
        if new:
            return AdmissionDecision(False, "; ".join(new))
        self.topology = trial
        return AdmissionDecision(True, "no CCC formed outside a declared facility")


def h100e_of(chips: Mapping[ChipSpec, int]) -> Fraction:
    return sum((spec.h100e() * n for spec, n in chips.items()), Fraction(0))
