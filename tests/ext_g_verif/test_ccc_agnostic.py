"""Checklist item #25: non-GPU, mature-node and spatial-fabric evasion of the covered-chip criteria
(ARCHITECTURE.md §19, ``hwgov.treaty.ccc_agnostic``).

Each case is an evasion that works against GPU-shaped accounting (vendor-declared MAC units, one die = one
chip) and fails against the architecture-agnostic rules: effective TPP from auditor-measured MAC-equivalent
throughput on reference kernels, packaged dies joined above the 25 Gbit/s threshold counting as one chip, and
reticle-area / power-normalised AI-chip bounds. The II.16 aggregation itself is ``hwgov.treaty.ccc``
unchanged.
"""

from __future__ import annotations

import itertools
from fractions import Fraction

import pytest

from hwgov.treaty import ccc_agnostic as agn
from hwgov.treaty.ccc import (
    CCC_MEMORY_THRESHOLD_GB,
    CCC_TPP_THRESHOLD,
    H100E_TPP,
    AdmissionController,
    PrecisionMode,
    Topology,
)

# A CGRA board that declares no MAC units: 300 MacTOPS int8 measured, 64 GB of SRAM + DRAM.
CGRA_BOARD_SPEC = ("cgra-board", "cgra", 7, 1, Fraction(400), Fraction(300), 64)


def _gemm_at(mac_tops: int, bits: int) -> agn.Measurement:
    """A 4096^3 GEMM finishing at the given sustained MacTOPS."""
    macs = 4096**3
    return agn.reference_gemm(4096, 4096, 4096, bits, Fraction(macs, mac_tops * 10**12))


def _topology(parts: list[agn.Part], copies: int, site: str = "dc-1") -> Topology:
    topo = Topology()
    for k in range(copies):
        for p in parts:
            topo.chips.extend(agn.chips(p, f"{p.name}-{k}", f"host-{k}", site))
    return topo


def test_effective_tpp_is_the_ii15_formula_on_measured_mac_equivalents() -> None:
    m = _gemm_at(500, 8)
    assert m.mac_tops_milli() == 500_000
    part = agn.Part("asic", "asic", 5, 1, Fraction(800), Fraction(600), 96, measured=(m,))
    assert agn.effective_tpp(part) == 2 * 500 * 8


def test_a_spatial_dataflow_wafer_declaring_no_mac_units_is_counted() -> None:
    wafer = agn.Part(
        "wafer-engine",
        "spatial_dataflow",
        7,
        1,
        Fraction(46_225),
        Fraction(23_000),
        44,
        declared=(),
        measured=(_gemm_at(2_000, 16), _gemm_at(4_000, 8)),
    )
    d = agn.classify(wafer)
    assert d.ai_chip and d.tpp == 64_000  # max(2*2000*16, 2*4000*8)
    groups = _topology([wafer], 4).groups()  # four co-located wafers
    assert any(g.is_ccc for g in groups)
    assert agn.total_tpp([wafer] * 4) > CCC_TPP_THRESHOLD


def test_a_28nm_die_array_adds_up_inside_its_package() -> None:
    die_mac_tops = 2  # each die: 2 MacTOPS int8 -> TPP 32, far below any per-chip floor
    array = agn.Part(
        "array-28nm",
        "systolic",
        28,
        256,
        Fraction(64),
        Fraction(512),
        256,
        measured=(_gemm_at(die_mac_tops * 256, 8),),
        die_link_mbps=400_000,
    )
    d = agn.classify(array)
    assert d.ai_chip and d.tpp == 2 * 512 * 8
    packages = 31
    assert packages * d.tpp > CCC_TPP_THRESHOLD
    assert any(g.is_ccc for g in _topology([array], packages).groups())
    loose = agn.Part(
        "array-28nm-loose",
        "systolic",
        28,
        256,
        Fraction(64),
        Fraction(512),
        256,
        measured=(_gemm_at(die_mac_tops * 256, 8),),
        die_link_mbps=10_000,
    )
    per_die = agn.classify(loose)
    assert per_die.tpp == 32 and per_die.ai_chip  # each die still counts: 16 TPP per watt > 5
    assert len(agn.chip_specs(loose)) == 256


def test_per_die_shares_add_up_exactly_to_the_package() -> None:
    """Loosely linked dies count one by one, on their shares of the package: the shares add up to the whole
    package exactly. Flooring each share lost up to dies - 1 units: two such parts of 1,281 GB on two dies
    each would have counted as 2,560 GB, and one 1,281 GB part as 1,280 GB - not above the II.16 threshold."""
    part = agn.Part(
        "two-die",
        "asic",
        7,
        2,
        Fraction(400),
        Fraction(2),  # 1 W per die: 8.008 TPP per watt > 5, so each die is an AI chip
        CCC_MEMORY_THRESHOLD_GB + 1,
        measured=(agn.Measurement("gemm-odd-int8", 8, 1_001 * 10**9, Fraction(1)),),  # 1.001 MacTOPS
        die_link_mbps=10_000,
    )
    assert agn.classify(part).ai_chip
    specs = agn.chip_specs(part)
    assert len(specs) == 2
    assert sum(s.memory_gb for s in specs) == CCC_MEMORY_THRESHOLD_GB + 1
    assert [m.mac_tops_milli for s in specs for m in s.modes] == [501, 500]
    (group,) = _topology([part], 1).groups()
    assert group.memory_gb == CCC_MEMORY_THRESHOLD_GB + 1 and group.is_ccc
    assert agn.split_exactly(7, 3) == [3, 2, 2] and agn.split_exactly(5, 5) == [1] * 5


def test_an_undeclared_precision_counts() -> None:
    cgra = agn.Part(
        "cgra",
        "cgra",
        14,
        1,
        Fraction(300),
        Fraction(150),
        32,
        declared=(PrecisionMode(8, 100_000),),
        measured=(_gemm_at(400, 4),),  # a 4-bit mode the vendor calls "not a multiplier"
    )
    assert agn.effective_tpp(cgra) == max(2 * 100 * 8, 2 * 400 * 4)


@pytest.mark.parametrize("architecture", ["interaction_net", "in_memory", "other"])
def test_exotic_architectures_are_measured_like_any_other(architecture: str) -> None:
    part = agn.Part(
        architecture, architecture, 7, 1, Fraction(600), Fraction(400), 64, measured=(_gemm_at(300, 8),)
    )
    d = agn.classify(part)
    assert d.ai_chip and d.tpp == 4_800


def test_a_mature_node_chip_with_low_density_still_counts_by_tpp() -> None:
    big = agn.Part("asic-14nm", "asic", 14, 1, Fraction(858), Fraction(900), 48, measured=(_gemm_at(250, 8),))
    d = agn.classify(big)
    assert d.tpp == 4_000 and d.ai_chip
    assert any("floor" in r for r in d.reasons)


def test_a_microcontroller_is_not_an_ai_chip() -> None:
    macs = 4096**3
    ten_gops = agn.Measurement("gemm-4096^3-int8", 8, macs, Fraction(macs, 10**10))  # 0.01 MacTOPS
    mcu = agn.Part("mcu", "other", 40, 1, Fraction(25), Fraction(1, 2), 0, measured=(ten_gops,))
    d = agn.classify(mcu)
    assert d.tpp == Fraction(16, 100)
    assert not d.ai_chip and d.reasons == ()
    assert agn.chip_specs(mcu) == []


def test_declared_tpp_is_never_reduced_by_a_slower_measurement() -> None:
    gpu = agn.Part(
        "gpu",
        "gpu",
        4,
        1,
        Fraction(814),
        Fraction(700),
        80,
        declared=(PrecisionMode(16, 494_500), PrecisionMode(8, 989_000)),
        measured=(_gemm_at(400, 8),),
    )
    assert agn.effective_tpp(gpu) == H100E_TPP


def _cgra_board() -> agn.Part:
    return agn.Part(*CGRA_BOARD_SPEC, measured=(_gemm_at(300, 8),))


def test_a_chained_cgra_cluster_below_the_tpp_threshold_is_a_ccc_by_memory() -> None:
    """21 CGRA boards on separate hosts at separate sites, chained by 2 Gbit/s links: every link is far below
    25 Gbit/s and the cluster is far below 16 H100e, but the chain carries 40 Gbit/s in aggregate and the
    boards' SRAM + DRAM adds up past 1,280 GB. GPU-shaped accounting (declared MAC units) sees nothing."""
    board = _cgra_board()
    assert not board.declared and agn.classify(board).tpp == 4_800
    topo = Topology()
    hosts = [f"host-{k}" for k in range(21)]
    for k, host in enumerate(hosts):
        topo.chips.extend(agn.chips(board, f"cgra-{k}", host, f"site-{k}"))
    assert len(topo.groups()) == 21 and not any(g.is_ccc for g in topo.groups())  # not networked yet
    for a, b in itertools.pairwise(hosts):
        topo.add_link(a, b, 2_000)
    (group,) = topo.groups()
    assert group.memory_gb == 21 * 64 > CCC_MEMORY_THRESHOLD_GB
    assert group.tpp_milli < CCC_TPP_THRESHOLD * 1000
    assert group.is_ccc


def test_admission_refuses_a_heterogeneous_ccc_outside_a_declared_facility() -> None:
    """Spatial-dataflow wafers at one undeclared lab and CGRA boards at another: each lab alone is below both
    thresholds; the 40 Gbit/s link that would join them into one CCC is refused."""
    wafer = agn.Part(
        "wafer-engine",
        "spatial_dataflow",
        7,
        1,
        Fraction(46_225),
        Fraction(23_000),
        44,
        measured=(_gemm_at(4_000, 8),),
    )
    topo = Topology()
    for k in range(3):
        topo.chips.extend(agn.chips(wafer, f"wafer-{k}", f"a-host-{k}", "lab-a"))
    for k in range(14):
        topo.chips.extend(agn.chips(_cgra_board(), f"cgra-{k}", f"b-host-{k}", "lab-b"))
    lab_a, lab_b = topo.groups()
    assert not lab_a.is_ccc and not lab_b.is_ccc
    gate = AdmissionController(topo, declared_sites={"dc-1"})
    decision = gate.request_link("a-host-0", "b-host-0", 40_000)
    assert not decision.allowed and "undeclared site" in decision.reason
    assert agn.total_tpp([wafer] * 3 + [_cgra_board()] * 14) > CCC_TPP_THRESHOLD
    assert (
        AdmissionController(topo, declared_sites={"lab-a", "lab-b"})
        .request_link("a-host-0", "b-host-0", 40_000)
        .allowed
    )


def test_bounds_come_from_the_spec_with_provenance() -> None:
    b = agn.load_bounds()
    assert b.reticle_mm2 == 858
    assert (b.tpp_floor, b.tpp_per_reticle, b.tpp_per_watt) == (Fraction(1000), Fraction(1600), Fraction(5))
    with pytest.raises(ValueError, match="architecture"):
        agn.Part("x", "quantum", 7, 1, Fraction(1), Fraction(1), 0)
