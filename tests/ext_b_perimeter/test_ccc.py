"""Adversarial #12 — covered-chip-cluster bypass detection (MIRI26 Art. II.15-II.16, V.2-V.3).

Splitting 17 H100e across chassis does not escape the CCC definition when the chassis are co-located,
joined by more than 25 Gbit/s aggregate bandwidth, or run workloads together; and a cluster with little
compute but more than 1,280 GB of accelerator memory is a CCC too. Exactly 16 H100e (TPP 253,184; 1,280 GB)
is not "greater than" and is not a CCC.
"""

from __future__ import annotations

from fractions import Fraction

import pytest

from hwgov.treaty.ccc import (
    CCC_MEMORY_THRESHOLD_GB,
    CCC_TPP_THRESHOLD,
    H100_SXM,
    H100E_TPP,
    NETWORK_THRESHOLD_MBPS,
    AdmissionController,
    Chip,
    ChipSpec,
    PrecisionMode,
    Topology,
    classify_set,
    h100e_of,
)


def _chips(n: int, host: str, site: str, spec: ChipSpec = H100_SXM) -> list[Chip]:
    return [Chip(f"{host}-{i}", spec, host, site) for i in range(n)]


def test_h100e_tpp_and_thresholds_match_the_treaty_text() -> None:
    assert H100_SXM.tpp() == H100E_TPP == 15_824
    assert H100_SXM.h100e() == 1
    assert CCC_TPP_THRESHOLD == 253_184 and CCC_MEMORY_THRESHOLD_GB == 1_280
    assert classify_set([H100_SXM] * 16) == (Fraction(253_184), 1_280, False)  # exactly 16 H100e: not a CCC
    assert classify_set([H100_SXM] * 17)[2]


def test_tpp_takes_the_highest_precision_mode() -> None:
    fp8_heavy = ChipSpec("fp8-chip", (PrecisionMode(16, 100_000), PrecisionMode(8, 2_000_000)), 40)
    assert fp8_heavy.tpp() == 2 * 2_000 * 8  # 32,000 > 2 x 100 x 16
    assert h100e_of({fp8_heavy: 3, H100_SXM: 2}) == Fraction(3 * 32_000, 15_824) + 2


def test_split_across_unlinked_remote_chassis_is_not_a_cluster() -> None:
    topo = Topology(_chips(9, "hA", "site-1") + _chips(8, "hB", "site-2"))
    topo.add_link("hA", "hB", NETWORK_THRESHOLD_MBPS)  # exactly 25 Gbit/s is not "above"
    assert [g.is_ccc for g in topo.groups()] == [False, False]


@pytest.mark.parametrize("links", [[25_001], [15_000, 15_000]])
def test_seventeen_h100e_split_over_fast_links_is_a_ccc(links: list[int]) -> None:
    topo = Topology(_chips(9, "hA", "site-1") + _chips(8, "hB", "site-2"))
    for mbps in links:
        topo.add_link("hA", "hB", mbps)  # aggregate bandwidth between the two hosts counts
    (group,) = topo.groups()
    assert group.is_ccc and group.h100e == 17


@pytest.mark.parametrize("shape", ["star", "chain"])
def test_aggregate_bandwidth_counts_across_a_star_or_chain_of_slow_links(shape: str) -> None:
    """Gate 3 finding 11: ten hosts with 2 H100e each, joined by 24 Gbit/s links (each one below the
    threshold) in a star or a chain, form one networked 20 H100e cluster: their aggregate is 216 Gbit/s."""
    hosts = [f"h{i}" for i in range(10)]
    topo = Topology([chip for i, host in enumerate(hosts) for chip in _chips(2, host, f"site-{i}")])
    for i in range(1, 10):
        topo.add_link(hosts[0] if shape == "star" else hosts[i - 1], hosts[i], 24_000)
    assert topo.link_components() == [(frozenset(hosts), 9 * 24_000)]
    (group,) = topo.groups()
    assert group.is_ccc and group.h100e == 20
    # One slow link between two hosts stays below the aggregate threshold.
    pair = Topology(_chips(9, "hA", "s1") + _chips(8, "hB", "s2"))
    pair.add_link("hA", "hB", 24_000)
    assert [g.is_ccc for g in pair.groups()] == [False, False]


def test_admission_compares_exact_chip_sets_not_rounded_descriptions() -> None:
    """Gate 3 finding 12: a CCC at an undeclared site that predates the controller may not change at all,
    even by an amount too small to move a rounded H100e figure."""
    tiny = ChipSpec("tiny", (PrecisionMode(16, 10),), 0)  # 0.32 TPP: about 2e-5 H100e
    ctl = AdmissionController(Topology(_chips(17, "hX", "undeclared")), ["dc"])
    refused = ctl.request_chip(Chip("hX-tiny", tiny, "hX", "undeclared"))
    assert not refused.allowed and "undeclared" in refused.reason
    assert len(ctl.topology.chips) == 17  # nothing committed
    assert ctl.request_chip(Chip("hY-0", H100_SXM, "hY", "elsewhere")).allowed  # unrelated, sub-CCC


def test_co_location_and_joint_workloads_network_chassis_without_links() -> None:
    co_located = Topology(_chips(6, "h1", "bldg") + _chips(6, "h2", "bldg") + _chips(5, "h3", "bldg"))
    assert [g.is_ccc for g in co_located.groups()] == [True]
    remote = Topology(
        _chips(9, "hA", "s1") + _chips(8, "hB", "s2"), workload_groups=[frozenset({"hA", "hB"})]
    )
    assert [g.is_ccc for g in remote.groups()] == [True]


def test_memory_criterion_catches_low_compute_high_memory_clusters() -> None:
    memory_box = ChipSpec("memory-heavy", (PrecisionMode(16, 1_000),), 120)
    topo = Topology(_chips(11, "hM", "site-m", memory_box))  # 1,320 GB > 1,280 GB with ~0.02 H100e of compute
    (group,) = topo.groups()
    assert group.tpp_milli < CCC_TPP_THRESHOLD * 1000 and group.memory_gb == 1_320 and group.is_ccc


def test_admission_controller_refuses_ccc_formation_outside_declared_facilities() -> None:
    ctl = AdmissionController(Topology(_chips(9, "hA", "site-1") + _chips(8, "hB", "site-2")), ["site-1"])
    assert ctl.request_link("hA", "hB", 10_000).allowed  # still two sub-CCC groups
    refused = ctl.request_link("hA", "hB", 20_000)  # aggregate 30 Gbit/s would network them
    assert not refused.allowed and "site-2" in refused.reason
    assert not ctl.request_joint_workload(["hA", "hB"]).allowed
    assert ctl.request_chip(Chip("hA-extra", H100_SXM, "hA", "site-1")).allowed  # 10 H100e at hA: sub-CCC
    assert ctl.request_chip(Chip("hB-extra", H100_SXM, "hB", "site-2")).allowed  # 9 H100e at hB: sub-CCC
    for i in range(8):  # growing hB to 17 H100e at an undeclared site is refused at the 17th chip
        decision = ctl.request_chip(Chip(f"hB-more-{i}", H100_SXM, "hB", "site-2"))
        assert decision.allowed == (i < 7)
    declared = AdmissionController(Topology(_chips(9, "hA", "dc") + _chips(8, "hB", "dc2")), ["dc", "dc2"])
    assert declared.request_link("hA", "hB", 40_000).allowed  # a CCC inside declared facilities is allowed
