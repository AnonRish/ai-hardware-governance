"""Single source of truth for RTL tops: file lists, parameters, defines and which flows apply.

Lint, synthesis, CXXRTL simulation, the GEMM-laundering auditor and the gate runner all read this
table, so a design is always checked with exactly the files it is built from.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from hwgov.sim.toolchain import repo_root

COMMON = ("rtl/common/sha256_core.sv", "rtl/common/sha256_stream.sv", "rtl/common/hmac_sha256.sv")
AWIC_CORE = (
    "rtl/awic/awic_pkg.sv",
    "rtl/awic/awic_matvec.sv",
    "rtl/awic/awic_attention.sv",
    "rtl/awic/awic_core.sv",
    "rtl/awic/awic_batch_gate.sv",
)
AWIC = (
    *COMMON,
    *AWIC_CORE,
    "rtl/awic/awic_load_pkg.sv",
    "rtl/awic/awic_wmem.sv",
    "rtl/awic/awic_weight_auth.sv",
    "rtl/awic/awic_top.sv",
)
HWIC = (
    *COMMON,
    *AWIC_CORE,
    "rtl/hwic/hwic_weight_rom.sv",
    "rtl/hwic/hwic_top.sv",
)


@dataclass(frozen=True)
class RtlTop:
    """An elaboration target."""

    name: str
    files: tuple[str, ...]
    parameters: dict[str, int | str] = field(default_factory=dict)
    defines: tuple[str, ...] = ()
    synth_generic: bool = True
    synth_xilinx: bool = False
    audit_fixture: bool = False
    description: str = ""

    def paths(self) -> list[Path]:
        root = repo_root()
        return [root / f for f in self.files]


RTL_TOPS: tuple[RtlTop, ...] = (
    RtlTop("sha256_stream", (COMMON[0], COMMON[1]), description="FIPS 180-4 SHA-256 byte stream"),
    RtlTop("hmac_sha256", COMMON, description="RFC 2104 HMAC-SHA256"),
    RtlTop(
        "awic_top",
        AWIC,
        synth_xilinx=True,
        description="Authenticated-Weight Inference-Only Chip (production build, no DFT ports)",
    ),
    RtlTop(
        "awic_top",
        AWIC,
        defines=("AWIC_DFT_BUILD",),
        synth_xilinx=False,
        description="AWIC wafer-test configuration (test_mode forces zeroization + lock)",
    ),
    RtlTop(
        "hwic_top",
        HWIC,
        synth_xilinx=True,
        description="Hardwired-Weight Inference-Only Chip (generated ROM)",
    ),
    RtlTop(
        "flexheg_zeroize_fsm", ("rtl/flexheg/flexheg_zeroize_fsm.sv",), description="Fail-closed zeroization"
    ),
    RtlTop(
        "monotonic_counter", ("rtl/flexheg/monotonic_counter.sv",), description="OTP anti-rollback counter"
    ),
    RtlTop(
        "pod_rate_limiter",
        ("rtl/interconnect/pod_rate_limiter.sv",),
        synth_xilinx=True,
        description="Asymmetric inter-pod policer with maintenance window and unidirectional mode",
    ),
)

HWIC_GENERATED: tuple[RtlTop, ...] = tuple(
    RtlTop(name, (f"rtl/hwic/{name}.sv",), description=desc)
    for name, desc in (
        ("hwic_cm_wq", "generated constant-coefficient Wq projection"),
        ("hwic_cm_wk", "generated constant-coefficient Wk projection"),
        ("hwic_cm_wv", "generated constant-coefficient Wv projection"),
        ("hwic_cm_wo", "generated constant-coefficient Wo projection"),
        ("hwic_cm_w1", "generated constant-coefficient W1 projection"),
        ("hwic_cm_w2", "generated constant-coefficient W2 projection"),
        ("hwic_cm_wu", "generated constant-coefficient unembedding"),
        ("hwic_lut_e", "generated token-embedding lookup"),
        ("hwic_lut_p", "generated position-embedding lookup"),
    )
)

AUDIT_FIXTURES: tuple[RtlTop, ...] = tuple(
    RtlTop(
        name, (f"rtl/audit_fixtures/{name}.sv",), synth_generic=False, audit_fixture=True, description=desc
    )
    for name, desc in (
        ("fx_split_head_partial_sums", "HNLPU-like: attention head split across chips, partial sums on link"),
        ("fx_debug_score_readout", "score matrix readable through a debug register window"),
        ("fx_writable_k_operand", "K operand register writable from a host CSR port"),
        ("fx_jtag_tap", "JTAG TAP with a scan chain through datapath registers"),
        ("fx_unauthenticated_weights", "weight RAM writable at any time, no hash gate"),
    )
)


def rtl_top(name: str, defines: tuple[str, ...] = ()) -> RtlTop:
    """Look up a top by name (and define set) in the production table or the fixture table."""
    for top in (*RTL_TOPS, *HWIC_GENERATED, *AUDIT_FIXTURES):
        if top.name == name and top.defines == defines:
            return top
    raise KeyError(f"unknown RTL top {name!r} with defines {defines!r}")
