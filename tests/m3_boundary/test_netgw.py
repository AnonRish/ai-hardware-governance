"""Software gateway: strict native build and self-tests of the shared policer core (``netgw/tb_core.h``),
a ctypes cross-check of the C core against the independent Python implementation, and structural checks
of the generated ``tc`` / ``bpftool`` configuration.

The eBPF object itself (``netgw/pod_limiter.bpf.c``) is ``[UNEXECUTED_OFFLINE]``: no clang/kernel here.
"""

from __future__ import annotations

import ctypes
import random
import re
import struct
import subprocess
from pathlib import Path

import pytest

from hwgov.interconnect import tc_config as tc
from hwgov.interconnect.policer import TbConfig, TokenBucketPolicer
from hwgov.sim.toolchain import CBuild, compile_c, repo_root

NETGW = repo_root() / "netgw"
BUILD = repo_root() / "build" / "netgw"
EXPORTS = ["hwgov_tb_config_init", "hwgov_tb_state_init", "hwgov_tb_admit"]
NATIVE_CHECKS = 29


class _Cfg(ctypes.Structure):
    _fields_ = [("rate_q32", ctypes.c_uint64), ("burst_q32", ctypes.c_uint64), ("fill_ns", ctypes.c_uint64)]


class _State(ctypes.Structure):
    _fields_ = [("tokens_q32", ctypes.c_uint64), ("last_ns", ctypes.c_uint64)]


@pytest.fixture(scope="module")
def native_tests() -> CBuild:
    return compile_c([NETGW / "test_tb_core.c"], [NETGW], BUILD / "test_tb_core.exe")


@pytest.fixture(scope="module")
def core_dll() -> ctypes.CDLL:
    build = compile_c([NETGW / "tb_dll.c"], [NETGW], BUILD / "tb_core.dll", shared=True, exports=EXPORTS)
    assert build.warning_count == 0
    lib = ctypes.CDLL(str(build.output))
    lib.hwgov_tb_config_init.argtypes = [ctypes.POINTER(_Cfg), ctypes.c_uint64, ctypes.c_uint64]
    lib.hwgov_tb_config_init.restype = ctypes.c_int
    lib.hwgov_tb_state_init.argtypes = [ctypes.POINTER(_State), ctypes.c_uint64]
    lib.hwgov_tb_state_init.restype = None
    lib.hwgov_tb_admit.argtypes = [
        ctypes.POINTER(_State),
        ctypes.POINTER(_Cfg),
        ctypes.c_uint64,
        ctypes.c_uint32,
    ]
    lib.hwgov_tb_admit.restype = ctypes.c_int
    return lib


def test_native_core_builds_warning_free_and_self_tests_pass(native_tests: CBuild) -> None:
    assert native_tests.warning_count == 0
    proc = subprocess.run(
        [str(native_tests.output)], capture_output=True, text=True, check=False, timeout=300
    )
    summary = re.search(r"TB_CORE_TESTS passed=(\d+) failed=(\d+)", proc.stdout)
    assert summary is not None, proc.stdout
    assert proc.returncode == 0, proc.stdout
    assert (int(summary.group(1)), int(summary.group(2))) == (NATIVE_CHECKS, 0)


@pytest.mark.parametrize(
    ("rate", "burst"),
    [(125_000, 16_384), (85_000, 16_384), (17_000, 4_096), (50_000_000_000, 1 << 20), (0, 1_500)],
)
def test_c_core_matches_python_reference(core_dll: ctypes.CDLL, rate: int, burst: int) -> None:
    cfg = _Cfg()
    assert core_dll.hwgov_tb_config_init(ctypes.byref(cfg), rate, burst) == 0
    ref_cfg = TbConfig.make(rate, burst)
    assert (cfg.rate_q32, cfg.burst_q32, cfg.fill_ns) == (
        ref_cfg.rate_q32,
        ref_cfg.burst_q32,
        ref_cfg.fill_ns,
    )
    state = _State()
    core_dll.hwgov_tb_state_init(ctypes.byref(state), 0)
    ref = TokenBucketPolicer(ref_cfg)
    rng = random.Random(rate ^ burst)
    now = 0
    passed = 0
    for _ in range(20_000):
        now += rng.choice((0, rng.randrange(1, 2_000), rng.randrange(1, 50_000_000)))
        stamp = max(0, now - rng.randrange(1, 10**9)) if rng.random() < 0.01 else now  # clock skew
        length = rng.choice((0, rng.randrange(1, 1_500), rng.randrange(1, 2 * burst)))
        got = core_dll.hwgov_tb_admit(ctypes.byref(state), ctypes.byref(cfg), stamp, length) == 0
        assert got == ref.admit(stamp, length)
        assert (state.tokens_q32, state.last_ns) == (ref.tokens_q32, ref.last_ns)
        passed += got
    assert (passed > 0) == (rate > 0)  # zero rate is fail-closed


@pytest.mark.parametrize(("rate", "burst"), [(125_000, 0), (125_000, 1 << 30), (1 << 62, 16_384)])
def test_range_errors_agree(core_dll: ctypes.CDLL, rate: int, burst: int) -> None:
    assert core_dll.hwgov_tb_config_init(ctypes.byref(_Cfg()), rate, burst) == -1
    with pytest.raises(ValueError, match=r"range|large"):
        TbConfig.make(rate, burst)


def test_tc_shaper_and_policer_commands() -> None:
    cmds = tc.tc_commands(tc.GatewayPolicy("pod0"))
    flat = [" ".join(c) for c in cmds]
    assert any("htb rate 1000kbit ceil 1000kbit burst 16384b" in c for c in flat)  # 125 KB/s = 1 Mb/s
    assert any("police rate 1000kbit burst 16384b conform-exceed drop/ok" in c for c in flat)
    asym = [" ".join(c) for c in tc.tc_commands(tc.GatewayPolicy("pod0", 17_000, 85_000))]
    assert any("rate 136kbit" in c for c in asym) and any("police rate 680kbit" in c for c in asym)
    uni = [" ".join(c) for c in tc.tc_commands(tc.GatewayPolicy("pod0", block_ingress=True))]
    assert uni[-1].endswith("u32 match u32 0 0 action drop")
    script = tc.render_script(cmds)
    assert script.startswith("#!/bin/sh") and "[UNEXECUTED_OFFLINE]" in script
    for bad in ("eth0; reboot", "a b", "", "$(id)"):
        with pytest.raises(ValueError, match="device"):
            tc.GatewayPolicy(bad)


def test_ebpf_map_values_and_attach_commands() -> None:
    policy = tc.GatewayPolicy("pod0", block_ingress=True, cpus=4)
    egress = struct.unpack("<QQQQQQQII", tc.dir_config_value(policy, tc.DIR_EGRESS))
    ingress = struct.unpack("<QQQQQQQII", tc.dir_config_value(policy, tc.DIR_INGRESS))
    share = TbConfig.make(125_000 // 4, 16_384)
    assert egress[:3] == (share.rate_q32, share.burst_q32, share.fill_ns)  # per-CPU split of the cap
    assert egress[7:] == (1, 0) and ingress[7:] == (1, 1)  # armed; ingress blocked in uni mode
    assert 4 * share.rate_q32 <= TbConfig.make(125_000, 16_384).rate_q32  # aggregate never above the cap
    updates = tc.map_update_commands(policy, window_until_ns=123)
    assert len(updates) == 2 and len(updates[0]) == 7 + 4 + 2 + 64
    attach = [" ".join(c) for c in tc.ebpf_commands(policy)]
    assert (
        "clsact" in attach[0] and "program hwgov_egress" in attach[1] and "program hwgov_ingress" in attach[2]
    )
    source = (NETGW / "pod_limiter.bpf.c").read_text(encoding="utf-8")
    assert "[UNEXECUTED_OFFLINE]" in source and '#include "pod_limiter_maps.h"' in source


def test_generated_paths_exist() -> None:
    for name in ("tb_core.h", "pod_limiter_maps.h", "pod_limiter.bpf.c", "tb_dll.c", "test_tb_core.c"):
        assert Path(NETGW / name).is_file()
