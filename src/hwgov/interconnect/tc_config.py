"""Linux software-gateway configuration for a pod-boundary host (``tc`` and the eBPF policer maps).

STATUS: generated commands are ``[UNEXECUTED_OFFLINE]`` — no Linux host with ``tc``/``bpftool`` was
available; tests check the generated argv lists and the packed map values structurally only.

Two modes (do not combine on egress: the clsact eBPF hook runs *before* the root qdisc, so an eBPF
policer would drop packets that HTB was meant to queue):

* ``tc``   — HTB root class shapes egress at the cap; a u32 ``police`` action drops ingress above the cap
  (ingress cannot queue). Unidirectional mode drops all ingress.
* ``ebpf`` — ``pod_limiter.bpf.o`` on clsact ingress and egress, configured through ``hwgov_config``.

Rates: ``tc`` ``kbit`` is 1,000 bit/s, so 125,000 B/s = ``1000kbit`` (MIRI's "1 Mb/s for each direction").
A maintenance window is opened by writing ``window_until_ns`` after the secure processor (or an
equivalent ticket-verifying daemon) has accepted a quorum-signed WIN1 ticket.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum

from hwgov.interconnect.policer import TbConfig

DIR_EGRESS = 0
DIR_INGRESS = 1
BPF_OBJECT = "pod_limiter.bpf.o"
_DIR_CONFIG = struct.Struct("<QQQQQQQII")  # struct dir_config in pod_limiter.bpf.c (64 bytes)


class GatewayMode(Enum):
    TC = "tc"
    EBPF = "ebpf"


@dataclass(frozen=True)
class GatewayPolicy:
    device: str
    egress_bytes_per_s: int = 125_000
    ingress_bytes_per_s: int = 125_000
    burst_bytes: int = 16_384
    window_bytes_per_s: int = 50_000_000_000
    block_ingress: bool = False  # unidirectional pipeline mode
    cpus: int = 1

    def __post_init__(self) -> None:
        if not self.device or any(c in self.device for c in " ;|&$`'\"\\/"):
            raise ValueError("invalid network device name")
        if min(self.egress_bytes_per_s, self.ingress_bytes_per_s, self.burst_bytes, self.cpus) <= 0:
            raise ValueError("rates, burst and cpu count must be positive")


def _kbit(bytes_per_s: int) -> str:
    """tc rate string, rounded down so the configured rate never exceeds the cap."""
    return f"{bytes_per_s * 8 // 1000}kbit"


def tc_commands(policy: GatewayPolicy) -> list[list[str]]:
    """argv lists for the HTB-shaper / u32-policer mode."""
    dev, burst = policy.device, f"{policy.burst_bytes}b"
    egress = _kbit(policy.egress_bytes_per_s)
    commands = [
        ["tc", "qdisc", "replace", "dev", dev, "root", "handle", "1:", "htb", "default", "10"],
        ["tc", "class", "replace", "dev", dev, "parent", "1:", "classid", "1:10", "htb",
         "rate", egress, "ceil", egress, "burst", burst, "cburst", burst],
        ["tc", "qdisc", "replace", "dev", dev, "handle", "ffff:", "ingress"],
    ]  # fmt: skip
    if policy.block_ingress:
        action = ["action", "drop"]
    else:
        action = ["action", "police", "rate", _kbit(policy.ingress_bytes_per_s), "burst", burst,
                  "conform-exceed", "drop/ok"]  # fmt: skip
    commands.append(
        ["tc", "filter", "replace", "dev", dev, "parent", "ffff:", "protocol", "all", "prio", "1",
         "u32", "match", "u32", "0", "0", *action]
    )  # fmt: skip
    return commands


def ebpf_commands(policy: GatewayPolicy, object_path: str = BPF_OBJECT) -> list[list[str]]:
    """argv lists attaching the eBPF policer to clsact ingress and egress."""
    dev = policy.device
    return [
        ["tc", "qdisc", "replace", "dev", dev, "clsact"],
        ["tc", "filter", "replace", "dev", dev, "egress", "prio", "1", "bpf", "direct-action",
         "object-file", object_path, "section", "tc", "program", "hwgov_egress"],
        ["tc", "filter", "replace", "dev", dev, "ingress", "prio", "1", "bpf", "direct-action",
         "object-file", object_path, "section", "tc", "program", "hwgov_ingress"],
    ]  # fmt: skip


def dir_config_value(
    policy: GatewayPolicy, direction: int, *, window_until_ns: int = 0, armed: bool = True
) -> bytes:
    """Packed ``struct dir_config`` for one direction; rates are split evenly across CPUs (rounded down)
    so the aggregate of the per-CPU buckets never exceeds the cap."""
    rate = policy.egress_bytes_per_s if direction == DIR_EGRESS else policy.ingress_bytes_per_s
    normal = TbConfig.make(rate // policy.cpus, policy.burst_bytes)
    window = TbConfig.make(policy.window_bytes_per_s // policy.cpus, policy.burst_bytes)
    blocked = int(direction == DIR_INGRESS and policy.block_ingress)
    return _DIR_CONFIG.pack(
        normal.rate_q32,
        normal.burst_q32,
        normal.fill_ns,
        window.rate_q32,
        window.burst_q32,
        window.fill_ns,
        window_until_ns,
        int(armed),
        blocked,
    )


def map_update_commands(policy: GatewayPolicy, *, window_until_ns: int = 0) -> list[list[str]]:
    """``bpftool`` argv lists writing both directions of ``hwgov_config``."""
    commands = []
    for direction in (DIR_EGRESS, DIR_INGRESS):
        key = direction.to_bytes(4, "little")
        value = dir_config_value(policy, direction, window_until_ns=window_until_ns)
        commands.append(
            ["bpftool", "map", "update", "name", "hwgov_config", "key", "hex", *(f"{b:02x}" for b in key),
             "value", "hex", *(f"{b:02x}" for b in value)]
        )  # fmt: skip
    return commands


def render_script(commands: list[list[str]]) -> str:
    """POSIX shell script for review/deployment (argv elements are validated tokens, no quoting needed)."""
    lines = ["#!/bin/sh", "# Generated by hwgov.interconnect.tc_config - [UNEXECUTED_OFFLINE]", "set -eu"]
    lines += [" ".join(argv) for argv in commands]
    return "\n".join(lines) + "\n"
