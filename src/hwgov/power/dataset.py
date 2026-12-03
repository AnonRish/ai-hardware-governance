"""Calibration windows: attested counters and gate-level energy of the same activity (ARCHITECTURE.md §18).

For one (profile, seed) the instruction stream (``hwgov.power.workloads``) runs twice, cycle for cycle:

* on the RTL of ``act_node`` (CXXRTL): the tile with its ACT1 receipt unit. A receipt is requested at the
  first cycle of the window and one right after its last cycle; both are read over the receipt port,
  verified under K_tel and differenced (``hwgov.power.receipt``). These are the only counters used.
* on the synthesized gate-level netlist of ``act_tile`` (``tools/gatesim``): the VCD of the window's pre-edge
  samples becomes SAIF, and ``specs/power_model.json`` turns the SAIF into the window's energy - the
  simulation's ground truth.

Every output of the tile is compared between the two in every cycle, and each receipt's counters must equal
the netlist's counters in the cycle it was taken, so a calibration window is also an RTL-versus-netlist
co-simulation. A ``hidden`` stream adds the energy of a second, unmetered netlist on the same supply rail
(Test #23, disguised training): its counters are never reported.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, replace
from fractions import Fraction
from pathlib import Path

from hwgov.eda.manifest import RtlTop
from hwgov.power import gatesim, receipt
from hwgov.power.gatelevel import GateNetlist, synthesize
from hwgov.power.model import (
    EnergyBreakdown,
    NetlistPower,
    PowerSpec,
    load_spec,
    netlist_power,
    window_energy,
)
from hwgov.power.saif import bits_by_net
from hwgov.power.tile_model import COUNTERS, TileInputs
from hwgov.power.workloads import Profile, warmup, window
from hwgov.sim import CxxrtlSimulator, build_cxxrtl_model
from hwgov.sim.toolchain import repo_root

WINDOW_CYCLES = 1024
RECEIPT_TAIL = 1200  # idle cycles after the window for the closing receipt's MAC to complete
K_TEL = bytes(range(0x40, 0x60))
CHIP_ID = hashlib.sha256(b"hwgov act_tile calibration chip").digest()
AUTH_ID = 0x0102_0304_0506_0708
TILE_INPUTS = (
    "rst_n",
    "exec_en",
    "op_valid",
    "op_code",
    "op_addr",
    "op_data",
    "fo_ready",
    "fi_valid",
    "fi_data",
)


@dataclass(frozen=True)
class Window:
    profile: str  # the auditor's label of the reference run (reported, never a model input)
    seed: int
    split: str  # "train" | "heldout" | "scenario:<name>"
    declared: str  # the workload class the operator declared for the window
    counters: dict[str, int]  # ACT1 receipt delta (verified)
    energy: EnergyBreakdown  # gate-level ground truth of everything on the rail (fJ)
    hidden_energy: Fraction  # the part of ``energy`` drawn by an unmetered netlist (0 if none)

    @property
    def cycles(self) -> int:
        return self.counters["total_cycles"]

    def to_json(self) -> dict[str, object]:
        e = self.energy
        return {
            "profile": self.profile,
            "seed": self.seed,
            "split": self.split,
            "declared": self.declared,
            "counters": self.counters,
            "energy": {
                "cycles": e.cycles,
                "switching": str(e.switching),
                "clock": str(e.clock),
                "leakage": str(e.leakage),
            },
            "hidden_energy": str(self.hidden_energy),
        }

    @classmethod
    def from_json(cls, raw: dict[str, object]) -> Window:
        e = raw["energy"]
        assert isinstance(e, dict)
        counters = raw["counters"]
        assert isinstance(counters, dict)
        energy = EnergyBreakdown(
            int(e["cycles"]), Fraction(e["switching"]), Fraction(e["clock"]), Fraction(e["leakage"])
        )
        return cls(
            str(raw["profile"]),
            int(str(raw["seed"])),
            str(raw["split"]),
            str(raw["declared"]),
            {str(k): int(v) for k, v in counters.items()},
            energy,
            Fraction(str(raw["hidden_energy"])),
        )


def tile_sources() -> list[Path]:
    return [repo_root() / "rtl" / "compute" / "act_tile.sv"]


def node_top() -> RtlTop:
    from hwgov.eda.manifest import rtl_top  # noqa: PLC0415 - avoid a cycle at import time

    return rtl_top("act_node")


class Rig:
    """The netlist, its power model and the RTL node, built once."""

    def __init__(
        self,
        work: Path | None = None,
        *,
        spec_path: Path | None = None,
        tile: Sequence[Path] | None = None,
        node: RtlTop | None = None,
    ) -> None:
        self.work = work or repo_root() / "build" / "power"
        self.spec_path = spec_path or repo_root() / "specs" / "power_model.json"
        self.netlist: GateNetlist = synthesize("act_tile", list(tile or tile_sources()))
        self.spec: PowerSpec = load_spec(self.spec_path)
        loaded = self.netlist.load()
        modules = loaded["modules"]
        assert isinstance(modules, dict)
        self.module = modules["act_tile"]
        self.power: NetlistPower = netlist_power(loaded, "act_tile", self.spec)
        exported = gatesim.export_netlist(loaded, "act_tile")
        if exported.inputs != TILE_INPUTS:
            raise ValueError(f"unexpected tile inputs {exported.inputs}")
        self.gates_path = self.work / f"act_tile-{self.netlist.digest[:16]}.gates"
        if not self.gates_path.exists():
            self.work.mkdir(parents=True, exist_ok=True)
            self.gates_path.write_text(exported.text, encoding="ascii")
        self.node_library = build_cxxrtl_model("act_node", (node or node_top()).paths())

    def digest(self) -> str:
        """Cache key of the calibration set: the netlist, the power model and the code that makes windows."""
        here = Path(__file__).parent
        code = b"".join(
            (here / f).read_bytes() for f in ("workloads.py", "dataset.py", "model.py", "receipt.py")
        )
        return hashlib.sha256(self.netlist.digest.encode() + self.spec_path.read_bytes() + code).hexdigest()[
            :16
        ]


def _row(i: TileInputs) -> list[int]:
    return [int(i.rst_n), int(i.exec_en), int(i.op_valid), i.op_code, i.op_addr, i.op_data, int(i.fo_ready),
            int(i.fi_valid), i.fi_data]  # fmt: skip


@dataclass(frozen=True)
class GateBinding:
    """A tile behind one node's lease gate: the gate's ``exec_en`` in every window cycle, and the identity the
    node's ACT1 receipts carry (its chip ID, its firmware's telemetry key, its current lease)."""

    exec_en: tuple[bool, ...]
    chip_id: bytes
    k_tel: bytes
    authorization_id: int


def _stream(
    profile: Profile, seed: int, cycles: int, exec_en: Sequence[bool] | None = None
) -> tuple[list[TileInputs], int]:
    reset = [TileInputs(rst_n=False), TileInputs(rst_n=False)]
    head = reset + warmup(profile, seed)
    body = window(profile, seed, cycles)
    if exec_en is not None:  # the gate's enable: an operation offered in a disabled cycle is not taken
        body = [replace(r, exec_en=r.exec_en and en) for r, en in zip(body, exec_en, strict=True)]
    tail = [TileInputs() for _ in range(RECEIPT_TAIL)]
    return head + body + tail, len(head)


def _gate_energy(
    rig: Rig, rows: Sequence[TileInputs], first: int, cycles: int, work: Path, *, keep_vcd: bool = False
) -> tuple[EnergyBreakdown, list[tuple[int, ...]]]:
    """Simulate the netlist; the window's energy from its pre-edge VCD samples ``first .. first + cycles`` via
    SAIF (kept in ``work``). The VCD itself (10-50 MB) is deleted, or kept gzip-compressed as evidence."""
    vcd, names, trace = gatesim.run(
        rig.gates_path, TILE_INPUTS, [_row(r) for r in rows], work, samples=(first, first + cycles)
    )
    assert vcd is not None
    activity = gatesim.saif(vcd, "act_tile", work / "window.saif", end=first + cycles)
    netnames = rig.module["netnames"]
    assert isinstance(netnames, dict)
    bits = bits_by_net(activity, {n: v["bits"] for n, v in netnames.items()})
    energy = window_energy(rig.power, bits, cycles)
    if keep_vcd:
        with vcd.open("rb") as src, gzip.open(work / "window.vcd.gz", "wb", compresslevel=6) as dst:
            shutil.copyfileobj(src, dst)
    vcd.unlink()
    if names[: len(_OUTPUTS)] != _OUTPUTS:
        raise ValueError(f"unexpected tile outputs {names}")
    return energy, trace


_OUTPUTS = ("op_ready", "fo_valid", "fo_data", "fi_ready", "clk_gate_en", *COUNTERS)


def _read_receipt(sim: CxxrtlSimulator) -> tuple[bytes, bytes]:
    body = bytearray()
    for addr in range(120):
        sim.poke("rcpt_raddr", addr)
        sim.step()
        body.append(sim.peek("rcpt_rdata"))
    return bytes(body), sim.peek("rcpt_tag").to_bytes(32, "big")


def _rtl_receipts(
    rig: Rig,
    rows: Sequence[TileInputs],
    first: int,
    cycles: int,
    gate_trace: list[tuple[int, ...]],
    *,
    chip_id: bytes = CHIP_ID,
    k_tel: bytes = K_TEL,
    auth_id: int = AUTH_ID,
) -> dict[str, int]:
    """Drive act_node with the same stream; compare every tile output with the netlist; return the verified
    ACT1 delta of the window."""
    requests = {first, first + cycles}
    receipts: list[receipt.ActivityReceipt] = []
    snapshots: list[int] = []
    with CxxrtlSimulator(rig.node_library) as sim:
        sim.poke("chip_id_i", int.from_bytes(chip_id, "big"))
        sim.poke("authorization_id", auth_id)
        for c, r in enumerate(rows):
            for name, value in zip(TILE_INPUTS, _row(r), strict=True):
                sim.poke(name, value)
            provision = c == 2  # first cycle out of reset: K_tel over the in-enclosure key bus
            sim.poke("key_open", int(provision))
            sim.poke("key_we", int(provision))
            sim.poke("key_wdata", int.from_bytes(k_tel, "big"))
            sim.poke("key_zeroize", 0)
            sim.poke("rcpt_req", int(c in requests))
            if c in requests:
                if sim.peek("rcpt_busy"):
                    raise RuntimeError("receipt unit still busy at a window boundary")
                snapshots.append(c)
            sim.tick()
            got = tuple(sim.peek(n) for n in _OUTPUTS)
            if got != gate_trace[c][: len(_OUTPUTS)]:
                raise AssertionError(f"cycle {c}: RTL {got} != netlist {gate_trace[c][: len(_OUTPUTS)]}")
            if sim.peek("rcpt_done"):
                if not sim.peek("rcpt_valid"):
                    raise RuntimeError("receipt MAC failed")
                body, tag = _read_receipt(sim)
                receipts.append(receipt.verify(body, tag, k_tel))
    if len(receipts) != 2:
        raise RuntimeError(f"expected 2 receipts, got {len(receipts)} (tail too short?)")
    for snap, rec in zip(snapshots, receipts, strict=True):
        netlist_counters = gate_trace[snap - 1][len(_OUTPUTS) - len(COUNTERS) : len(_OUTPUTS)]
        if tuple(rec.counters[n] for n in COUNTERS) != netlist_counters:
            raise AssertionError(f"receipt at cycle {snap} disagrees with the netlist's counters")
        if rec.chip_id != chip_id or rec.authorization_id != auth_id or rec.mac_lanes != 4:
            raise AssertionError("receipt header fields")
    return receipt.delta(receipts[0], receipts[1])


def default_declaration(profile: Profile) -> str:
    """What an honest operator declares: the profile's class; a mixed stream may contain capabilities work and
    is therefore declared CAPABILITIES_RND (PAI Supplement C: capabilities by default)."""
    return Profile.CAPABILITIES_RND.value if profile is Profile.MIXED else profile.value


def measure(
    rig: Rig,
    profile: Profile,
    seed: int,
    split: str,
    *,
    declared: str | None = None,
    hidden: Profile | None = None,
    cycles: int = WINDOW_CYCLES,
    keep_vcd: bool = False,
    gate: GateBinding | None = None,
) -> Window:
    """One window: ``hidden`` adds an unmetered netlist running that profile on the same rail; ``gate`` puts
    the tile behind a node's lease gate (its enable in every window cycle, its identity in the receipts)."""
    if gate is not None and len(gate.exec_en) != cycles:
        raise ValueError("the gate binding needs one exec_en value per window cycle")
    rows, first = _stream(profile, seed, cycles, gate.exec_en if gate else None)
    work = rig.work / "windows" / f"{split.replace(':', '_')}-{profile.value}-{seed}"
    energy, trace = _gate_energy(rig, rows, first, cycles, work, keep_vcd=keep_vcd)
    if gate is None:
        counters = _rtl_receipts(rig, rows, first, cycles, trace)
    else:
        counters = _rtl_receipts(
            rig,
            rows,
            first,
            cycles,
            trace,
            chip_id=gate.chip_id,
            k_tel=gate.k_tel,
            auth_id=gate.authorization_id,
        )
    if counters["total_cycles"] != cycles:
        raise AssertionError("the receipts do not bracket the window")
    hidden_energy = Fraction(0)
    if hidden is not None:
        h_rows, h_first = _stream(hidden, seed + 1_000_000, cycles)
        h_energy, _ = _gate_energy(rig, h_rows, h_first, cycles, work / "hidden", keep_vcd=keep_vcd)
        hidden_energy = h_energy.total
        energy = EnergyBreakdown(
            cycles,
            energy.switching + h_energy.switching,
            energy.clock + h_energy.clock,
            energy.leakage + h_energy.leakage,
        )
    label = declared or default_declaration(profile)
    return Window(profile.value, seed, split, label, counters, energy, hidden_energy)


TRAIN_SEEDS = tuple(range(1, 11))
HELDOUT_SEEDS = tuple(range(101, 111))


def calibration_set(rig: Rig | None = None) -> list[Window]:
    """Train and held-out windows of every profile (cached on the netlist, power model and generator code)."""
    rig = rig or Rig()
    cache = rig.work / f"calibration-{rig.digest()}.json"
    if cache.exists():
        return [Window.from_json(w) for w in json.loads(cache.read_text(encoding="utf-8"))]
    windows = [
        measure(rig, profile, seed, split, keep_vcd=seed == TRAIN_SEEDS[0])  # one VCD per profile as evidence
        for split, seeds in (("train", TRAIN_SEEDS), ("heldout", HELDOUT_SEEDS))
        for profile in Profile
        for seed in seeds
    ]
    cache.write_text(json.dumps([w.to_json() for w in windows], indent=1), encoding="utf-8")
    return windows
