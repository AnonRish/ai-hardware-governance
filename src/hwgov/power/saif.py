"""Switching activity: VCD (IEEE 1364 §18) to SAIF (Switching Activity Interchange Format 2.0) and back.

``vcd_activity`` reads a two-state VCD (as written by the CXXRTL VCD recorder: ``$var wire <width> <id>
<name>`` declarations, ``#<time>`` stamps, scalar ``0<id>`` / ``1<id>`` and vector ``b<bits> <id>`` changes)
and returns, for every bit of every declared net, the SAIF quantities over the observed duration:

* ``T0`` / ``T1`` - time spent at logic 0 / 1 (in timescale units),
* ``TC`` - toggle count (0->1 and 1->0 transitions),
* ``TX`` / ``IG`` - time at X and glitch count, always 0 here: the simulation is two-state and zero-delay.

Nets declared under several names with one identifier (aliases) are reported once per name, as SAIF does.
``write_saif`` / ``read_saif`` serialise that as a flat ``(INSTANCE <top> (NET ...))`` SAIF file; bit ``i`` of
a vector ``n`` is the SAIF net ``n[i]``. Every count is an exact integer.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True)
class BitActivity:
    t0: int
    t1: int
    tc: int


@dataclass(frozen=True)
class Activity:
    """Per-bit activity of a design over ``duration`` timescale units starting at ``start``."""

    design: str
    start: int
    duration: int
    timescale: str
    nets: Mapping[str, BitActivity]  # SAIF net name ("n" for 1-bit nets, "n[i]" for bit i of a vector)

    def toggles(self) -> int:
        return sum(a.tc for a in self.nets.values())


class VcdError(ValueError):
    pass


_VAR = re.compile(rb"\$var\s+\S+\s+(\d+)\s+(\S+)\s+(\S+)(?:\s+\[[^\]]*\])?\s+\$end")
_TIMESCALE = re.compile(rb"\$timescale\s+(\d+)\s*([a-z]+)\s+\$end")


@dataclass
class _Var:
    width: int
    names: list[str]
    value: int = -1  # -1: no value yet
    last: list[int] = field(default_factory=list)  # per bit: time of the last change
    t1: list[int] = field(default_factory=list)
    tc: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.last, self.t1, self.tc = [0] * self.width, [0] * self.width, [0] * self.width

    def change(self, value: int, time: int) -> None:
        if self.value < 0:  # the first value: every bit starts here
            self.value = value
            self.last[:] = [time] * self.width
            return
        old, diff, i = self.value, self.value ^ value, 0
        while diff:
            if diff & 1:
                if (old >> i) & 1:
                    self.t1[i] += time - self.last[i]
                self.last[i] = time
                self.tc[i] += 1
            diff >>= 1
            i += 1
        self.value = value


def _parse_header(header: bytes) -> tuple[str, dict[bytes, _Var]]:
    ts = _TIMESCALE.search(header)
    timescale = f"{ts.group(1).decode()}{ts.group(2).decode()}" if ts else "1ns"
    variables: dict[bytes, _Var] = {}
    for width, ident, name in _VAR.findall(header):
        w = int(width)
        known = variables.get(ident)
        if known is None:
            variables[ident] = _Var(w, [name.decode()])
        elif known.width != w:
            raise VcdError(f"identifier {ident!r} declared with two widths")
        else:
            known.names.append(name.decode())
    if not variables:
        raise VcdError("no variables")
    return timescale, variables


def _changes(body: bytes) -> Iterator[tuple[int, bytes | None, int]]:
    """``(time, identifier, value)`` per value change and ``(time, None, 0)`` per time stamp."""
    tokens = iter(body.split())
    time = 0
    for raw in tokens:
        c = raw[0]
        if c == 35:  # '#'
            time = int(raw[1:])
            yield time, None, 0
        elif c in (48, 49):  # scalar '0' / '1'
            yield time, raw[1:], c - 48
        elif c in (98, 66):  # vector 'b' / 'B'; the identifier is the next token
            try:
                value = int(raw[1:], 2)
            except ValueError as exc:
                raise VcdError(f"not a two-state vector value: {raw[:24]!r}") from exc
            yield time, next(tokens), value
        elif c != 36:  # '$dumpvars' / '$end' / ... markers are skipped
            raise VcdError(f"unsupported VCD token {raw[:24]!r}")


def vcd_activity(vcd: bytes, design: str, end: int | None = None) -> Activity:
    """Per-bit T0 / T1 / TC of every declared net from the first time stamp to ``end`` (default: the last time
    stamp + 1, i.e. the last sampled state is held for one unit). With ``end`` equal to the last time stamp,
    the last sample only closes the window: its transitions count, its value adds no time."""
    head_end = vcd.find(b"$enddefinitions")
    if head_end < 0:
        raise VcdError("no $enddefinitions")
    timescale, variables = _parse_header(vcd[:head_end])
    start: int | None = None
    time = 0
    for time, ident, value in _changes(vcd[vcd.index(b"$end", head_end + len(b"$enddefinitions")) + 4 :]):
        if start is None:
            start = time
        if ident is None:
            continue
        var = variables.get(ident)
        if var is None:
            raise VcdError(f"undeclared identifier {ident!r}")
        var.change(value, time)
    if start is None:
        raise VcdError("no value changes")
    stop = time + 1 if end is None else end
    if stop < time:
        raise VcdError("end must not be before the last time stamp")
    nets: dict[str, BitActivity] = {}
    for var in variables.values():
        if var.value < 0:
            raise VcdError(f"{var.names[0]} never received a value")
        for i in range(var.width):
            ones = var.t1[i] + ((stop - var.last[i]) if (var.value >> i) & 1 else 0)
            act = BitActivity(stop - start - ones, ones, var.tc[i])
            for name in var.names:
                key = name if var.width == 1 else f"{name}[{i}]"
                if nets.get(key, act) != act:
                    raise VcdError(f"net {key} declared twice with different activity")
                nets[key] = act
    return Activity(design, start, stop - start, timescale, nets)


def write_saif(activity: Activity) -> str:
    """SAIF 2.0, backward direction, one flat instance."""
    unit = re.fullmatch(r"(\d+)([a-z]+)", activity.timescale)
    if not unit:
        raise ValueError(f"unsupported timescale {activity.timescale!r}")
    lines = [
        "(SAIFILE",
        '(SAIFVERSION "2.0")',
        '(DIRECTION "backward")',
        f'(DESIGN "{activity.design}")',
        '(VENDOR "hwgov")',
        '(PROGRAM_NAME "hwgov-saif")',
        '(VERSION "1")',
        "(DIVIDER / )",
        f"(TIMESCALE {unit.group(1)} {unit.group(2)})",
        f"(DURATION {activity.duration})",
        f"(INSTANCE {activity.design}",
        "  (NET",
    ]
    for name in sorted(activity.nets):
        a = activity.nets[name]
        lines.append(f"    ({_saif_name(name)} (T0 {a.t0}) (T1 {a.t1}) (TX 0) (TC {a.tc}) (IG 0))")
    lines += ["  )", ")", ")"]
    return "\n".join(lines) + "\n"


def _saif_name(name: str) -> str:
    # SAIF identifiers: escape bit-select brackets and anything else outside [A-Za-z0-9_].
    return "".join(ch if (ch.isascii() and ch.isalnum()) or ch == "_" else "\\" + ch for ch in name)


_SAIF_NET = re.compile(
    r"\(((?:\\.|[A-Za-z0-9_])+) \(T0 (\d+)\) \(T1 (\d+)\) \(TX (\d+)\) \(TC (\d+)\) \(IG (\d+)\)\)"
)


def read_saif(text: str) -> Activity:
    """Inverse of :func:`write_saif` (checks T0 + T1 + TX = DURATION for every net)."""
    design = re.search(r'\(DESIGN "([^"]*)"\)', text)
    duration = re.search(r"\(DURATION (\d+)\)", text)
    timescale = re.search(r"\(TIMESCALE (\d+) ([a-z]+)\)", text)
    if not (design and duration and timescale):
        raise ValueError("not a hwgov SAIF file")
    total = int(duration.group(1))
    nets: dict[str, BitActivity] = {}
    for name, t0, t1, tx, tc, _ig in _SAIF_NET.findall(text):
        if int(t0) + int(t1) + int(tx) != total:
            raise ValueError(f"{name}: T0 + T1 + TX != DURATION")
        nets[re.sub(r"\\(.)", r"\1", name)] = BitActivity(int(t0), int(t1), int(tc))
    return Activity(design.group(1), 0, total, timescale.group(1) + timescale.group(2), nets)


def bits_by_net(activity: Activity, netnames: Mapping[str, Iterable[int | str]]) -> dict[int, BitActivity]:
    """Map SAIF nets onto netlist bit ids (Yosys JSON ``netnames``: name -> bits, LSB first). Aliases of one
    bit must agree."""
    out: dict[int, BitActivity] = {}
    for name, bits in netnames.items():
        bit_list = list(bits)
        for i, bit in enumerate(bit_list):
            if not isinstance(bit, int):
                continue  # a constant driver
            act = activity.nets.get(name if len(bit_list) == 1 else f"{name}[{i}]")
            if act is None:
                continue
            prev = out.get(bit)
            if prev is not None and prev != act:
                raise ValueError(f"aliases of bit {bit} disagree ({name})")
            out[bit] = act
    return out
