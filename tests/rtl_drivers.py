"""Reusable cycle-level drivers for valid/ready streams on CXXRTL models."""

from __future__ import annotations

from hwgov.sim import CxxrtlSimulator


def pulse(sim: CxxrtlSimulator, name: str) -> None:
    """Assert a one-cycle strobe on ``name``."""
    sim.poke(name, 1)
    sim.tick()
    sim.poke(name, 0)


def stream_bytes(
    sim: CxxrtlSimulator,
    data: bytes | list[int],
    *,
    valid: str,
    payload: str,
    last: str,
    ready: str,
    max_stall: int = 10_000,
) -> int:
    """Push ``data`` through a valid/ready port, marking the final item with ``last``.

    Returns the number of cycles spent. A beat transfers on the rising edge of a cycle in which
    ``valid`` and ``ready`` are both high (``ready`` is sampled after combinational settling).
    """
    cycles = 0
    items = list(data)
    index = 0
    stall = 0
    while index < len(items):
        sim.poke(valid, 1)
        sim.poke(payload, items[index])
        sim.poke(last, int(index == len(items) - 1))
        sim.step()
        accepted = sim.peek(ready) == 1
        sim.tick()
        cycles += 1
        if accepted:
            index += 1
            stall = 0
        else:
            stall += 1
            if stall > max_stall:
                raise TimeoutError(f"{ready} stayed low for {max_stall} cycles at item {index}")
    sim.poke(valid, 0)
    sim.poke(last, 0)
    return cycles
