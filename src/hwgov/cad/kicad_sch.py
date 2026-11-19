"""Deterministic KiCad schematic generator (S-expression, KiCad 8 file format 20231120, read by KiCad 10).

Schematics are described as netlists (components + pin->net maps). The generator places every component on
a 50-mil grid, draws a short wire stub from each connected pin and attaches a local net label to the stub
end, marks unused pins with no-connect flags, and embeds the symbol definitions. A matching project-local
symbol library (``hwgov.kicad_sym``) and ``sym-lib-table`` are emitted so ERC's library checks see the same
symbols. UUIDs are UUIDv5 of stable names, so regeneration is byte-identical.

All pins are electrically ``passive`` in this draft (typed pins and full ERC pin-matrix rules are part of the
EE review listed in FOUNDRY_AND_LAB_HANDOFF.md).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import Path

GRID = 1.27
STUB = 2.54
FILE_VERSION = 20231120
LIB = "hwgov"
_NS = uuid.UUID("6f1d2c6e-0b55-4c6a-9a51-6c8b1b2d7e10")


def _uid(*parts: str) -> str:
    return str(uuid.uuid5(_NS, "/".join(parts)))


def _q(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _mm(value: float) -> str:
    rounded = round(value, 4)
    return f"{rounded:g}"


@dataclass(frozen=True)
class PinDef:
    """Pin connection point (symbol coordinates, mm, Y up) and direction from that point toward the body."""

    number: str
    name: str
    x: float
    y: float
    angle: int


@dataclass(frozen=True)
class SymbolDef:
    name: str
    ref_prefix: str
    description: str
    body: tuple[float, float, float, float]
    pins: tuple[PinDef, ...]


def _two_pin_vertical(name: str, prefix: str, desc: str, names: tuple[str, str] = ("~", "~")) -> SymbolDef:
    return SymbolDef(
        name,
        prefix,
        desc,
        (-1.016, -2.54, 1.016, 2.54),
        (PinDef("1", names[0], 0, 5.08, 270), PinDef("2", names[1], 0, -5.08, 90)),
    )


def _box(name: str, prefix: str, desc: str, left: list[str], right: list[str], half_w: float = 7.62) -> SymbolDef:
    rows = max(len(left), len(right))
    top = (rows - 1) * 2.54 / 2
    top = round(top / GRID) * GRID
    pins: list[PinDef] = []
    number = 1
    for i, pin_name in enumerate(left):
        pins.append(PinDef(str(number), pin_name, -half_w - 2.54, top - i * 2.54, 0))
        number += 1
    for i, pin_name in enumerate(right):
        pins.append(PinDef(str(number), pin_name, half_w + 2.54, top - i * 2.54, 180))
        number += 1
    return SymbolDef(name, prefix, desc, (-half_w, -top - 2.54, half_w, top + 2.54), tuple(pins))


def _connector(n: int) -> SymbolDef:
    pins = tuple(PinDef(str(i + 1), f"P{i + 1}", -5.08, (n - 1) * 1.27 - i * 2.54, 0) for i in range(n))
    top = (n - 1) * 1.27
    return SymbolDef(f"Conn_{n}", "J", f"{n}-pin connector", (-2.54, -top - 2.54, 2.54, top + 2.54), pins)


SYMBOLS: dict[str, SymbolDef] = {
    "R": _two_pin_vertical("R", "R", "Resistor"),
    "C": _two_pin_vertical("C", "C", "Capacitor"),
    "F": _two_pin_vertical("F", "F", "Fuse"),
    "D": _two_pin_vertical("D", "D", "Diode (1 = anode, 2 = cathode)", ("A", "K")),
    "D_TVS": _two_pin_vertical("D_TVS", "D", "Unidirectional TVS (1 = anode, 2 = cathode)", ("A", "K")),
    "BATT": _two_pin_vertical("BATT", "BT", "Backup battery (1 = +, 2 = -)", ("+", "-")),
    "OPTO": _box("OPTO", "U", "Optocoupler (LED A/K, transistor C/E)", ["A", "K"], ["C", "E"], 5.08),
    "COMP": _box("COMP", "U", "Comparator, open-drain output", ["IN+", "IN-", "V-"], ["OUT", "V+"], 5.08),
    "LATCH": _box(
        "LATCH", "U", "Set/reset latch: Q rises and stays high once S_N is pulled low; R clears", ["S_N", "R", "GND"],
        ["Q", "VCC"], 5.08,
    ),
    "DCDC": _box("DCDC", "PS", "Isolated DC-DC converter (galvanic barrier)", ["VIN+", "VIN-"], ["VOUT+", "VOUT-"]),
    "VREF": _box("VREF", "U", "Voltage reference", ["IN", "GND"], ["OUT"], 5.08),
    "IDEAL_DIODE": _box("IDEAL_DIODE", "U", "Ideal-diode OR-ing controller", ["IN", "GND"], ["OUT"], 5.08),
}
for _n in (2, 3, 4, 5, 6):
    SYMBOLS[f"Conn_{_n}"] = _connector(_n)


def _symbol_body(sym: SymbolDef, lib_prefix: str) -> list[str]:
    x1, y1, x2, y2 = sym.body
    lines = [
        f"(symbol {_q(lib_prefix + sym.name)}",
        "  (pin_names (offset 0.508))",
        "  (exclude_from_sim no) (in_bom yes) (on_board yes)",
        f'  (property "Reference" {_q(sym.ref_prefix)} (at 0 {_mm(y2 + 1.27)} 0) (effects (font (size 1.27 1.27))))',
        f'  (property "Value" {_q(sym.name)} (at 0 {_mm(y1 - 1.27)} 0) (effects (font (size 1.27 1.27))))',
        '  (property "Footprint" "" (at 0 0 0) (effects (font (size 1.27 1.27)) hide))',
        '  (property "Datasheet" "~" (at 0 0 0) (effects (font (size 1.27 1.27)) hide))',
        f'  (property "Description" {_q(sym.description)} (at 0 0 0) (effects (font (size 1.27 1.27)) hide))',
        f"  (symbol {_q(sym.name + '_0_1')}",
        f"    (rectangle (start {_mm(x1)} {_mm(y1)}) (end {_mm(x2)} {_mm(y2)})"
        " (stroke (width 0.254) (type default)) (fill (type background)))",
        "  )",
        f"  (symbol {_q(sym.name + '_1_1')}",
    ]
    for pin in sym.pins:
        lines.append(
            f"    (pin passive line (at {_mm(pin.x)} {_mm(pin.y)} {pin.angle}) (length 2.54)"
            f" (name {_q(pin.name)} (effects (font (size 1.016 1.016))))"
            f" (number {_q(pin.number)} (effects (font (size 1.016 1.016)))))"
        )
    lines += ["  )", ")"]
    return lines


def symbol_library() -> str:
    """The project-local `hwgov.kicad_sym` library text."""
    out = [f"(kicad_symbol_lib (version {FILE_VERSION}) (generator \"hwgov\") (generator_version \"1.0\")"]
    for name in sorted(SYMBOLS):
        out += ["  " + line for line in _symbol_body(SYMBOLS[name], "")]
    out.append(")")
    return "\n".join(out) + "\n"


SYM_LIB_TABLE = (
    "(sym_lib_table\n  (version 7)\n"
    '  (lib (name "hwgov")(type "KiCad")(uri "${KIPRJMOD}/hwgov.kicad_sym")(options "")(descr "hwgov drafts"))\n'
    ")\n"
)


@dataclass(frozen=True)
class Component:
    ref: str
    symbol: str
    value: str
    x: float
    y: float
    nets: dict[str, str | None]  # pin number -> net name (None = intentionally unconnected)


@dataclass(frozen=True)
class Schematic:
    name: str
    title: str
    description: str
    components: tuple[Component, ...]


def _check(s: Schematic) -> None:
    uses: dict[str, int] = {}
    for comp in s.components:
        sym = SYMBOLS[comp.symbol]
        numbers = {p.number for p in sym.pins}
        if set(comp.nets) != numbers:
            raise ValueError(f"{s.name}:{comp.ref} must map exactly pins {sorted(numbers)}")
        for coord in (comp.x, comp.y):
            if abs(coord / 2.54 - round(coord / 2.54)) > 1e-6:
                raise ValueError(f"{s.name}:{comp.ref} not on the 100-mil placement grid")
        for net in comp.nets.values():
            if net is not None:
                uses[net] = uses.get(net, 0) + 1
    singles = [net for net, count in uses.items() if count < 2]
    if singles:
        raise ValueError(f"{s.name}: nets with a single connection: {singles}")


def render_schematic(s: Schematic) -> str:
    """Render one schematic to KiCad S-expression text (deterministic)."""
    _check(s)
    root = _uid(s.name, "root")
    out = [
        "(kicad_sch",
        f"  (version {FILE_VERSION}) (generator \"hwgov\") (generator_version \"1.0\")",
        f"  (uuid {_q(root)})",
        '  (paper "A3")',
        f"  (title_block (title {_q(s.title)}) (rev \"DRAFT\") (company \"hwgov reference repository\")",
        '    (comment 1 "STATUS: DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW")',
        f"    (comment 2 {_q(s.description)}))",
        "  (lib_symbols",
    ]
    for name in sorted({c.symbol for c in s.components}):
        out += ["    " + line for line in _symbol_body(SYMBOLS[name], LIB + ":")]
    out.append("  )")
    out.append(
        f'  (text "STATUS: DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW" (exclude_from_sim no) (at 20.32 20.32 0)'
        f" (effects (font (size 2.54 2.54)) (justify left bottom)) (uuid {_q(_uid(s.name, 'status'))}))"
    )
    for comp in s.components:
        sym = SYMBOLS[comp.symbol]
        ident = _uid(s.name, comp.ref)
        x1, y1, x2, y2 = sym.body
        out += [
            f"  (symbol (lib_id {_q(LIB + ':' + sym.name)}) (at {_mm(comp.x)} {_mm(comp.y)} 0) (unit 1)",
            "    (exclude_from_sim no) (in_bom yes) (on_board yes) (dnp no)",
            f"    (uuid {_q(ident)})",
            f'    (property "Reference" {_q(comp.ref)} (at {_mm(comp.x)} {_mm(comp.y - y2 - 1.27)} 0)'
            " (effects (font (size 1.27 1.27))))",
            f'    (property "Value" {_q(comp.value)} (at {_mm(comp.x)} {_mm(comp.y - y1 + 1.27)} 0)'
            " (effects (font (size 1.27 1.27))))",
            f'    (property "Footprint" "" (at {_mm(comp.x)} {_mm(comp.y)} 0) (effects (font (size 1.27 1.27)) hide))',
            f'    (property "Datasheet" "~" (at {_mm(comp.x)} {_mm(comp.y)} 0) (effects (font (size 1.27 1.27)) hide))',
            f'    (property "Description" {_q(sym.description)} (at {_mm(comp.x)} {_mm(comp.y)} 0)'
            " (effects (font (size 1.27 1.27)) hide))",
        ]
        out += [f"    (pin {_q(p.number)} (uuid {_q(_uid(s.name, comp.ref, 'pin', p.number))}))" for p in sym.pins]
        out += [
            f"    (instances (project {_q(s.name)} (path {_q('/' + root)} (reference {_q(comp.ref)}) (unit 1))))",
            "  )",
        ]
        for pin in sym.pins:
            px, py = comp.x + pin.x, comp.y - pin.y  # symbol Y-up -> sheet Y-down
            net = comp.nets[pin.number]
            if net is None:
                out.append(f"  (no_connect (at {_mm(px)} {_mm(py)}) (uuid {_q(_uid(s.name, comp.ref, 'nc', pin.number))}))")
                continue
            # Stub away from the body: opposite of the pin's direction toward the body.
            dx, dy = {0: (-STUB, 0.0), 180: (STUB, 0.0), 90: (0.0, STUB), 270: (0.0, -STUB)}[pin.angle]
            ex, ey = px + dx, py + dy
            label_angle = {0: 180, 180: 0, 90: 270, 270: 90}[pin.angle]
            justify = "right bottom" if label_angle in (180, 270) else "left bottom"
            out.append(
                f"  (wire (pts (xy {_mm(px)} {_mm(py)}) (xy {_mm(ex)} {_mm(ey)})) (stroke (width 0) (type default))"
                f" (uuid {_q(_uid(s.name, comp.ref, 'wire', pin.number))}))"
            )
            out.append(
                f"  (label {_q(net)} (at {_mm(ex)} {_mm(ey)} {label_angle}) (fields_autoplaced yes)"
                f" (effects (font (size 1.27 1.27)) (justify {justify}))"
                f" (uuid {_q(_uid(s.name, comp.ref, 'label', pin.number))}))"
            )
    out += ['  (sheet_instances (path "/" (page "1")))', ")"]
    return "\n".join(out) + "\n"


def project_file(name: str) -> str:
    return '{\n  "meta": {\n    "filename": "' + name + '.kicad_pro",\n    "version": 1\n  }\n}\n'


def write_project(s: Schematic, out_dir: Path) -> Path:
    """Write the schematic, its project file, the symbol library and the library table into ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "hwgov.kicad_sym").write_text(symbol_library(), encoding="utf-8")
    (out_dir / "sym-lib-table").write_text(SYM_LIB_TABLE, encoding="utf-8")
    (out_dir / f"{s.name}.kicad_pro").write_text(project_file(s.name), encoding="utf-8")
    sch = out_dir / f"{s.name}.kicad_sch"
    sch.write_text(render_schematic(s), encoding="utf-8")
    return sch
