"""CAD drafts: OpenSCAD renders (warnings fatal) + independent STL validation; KiCad ERC + exact netlists."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

import pytest

from hwgov.cad.kicad import design_connectivity, erc, netlist_connectivity
from hwgov.cad.kicad_designs import DESIGNS
from hwgov.cad.kicad_sch import Component, Schematic, render_schematic
from hwgov.cad.openscad import DRAFT_TAG, EXPECTED_SHELLS, SCAD_MODELS, render
from hwgov.cad.stl_check import check_stl
from hwgov.sim import repo_root

CUBE = [
    ((0, 0, 0), (0, 1, 0), (1, 1, 0)),
    ((0, 0, 0), (1, 1, 0), (1, 0, 0)),  # bottom (normal -z)
    ((0, 0, 1), (1, 0, 1), (1, 1, 1)),
    ((0, 0, 1), (1, 1, 1), (0, 1, 1)),  # top (+z)
    ((0, 0, 0), (1, 0, 0), (1, 0, 1)),
    ((0, 0, 0), (1, 0, 1), (0, 0, 1)),  # front (-y)
    ((0, 1, 0), (0, 1, 1), (1, 1, 1)),
    ((0, 1, 0), (1, 1, 1), (1, 1, 0)),  # back (+y)
    ((0, 0, 0), (0, 0, 1), (0, 1, 1)),
    ((0, 0, 0), (0, 1, 1), (0, 1, 0)),  # left (-x)
    ((1, 0, 0), (1, 1, 0), (1, 1, 1)),
    ((1, 0, 0), (1, 1, 1), (1, 0, 1)),  # right (+x)
]


def _write_stl(path: Path, triangles: Sequence[Sequence[tuple[int, int, int]]]) -> Path:
    lines = ["solid t"]
    for tri in triangles:
        lines += ["facet normal 0 0 0", "outer loop"]
        lines += [f"vertex {x} {y} {z}" for x, y, z in tri]
        lines += ["endloop", "endfacet"]
    lines.append("endsolid t")
    path.write_text("\n".join(lines), encoding="ascii")
    return path


def test_stl_checker_accepts_a_closed_cube(tmp_path: Path) -> None:
    report = check_stl(_write_stl(tmp_path / "cube.stl", CUBE))
    assert report.ok, report.problems
    assert report.shells == 1 and report.euler == 2 and abs(report.volume_mm3 - 1.0) < 1e-9


def test_stl_checker_rejects_open_flipped_and_degenerate_meshes(tmp_path: Path) -> None:
    assert "boundary" in " ".join(check_stl(_write_stl(tmp_path / "open.stl", CUBE[:-1])).problems)
    flipped = [CUBE[0][::-1], *CUBE[1:]]
    assert "oriented" in " ".join(check_stl(_write_stl(tmp_path / "flip.stl", flipped)).problems)
    inverted = [tri[::-1] for tri in CUBE]
    assert "volume" in " ".join(check_stl(_write_stl(tmp_path / "inv.stl", inverted)).problems)
    degenerate = [*CUBE, ((0, 0, 0), (0, 0, 0), (1, 0, 0))]
    assert "degenerate" in " ".join(check_stl(_write_stl(tmp_path / "deg.stl", degenerate)).problems)


@pytest.mark.slow
@pytest.mark.parametrize("model", SCAD_MODELS)
def test_openscad_drafts_render_as_valid_solids(model: str) -> None:
    result = render(model)
    assert result.returncode == 0, result.log[-2000:]
    assert result.warnings == []
    assert result.stl is not None and result.stl.ok, result.stl.problems if result.stl else "no STL"
    assert result.stl.shells == EXPECTED_SHELLS[model]


def test_every_cad_source_carries_the_draft_tag() -> None:
    sources = list((repo_root() / "cad" / "openscad").glob("*.scad"))
    sources += list((repo_root() / "cad" / "kicad").rglob("*.kicad_sch"))
    assert len(sources) == 6
    for source in sources:
        assert DRAFT_TAG in source.read_text(encoding="utf-8"), source.name


@pytest.mark.parametrize("design", DESIGNS, ids=[d.name for d in DESIGNS])
def test_kicad_erc_clean_and_netlist_matches_design(design: Schematic) -> None:
    result = erc(design)
    assert result.returncode == 0, result.log[-2000:]
    assert result.violations == []
    assert result.netlist_ok, result.connectivity_mismatches
    assert result.nets == len(design_connectivity(design))


def test_schematic_generation_is_deterministic() -> None:
    for design in DESIGNS:
        assert render_schematic(design) == render_schematic(design)


def test_generator_refuses_single_connection_nets_and_bad_pin_maps() -> None:
    lonely = Schematic("t", "t", "t", (Component("R1", "R", "1k", 25.4, 25.4, {"1": "A", "2": "B"}),))
    with pytest.raises(ValueError, match="single connection"):
        render_schematic(lonely)
    wrong_pins = Schematic("t", "t", "t", (Component("R1", "R", "1k", 25.4, 25.4, {"1": "A"}),))
    with pytest.raises(ValueError, match="must map exactly"):
        render_schematic(wrong_pins)
    off_grid = Schematic("t", "t", "t", (Component("R1", "R", "1k", 25.0, 25.4, {"1": "A", "2": "A"}),))
    with pytest.raises(ValueError, match="grid"):
        render_schematic(off_grid)


def test_netlist_parser_against_known_text() -> None:
    text = (
        '(export (version "E") (nets (net (code "1") (name "/VCC") (class "Default")'
        ' (node (ref "R1") (pin "1") (pintype "passive")) (node (ref "C1") (pin "2") (pintype "passive")))))'
    )
    assert netlist_connectivity(text) == {"VCC": {("R1", "1"), ("C1", "2")}}
