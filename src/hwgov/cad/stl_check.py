"""Independent STL validation: closed, consistently oriented 2-manifold check (no OpenSCAD trust needed).

For a valid solid every undirected edge is shared by exactly two triangles, which traverse it in opposite
directions (each directed edge occurs exactly once). The checker also reports degenerate triangles, the
number of connected shells, the Euler characteristic per shell set, and the enclosed (signed) volume.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

_VERTEX = re.compile(r"^\s*vertex\s+(\S+)\s+(\S+)\s+(\S+)", re.MULTILINE)

Vertex = tuple[float, float, float]


@dataclass
class StlReport:
    path: str
    triangles: int = 0
    vertices: int = 0
    boundary_edges: int = 0
    nonmanifold_edges: int = 0
    misoriented_edges: int = 0
    degenerate_triangles: int = 0
    shells: int = 0
    euler: int = 0
    volume_mm3: float = 0.0
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def _key(v: Vertex) -> Vertex:
    return (round(v[0], 5), round(v[1], 5), round(v[2], 5))


def _find(parent: list[int], i: int) -> int:
    while parent[i] != i:
        parent[i] = parent[parent[i]]
        i = parent[i]
    return i


def check_stl(path: Path) -> StlReport:
    """Validate an ASCII STL file."""
    report = StlReport(str(path))
    coords = [(float(x), float(y), float(z)) for x, y, z in _VERTEX.findall(path.read_text(encoding="ascii"))]
    if not coords or len(coords) % 3:
        report.problems.append("no triangles or truncated facet list")
        return report
    index: dict[Vertex, int] = {}
    tris: list[tuple[int, int, int]] = []
    volume6 = 0.0
    for t in range(0, len(coords), 3):
        a, b, c = (_key(coords[t]), _key(coords[t + 1]), _key(coords[t + 2]))
        ids = tuple(index.setdefault(v, len(index)) for v in (a, b, c))
        if len(set(ids)) < 3:
            report.degenerate_triangles += 1
            continue
        tris.append((ids[0], ids[1], ids[2]))
        volume6 += (
            a[0] * (b[1] * c[2] - b[2] * c[1]) - a[1] * (b[0] * c[2] - b[2] * c[0]) + a[2] * (b[0] * c[1] - b[1] * c[0])
        )
    report.triangles = len(tris)
    report.vertices = len(index)
    report.volume_mm3 = volume6 / 6.0
    directed: Counter[tuple[int, int]] = Counter()
    undirected: dict[tuple[int, int], list[int]] = {}
    for ti, (a_i, b_i, c_i) in enumerate(tris):
        for u, v in ((a_i, b_i), (b_i, c_i), (c_i, a_i)):
            directed[(u, v)] += 1
            undirected.setdefault((min(u, v), max(u, v)), []).append(ti)
    for (u, v), users in undirected.items():
        if len(users) == 1:
            report.boundary_edges += 1
        elif len(users) > 2:
            report.nonmanifold_edges += 1
        elif directed[(u, v)] != 1 or directed[(v, u)] != 1:
            report.misoriented_edges += 1
    parent = list(range(len(tris)))
    for users in undirected.values():
        for other in users[1:]:
            ra, rb = _find(parent, users[0]), _find(parent, other)
            if ra != rb:
                parent[ra] = rb
    report.shells = len({_find(parent, i) for i in range(len(tris))})
    report.euler = report.vertices - len(undirected) + report.triangles
    if report.boundary_edges:
        report.problems.append(f"{report.boundary_edges} boundary (open) edges")
    if report.nonmanifold_edges:
        report.problems.append(f"{report.nonmanifold_edges} non-manifold edges")
    if report.misoriented_edges:
        report.problems.append(f"{report.misoriented_edges} inconsistently oriented edges")
    if report.degenerate_triangles:
        report.problems.append(f"{report.degenerate_triangles} degenerate triangles")
    if report.volume_mm3 <= 0:
        report.problems.append("non-positive enclosed volume (inverted normals)")
    return report
