#!/usr/bin/env python3
"""Gate runner entry point: ``python tools/verify.py --gate 1`` or ``--gate 2 [--skip-formal|--formal-only]``.

The checks live in ``src/hwgov/gates.py`` (typed and linted with the package); this launcher only puts
``src/`` and the repository root on ``sys.path`` (the package is used in place, not installed).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from hwgov.gates import main  # noqa: E402 - sys.path must point at src/ before the package is importable

if __name__ == "__main__":
    raise SystemExit(main())
