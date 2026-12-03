# Gate 1 results

Generated 2026-11-26T17:14:00+00:00 by `python tools/verify.py --gate 1`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate1.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| slang | `pyslang -Weverything (hwgov.eda.lint) on every RTL top` | PASS | 35 tops, 0 errors, 0 warnings | 120.9 |
| yosys_generic | `yowasp-yosys synth + check -assert + no-latch` | PASS | 30 tops, 0 failing, 0 warnings | 1604.8 |
| yosys_xilinx | `yowasp-yosys synth_xilinx -family xc7` | PASS | 7 tops, 0 failing, 0 warnings | 529.2 |
| ruff_check | `python -m ruff check src tests tools` | PASS | rc=0; All checks passed! | 1.8 |
| ruff_format | `python -m ruff format --check src tests tools` | PASS | rc=0; 158 files already formatted | 1.2 |
| mypy | `python -m mypy src tests tools/verify.py` | PASS | rc=0; 163 files clean | 6.4 |
| cargo_build | `cargo build --release` | PASS | rc=0; 0 warnings | 85.0 |
| cargo_build_no_std | `cargo build --release --no-default-features --lib` | PASS | rc=0; 0 warnings | 7.5 |
| cargo_clippy | `cargo clippy --all-targets -- -D warnings` | PASS | rc=0; 0 warnings | 58.0 |
| cargo_fmt | `cargo fmt --check` | PASS | rc=0; 0 warnings | 2.1 |
| gatesim_build | `cargo build --release --offline (tools/gatesim)` | PASS | rc=0; 0 warnings | 16.3 |
| gatesim_clippy | `cargo clippy --all-targets --offline -- -D warnings (tools/gatesim)` | PASS | rc=0; 0 warnings | 16.9 |
| gatesim_fmt | `cargo fmt --check (tools/gatesim)` | PASS | rc=0; 0 warnings | 7.5 |
| msvc_c | `cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c` | PASS | 2 translation units, 0 warnings | 52.2 |
| openscad | `openscad --hardwarnings -o <model>.stl + STL validator` | PASS | 3/3 models render cleanly as valid solids | 167.0 |
| kicad_erc | `kicad-cli sch erc --severity-all + netlist export/compare` | PASS | 3/3 schematics clean, 0 ERC violations | 30.9 |
