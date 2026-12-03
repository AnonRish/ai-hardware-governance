# Gate 1 results

Generated 2026-11-26T22:14:42+00:00 by `python tools/verify.py --gate 1`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate1.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| slang | `pyslang -Weverything (hwgov.eda.lint) on every RTL top` | PASS | 38 tops, 0 errors, 0 warnings | 19.3 |
| yosys_generic | `yowasp-yosys synth + check -assert + no-latch` | PASS | 33 tops, 0 failing, 0 warnings | 1839.5 |
| yosys_xilinx | `yowasp-yosys synth_xilinx -family xc7` | PASS | 7 tops, 0 failing, 0 warnings | 1027.1 |
| ruff_check | `python -m ruff check src tests tools` | PASS | rc=0; All checks passed! | 1.2 |
| ruff_format | `python -m ruff format --check src tests tools` | PASS | rc=0; 168 files already formatted | 1.3 |
| mypy | `python -m mypy src tests tools/verify.py` | PASS | rc=0; 173 files clean | 8.4 |
| cargo_build | `cargo build --release` | PASS | rc=0; 0 warnings | 133.2 |
| cargo_build_no_std | `cargo build --release --no-default-features --lib` | PASS | rc=0; 0 warnings | 12.7 |
| cargo_clippy | `cargo clippy --all-targets -- -D warnings` | PASS | rc=0; 0 warnings | 83.2 |
| cargo_fmt | `cargo fmt --check` | PASS | rc=0; 0 warnings | 3.0 |
| gatesim_build | `cargo build --release --offline (tools/gatesim)` | PASS | rc=0; 0 warnings | 20.0 |
| gatesim_clippy | `cargo clippy --all-targets --offline -- -D warnings (tools/gatesim)` | PASS | rc=0; 0 warnings | 7.7 |
| gatesim_fmt | `cargo fmt --check (tools/gatesim)` | PASS | rc=0; 0 warnings | 1.9 |
| msvc_c | `cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c` | PASS | 2 translation units, 0 warnings | 34.4 |
| openscad | `openscad --hardwarnings -o <model>.stl + STL validator` | PASS | 3/3 models render cleanly as valid solids | 173.5 |
| kicad_erc | `kicad-cli sch erc --severity-all + netlist export/compare` | PASS | 3/3 schematics clean, 0 ERC violations | 24.9 |
