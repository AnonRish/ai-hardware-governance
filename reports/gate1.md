# Gate 1 results

Generated 2026-11-25T17:46:55+00:00 by `python tools/verify.py --gate 1`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate1.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| slang | `pyslang -Weverything (hwgov.eda.lint) on every RTL top` | PASS | 30 tops, 0 errors, 0 warnings | 49.9 |
| yosys_generic | `yowasp-yosys synth + check -assert + no-latch` | PASS | 25 tops, 0 failing, 0 warnings | 1005.2 |
| yosys_xilinx | `yowasp-yosys synth_xilinx -family xc7` | PASS | 7 tops, 0 failing, 0 warnings | 528.4 |
| ruff_check | `python -m ruff check src tests tools` | PASS | rc=0; All checks passed! | 2.5 |
| ruff_format | `python -m ruff format --check src tests tools` | PASS | rc=0; 129 files already formatted | 0.8 |
| mypy | `python -m mypy src tests tools/verify.py` | PASS | rc=0; 134 files clean | 8.2 |
| cargo_build | `cargo build --release` | PASS | rc=0; 0 warnings | 118.2 |
| cargo_build_no_std | `cargo build --release --no-default-features --lib` | PASS | rc=0; 0 warnings | 8.5 |
| cargo_clippy | `cargo clippy --all-targets -- -D warnings` | PASS | rc=0; 0 warnings | 79.6 |
| cargo_fmt | `cargo fmt --check` | PASS | rc=0; 0 warnings | 4.4 |
| msvc_c | `cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c` | PASS | 2 translation units, 0 warnings | 18.6 |
| openscad | `openscad --hardwarnings -o <model>.stl + STL validator` | PASS | 3/3 models render cleanly as valid solids | 96.8 |
| kicad_erc | `kicad-cli sch erc --severity-all + netlist export/compare` | PASS | 3/3 schematics clean, 0 ERC violations | 26.2 |
