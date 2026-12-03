# Gate 1 results

Generated 2026-11-26T03:27:22+00:00 by `python tools/verify.py --gate 1`. Status values come from the
tools' own output; full logs are in `reports/logs/`, parsed counts in `reports/gate1.json`.

| Check | Command | Status | Observed | Seconds |
|---|---|---|---|---|
| slang | `pyslang -Weverything (hwgov.eda.lint) on every RTL top` | PASS | 33 tops, 0 errors, 0 warnings | 31.9 |
| yosys_generic | `yowasp-yosys synth + check -assert + no-latch` | PASS | 28 tops, 0 failing, 0 warnings | 1528.9 |
| yosys_xilinx | `yowasp-yosys synth_xilinx -family xc7` | PASS | 7 tops, 0 failing, 0 warnings | 693.9 |
| ruff_check | `python -m ruff check src tests tools` | PASS | rc=0; All checks passed! | 3.3 |
| ruff_format | `python -m ruff format --check src tests tools` | PASS | rc=0; 143 files already formatted | 2.2 |
| mypy | `python -m mypy src tests tools/verify.py` | PASS | rc=0; 148 files clean | 10.7 |
| cargo_build | `cargo build --release` | PASS | rc=0; 0 warnings | 118.3 |
| cargo_build_no_std | `cargo build --release --no-default-features --lib` | PASS | rc=0; 0 warnings | 9.1 |
| cargo_clippy | `cargo clippy --all-targets -- -D warnings` | PASS | rc=0; 0 warnings | 261.7 |
| cargo_fmt | `cargo fmt --check` | PASS | rc=0; 0 warnings | 4.4 |
| msvc_c | `cl /std:c11 /W4 /WX netgw/test_tb_core.c netgw/tb_dll.c` | PASS | 2 translation units, 0 warnings | 67.7 |
| openscad | `openscad --hardwarnings -o <model>.stl + STL validator` | PASS | 3/3 models render cleanly as valid solids | 115.3 |
| kicad_erc | `kicad-cli sch erc --severity-all + netlist export/compare` | PASS | 3/3 schematics clean, 0 ERC violations | 33.2 |
