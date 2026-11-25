#!/usr/bin/env bash
# verify_all.sh — run every verification step of the repository from scratch, fail-fast, with a full log.
#
#   Gate 0  toolchain inventory (what is installed is recorded; nothing is assumed); then the build caches
#           (CXXRTL models, synthesis, formal work dirs, the C self-test, cargo artifacts) are removed
#   Gate 1  build / lint / synthesis / CAD cleanliness: slang -Weverything on every RTL top, Yosys generic and
#           Xilinx synthesis, ruff check + format, mypy --strict, cargo build (std + no_std), clippy -D warnings,
#           cargo fmt, MSVC /W4 /WX, OpenSCAD, KiCad ERC   -> 0 errors, 0 warnings or the script stops
#   Lint+   verilator --lint-only -Wall and iverilog -g2012 -Wall *when installed*, on the same 30 tops as the
#           slang lint (both AWIC builds, generated HWIC tops, audit fixtures). Any diagnostic fails the step,
#           including Icarus "sorry" notes that leave its exit code 0. Absent tools are recorded as
#           [UNEXECUTED_OFFLINE] (set HWGOV_REQUIRE_VERILATOR=1 to make their absence fatal)
#   Gate 2  pytest (all suites incl. CXXRTL co-simulation and the Python -> Rust -> RTL end-to-end chain),
#           cargo test (incl. golden vectors), the native C self-test, every SymbiYosys prove + cover task,
#           and the adversarial checklist 1-24 mapped onto the observed results
#
# Every command is echoed with a UTC timestamp before it runs; all output goes to reports/verify_all.log as well
# as the terminal. The gate runner writes reports/gate{1,2}.{json,md} and per-check logs under reports/logs/.
#
# Interpreter: $HWGOV_PYTHON, else .venv/bin/python, else .venv/Scripts/python.exe (from WSL this drives the
# Windows toolchain: CXXRTL is compiled with MSVC there), else python3.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p reports
LOG="reports/verify_all.log"
: > "$LOG"
exec > >(tee -a "$LOG") 2>&1

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
section() { printf '\n==== [%s] %s ====\n' "$(stamp)" "$*"; }
run() {
    printf '[%s] $ %s\n' "$(stamp)" "$*"
    "$@"
    printf '[%s] exit 0: %s\n' "$(stamp)" "$1"
}

if [ -n "${HWGOV_PYTHON:-}" ]; then
    PY="$HWGOV_PYTHON"
elif [ -x .venv/bin/python ]; then
    PY=.venv/bin/python
elif [ -f .venv/Scripts/python.exe ]; then
    PY=.venv/Scripts/python.exe
else
    PY="$(command -v python3)"
fi

# Inline Python: the package is used in place (src/ on sys.path), output normalised to LF for bash.
pyq() { "$PY" -c "import sys; sys.path[:0] = ['src', '.']; $1" | tr -d '\r'; }
# Lint+ covers the same tops as Gate 1's slang lint (production tops, generated HWIC tops, audit fixtures),
# addressed by index so that two configurations of one module (awic_top with and without AWIC_DFT_BUILD) are
# both linted. One argument per line for verilator or iverilog: top, defines, parameters, repository files.
LINT_TABLE="(*RTL_TOPS, *HWIC_GENERATED, *AUDIT_FIXTURES)"
LINT_IMPORT="from hwgov.eda.manifest import AUDIT_FIXTURES, HWIC_GENERATED, RTL_TOPS"
rtl_args() {
    pyq "
$LINT_IMPORT
from hwgov.sim.toolchain import repo_root
t, r = $LINT_TABLE[$1], repo_root()
if '$2' == 'verilator':
    print('--top-module')
    print(t.name)
    prefix = '-G'
else:
    print('-s')
    print(t.name)
    prefix = '-P' + t.name + '.'
[print('-D' + d) for d in t.defines]
[print(prefix + f'{k}={v}') for k, v in sorted(t.parameters.items())]
[print(p.relative_to(r).as_posix()) for p in t.paths()]
"
}

section "Gate 0: toolchain inventory"
printf 'repository: %s\npython: %s\n' "$ROOT" "$PY"
run "$PY" --version
for tool in verilator iverilog yosys sby z3 boolector bitwuzla cargo rustc pytest mypy ruff kicad-cli openscad \
        playwright; do
    if path="$(command -v "$tool" 2>/dev/null)"; then
        printf '  %-11s %s\n' "$tool" "$path"
    else
        printf '  %-11s not on PATH\n' "$tool"
    fi
done
run "$PY" -c "import pyslang, yowasp_yosys, z3, cryptography, jsonschema; print('python EDA/crypto stack importable')"

section "From scratch: remove build caches (HWGOV_KEEP_BUILD=1 keeps them)"
if [ "${HWGOV_KEEP_BUILD:-0}" != "1" ]; then
    run rm -rf build/cxxrtl build/synth build/formal build/netgw
    run "$PY" -c "import subprocess; subprocess.run(['cargo', 'clean'], cwd='firmware/flexheg', check=True)"
else
    echo "build caches kept (HWGOV_KEEP_BUILD=1): CXXRTL models, synthesis and cargo artifacts may be reused"
fi

section "Gate 1: build, lint, synthesis and CAD (0 errors, 0 warnings)"
run "$PY" tools/verify.py --gate 1

section "Lint+: Verilator and Icarus (when installed)"
# A clean run prints nothing (verilator --quiet drops its statistics report). Verilator -Wall already exits
# non-zero on any warning, but Icarus reports some diagnostics ("sorry: ..." notes) with exit code 0, so for
# both tools any output at all is a failure. Each run is also kept as reports/logs/lintplus_<tool>_<top>.log.
lint_clean() {
    local log="$1" out rc=0
    shift
    printf '[%s] $ %s\n' "$(stamp)" "$*"
    out="$("$@" 2>&1)" || rc=$?
    printf '%s' "$out" > "$log"
    if [ "$rc" -ne 0 ] || [ -n "$out" ]; then
        printf '%s\n' "$out"
        printf '[%s] FAIL (exit %s, %s line(s) of diagnostics): %s\n' "$(stamp)" "$rc" \
            "$(printf '%s\n' "$out" | wc -l)" "$1"
        return 1
    fi
    printf '[%s] exit 0, no diagnostics: %s\n' "$(stamp)" "$1"
}
# "<index> <label>" per top; the label (name plus defines) names the log file.
mapfile -t LINT_TOPS < <(pyq "
$LINT_IMPORT
for i, t in enumerate($LINT_TABLE):
    print(i, '+'.join((t.name, *t.defines)))
")
echo "${#LINT_TOPS[@]} tops"
mkdir -p reports/logs
if command -v verilator >/dev/null 2>&1; then
    run verilator --version
    for entry in "${LINT_TOPS[@]}"; do
        mapfile -t args < <(rtl_args "${entry%% *}" verilator)
        lint_clean "reports/logs/lintplus_verilator_${entry#* }.log" verilator --quiet --lint-only -Wall "${args[@]}"
    done
elif [ "${HWGOV_REQUIRE_VERILATOR:-0}" = "1" ]; then
    echo "verilator required (HWGOV_REQUIRE_VERILATOR=1) but not installed"
    exit 1
else
    echo "[UNEXECUTED_OFFLINE] verilator --lint-only -Wall: verilator is not installed on this host;"
    echo "                     slang -Weverything (Gate 1) is the strict SystemVerilog lint that ran."
fi
if command -v iverilog >/dev/null 2>&1; then
    iv_version="$(iverilog -V 2>&1 || true)"   # -V prints each component's licence; keep the first line
    printf 'iverilog: %s\n' "${iv_version%%$'\n'*}"
    for entry in "${LINT_TOPS[@]}"; do
        mapfile -t args < <(rtl_args "${entry%% *}" iverilog)
        lint_clean "reports/logs/lintplus_iverilog_${entry#* }.log" iverilog -g2012 -Wall -o /dev/null "${args[@]}"
    done
elif [ "${HWGOV_REQUIRE_VERILATOR:-0}" = "1" ]; then
    echo "iverilog required (HWGOV_REQUIRE_VERILATOR=1) but not installed"
    exit 1
else
    echo "[UNEXECUTED_OFFLINE] iverilog -g2012 -Wall: iverilog is not installed on this host."
fi

section "Gate 2: simulation, end-to-end, formal (prove + cover) and adversarial checklist"
run "$PY" tools/verify.py --gate 2

section "Summary"
run "$PY" -c "
import json
for gate in (1, 2):
    doc = json.load(open(f'reports/gate{gate}.json', encoding='utf-8'))
    checks = doc['checks']
    bad = [c['name'] for c in checks if c['status'] != 'PASS']
    print(f'gate {gate}: {len(checks) - len(bad)}/{len(checks)} checks PASS' + (f'; failing {bad}' if bad else ''))
    assert not bad
"
printf '[%s] verify_all: every executed check passed (see reports/gate1.md, reports/gate2.md)\n' "$(stamp)"
