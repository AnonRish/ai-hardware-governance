"""Locate and invoke the EDA toolchain (Yosys, SBY, smtbmc, host C++ compiler).

Resolution order for each tool: explicit environment variable, the YoWASP console script living next
to the running interpreter (the project ``.venv``), then the native binary on ``PATH``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path

_YOWASP_NOISE = "Preparing to run"


class ToolchainError(RuntimeError):
    """A required external tool is missing or failed."""


def repo_root() -> Path:
    """Return the repository root (directory containing ``pyproject.toml``)."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").is_file() and (parent / "rtl").is_dir():
            return parent
    raise ToolchainError("repository root not found above " + str(here))


def _scripts_dir() -> Path:
    return Path(sys.executable).resolve().parent


def _find(env_var: str, yowasp_name: str, native_name: str) -> Path:
    explicit = os.environ.get(env_var)
    if explicit:
        path = Path(explicit)
        if path.is_file():
            return path
        raise ToolchainError(f"{env_var}={explicit} does not exist")
    suffix = ".exe" if os.name == "nt" else ""
    candidate = _scripts_dir() / f"{yowasp_name}{suffix}"
    if candidate.is_file():
        return candidate
    which = shutil.which(native_name)
    if which:
        return Path(which)
    raise ToolchainError(f"cannot find {native_name} (or {yowasp_name}); install the 'eda' extra")


@dataclass(frozen=True)
class CxxCompiler:
    """Host C++ compiler description used to build CXXRTL models."""

    kind: str  # "msvc" or "gcc-like"
    command: str  # path to cl.exe wrapper environment (vcvars) or to the c++ driver


@dataclass(frozen=True)
class Toolchain:
    """Resolved tool paths."""

    yosys: Path
    sby: Path
    smtbmc: Path
    witness: Path

    @staticmethod
    @cache
    def discover() -> Toolchain:
        return Toolchain(
            yosys=_find("HWGOV_YOSYS", "yowasp-yosys", "yosys"),
            sby=_find("HWGOV_SBY", "yowasp-sby", "sby"),
            smtbmc=_find("HWGOV_SMTBMC", "yowasp-yosys-smtbmc", "yosys-smtbmc"),
            witness=_find("HWGOV_WITNESS", "yowasp-yosys-witness", "yosys-witness"),
        )

    def run_yosys(self, script: str, cwd: Path, log_name: str = "yosys.log") -> str:
        """Run a Yosys script (passed via a file to avoid quoting issues); return the log text."""
        cwd.mkdir(parents=True, exist_ok=True)
        script_path = cwd / "run.ys"
        script_path.write_text(script, encoding="utf-8")
        proc = subprocess.run(  # noqa: S603 - fixed toolchain executable
            [str(self.yosys), "-q", "-l", log_name, "-s", "run.ys"],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
        )
        log_path = cwd / log_name
        log = log_path.read_text(encoding="utf-8", errors="replace") if log_path.exists() else ""
        stderr = "\n".join(line for line in proc.stderr.splitlines() if _YOWASP_NOISE not in line)
        if proc.returncode != 0:
            raise ToolchainError(f"yosys failed (rc={proc.returncode}) in {cwd}:\n{stderr}\n{log[-4000:]}")
        return log


@cache
def find_cxx_compiler() -> CxxCompiler:
    """Find a C++17 compiler: MSVC via vcvars64.bat on Windows, otherwise c++/g++/clang++."""
    if os.name == "nt":
        explicit = os.environ.get("HWGOV_VCVARS")
        if explicit and Path(explicit).is_file():
            return CxxCompiler("msvc", explicit)
        program_files_x86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
        vswhere = Path(program_files_x86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
        if vswhere.is_file():
            proc = subprocess.run(  # noqa: S603 - fixed tool path
                [str(vswhere), "-all", "-products", "*", "-property", "installationPath"],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in proc.stdout.splitlines():
                vcvars = Path(line.strip()) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                if vcvars.is_file():
                    return CxxCompiler("msvc", str(vcvars))
    for name in ("c++", "g++", "clang++"):
        which = shutil.which(name)
        if which:
            return CxxCompiler("gcc-like", which)
    raise ToolchainError("no C++17 compiler found (need MSVC Build Tools or g++/clang++)")


def compile_shared_library(
    sources: list[Path], include_dirs: list[Path], output: Path, exports: list[str]
) -> None:
    """Compile C++ sources into a shared library exporting the given C symbols."""
    compiler = find_cxx_compiler()
    output.parent.mkdir(parents=True, exist_ok=True)
    if compiler.kind == "msvc":
        def_file = output.with_suffix(".def")
        def_file.write_text("EXPORTS\n" + "".join(f"  {sym}\n" for sym in exports), encoding="ascii")
        includes = " ".join(f'/I"{inc}"' for inc in include_dirs)
        srcs = " ".join(f'"{src}"' for src in sources)
        # /w: the CXXRTL runtime headers (third-party, generated-code support) emit C4293/C4244 noise;
        # warnings policy for *our* sources is enforced by slang/Yosys on the RTL itself.
        cmd = (
            f'call "{compiler.command}" >nul && cl /nologo /O2 /std:c++17 /EHsc /w /LD {includes} {srcs} '
            f'/Fe:"{output}" /link /DEF:"{def_file}"'
        )
        # A literal command line (not a list) is required: list2cmdline would escape the inner quotes
        # as \" which cmd.exe does not understand. `/s /c "..."` makes cmd strip exactly one quote pair.
        proc = subprocess.run(  # noqa: S603 - cmd.exe is required to apply the vcvars environment
            f'cmd.exe /d /s /c "{cmd}"',
            cwd=output.parent,
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )
    else:
        args = [compiler.command, "-O2", "-std=c++17", "-shared", "-fPIC", "-w"]
        args += [f"-I{inc}" for inc in include_dirs]
        args += [str(s) for s in sources] + ["-o", str(output)]
        proc = subprocess.run(args, cwd=output.parent, capture_output=True, text=True, check=False)  # noqa: S603 - discovered compiler, fixed arguments
    if proc.returncode != 0 or not output.exists():
        raise ToolchainError(
            f"C++ build failed for {output.name}:\n{proc.stdout[-6000:]}\n{proc.stderr[-3000:]}"
        )


@dataclass(frozen=True)
class CBuild:
    """Result of a strict C build: the artifact and the compiler's diagnostic text."""

    output: Path
    diagnostics: str

    @property
    def warning_count(self) -> int:
        lowered = self.diagnostics.lower()
        return lowered.count(": warning") + lowered.count(" warning c")


def compile_c(
    sources: list[Path],
    include_dirs: list[Path],
    output: Path,
    *,
    shared: bool = False,
    exports: list[str] | None = None,
) -> CBuild:
    """Compile C11 sources with warnings as errors (MSVC ``/W4 /WX``; gcc/clang ``-Wall -Wextra -Werror``).

    Unlike :func:`compile_shared_library` (third-party CXXRTL runtime, warnings suppressed), this is for
    the project's own C code, so every warning fails the build.
    """
    compiler = find_cxx_compiler()
    output.parent.mkdir(parents=True, exist_ok=True)
    if compiler.kind == "msvc":
        includes = " ".join(f'/I"{inc}"' for inc in include_dirs)
        srcs = " ".join(f'"{src}"' for src in sources)
        link = ""
        if shared:
            def_file = output.with_suffix(".def")
            def_file.write_text(
                "EXPORTS\n" + "".join(f"  {sym}\n" for sym in exports or []), encoding="ascii"
            )
            link = f' /LD /link /DEF:"{def_file}"'
        cmd = (
            f'call "{compiler.command}" >nul 2>&1 && cl /nologo /std:c11 /W4 /WX /O2 {includes} {srcs} '
            f'/Fe:"{output}"{link}'
        )
        proc = subprocess.run(  # noqa: S603 - cmd.exe is required to apply the vcvars environment
            f'cmd.exe /d /s /c "{cmd}"', cwd=output.parent, capture_output=True, text=True, check=False
        )
    else:
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if cc is None:
            raise ToolchainError("no C compiler found")
        args = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]
        args += [f"-I{inc}" for inc in include_dirs]
        args += ["-shared", "-fPIC"] if shared else []
        args += [str(s) for s in sources] + ["-o", str(output)]
        proc = subprocess.run(args, cwd=output.parent, capture_output=True, text=True, check=False)  # noqa: S603 - discovered compiler, fixed arguments
    diagnostics = proc.stdout + proc.stderr
    if proc.returncode != 0 or not output.exists():
        raise ToolchainError(f"C build failed for {output.name}:\n{diagnostics[-6000:]}")
    return CBuild(output, diagnostics)
