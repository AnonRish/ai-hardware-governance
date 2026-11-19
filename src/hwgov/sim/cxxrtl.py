"""Build Yosys CXXRTL models of RTL tops and drive them from Python through the CXXRTL C API.

The model is elaborated by Yosys from the same SystemVerilog sources that are linted, synthesized
and formally verified, compiled to a shared library by the host C++ compiler, then loaded with
``ctypes``. Builds are cached under ``build/cxxrtl/<top>-<digest>`` keyed on every input that can
change the result (sources, parameters, defines, this harness, the Yosys binary).
"""

from __future__ import annotations

import ctypes
import hashlib
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import TracebackType

from hwgov.sim.toolchain import Toolchain, ToolchainError, compile_shared_library, repo_root

# Bump whenever the Yosys script or the compile recipe below changes (part of the build cache key).
_BUILD_RECIPE = "cxxrtl-recipe-1: read_verilog -sv -noautowire; hierarchy; proc; flatten; opt_clean; capi"

_EXPORTS = [
    "cxxrtl_design_create",
    "cxxrtl_create",
    "cxxrtl_destroy",
    "cxxrtl_eval",
    "cxxrtl_commit",
    "cxxrtl_step",
    "cxxrtl_get_parts",
]


class _CxxrtlObject(ctypes.Structure):
    """Mirror of ``struct cxxrtl_object`` from ``cxxrtl/capi/cxxrtl_capi.h``."""

    _fields_ = (
        ("type", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("width", ctypes.c_size_t),
        ("lsb_at", ctypes.c_size_t),
        ("depth", ctypes.c_size_t),
        ("zero_at", ctypes.c_size_t),
        ("curr", ctypes.POINTER(ctypes.c_uint32)),
        ("next", ctypes.POINTER(ctypes.c_uint32)),
        ("outline", ctypes.c_void_p),
        ("attrs", ctypes.c_void_p),
    )


def _param_literal(value: int | str) -> str:
    return str(value) if isinstance(value, int) else value


def build_cxxrtl_model(
    top: str,
    sources: Sequence[Path],
    parameters: Mapping[str, int | str] | None = None,
    defines: Sequence[str] = (),
    build_root: Path | None = None,
) -> Path:
    """Elaborate ``top`` from ``sources`` with Yosys, emit CXXRTL C++, compile, return the library path."""
    params = dict(sorted((parameters or {}).items()))
    root = build_root or (repo_root() / "build" / "cxxrtl")
    toolchain = Toolchain.discover()

    digest = hashlib.sha256()
    digest.update(top.encode())
    for name, value in params.items():
        digest.update(f"{name}={_param_literal(value)};".encode())
    for define in defines:
        digest.update(f"-D{define};".encode())
    for src in sources:
        digest.update(src.name.encode())
        digest.update(src.read_bytes())
    digest.update(_BUILD_RECIPE.encode())
    digest.update(str(toolchain.yosys).encode())
    work = root / f"{top}-{digest.hexdigest()[:16]}"
    suffix = {"win32": ".dll", "darwin": ".dylib"}.get(sys.platform, ".so")
    library = work / f"{top}_model{suffix}"
    if library.exists():
        return library

    work.mkdir(parents=True, exist_ok=True)
    define_args = " ".join(f"-D{d}" for d in defines)
    files = " ".join(f'"{src.as_posix()}"' for src in sources)
    chparams = " ".join(f"-chparam {name} {_param_literal(value)}" for name, value in params.items())
    script = (
        f"read_verilog -sv -noautowire {define_args} {files}\n"
        f"hierarchy -check -top {top} {chparams}\n"
        "proc\nflatten\nopt_clean\n"
        "write_cxxrtl model.cc\n"
    )
    toolchain.run_yosys(script, work, log_name="cxxrtl_build.log")
    unit = work / "unit.cc"
    unit.write_text('#include "model.cc"\n#include <cxxrtl/capi/cxxrtl_capi.cc>\n', encoding="ascii")
    include = _cxxrtl_include_dir(toolchain)
    compile_shared_library([unit], [include, work], library, _EXPORTS)
    return library


def _cxxrtl_include_dir(toolchain: Toolchain) -> Path:
    candidates = [
        toolchain.yosys.parent.parent / "Lib" / "site-packages" / "yowasp_yosys" / "share",
        toolchain.yosys.parent.parent / "share" / "yosys",
    ]
    try:
        import yowasp_yosys  # noqa: PLC0415 - optional dependency

        candidates.insert(0, Path(yowasp_yosys.__file__).parent / "share")
    except ImportError:
        pass
    for base in candidates:
        runtime = base / "include" / "backends" / "cxxrtl" / "runtime"
        if (runtime / "cxxrtl" / "cxxrtl.h").is_file():
            return runtime
    raise ToolchainError("CXXRTL runtime headers not found")


class CxxrtlSimulator:
    """Cycle-based driver for a compiled CXXRTL model.

    ``poke`` stages a new value on an input, ``step`` settles combinational logic, and ``tick``
    produces full clock cycles (falling then rising edge) on the configured clock input.
    """

    def __init__(self, library: Path, clock: str = "clk") -> None:
        self._dll = ctypes.CDLL(str(library))
        self._dll.cxxrtl_design_create.restype = ctypes.c_void_p
        self._dll.cxxrtl_create.restype = ctypes.c_void_p
        self._dll.cxxrtl_create.argtypes = [ctypes.c_void_p]
        self._dll.cxxrtl_destroy.argtypes = [ctypes.c_void_p]
        self._dll.cxxrtl_step.argtypes = [ctypes.c_void_p]
        self._dll.cxxrtl_step.restype = ctypes.c_size_t
        self._dll.cxxrtl_get_parts.restype = ctypes.POINTER(_CxxrtlObject)
        self._dll.cxxrtl_get_parts.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        handle = self._dll.cxxrtl_create(self._dll.cxxrtl_design_create())
        if not handle:
            raise ToolchainError("cxxrtl_create returned NULL")
        self._handle: int | None = handle
        self._objects: dict[str, _CxxrtlObject] = {}
        self._clock = clock
        self.cycles = 0

    def __enter__(self) -> CxxrtlSimulator:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if self._handle is not None:
            self._dll.cxxrtl_destroy(self._handle)
            self._handle = None

    def _obj(self, name: str) -> _CxxrtlObject:
        cached = self._objects.get(name)
        if cached is not None:
            return cached
        if self._handle is None:
            raise ToolchainError("simulator already closed")
        parts = ctypes.c_size_t(0)
        ptr = self._dll.cxxrtl_get_parts(self._handle, name.encode(), ctypes.byref(parts))
        if not ptr:
            raise KeyError(f"no such signal in model: {name!r}")
        if parts.value != 1:
            raise ToolchainError(f"signal {name!r} is split into {parts.value} parts (unsupported)")
        obj: _CxxrtlObject = ptr.contents
        self._objects[name] = obj
        return obj

    def width(self, name: str) -> int:
        return int(self._obj(name).width)

    def peek(self, name: str, index: int = 0) -> int:
        """Read the current value of a signal (or memory word ``index``) as an unsigned integer."""
        obj = self._obj(name)
        chunks = (obj.width + 31) // 32
        base = index * chunks
        value = 0
        for i in range(chunks):
            value |= int(obj.curr[base + i]) << (32 * i)
        return value

    def peek_signed(self, name: str) -> int:
        width = self.width(name)
        value = self.peek(name)
        return value - (1 << width) if value >> (width - 1) else value

    def poke(self, name: str, value: int) -> None:
        """Stage ``value`` on an input (masked to the signal width)."""
        obj = self._obj(name)
        width = int(obj.width)
        masked = value & ((1 << width) - 1)
        target = obj.next if obj.next else obj.curr
        for i in range((width + 31) // 32):
            target[i] = (masked >> (32 * i)) & 0xFFFFFFFF

    def step(self) -> None:
        if self._handle is None:
            raise ToolchainError("simulator already closed")
        self._dll.cxxrtl_step(self._handle)

    def tick(self, cycles: int = 1) -> None:
        """Advance ``cycles`` full clock periods (clock low, settle, clock high, settle, re-settle).

        The extra settle after the rising edge re-evaluates combinational logic from the freshly
        committed flip-flop state, so every output read after ``tick`` reflects the post-edge values
        (CXXRTL can otherwise report combinationally derived outputs one evaluation late).
        """
        for _ in range(cycles):
            self.poke(self._clock, 0)
            self.step()
            self.poke(self._clock, 1)
            self.step()
            self.step()
            self.cycles += 1

    def wait_for(self, name: str, value: int = 1, max_cycles: int = 1_000_000) -> int:
        """Tick until ``name == value``; return the number of cycles waited."""
        for waited in range(max_cycles):
            if self.peek(name) == value:
                return waited
            self.tick()
        raise TimeoutError(f"{name} did not become {value} within {max_cycles} cycles")
