"""Bit-precise SMT-LIB2 checks of the governance contracts (ARCHITECTURE.md §16.4, specs/gov_contracts.json).

The same block machines as ``formal/contracts/GovContracts.lean`` (gate, one Guaranteeable Memory region,
network logger, composed boundary), here over 64-bit bit-vectors with the RTL's widths and wrap-around, so the
checks also catch overflow that Lean's unbounded naturals cannot see (the logger's saturation guard exists for
exactly that reason). Every check is a file in ``formal/contracts/smt/`` with an ``; expect:`` header:

* ``*_init``     Init -> Inv                                   (expect unsat of the negation)
* ``*_step``     Inv /\\ Trans -> Inv'                          (consecution: k = 1 induction)
* ``*_<prop>``   Inv -> property                               (safety)
* ``sys_mmio_noninterference``  two copies of every host input that agree on the warm reset give the same gate
  state (expect unsat of a difference)
* ``sys_cover``  a bounded unrolling from power-up in which z3 must find a trace of authorise -> compute ->
  write -> release -> zeroize -> reassign to another tenant -> renew, plus a frame logged and released
  (expect sat)

The files are generated deterministically by :func:`write_all` (and checked for freshness by the tests) and
run by :func:`run_check` through the ``z3 -smt2 -in`` executable (``tools/z3shim``: libz3's own SMT-LIB2
interpreter).
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from hwgov.sim.toolchain import repo_root

BOOL = "Bool"
BV3 = "(_ BitVec 3)"
BV2 = "(_ BitVec 2)"
BV8 = "(_ BitVec 8)"
BV64 = "(_ BitVec 64)"
MAX64 = "#xffffffffffffffff"

Env = Mapping[str, str]  # logical name -> SMT identifier


def c64(n: int) -> str:
    return f"(_ bv{n} 64)"


def c3(n: int) -> str:
    return f"(_ bv{n} 3)"


def and_(*xs: str) -> str:
    return xs[0] if len(xs) == 1 else f"(and {' '.join(xs)})"


def or_(*xs: str) -> str:
    return xs[0] if len(xs) == 1 else f"(or {' '.join(xs)})"


def not_(x: str) -> str:
    return f"(not {x})"


def imp(a: str, b: str) -> str:
    return f"(=> {a} {b})"


def eq(a: str, b: str) -> str:
    return f"(= {a} {b})"


def ne(a: str, b: str) -> str:
    return f"(distinct {a} {b})"


def ite(cnd: str, a: str, b: str) -> str:
    return f"(ite {cnd} {a} {b})"


def chain(cases: list[tuple[str, str]], default: str) -> str:
    """Priority if-else chain: the first true condition selects its value."""
    out = default
    for cnd, val in reversed(cases):
        out = ite(cnd, val, out)
    return out


def ule(a: str, b: str) -> str:
    return f"(bvule {a} {b})"


def add1(a: str) -> str:
    return f"(bvadd {a} {c64(1)})"


def sub1(a: str) -> str:
    return f"(bvsub {a} {c64(1)})"


# ---------------------------------------------------------------------------------------------------
# Block machines: each maps (state env, input env) to next-state expressions, plus Init and Inv
# ---------------------------------------------------------------------------------------------------

BOOT, KEYLOAD, STALLED, AUTH, FUSED = (c3(k) for k in range(5))
L_IDLE, L_RX, L_HASH, L_LOG, L_TX, L_DROP, L_HALT = (c3(k) for k in range(7))


@dataclass(frozen=True)
class Machine:
    name: str
    state: dict[str, str]
    inputs: dict[str, str]
    init: Callable[[Env], str]
    inv: Callable[[Env], str]
    next: Callable[[Env, Env], dict[str, str]]


# --- lease gate (cycle_lease_core) ------------------------------------------------------------------

GATE_STATE = {
    "st": BV3,
    "rem": BV64,
    "quota": BV64,
    "alloc": BV64,
    "capAlloc": BV64,
    "used": BV64,
    "capUsed": BV64,
    "tq": BOOL,
    "fu": BOOL,
    "fl": BOOL,
}
GATE_INPUTS = {
    "rst": BOOL,
    "trip": BOOL,
    "sus": BOOL,
    "floorWe": BOOL,
    "keyLock": BOOL,
    "lsome": BOOL,
    "lok": BOOL,
    "cyc": BV64,
    "q": BV64,
    "wlValid": BOOL,
    "wlClass": BV3,
}


def g_fused(s: Env) -> str:
    return or_(s["tq"], s["fu"])


def g_ce(s: Env, i: Env) -> str:
    return and_(not_(i["rst"]), eq(s["st"], AUTH), ne(s["rem"], c64(0)), not_(i["trip"]), not_(g_fused(s)))


def is_cap(c: str) -> str:
    return f"(bvuge {c} {c3(5)})"


def g_ee(s: Env, i: Env) -> str:
    return and_(g_ce(s, i), i["wlValid"], or_(not_(is_cap(i["wlClass"])), ne(s["quota"], c64(0))))


def g_cx(s: Env, i: Env) -> str:
    return and_(g_ee(s, i), is_cap(i["wlClass"]))


def g_acc(s: Env, i: Env) -> str:
    return and_(
        i["lsome"],
        not_(i["rst"]),
        i["lok"],
        ne(i["cyc"], c64(0)),
        ule(i["q"], i["cyc"]),
        or_(eq(s["st"], STALLED), eq(s["st"], AUTH)),
        not_(i["trip"]),
        not_(i["sus"]),
        not_(g_fused(s)),
    )


def gate_next(s: Env, i: Env) -> dict[str, str]:
    rst, tf = i["rst"], or_(i["trip"], g_fused(s))
    boot, key, fus = eq(s["st"], BOOT), eq(s["st"], KEYLOAD), eq(s["st"], FUSED)
    sus, acc, ce, cx = i["sus"], g_acc(s, i), g_ce(s, i), g_cx(s, i)
    pre = [
        (rst, None),
        (tf, None),
        (boot, None),
        (key, None),
        (fus, None),
        (sus, None),
        (acc, None),
        (ce, None),
    ]

    def sel(*vals: str, default: str) -> str:
        return chain([(cnd, v) for (cnd, _), v in zip(pre, vals, strict=False)], default)

    hold = s
    return {
        "st": sel(
            BOOT,
            FUSED,
            KEYLOAD,
            ite(and_(i["keyLock"], s["fl"]), STALLED, KEYLOAD),
            hold["st"],
            STALLED,
            AUTH,
            ite(eq(s["rem"], c64(1)), STALLED, AUTH),
            default=hold["st"],
        ),
        "rem": sel(
            c64(0), c64(0), s["rem"], s["rem"], c64(0), c64(0), i["cyc"], sub1(s["rem"]), default=s["rem"]
        ),
        "quota": sel(
            c64(0),
            c64(0),
            s["quota"],
            s["quota"],
            c64(0),
            c64(0),
            i["q"],
            ite(cx, sub1(s["quota"]), s["quota"]),
            default=s["quota"],
        ),
        "alloc": sel(
            c64(0),
            s["alloc"],
            s["alloc"],
            s["alloc"],
            s["alloc"],
            s["alloc"],
            i["cyc"],
            s["alloc"],
            default=s["alloc"],
        ),
        "capAlloc": sel(
            c64(0),
            s["capAlloc"],
            s["capAlloc"],
            s["capAlloc"],
            s["capAlloc"],
            s["capAlloc"],
            i["q"],
            s["capAlloc"],
            default=s["capAlloc"],
        ),
        "used": sel(
            c64(0),
            s["used"],
            s["used"],
            s["used"],
            s["used"],
            ite(ce, add1(s["used"]), s["used"]),
            c64(0),
            add1(s["used"]),
            default=s["used"],
        ),
        "capUsed": sel(
            c64(0),
            s["capUsed"],
            s["capUsed"],
            s["capUsed"],
            s["capUsed"],
            ite(cx, add1(s["capUsed"]), s["capUsed"]),
            c64(0),
            ite(cx, add1(s["capUsed"]), s["capUsed"]),
            default=s["capUsed"],
        ),
        "tq": ite(or_(rst, tf), or_(s["tq"], i["trip"]), s["tq"]),
        "fu": ite(or_(rst, tf), or_(s["fu"], s["tq"]), s["fu"]),
        "fl": chain(
            [(rst, "false"), (tf, s["fl"]), (boot, s["fl"]), (key, or_(s["fl"], i["floorWe"]))], s["fl"]
        ),
    }


def gate_init(s: Env) -> str:
    zeros = [eq(s[k], c64(0)) for k in ("rem", "quota", "alloc", "capAlloc", "used", "capUsed")]
    return and_(eq(s["st"], BOOT), *zeros, not_(s["tq"]), not_(s["fu"]), not_(s["fl"]))


def gate_inv(s: Env) -> str:
    auth = eq(s["st"], AUTH)
    return and_(
        ule(s["st"], FUSED),
        imp(auth, ne(s["rem"], c64(0))),
        imp(auth, eq(f"(bvadd {s['used']} {s['rem']})", s["alloc"])),
        imp(auth, eq(f"(bvadd {s['capUsed']} {s['quota']})", s["capAlloc"])),
        imp(not_(auth), eq(s["rem"], c64(0))),
        ule(s["used"], s["alloc"]),
        ule(s["capUsed"], s["capAlloc"]),
        imp(g_fused(s), or_(eq(s["st"], BOOT), eq(s["st"], FUSED))),
        imp(eq(s["st"], FUSED), g_fused(s)),
        imp(or_(eq(s["st"], STALLED), auth), s["fl"]),
    )


GATE = Machine("gate", GATE_STATE, GATE_INPUTS, gate_init, gate_inv, gate_next)


# --- Guaranteeable Memory, one region (guaranteeable_mem_ctrl) --------------------------------------

REGION_STATE = {"owned": BOOL, "dirty": BOOL, "pending": BOOL, "secret": BOOL, "owner": BV64}
REGION_INPUTS = {
    "rst": BOOL,
    "clkEn": BOOL,
    "tamper": BOOL,
    "ctl": BV2,
    "ctlTag": BV64,
    "wvalid": BOOL,
    "wtag": BV64,
    "wval": BV64,
    "auth": BOOL,
    "sweep": BOOL,
}


def r_grant(s: Env, i: Env) -> str:
    return and_(
        i["wvalid"],
        i["clkEn"],
        not_(i["rst"]),
        i["auth"],
        not_(i["tamper"]),
        s["owned"],
        not_(s["pending"]),
        eq(s["owner"], i["wtag"]),
    )


def r_assign(s: Env, i: Env) -> str:
    return and_(
        eq(i["ctl"], "#b01"),
        i["clkEn"],
        not_(i["rst"]),
        not_(i["tamper"]),
        not_(s["owned"]),
        not_(s["dirty"]),
        not_(s["pending"]),
        ne(i["ctlTag"], c64(0)),
    )


def r_release(s: Env, i: Env) -> str:
    return and_(eq(i["ctl"], "#b10"), i["clkEn"], not_(i["rst"]), not_(i["tamper"]), s["owned"])


def region_next(s: Env, i: Env) -> dict[str, str]:
    rst, off, tam = i["rst"], not_(i["clkEn"]), i["tamper"]
    swept = and_(i["sweep"], s["pending"])
    grant, asg, rel = r_grant(s, i), r_assign(s, i), r_release(s, i)

    conditions = (rst, off, tam, swept, grant, asg, rel)

    def pick(values: tuple[str, str, str, str, str, str, str], hold: str) -> str:
        """Values for (reset, clock off, tamper, sweep done, grant, assign, release); else ``hold``."""
        return chain(list(zip(conditions, values, strict=True)), hold)

    t_pend = ite(swept, "false", or_(s["pending"], s["owned"], s["dirty"]))
    t_dirty = ite(swept, "false", or_(s["dirty"], s["owned"]))
    t_secret = ite(swept, "false", s["secret"])
    secret_w = or_(s["secret"], ne(i["wval"], c64(0)))
    own, owner, dirty, pend, secret = s["owned"], s["owner"], s["dirty"], s["pending"], s["secret"]
    return {
        "owned": pick(("false", own, "false", own, own, "true", "false"), own),
        "owner": pick((c64(0), owner, c64(0), owner, owner, i["ctlTag"], c64(0)), owner),
        "dirty": pick(("true", dirty, t_dirty, "false", "true", dirty, "true"), dirty),
        "pending": pick(("true", pend, t_pend, "false", pend, pend, "true"), pend),
        "secret": pick((secret, secret, t_secret, "false", secret_w, secret, secret), secret),
    }


def region_init(s: Env) -> str:
    # power-up: contents unknown (secret free), so dirty and scheduled for zeroization
    return and_(not_(s["owned"]), eq(s["owner"], c64(0)), s["dirty"], s["pending"])


def region_inv(s: Env) -> str:
    return and_(
        imp(not_(s["dirty"]), not_(s["secret"])),
        imp(s["pending"], s["dirty"]),
        imp(s["owned"], not_(s["pending"])),
        imp(s["owned"], ne(s["owner"], c64(0))),
        imp(not_(s["owned"]), eq(s["owner"], c64(0))),
        imp(and_(not_(s["owned"]), not_(s["pending"])), not_(s["dirty"])),
    )


REGION = Machine("region", REGION_STATE, REGION_INPUTS, region_init, region_inv, region_next)


# --- network logger (conf_net_logger), frame level --------------------------------------------------

LOG_STATE = {"st": BV3, "logged": BV64, "released": BV64, "cur": BOOL}
LOG_INPUTS = {
    "rst": BOOL,
    "clkEn": BOOL,
    "tamper": BOOL,
    "netEn": BOOL,
    "txByte": BOOL,
    "txLast": BOOL,
    "overflow": BOOL,
    "hashDone": BOOL,
    "logReady": BOOL,
    "egReady": BOOL,
    "egLast": BOOL,
}


def l_eg(s: Env, i: Env) -> str:
    return and_(i["clkEn"], not_(i["rst"]), not_(i["tamper"]), i["netEn"], eq(s["st"], L_TX))


def l_lv(s: Env, i: Env) -> str:
    return and_(i["clkEn"], not_(i["rst"]), not_(i["tamper"]), eq(s["st"], L_LOG))


def log_next(s: Env, i: Env) -> dict[str, str]:
    rst, off, tam = i["rst"], not_(i["clkEn"]), i["tamper"]
    full = eq(s["logged"], MAX64)  # the RTL's seq_q == logged_q (proved there): a full log takes no frame
    st = s["st"]
    start = and_(eq(st, L_IDLE), i["txByte"], not_(full))
    to_drop = and_(eq(st, L_RX), i["overflow"])
    to_hash = and_(eq(st, L_RX), not_(i["overflow"]), i["txByte"], i["txLast"])
    to_log = and_(eq(st, L_HASH), i["hashDone"])
    logged_now = and_(eq(st, L_LOG), i["logReady"])
    released_now = and_(eq(st, L_TX), i["netEn"], i["egReady"], i["egLast"])
    drop_end = and_(eq(st, L_DROP), i["txByte"], i["txLast"])
    st_next = chain(
        [
            (start, L_RX),
            (to_drop, L_DROP),
            (to_hash, L_HASH),
            (to_log, L_LOG),
            (logged_now, L_TX),
            (released_now, L_IDLE),
            (drop_end, L_IDLE),
        ],
        st,
    )
    return {
        "st": chain([(rst, L_IDLE), (off, st), (tam, L_HALT)], st_next),
        "logged": chain(
            [(rst, c64(0)), (off, s["logged"]), (tam, s["logged"]), (logged_now, add1(s["logged"]))],
            s["logged"],
        ),
        "released": chain(
            [(rst, c64(0)), (off, s["released"]), (tam, s["released"]), (released_now, add1(s["released"]))],
            s["released"],
        ),
        "cur": chain(
            [
                (rst, "false"),
                (off, s["cur"]),
                (tam, "false"),
                (start, "false"),
                (logged_now, "true"),
                (released_now, "false"),
            ],
            s["cur"],
        ),
    }


def log_init(s: Env) -> str:
    return and_(eq(s["st"], L_IDLE), eq(s["logged"], c64(0)), eq(s["released"], c64(0)), not_(s["cur"]))


def log_inv(s: Env) -> str:
    st = s["st"]
    busy = or_(eq(st, L_RX), eq(st, L_HASH), eq(st, L_LOG), eq(st, L_DROP))
    return and_(
        ule(st, L_HALT),
        ule(s["released"], s["logged"]),
        ule(f"(bvsub {s['logged']} {s['released']})", c64(1)),
        imp(eq(st, L_TX), and_(s["cur"], eq(s["logged"], add1(s["released"])))),
        imp(and_(ne(st, L_TX), ne(st, L_HALT)), eq(s["logged"], s["released"])),
        imp(s["cur"], eq(st, L_TX)),
        imp(busy, ne(s["logged"], MAX64)),
    )


LOG = Machine("log", LOG_STATE, LOG_INPUTS, log_init, log_inv, log_next)


# ---------------------------------------------------------------------------------------------------
# Composed boundary (gov_compose_top)
# ---------------------------------------------------------------------------------------------------

HOST_INPUTS = {
    "wlW": BOOL,
    "wlWv": BOOL,
    "wlWc": BV3,
    "memW": BOOL,
    "memWv": BV64,
    "netByte": BOOL,
    "netLast": BOOL,
    "dpIssue": BOOL,
    "dpClkEn": BOOL,
    "gmClkEn": BOOL,
    "netClkEn": BOOL,
    "warmRst": BOOL,
    "gmRst": BOOL,
    "netRst": BOOL,
    "privW": BOOL,
    "privAddr": BV8,
    "privData": BV64,
}
GP_INPUTS = {
    "floorWe": BOOL,
    "keyLock": BOOL,
    "lsome": BOOL,
    "lok": BOOL,
    "cyc": BV64,
    "q": BV64,
    "ctl": BV2,
    "ctlTag": BV64,
    "tenantW": BOOL,
    "tenantV": BV64,
    "netEn": BOOL,
    "sweep": BOOL,
    "hashDone": BOOL,
    "logReady": BOOL,
    "egReady": BOOL,
    "egLast": BOOL,
    "overflow": BOOL,
    "trip": BOOL,
    "sus": BOOL,
}
SYS_EXTRA = {"tenant": BV64, "wlValid": BOOL, "wlClass": BV3, "ops": BV64, "capOps": BV64}


def sys_state() -> dict[str, str]:
    out = {f"g_{k}": v for k, v in GATE_STATE.items()}
    out |= {f"m_{k}": v for k, v in REGION_STATE.items()}
    out |= {f"l_{k}": v for k, v in LOG_STATE.items()}
    return out | SYS_EXTRA


def sys_inputs() -> dict[str, str]:
    return {f"h_{k}": v for k, v in HOST_INPUTS.items()} | {f"p_{k}": v for k, v in GP_INPUTS.items()}


def _sub(s: Env, prefix: str) -> dict[str, str]:
    return {k[len(prefix) :]: v for k, v in s.items() if k.startswith(prefix)}


def sys_wiring(s: Env, i: Env) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    g, h, p = _sub(s, "g_"), _sub(i, "h_"), _sub(i, "p_")
    gi = {
        "rst": h["warmRst"],
        "trip": p["trip"],
        "sus": p["sus"],
        "floorWe": p["floorWe"],
        "keyLock": p["keyLock"],
        "lsome": p["lsome"],
        "lok": p["lok"],
        "cyc": p["cyc"],
        "q": p["q"],
        "wlValid": s["wlValid"],
        "wlClass": s["wlClass"],
    }
    mi = {
        "rst": or_(h["warmRst"], h["gmRst"]),
        "clkEn": h["gmClkEn"],
        "tamper": g_fused(g),
        "ctl": p["ctl"],
        "ctlTag": p["ctlTag"],
        "wvalid": h["memW"],
        "wtag": s["tenant"],
        "wval": h["memWv"],
        "auth": g_ee(g, gi),
        "sweep": p["sweep"],
    }
    li = {
        "rst": or_(h["warmRst"], h["netRst"]),
        "clkEn": h["netClkEn"],
        "tamper": g_fused(g),
        "netEn": p["netEn"],
        "txByte": h["netByte"],
        "txLast": h["netLast"],
        "overflow": p["overflow"],
        "hashDone": p["hashDone"],
        "logReady": p["logReady"],
        "egReady": p["egReady"],
        "egLast": p["egLast"],
    }
    return gi, mi, li


def sys_opfire(s: Env, i: Env) -> str:
    gi, _, _ = sys_wiring(s, i)
    h = _sub(i, "h_")
    return and_(h["dpIssue"], h["dpClkEn"], g_ee(_sub(s, "g_"), gi))


def sys_capfire(s: Env, i: Env) -> str:
    return and_(sys_opfire(s, i), is_cap(s["wlClass"]))


def sys_next(s: Env, i: Env) -> dict[str, str]:
    gi, mi, li = sys_wiring(s, i)
    g, m, lg, h = _sub(s, "g_"), _sub(s, "m_"), _sub(s, "l_"), _sub(i, "h_")
    p = _sub(i, "p_")
    out = {f"g_{k}": v for k, v in gate_next(g, gi).items()}
    out |= {f"m_{k}": v for k, v in region_next(m, mi).items()}
    out |= {f"l_{k}": v for k, v in log_next(lg, li).items()}
    clear = or_(h["warmRst"], g_acc(g, gi))
    out |= {
        "tenant": chain([(h["warmRst"], c64(0)), (p["tenantW"], p["tenantV"])], s["tenant"]),
        "wlValid": chain([(h["warmRst"], "false"), (h["wlW"], h["wlWv"])], s["wlValid"]),
        "wlClass": chain([(h["warmRst"], c3(0)), (h["wlW"], h["wlWc"])], s["wlClass"]),
        "ops": chain([(clear, c64(0)), (sys_opfire(s, i), add1(s["ops"]))], s["ops"]),
        "capOps": chain([(clear, c64(0)), (sys_capfire(s, i), add1(s["capOps"]))], s["capOps"]),
    }
    return out


def sys_init(s: Env) -> str:
    return and_(
        gate_init(_sub(s, "g_")),
        region_init(_sub(s, "m_")),
        log_init(_sub(s, "l_")),
        eq(s["tenant"], c64(0)),
        not_(s["wlValid"]),
        eq(s["wlClass"], c3(0)),
        eq(s["ops"], c64(0)),
        eq(s["capOps"], c64(0)),
    )


def sys_inv(s: Env) -> str:
    return and_(
        gate_inv(_sub(s, "g_")),
        region_inv(_sub(s, "m_")),
        log_inv(_sub(s, "l_")),
        ule(s["ops"], s["g_used"]),
        ule(s["capOps"], s["g_capUsed"]),
    )


SYS = Machine("sys", sys_state(), sys_inputs(), sys_init, sys_inv, sys_next)


# ---------------------------------------------------------------------------------------------------
# Query construction
# ---------------------------------------------------------------------------------------------------


def _env(names: Mapping[str, str], tag: str) -> dict[str, str]:
    return {k: f"{k}@{tag}" for k in names}


def _decls(names: Mapping[str, str], env: Mapping[str, str]) -> list[str]:
    return [f"(declare-const {env[k]} {sort})" for k, sort in names.items()]


def _header(title: str, expect: str, body: list[str]) -> str:
    lines = [
        f"; {title}",
        "; generated by hwgov.contracts.smt -- do not edit;",
        "; regenerate with: python -m hwgov.contracts.smt --write",
        f"; expect: {expect}",
        "(set-logic QF_BV)",
        *body,
        "(check-sat)",
        "(exit)",
    ]
    return "\n".join(lines) + "\n"


def q_init(m: Machine) -> str:
    s = _env(m.state, "0")
    body = [*_decls(m.state, s), f"(assert {m.init(s)})", f"(assert {not_(m.inv(s))})"]
    return _header(f"{m.name}: Init -> Inv", "unsat", body)


def q_step(m: Machine) -> str:
    s, i, n = _env(m.state, "0"), _env(m.inputs, "0"), _env(m.state, "1")
    nxt = m.next(s, i)
    body = [*_decls(m.state, s), *_decls(m.inputs, i), *_decls(m.state, n), f"(assert {m.inv(s)})"]
    body += [f"(assert {eq(n[k], nxt[k])})" for k in m.state]
    body.append(f"(assert {not_(m.inv(n))})")
    return _header(f"{m.name}: Inv /\\ Trans -> Inv' (consecution)", "unsat", body)


def q_prop(m: Machine, label: str, prop: Callable[[Env, Env, Env], str], *, with_next: bool = False) -> str:
    s, i = _env(m.state, "0"), _env(m.inputs, "0")
    body = [*_decls(m.state, s), *_decls(m.inputs, i), f"(assert {m.inv(s)})"]
    n: dict[str, str] = {}
    if with_next:
        n = _env(m.state, "1")
        nxt = m.next(s, i)
        body += _decls(m.state, n)
        body += [f"(assert {eq(n[k], nxt[k])})" for k in m.state]
    body.append(f"(assert {not_(prop(s, i, n))})")
    return _header(f"{m.name}: Inv -> {label}", "unsat", body)


def q_noninterference() -> str:
    """Two host-input copies that agree only on the warm reset must give the same next gate state."""
    s = _env(SYS.state, "0")
    p = {k: f"{k}@0" for k in sys_inputs() if k.startswith("p_")}
    h1 = {k: f"{k}@a" for k in sys_inputs() if k.startswith("h_")}
    h2 = {k: f"{k}@b" for k in sys_inputs() if k.startswith("h_")}
    i1, i2 = p | h1, p | h2
    body = [*_decls(SYS.state, s)]
    body += _decls({k: v for k, v in sys_inputs().items() if k.startswith("p_")}, p)
    body += _decls({k: v for k, v in sys_inputs().items() if k.startswith("h_")}, h1)
    body += _decls({k: v for k, v in sys_inputs().items() if k.startswith("h_")}, h2)
    body.append(f"(assert {SYS.inv(s)})")
    body.append(f"(assert {eq(h1['h_warmRst'], h2['h_warmRst'])})")
    n1, n2 = sys_next(s, i1), sys_next(s, i2)
    diff = or_(*(ne(n1[k], n2[k]) for k in SYS.state if k.startswith("g_")))
    body.append(f"(assert {diff})")
    return _header(
        "sys: the gate's next state is independent of every host input but the warm reset", "unsat", body
    )


def q_cover(depth: int = 10) -> str:
    """Bounded unrolling from power-up; z3 must find a trace of normal multi-block operation."""
    hist = {
        "hComp": BOOL,
        "hWrote": BOOL,
        "hRel": BOOL,
        "hSwept": BOOL,
        "hFirst": BV64,
        "hReassign": BOOL,
        "hRenew": BOOL,
    }
    body: list[str] = []
    states = [_env(SYS.state, str(t)) for t in range(depth + 1)]
    hs = [_env(hist, str(t)) for t in range(depth + 1)]
    ins = [_env(SYS.inputs, str(t)) for t in range(depth)]
    for t in range(depth + 1):
        body += _decls(SYS.state, states[t]) + _decls(hist, hs[t])
    for t in range(depth):
        body += _decls(SYS.inputs, ins[t])
    s0 = states[0]
    body.append(f"(assert {SYS.init(s0)})")
    body.append(f"(assert {s0['m_secret']})")  # the memory powers up holding data
    h0 = hs[0]
    body.append(f"(assert {and_(*(not_(h0[k]) for k in hist if hist[k] == BOOL), eq(h0['hFirst'], c64(0)))})")
    for t in range(depth):
        s, i, n, h, hn = states[t], ins[t], states[t + 1], hs[t], hs[t + 1]
        nxt = sys_next(s, i)
        body += [f"(assert {eq(n[k], nxt[k])})" for k in SYS.state]
        gi, mi, _ = sys_wiring(s, i)
        g, m = _sub(s, "g_"), _sub(s, "m_")
        grant_w = and_(r_grant(m, mi), ne(mi["wval"], c64(0)))
        rel = r_release(m, mi)
        asg = r_assign(m, mi)
        first = ite(and_(asg, eq(h["hFirst"], c64(0))), mi["ctlTag"], h["hFirst"])
        reassign = and_(asg, h["hSwept"], ne(mi["ctlTag"], h["hFirst"]))
        updates = {
            "hComp": or_(h["hComp"], sys_opfire(s, i)),
            "hWrote": or_(h["hWrote"], grant_w),
            "hRel": or_(h["hRel"], and_(h["hWrote"], rel)),
            "hSwept": or_(h["hSwept"], and_(h["hRel"], not_(n["m_dirty"]))),
            "hFirst": first,
            "hReassign": or_(h["hReassign"], reassign),
            "hRenew": or_(h["hRenew"], and_(g_acc(g, gi), h["hComp"])),
        }
        body += [f"(assert {eq(hn[k], v)})" for k, v in updates.items()]
    last, hl = states[depth], hs[depth]
    goal = and_(
        hl["hComp"],
        hl["hReassign"],
        hl["hRenew"],
        ule(c64(1), last["l_released"]),
        last["m_owned"],
        not_(last["m_secret"]),
    )
    body.append(f"(assert {goal})")
    return _header(
        f"sys: within {depth} cycles of power-up: authorise -> compute -> write -> release -> zeroize -> "
        "reassign to another tenant -> renew, and a frame logged and released",
        "sat",
        body,
    )


def _gate_props() -> dict[str, Callable[[Env, Env, Env], str]]:
    return {
        "compute_safe": lambda s, i, _n: imp(
            g_ce(s, i),
            and_(eq(s["st"], AUTH), ne(s["rem"], c64(0)), not_(g_fused(s)), not_(i["trip"]), not_(i["rst"])),
        ),
        "cap_needs_quota": lambda s, i, _n: imp(g_cx(s, i), ne(s["quota"], c64(0))),
        "budget": lambda s, _i, _n: and_(ule(s["used"], s["alloc"]), ule(s["capUsed"], s["capAlloc"])),
    }


def all_checks() -> dict[str, str]:
    """Every check, by file stem."""
    out: dict[str, str] = {}
    for m in (GATE, REGION, LOG, SYS):
        out[f"{m.name}_init"] = q_init(m)
        out[f"{m.name}_step"] = q_step(m)
    for label, prop in _gate_props().items():
        out[f"gate_{label}"] = q_prop(GATE, label, prop)
    out["gate_fused_mono"] = q_prop(
        GATE, "fused monotonic (any input)", lambda s, _i, n: imp(g_fused(s), g_fused(n)), with_next=True
    )
    out["region_assign_clean"] = q_prop(
        REGION, "assign only when clean", lambda s, i, _n: imp(r_assign(s, i), not_(s["secret"]))
    )
    out["region_grant_owner"] = q_prop(
        REGION,
        "grant only to the owner, with auth, never under tamper",
        lambda s, i, _n: imp(
            r_grant(s, i), and_(s["owned"], eq(s["owner"], i["wtag"]), i["auth"], not_(i["tamper"]))
        ),
    )
    out["log_egress_logged"] = q_prop(
        LOG, "egress only after the record was logged", lambda s, i, _n: imp(l_eg(s, i), s["cur"])
    )
    out["log_tamper_quiet"] = q_prop(
        LOG,
        "tamper blocks egress and logging",
        lambda s, i, _n: imp(i["tamper"], and_(not_(l_eg(s, i)), not_(l_lv(s, i)))),
    )

    def c1(s: Env, i: Env, _n: Env) -> str:
        gi, _, _ = sys_wiring(s, i)
        g = _sub(s, "g_")
        return and_(
            imp(sys_opfire(s, i), and_(g_ce(g, gi), ne(g["rem"], c64(0)), not_(g_fused(g)))),
            imp(sys_capfire(s, i), ne(g["quota"], c64(0))),
            ule(s["ops"], g["alloc"]),
            ule(s["capOps"], g["capAlloc"]),
        )

    def c2(s: Env, i: Env, _n: Env) -> str:
        gi, mi, _ = sys_wiring(s, i)
        m, g = _sub(s, "m_"), _sub(s, "g_")
        return and_(
            imp(r_assign(m, mi), not_(m["secret"])),
            imp(r_grant(m, mi), and_(eq(m["owner"], s["tenant"]), g_ee(g, gi), not_(g_fused(g)))),
        )

    def c3_(s: Env, i: Env, n: Env) -> str:
        gi, mi, li = sys_wiring(s, i)
        g, m, lg = _sub(s, "g_"), _sub(s, "m_"), _sub(s, "l_")
        quiet = and_(
            not_(g_ce(g, gi)),
            not_(g_acc(g, gi)),
            not_(sys_opfire(s, i)),
            not_(r_grant(m, mi)),
            not_(r_assign(m, mi)),
            not_(l_eg(lg, li)),
            not_(l_lv(lg, li)),
            g_fused(_sub(n, "g_")),
        )
        return imp(g_fused(g), quiet)

    out["sys_c1_bypass_immunity"] = q_prop(SYS, "C1 bypass immunity", c1)
    out["sys_c2_erasure_before_reallocation"] = q_prop(SYS, "C2 erasure before reallocation", c2)
    out["sys_c3_tamper_dominance"] = q_prop(SYS, "C3 tamper dominance", c3_, with_next=True)
    out["sys_mmio_noninterference"] = q_noninterference()
    out["sys_cover"] = q_cover()
    return out


def smt_dir() -> Path:
    return repo_root() / "formal" / "contracts" / "smt"


def write_all(directory: Path | None = None) -> list[Path]:
    target = directory or smt_dir()
    target.mkdir(parents=True, exist_ok=True)
    written = []
    for stem, text in sorted(all_checks().items()):
        path = target / f"{stem}.smt2"
        path.write_text(text, encoding="utf-8", newline="\n")
        written.append(path)
    return written


def expected(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("; expect:"):
            return line.split(":", 1)[1].strip()
    raise ValueError("no '; expect:' header")


def z3_executable() -> Path:
    explicit = os.environ.get("HWGOV_Z3")
    if explicit:
        return Path(explicit)
    suffix = ".exe" if os.name == "nt" else ""
    beside = Path(sys.executable).resolve().parent / f"z3{suffix}"
    if beside.is_file():
        return beside
    return Path("z3")


@dataclass(frozen=True)
class SmtResult:
    name: str
    expected: str
    observed: str
    seconds: float

    @property
    def ok(self) -> bool:
        return self.observed == self.expected


def run_check(path: Path, timeout_s: int = 600) -> SmtResult:
    """Run one ``.smt2`` file through ``z3 -smt2 -in``; the verdict is the solver's own output."""
    import time  # noqa: PLC0415 - only needed when running checks

    text = path.read_text(encoding="utf-8")
    started = time.monotonic()
    proc = subprocess.run(  # noqa: S603 - fixed solver executable
        [str(z3_executable()), "-smt2", "-in"],
        input=text,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s,
    )
    verdicts = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip() in ("sat", "unsat", "unknown")]
    observed = verdicts[-1] if verdicts else f"error: {(proc.stdout + proc.stderr).strip()[:200]}"
    return SmtResult(path.stem, expected(text), observed, time.monotonic() - started)


def main() -> None:
    import argparse  # noqa: PLC0415 - CLI only

    parser = argparse.ArgumentParser(description="Generate (--write) and run the SMT-LIB2 contract checks")
    parser.add_argument("--write", action="store_true")
    ns = parser.parse_args()
    if ns.write:
        for path in write_all():
            print(f"wrote {path.relative_to(repo_root()).as_posix()}")  # noqa: T201 - CLI output
    for path in sorted(smt_dir().glob("*.smt2")):
        res = run_check(path)
        status = "PASS" if res.ok else "FAIL"
        print(f"{status} {res.name}: expected {res.expected}, z3 said {res.observed} ({res.seconds:.1f} s)")  # noqa: T201


if __name__ == "__main__":
    main()
