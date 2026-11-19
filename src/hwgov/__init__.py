"""hwgov: reference implementations for defensive AI hardware governance.

Subpackages are organised by module of the reference repository:

* Module 1 — ``awic``, ``msic``, ``audit``: inference-only accelerator golden models, the
  hardwired-weight generator and the GEMM-laundering netlist auditor.
* Module 2 — ``wire`` (shared message formats used by the FlexHEG firmware harness).
* Module 3 — ``router``, ``recompute``, ``interconnect``, ``transparency``, ``telemetry``.
* Module 4 — ``location``, ``fab``, ``ledger``, ``training_proofs``, ``tee_chain``, ``escrow``, ``pow``.

``sim`` contains the RTL build/simulation harness (Yosys CXXRTL + host C++ compiler + ctypes).

Every artifact is a reference design verified in software tools only; see ``VERIFICATION_REPORT.md``.
"""

__all__ = ["__version__"]

__version__ = "0.1.0"
