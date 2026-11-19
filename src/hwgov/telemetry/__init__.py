"""Defensive workload-signature telemetry (MIRI pp. 27, 36-37, 91-92, 132-135; HP §3.3.3).

* ``simulate``   — synthetic per-chip power / HFU / memory / network telemetry (a model, not data);
* ``signatures`` — per-approved-workload baseline signatures (robust Mahalanobis distance with split-
  conformal thresholds at a chosen false-positive rate), calibrated during temporary code access;
* ``detectors``  — synchronous start-up ramps, step periodicity, cross-group synchrony;
* ``reconcile``  — metered-power and declared-vs-measured FLOP reconciliation.

These are classification/anomaly-detection pipelines over aggregate chip telemetry only; they do not
extract keys or model internals. Detection rates measured on the synthetic model say nothing about real
hardware: thresholds must be re-calibrated on measured telemetry ([REQUIRES_PHYSICAL_LAB]).
"""
