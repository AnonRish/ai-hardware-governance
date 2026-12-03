"""Extension F: counter-to-power calibration and covert-training detection (ARCHITECTURE.md §18).

``tile_model`` / ``workloads`` / ``receipt`` - the activity tile's twin, its profile streams and ACT1
receipts; ``gatelevel`` / ``gatesim`` / ``saif`` / ``model`` - gate-level synthesis, simulation, switching
activity and switched-capacitance energy; ``dataset`` / ``calibrator`` - calibration windows and the
counter-only model. Everything here is ``[CALIBRATED_SIMULATION_ONLY]``: the ground truth is simulated
gate-level activity.
"""
