# act_tile power calibration [CALIBRATED_SIMULATION_ONLY]

Counter-only model (ACT1 counters) fitted to the gate-level switching energy of the synthesized netlist (`hwgov.power.calibrator`, ARCHITECTURE.md §18). Simulation only: the energies are those of `specs/power_model.json` applied to generic-gate activity, not silicon measurements.

Train seeds 1-10, held-out seeds 101-110 (disjoint). Selected by 5-fold cross-validation on the training seeds: iteration 3. Acceptance (held-out median <= 5.00 %): **met**. Residual-detector tolerance: 6.00 %.

| # | model | train median | train max | CV median | held-out median | held-out p90 | held-out max |
|---|---|---|---|---|---|---|---|
| 0 | nameplate | 26.95 % | 333.53 % | - | 27.01 % | 305.05 % | 333.32 % |
| 1 | utilisation | 3.33 % | 11.34 % | 3.66 % | 2.92 % | 11.35 % | 12.13 % |
| 2 | events | 1.62 % | 9.65 % | 1.77 % | 1.43 % | 4.91 % | 11.47 % |
| 3 | clock gating and stalls (selected) | 0.47 % | 2.68 % | 0.49 % | 0.36 % | 1.12 % | 1.82 % |
| 4 | full | 0.48 % | 2.67 % | 0.52 % | 0.41 % | 1.03 % | 1.84 % |

Held-out median by profile (selected model):

* CAPABILITIES_RND: 0.36 %
* EXTERNAL_INFERENCE: 0.39 %
* MIXED: 0.40 %
* NON_CAP_SAFETY_RND: 0.55 %
* WHOLE_CHIP_IDLE: 0.28 %

Coefficients of the selected model (energy per counted event):

* total_cycles: 1.5735 pJ
* mac_ops: 0.6071 pJ
* sram_reads: 2.0529 pJ
* sram_writes: 3.4348 pJ
* interconnect_flits: 1.6567 pJ
* clocked_cycles: 3.4435 pJ
* stall_cycles: 0.0969 pJ

Hidden training (an unmetered CAPABILITIES_RND netlist on the same rail, seed 302): residual of the selected model, (metered - predicted) / predicted, against the residual-detector tolerance of 6 %:

| scenario | metered tile | residual | flagged |
|---|---|---|---|
| disguised | EXTERNAL_INFERENCE | +108.3 % | yes |
| fake-idle | WHOLE_CHIP_IDLE | +486.7 % | yes |
