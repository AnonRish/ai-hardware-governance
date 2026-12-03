// SPDX-License-Identifier: Apache-2.0
// cycle_guard_top — Annex C / VCAD guarantee hardware: cycle_auth_gate + vcad_hw_telemetry
// (ARCHITECTURE.md §9.7). Used by Annex C deployments (mode_cfg = 1 or 2); legacy deployments keep
// flexheg_zeroize_fsm.
//
// One in-enclosure key bus loads K_gate (key_sel = 0) or K_tel (key_sel = 1); both registers are writable only
// while the gate is in KEYLOAD and both are cleared on tamper. The telemetry meters the gate's own enables, so
// a receipt reports exactly the cycles the lease authorised.
module cycle_guard_top #(
    parameter int unsigned NCORES          = 4,
    parameter int unsigned MIN_IDLE_WINDOW = 16,
    parameter int unsigned REPLAY_W        = 64
) (
    input  logic              clk,
    input  logic              rst_n,
    input  logic              aon_rst_n,  // always-on (battery-backed) power-on reset of the tamper latch
    // Straps / fuse
    input  logic [255:0]      chip_id_i,
    input  logic [7:0]        profile_cfg,
    input  logic [7:0]        mode_cfg,
    input  logic [31:0]       fw_version_i,
    input  logic              fuse_sense,
    output logic              tamper_fuse_burn,
    // Key bus
    input  logic              key_we,
    input  logic              key_sel,
    input  logic [255:0]      key_wdata,
    input  logic              floor_we,
    input  logic [63:0]       floor_id,
    input  logic [31:0]       floor_ruleset,
    input  logic              key_lock,
    output logic              keyload_open,
    // ACG1 stream
    input  logic              ls_valid,
    input  logic [7:0]        ls_byte,
    input  logic              ls_last,
    output logic              ls_ready,
    // Enforcement
    input  logic              tamper_trip,
    input  logic              suspend_req,
    // Workload / datapath
    input  logic              wl_valid,
    input  logic [2:0]        wl_class,
    input  logic [255:0]      wl_ckpt_digest,
    input  logic              ckpt_change,
    input  logic [NCORES-1:0] core_busy,
    // Receipts
    input  logic              rcpt_req,
    input  logic [7:0]        rcpt_raddr,
    output logic [7:0]        rcpt_rdata,
    output logic              rcpt_busy,
    output logic              rcpt_done,
    output logic              rcpt_valid,
    output logic [255:0]      rcpt_tag,
    // Enables
    output logic              compute_en,
    output logic [7:0]        class_en,
    output logic              exec_en,
    output logic              cap_compute_en,
    // Status
    output logic [63:0]       remaining_cycles,
    output logic [63:0]       capabilities_quota_cycles,
    output logic [7:0]        allowed_workload_mask,
    output logic [7:0]        lag_policy,
    output logic [255:0]      cleared_ckpt_digest,
    output logic [63:0]       authorization_id,
    output logic [31:0]       ruleset_version,
    output logic [63:0]       replay_hwm,
    output logic              tamper_fused,
    output logic              fw_wipe,
    output logic              suspended,
    output logic              lease_accept,
    output logic              lease_reject,
    output logic [3:0]        reject_reason,
    output logic [2:0]        gate_state,
    output logic              rx_busy,
    output logic [63:0]       total_cycles,
    output logic [63:0]       stalled_cycles,
    output logic [63:0]       whole_chip_idle_cycles,
    output logic [511:0]      active_cycles_flat,
    output logic [63:0]       receipt_seq,
    output logic [31:0]       ckpt_epoch
);

  logic key_zeroize;

  cycle_auth_gate #(
      .REPLAY_W(REPLAY_W)
  ) u_gate (
      .clk                      (clk),
      .rst_n                    (rst_n),
      .aon_rst_n                (aon_rst_n),
      .chip_id_i                (chip_id_i),
      .profile_cfg              (profile_cfg),
      .mode_cfg                 (mode_cfg),
      .fw_version_i             (fw_version_i),
      .fuse_sense               (fuse_sense),
      .tamper_fuse_burn         (tamper_fuse_burn),
      .key_we                   (key_we && !key_sel),
      .key_wdata                (key_wdata),
      .floor_we                 (floor_we),
      .floor_id                 (floor_id),
      .floor_ruleset            (floor_ruleset),
      .key_lock                 (key_lock),
      .keyload_open             (keyload_open),
      .ls_valid                 (ls_valid),
      .ls_byte                  (ls_byte),
      .ls_last                  (ls_last),
      .ls_ready                 (ls_ready),
      .tamper_trip              (tamper_trip),
      .suspend_req              (suspend_req),
      .wl_valid                 (wl_valid),
      .wl_class                 (wl_class),
      .wl_ckpt_digest           (wl_ckpt_digest),
      .compute_en               (compute_en),
      .class_en                 (class_en),
      .exec_en                  (exec_en),
      .cap_compute_en           (cap_compute_en),
      .remaining_cycles         (remaining_cycles),
      .capabilities_quota_cycles(capabilities_quota_cycles),
      .allowed_workload_mask    (allowed_workload_mask),
      .lag_policy               (lag_policy),
      .cleared_ckpt_digest      (cleared_ckpt_digest),
      .authorization_id         (authorization_id),
      .ruleset_version          (ruleset_version),
      .replay_hwm               (replay_hwm),
      .tamper_fused             (tamper_fused),
      .fw_wipe                  (fw_wipe),
      .key_zeroize              (key_zeroize),
      .suspended                (suspended),
      .lease_accept             (lease_accept),
      .lease_reject             (lease_reject),
      .reject_reason            (reject_reason),
      .state_o                  (gate_state),
      .rx_busy                  (rx_busy)
  );

  vcad_hw_telemetry #(
      .NCORES         (NCORES),
      .MIN_IDLE_WINDOW(MIN_IDLE_WINDOW)
  ) u_tel (
      .clk                   (clk),
      .rst_n                 (rst_n),
      .chip_id_i             (chip_id_i),
      .key_open              (keyload_open),
      .key_we                (key_we && key_sel),
      .key_wdata             (key_wdata),
      .key_zeroize           (key_zeroize),
      .compute_en            (compute_en),
      .exec_en               (exec_en),
      .wl_valid              (wl_valid),
      .wl_class              (wl_class),
      .core_busy             (core_busy),
      .authorization_id      (authorization_id),
      .ckpt_digest           (wl_ckpt_digest),
      .ckpt_change           (ckpt_change),
      .rcpt_req              (rcpt_req),
      .rcpt_raddr            (rcpt_raddr),
      .rcpt_rdata            (rcpt_rdata),
      .rcpt_busy             (rcpt_busy),
      .rcpt_done             (rcpt_done),
      .rcpt_valid            (rcpt_valid),
      .rcpt_tag              (rcpt_tag),
      .total_cycles          (total_cycles),
      .stalled_cycles        (stalled_cycles),
      .whole_chip_idle_cycles(whole_chip_idle_cycles),
      .active_cycles_flat    (active_cycles_flat),
      .receipt_seq           (receipt_seq),
      .ckpt_epoch            (ckpt_epoch)
  );

endmodule
