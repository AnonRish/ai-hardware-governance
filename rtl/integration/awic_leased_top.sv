// SPDX-License-Identifier: Apache-2.0
// awic_leased_top — the Module 1 AWIC behind the Annex C cycle-lease gate (ARCHITECTURE.md §9.7).
//
// The AWIC (unchanged RTL) runs on a gated datapath clock gclk = clk & en_n, where en_n is the lease's
// permission for the declared workload class, registered on the falling edge of clk (a flop-based clock gate:
// no latch, glitch-free because class_en only changes after rising edges). Consequences:
//   * a lease of N cycles delivers exactly N rising edges of gclk to the AWIC — the AWIC advances N steps and
//     then freezes with its state intact (reversible stall, zero trailing operations);
//   * a renewal resumes it exactly where it stopped; suspension and quota/mask/lag denials freeze it the same way;
//   * tamper drops the gate's enables in the same cycle and fuses the gate permanently.
// The AWIC's only checkpoint is its pinned REF_DIGEST (any other weight image locks it), so that digest is the
// workload's checkpoint for the deployment-lag policy. `wl_class` is the scheduler's declaration (an AWIC is an
// inference-only chip: EXTERNAL_INFERENCE or INTERNAL_INFERENCE_NONCAP in practice). All guarantee-hardware
// status is exported to the guarantee processor.
module awic_leased_top #(
    parameter logic [255:0] REF_DIGEST      = awic_load_pkg::TOY_V1_DIGEST,
    parameter int unsigned  MIN_IDLE_WINDOW = 16
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         aon_rst_n,  // always-on (battery-backed) power-on reset of the tamper latch
    // Guarantee-processor side (straps, key bus, lease stream, enforcement)
    input  logic [255:0] chip_id_i,
    input  logic [7:0]   profile_cfg,
    input  logic [7:0]   mode_cfg,
    input  logic [31:0]  fw_version_i,
    input  logic         fuse_sense,
    output logic         tamper_fuse_burn,
    input  logic         key_we,
    input  logic         key_sel,
    input  logic [255:0] key_wdata,
    input  logic         floor_we,
    input  logic [63:0]  floor_id,
    input  logic [31:0]  floor_ruleset,
    input  logic         key_lock,
    output logic         keyload_open,
    input  logic         ls_valid,
    input  logic [7:0]   ls_byte,
    input  logic         ls_last,
    output logic         ls_ready,
    input  logic         tamper_trip,
    input  logic         suspend_req,
    input  logic [2:0]   wl_class,
    input  logic         rcpt_req,
    input  logic [7:0]   rcpt_raddr,
    output logic [7:0]   rcpt_rdata,
    output logic         rcpt_busy,
    output logic         rcpt_done,
    output logic         rcpt_valid,
    output logic [255:0] rcpt_tag,
    // AWIC host ports (see awic_top; the weight-load stream is renamed wt_*)
    input  logic         cmd_valid,
    input  logic [3:0]   cmd_op,
    output logic         cmd_reject,
    input  logic         wt_valid,
    input  logic [7:0]   wt_data,
    input  logic         wt_last,
    output logic         wt_ready,
    input  logic         tk_valid,
    input  logic [31:0]  tk_ctr,
    input  logic [255:0] tk_tag,
    output logic         tk_ready,
    input  logic         pr_valid,
    input  logic [3:0]   pr_token,
    input  logic         pr_last,
    output logic         pr_ready,
    input  logic [255:0] mac_key,
    output logic         out_valid,
    output logic [3:0]   out_token,
    output logic         auth_fail,
    output logic [7:0]   status,
    output logic [7:0]   illegal_cmd_count,
    output logic [31:0]  batch_ctr,
    // Lease / meter status
    output logic         compute_en,
    output logic [7:0]   class_en,
    output logic         run_en,
    output logic         cap_compute_en,
    output logic [63:0]  remaining_cycles,
    output logic [63:0]  capabilities_quota_cycles,
    output logic [7:0]   allowed_workload_mask,
    output logic [7:0]   lag_policy,
    output logic [255:0] cleared_ckpt_digest,
    output logic [63:0]  authorization_id,
    output logic [31:0]  ruleset_version,
    output logic [63:0]  replay_hwm,
    output logic         tamper_fused,
    output logic         fw_wipe,
    output logic         suspended,
    output logic         lease_accept,
    output logic         lease_reject,
    output logic [3:0]   reject_reason,
    output logic [2:0]   gate_state,
    output logic         rx_busy,
    output logic [63:0]  datapath_edges,
    output logic [63:0]  total_cycles,
    output logic [63:0]  stalled_cycles,
    output logic [63:0]  whole_chip_idle_cycles,
    output logic [511:0] active_cycles_flat,
    output logic [63:0]  receipt_seq,
    output logic [31:0]  ckpt_epoch
);

  logic       exec_en, awic_busy;
  logic [2:0] wa_state, ag_state;

  assign wa_state  = status[7:5];
  assign ag_state  = status[4:2];
  // Busy: inference running, the batch gate mid-ticket/MAC, or the weight store loading / hashing / wiping.
  assign awic_busy = status[1] || (ag_state != 3'd0) ||
                     (wa_state == 3'd1) || (wa_state == 3'd2) || (wa_state == 3'd3) || (wa_state == 3'd5);

  cycle_guard_top #(
      .NCORES         (1),
      .MIN_IDLE_WINDOW(MIN_IDLE_WINDOW)
  ) u_guard (
      .clk                      (clk),
      .rst_n                    (rst_n),
      .aon_rst_n                (aon_rst_n),
      .chip_id_i                (chip_id_i),
      .profile_cfg              (profile_cfg),
      .mode_cfg                 (mode_cfg),
      .fw_version_i             (fw_version_i),
      .fuse_sense               (fuse_sense),
      .tamper_fuse_burn         (tamper_fuse_burn),
      .key_we                   (key_we),
      .key_sel                  (key_sel),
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
      .wl_valid                 (1'b1),
      .wl_class                 (wl_class),
      .wl_ckpt_digest           (REF_DIGEST),
      .ckpt_change              (1'b0),
      .core_busy                (awic_busy),
      .rcpt_req                 (rcpt_req),
      .rcpt_raddr               (rcpt_raddr),
      .rcpt_rdata               (rcpt_rdata),
      .rcpt_busy                (rcpt_busy),
      .rcpt_done                (rcpt_done),
      .rcpt_valid               (rcpt_valid),
      .rcpt_tag                 (rcpt_tag),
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
      .suspended                (suspended),
      .lease_accept             (lease_accept),
      .lease_reject             (lease_reject),
      .reject_reason            (reject_reason),
      .gate_state               (gate_state),
      .rx_busy                  (rx_busy),
      .total_cycles             (total_cycles),
      .stalled_cycles           (stalled_cycles),
      .whole_chip_idle_cycles   (whole_chip_idle_cycles),
      .active_cycles_flat       (active_cycles_flat),
      .receipt_seq              (receipt_seq),
      .ckpt_epoch               (ckpt_epoch)
  );

  assign run_en = exec_en;

  // Flop-based clock gate: enable sampled on the falling edge, ANDed with the clock (in silicon an integrated
  // clock-gating cell). Simulators must propagate this derived clock edge in the same delta as clk.
  logic en_n, gclk;
  always_ff @(negedge clk or negedge rst_n) begin
    if (!rst_n) en_n <= 1'b0;
    else en_n <= run_en;
  end
  assign gclk = clk & en_n;

  // Every rising edge the AWIC receives (for verification of the exact-cycle property).
  logic [63:0] edges_q;
  always_ff @(posedge gclk or negedge rst_n) begin
    if (!rst_n) edges_q <= '0;
    else edges_q <= edges_q + 64'd1;
  end
  assign datapath_edges = edges_q;

  awic_top #(
      .REF_DIGEST(REF_DIGEST)
  ) u_awic (
      .clk              (gclk),
      .rst_n            (rst_n),
      .cmd_valid        (cmd_valid),
      .cmd_op           (cmd_op),
      .cmd_reject       (cmd_reject),
      .wl_valid         (wt_valid),
      .wl_data          (wt_data),
      .wl_last          (wt_last),
      .wl_ready         (wt_ready),
      .tk_valid         (tk_valid),
      .tk_ctr           (tk_ctr),
      .tk_tag           (tk_tag),
      .tk_ready         (tk_ready),
      .pr_valid         (pr_valid),
      .pr_token         (pr_token),
      .pr_last          (pr_last),
      .pr_ready         (pr_ready),
      .mac_key          (mac_key),
      .out_valid        (out_valid),
      .out_token        (out_token),
      .auth_fail        (auth_fail),
      .status           (status),
      .illegal_cmd_count(illegal_cmd_count),
      .batch_ctr        (batch_ctr)
  );

endmodule
