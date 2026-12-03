// SPDX-License-Identifier: Apache-2.0
// cycle_auth_gate — FLI Annex C clock-cycle-bound authorization gate (ARCHITECTURE.md §9.5).
//
// = acg1_receiver (ACG1 framing + on-chip HMAC-SHA256 under K_gate)
// + cycle_lease_core (lease checks, anti-replay store, exact-cycle counters, quota / mask / lag gating,
//   reversible stall, irreversible tamper fuse)
// + the K_gate key register.
//
// The key register is written only while the core is in KEYLOAD (right after reset, before key_lock), is
// never routed to an output, and is cleared on tamper. After every gate reset the guarantee processor reloads
// the key and its persisted floors (replay high-water mark and ruleset version, floor_we) before locking; the
// core refuses to lock until a floor has been written (Gate 3 audit finding 2). The tamper latch is in the
// always-on (battery-backed) domain reset only by aon_rst_n (finding 8).
module cycle_auth_gate #(
    parameter int unsigned REPLAY_W = 64
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         aon_rst_n,
    // Straps / fuse
    input  logic [255:0] chip_id_i,
    input  logic [7:0]   profile_cfg,
    input  logic [7:0]   mode_cfg,
    input  logic [31:0]  fw_version_i,
    input  logic         fuse_sense,
    output logic         tamper_fuse_burn,
    // In-enclosure key bus
    input  logic         key_we,
    input  logic [255:0] key_wdata,
    input  logic         floor_we,
    input  logic [63:0]  floor_id,
    input  logic [31:0]  floor_ruleset,
    input  logic         key_lock,
    output logic         keyload_open,
    // ACG1 byte stream from the guarantee processor
    input  logic         ls_valid,
    input  logic [7:0]   ls_byte,
    input  logic         ls_last,
    output logic         ls_ready,
    // Enforcement
    input  logic         tamper_trip,
    input  logic         suspend_req,
    // Workload declaration
    input  logic         wl_valid,
    input  logic [2:0]   wl_class,
    input  logic [255:0] wl_ckpt_digest,
    // Enables
    output logic         compute_en,
    output logic [7:0]   class_en,
    output logic         exec_en,
    output logic         cap_compute_en,
    // Lease state / status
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
    output logic         key_zeroize,
    output logic         suspended,
    output logic         lease_accept,
    output logic         lease_reject,
    output logic [3:0]   reject_reason,
    output logic [2:0]   state_o,
    output logic         rx_busy
);

  logic [255:0] key_q;
  logic         key_zero_cmd;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) key_q <= '0;
    else if (key_zero_cmd) key_q <= '0;
    else if (key_we && keyload_open) key_q <= key_wdata;
  end

  logic         rx_valid, rx_format_ok, rx_tag_ok, rx_abort;
  logic [255:0] rx_chip_id, rx_ckpt;
  logic [63:0]  rx_auth_id, rx_cycles, rx_quota;
  logic [7:0]   rx_profile, rx_mode, rx_mask, rx_lag;
  logic [31:0]  rx_ruleset, rx_min_fw;

  acg1_receiver u_rx (
      .clk         (clk),
      .rst_n       (rst_n),
      .key         (key_q),
      .abort       (rx_abort),
      .ls_valid    (ls_valid),
      .ls_byte     (ls_byte),
      .ls_last     (ls_last),
      .ls_ready    (ls_ready),
      .rx_valid    (rx_valid),
      .rx_format_ok(rx_format_ok),
      .rx_tag_ok   (rx_tag_ok),
      .rx_chip_id  (rx_chip_id),
      .rx_auth_id  (rx_auth_id),
      .rx_profile  (rx_profile),
      .rx_mode     (rx_mode),
      .rx_mask     (rx_mask),
      .rx_lag      (rx_lag),
      .rx_cycles   (rx_cycles),
      .rx_quota    (rx_quota),
      .rx_ckpt     (rx_ckpt),
      .rx_ruleset  (rx_ruleset),
      .rx_min_fw   (rx_min_fw),
      .busy        (rx_busy)
  );

  cycle_lease_core #(
      .REPLAY_W(REPLAY_W)
  ) u_core (
      .clk                      (clk),
      .rst_n                    (rst_n),
      .aon_rst_n                (aon_rst_n),
      .chip_id_i                (chip_id_i),
      .profile_cfg              (profile_cfg),
      .mode_cfg                 (mode_cfg),
      .fw_version_i             (fw_version_i),
      .fuse_sense               (fuse_sense),
      .tamper_fuse_burn         (tamper_fuse_burn),
      .key_nonzero              (|key_q),
      .floor_we                 (floor_we),
      .floor_id                 (floor_id),
      .floor_ruleset            (floor_ruleset),
      .key_lock                 (key_lock),
      .keyload_open             (keyload_open),
      .key_zeroize              (key_zero_cmd),
      .rx_valid                 (rx_valid),
      .rx_format_ok             (rx_format_ok),
      .rx_tag_ok                (rx_tag_ok),
      .rx_chip_id               (rx_chip_id),
      .rx_auth_id               (rx_auth_id),
      .rx_profile               (rx_profile),
      .rx_mode                  (rx_mode),
      .rx_mask                  (rx_mask),
      .rx_lag                   (rx_lag),
      .rx_cycles                (rx_cycles),
      .rx_quota                 (rx_quota),
      .rx_ckpt                  (rx_ckpt),
      .rx_ruleset               (rx_ruleset),
      .rx_min_fw                (rx_min_fw),
      .rx_abort                 (rx_abort),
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
      .suspended                (suspended),
      .lease_accept             (lease_accept),
      .lease_reject             (lease_reject),
      .reject_reason            (reject_reason),
      .state_o                  (state_o)
  );

  assign key_zeroize = key_zero_cmd;

`ifdef FORMAL
  // Key isolation (specs/gov_contracts.json GATE.Gkey, formal/cycle_auth_gate.sby, with the real lease core and
  // a free receiver): K_gate changes only through the in-enclosure key bus while KEYLOAD is open, or by
  // zeroization / reset; it is never an output. The property holds for any behaviour of the core's outputs.
  initial assume (!rst_n);
  logic         f_prev_valid = 1'b0, f_prev_rst = 1'b0, f_prev_we = 1'b0, f_prev_open = 1'b0, f_prev_zero = 1'b0;
  logic [255:0] f_prev_key = '0;
  always_ff @(posedge clk) begin
    f_prev_valid <= 1'b1;
    f_prev_rst   <= rst_n;
    f_prev_we    <= key_we;
    f_prev_open  <= keyload_open;
    f_prev_zero  <= key_zero_cmd;
    f_prev_key   <= key_q;
  end
  always_comb begin
    if (f_prev_valid && rst_n && f_prev_rst && (key_q != f_prev_key)) begin
      assert ((f_prev_we && f_prev_open) || f_prev_zero);
    end
    // Non-vacuity: a key is loaded over the bus in KEYLOAD, and a loaded key is zeroized.
    if (f_prev_valid && rst_n && f_prev_rst) begin
      cover ((key_q != f_prev_key) && (key_q != '0) && f_prev_we && f_prev_open);
      cover ((f_prev_key != '0) && (key_q == '0) && f_prev_zero);
    end
  end
`endif

endmodule
