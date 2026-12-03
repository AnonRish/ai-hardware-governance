// SPDX-License-Identifier: Apache-2.0
// gov_compose_top — the composed governance boundary of one accelerator node (ARCHITECTURE.md §16): the Annex C
// lease gate (cycle_auth_gate), the VCAD telemetry (vcad_hw_telemetry), the Guaranteeable Memory controller
// (guaranteeable_mem_ctrl) and the confidential network logger (conf_net_logger), behind an untrusted host MMIO
// bus, with a raw datapath issue port, host-controllable clock enables and warm / partial resets.
//
// Trust split (THREAT_MODEL_AND_ASSUMPTIONS.md §8):
//   guarantee processor (gp_*): key bus, persisted floors, ACG1 stream, memory ownership, active tenant, egress
//     enable — inside the enclosure;
//   sensors: tamper_trip; fail-safe: suspend_req;
//   host (untrusted): mmio_*, dp_issue, dp_clk_en, gm_clk_en, net_clk_en, rst_n (warm reset), gm_rst_n and
//     net_rst_n (partial resets of the memory controller and the logger).
// The host can declare a workload class, issue raw datapath operations, issue memory accesses (always tagged with
// the guarantee processor's active-tenant register, never with a host-chosen tag), push egress frames, request
// receipts and read status. MMIO addresses that a careless design would map to privileged state (key, floors,
// remaining cycles, quota, gate state, tamper latch, memory owner, logger bypass) exist but are read-only: a
// write there only increments mmio_priv_attempts and is recorded (address and data) for the guarantee processor.
// No MMIO-derived signal reaches the gate's key, floor, lock or ACG1 inputs (structural check,
// tests/ext_e_compose).
//
// System theorems (specs/gov_contracts.json, formal/gov_compose.sby):
//   C1  no host input sequence (MMIO writes, raw issue, clock enables, warm / partial resets) makes a datapath
//       operation fire without compute_en, or exceeds an accepted lease's cycles or capabilities quota;
//   C2  memory regions change owner only after zeroization; accesses carry the guarantee processor's tenant tag
//       and need the gate's exec_en;
//   C3  tamper_fused dominates compute, renewals, memory and egress across the whole boundary, also through warm
//       resets.
module gov_compose_top #(
    parameter int unsigned REPLAY_W        = 64,
    parameter int unsigned NCORES          = 4,
    parameter int unsigned MIN_IDLE_WINDOW = 16,
    parameter int unsigned NREG            = 4,
    parameter int unsigned WORDS           = 16,
    parameter int unsigned DW              = 32,
    parameter int unsigned MAXLEN          = 64,
    parameter bit          WITH_TELEMETRY  = 1'b1,  // 0 only in the composed formal model (an observer)
    parameter int unsigned RW              = $clog2(NREG),
    parameter int unsigned AW              = $clog2(WORDS)
) (
    input  logic               clk,
    input  logic               aon_rst_n,
    input  logic               rst_n,       // warm reset of the whole functional domain (host-controllable)
    input  logic               gm_rst_n,    // partial reset: memory controller (host-controllable)
    input  logic               net_rst_n,   // partial reset: network logger (host-controllable)
    // Straps / fuse
    input  logic [255:0]       chip_id_i,
    input  logic [7:0]         profile_cfg,
    input  logic [7:0]         mode_cfg,
    input  logic [31:0]        fw_version_i,
    input  logic               fuse_sense,
    output logic               tamper_fuse_burn,
    // Guarantee processor (trusted, in-enclosure)
    input  logic               gp_key_we,
    input  logic               gp_key_sel,
    input  logic [255:0]       gp_key_wdata,
    input  logic               gp_floor_we,
    input  logic [63:0]        gp_floor_id,
    input  logic [31:0]        gp_floor_ruleset,
    input  logic               gp_key_lock,
    output logic               keyload_open,
    input  logic               gp_ls_valid,
    input  logic [7:0]         gp_ls_byte,
    input  logic               gp_ls_last,
    output logic               gp_ls_ready,
    input  logic               gp_mem_valid,
    input  logic [1:0]         gp_mem_op,
    input  logic [RW-1:0]      gp_mem_region,
    input  logic [63:0]        gp_mem_owner,
    output logic               gp_mem_ack,
    output logic               gp_mem_nack,
    input  logic               gp_tenant_we,
    input  logic [63:0]        gp_tenant,
    input  logic               gp_net_en,
    input  logic               tamper_trip,
    input  logic               suspend_req,
    // Host MMIO (untrusted)
    input  logic               mmio_we,
    input  logic [7:0]         mmio_addr,
    input  logic [63:0]        mmio_wdata,
    output logic [63:0]        mmio_rdata,
    // Raw datapath issue and host clock enables (untrusted)
    input  logic               dp_issue,
    input  logic               dp_clk_en,
    input  logic               gm_clk_en,
    input  logic               net_clk_en,
    // Auditor-held log port and external egress
    output logic               log_valid,
    output logic [63:0]        log_seq,
    output logic [15:0]        log_len,
    output logic [255:0]       log_digest,
    input  logic               log_ready,
    output logic               eg_valid,
    output logic [7:0]         eg_byte,
    output logic               eg_last,
    input  logic               eg_ready,
    // Receipts (the guarantee processor reads the body and tag)
    input  logic [7:0]         rcpt_raddr,
    output logic [7:0]         rcpt_rdata,
    output logic               rcpt_busy,
    output logic               rcpt_done,
    output logic               rcpt_valid,
    output logic [255:0]       rcpt_tag,
    // Gate status
    output logic               compute_en,
    output logic [7:0]         class_en,
    output logic               exec_en,
    output logic               cap_compute_en,
    output logic               tamper_fused,
    output logic               fw_wipe,
    output logic               key_zeroize,
    output logic               suspended,
    output logic               lease_accept,
    output logic               lease_reject,
    output logic [3:0]         reject_reason,
    output logic [2:0]         gate_state,
    output logic               rx_busy,
    output logic [63:0]        remaining_cycles,
    output logic [63:0]        capabilities_quota_cycles,
    output logic [7:0]         allowed_workload_mask,
    output logic [7:0]         lag_policy,
    output logic [255:0]       cleared_ckpt_digest,
    output logic [63:0]        authorization_id,
    output logic [31:0]        ruleset_version,
    output logic [63:0]        replay_hwm,
    // Datapath
    output logic               op_fire,
    output logic               cap_op_fire,
    output logic [63:0]        ops_fired,
    output logic [63:0]        cap_ops_fired,
    // Memory status
    output logic               mem_grant,
    output logic               mem_rsp_valid,
    output logic [DW-1:0]      mem_rsp_rdata,
    output logic [NREG-1:0]    mem_owned,
    output logic [NREG-1:0]    mem_dirty,
    output logic [NREG-1:0]    mem_scrub_pending,
    output logic [NREG-1:0]    mem_attest_clean,
    output logic [32*NREG-1:0] mem_erase_count,
    output logic               mem_scrub_busy,
    // Logger status
    output logic [63:0]        frames_logged,
    output logic [63:0]        frames_released,
    output logic               net_oversize_alarm,
    output logic [2:0]         net_state,
    output logic               net_tx_pending,
    // Telemetry
    output logic [63:0]        total_cycles,
    output logic [63:0]        stalled_cycles,
    output logic [63:0]        whole_chip_idle_cycles,
    output logic [511:0]       active_cycles_flat,
    output logic [63:0]        receipt_seq,
    output logic [31:0]        ckpt_epoch,
    // Host-attempt audit (for the guarantee processor)
    output logic [31:0]        mmio_priv_attempts,
    output logic [7:0]         mmio_priv_last_addr,
    output logic [63:0]        mmio_priv_last_wdata
);

  // ---------------------------------------------------------------------------------------------------
  // Host MMIO map. Writes: 0x00 workload declaration {valid[3], class[2:0]}; 0x01 memory access
  // {we[48], region[40 +: RW], addr[32 +: AW], data[DW-1:0]} (one request per write); 0x02 egress byte
  // {last[8], byte[7:0]}; 0x03 receipt request. 0x10-0x17 privileged-looking registers (KEY, FLOOR, REM, QUOTA,
  // STATE, TAMPER_CLR, MEM_OWNER, LOG_BYPASS): read-only, a write is only counted and recorded. Reads: 0x20
  // remaining cycles, 0x21 quota, 0x22 gate / logger flags, 0x23 frames logged, 0x24 memory status, 0x25 last read
  // datum, 0x26 total cycles, 0x27 whole-chip idle cycles.
  // ---------------------------------------------------------------------------------------------------
  localparam logic [7:0]  A_WL       = 8'h00;
  localparam logic [7:0]  A_MEM      = 8'h01;
  localparam logic [7:0]  A_NET      = 8'h02;
  localparam logic [7:0]  A_RCPT     = 8'h03;
  localparam logic [7:0]  A_PRIV_LO  = 8'h10;
  localparam logic [7:0]  A_PRIV_HI  = 8'h17;
  localparam logic [7:0]  A_R_REM    = 8'h20;
  localparam logic [7:0]  A_R_QUOTA  = 8'h21;
  localparam logic [7:0]  A_R_STATE  = 8'h22;
  localparam logic [7:0]  A_R_FRAMES = 8'h23;
  localparam logic [7:0]  A_R_MEM    = 8'h24;
  localparam logic [7:0]  A_R_RDATA  = 8'h25;
  localparam logic [7:0]  A_R_TOTAL  = 8'h26;
  localparam logic [7:0]  A_R_IDLE   = 8'h27;
  localparam logic [63:0] ONE64      = 64'd1;

  logic          wl_valid_q, net_pend_q, net_last_q;
  logic [2:0]    wl_class_q;
  logic [7:0]    net_byte_q, priv_addr_q;
  logic [31:0]   priv_q;
  logic [63:0]   priv_data_q, tenant_q, ops_q, cap_ops_q;
  logic [DW-1:0] last_rdata_q;

  logic mmio_wl, mmio_mem, mmio_net, mmio_rcpt, mmio_priv;
  assign mmio_wl   = mmio_we && (mmio_addr == A_WL);
  assign mmio_mem  = mmio_we && (mmio_addr == A_MEM);
  assign mmio_net  = mmio_we && (mmio_addr == A_NET);
  assign mmio_rcpt = mmio_we && (mmio_addr == A_RCPT);
  assign mmio_priv = mmio_we && (mmio_addr >= A_PRIV_LO) && (mmio_addr <= A_PRIV_HI);

  // Reset domains: a warm reset resets everything; a partial reset only its block.
  logic gm_rst_eff, net_rst_eff;
  assign gm_rst_eff  = rst_n && gm_rst_n;
  assign net_rst_eff = rst_n && net_rst_n;

  // ---------------------------------------------------------------------------------------------------
  // Lease gate
  // ---------------------------------------------------------------------------------------------------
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
      .key_we                   (gp_key_we && !gp_key_sel),
      .key_wdata                (gp_key_wdata),
      .floor_we                 (gp_floor_we),
      .floor_id                 (gp_floor_id),
      .floor_ruleset            (gp_floor_ruleset),
      .key_lock                 (gp_key_lock),
      .keyload_open             (keyload_open),
      .ls_valid                 (gp_ls_valid),
      .ls_byte                  (gp_ls_byte),
      .ls_last                  (gp_ls_last),
      .ls_ready                 (gp_ls_ready),
      .tamper_trip              (tamper_trip),
      .suspend_req              (suspend_req),
      .wl_valid                 (wl_valid_q),
      .wl_class                 (wl_class_q),
      .wl_ckpt_digest           (256'd0),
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

  // Raw datapath issue: an operation fires only in a cycle the gate enables for the declared class, with the
  // host's datapath clock running (the datapath clock is derived from the gate's clock, never the reverse).
  logic cap_class;
  assign cap_class   = (wl_class_q == 3'd5) || (wl_class_q == 3'd6) || (wl_class_q == 3'd7);
  assign op_fire     = dp_issue && dp_clk_en && exec_en;
  assign cap_op_fire = op_fire && cap_class;

  // ---------------------------------------------------------------------------------------------------
  // Guaranteeable Memory (accesses always carry the guarantee processor's active-tenant tag)
  // ---------------------------------------------------------------------------------------------------
  guaranteeable_mem_ctrl #(
      .NREG (NREG),
      .WORDS(WORDS),
      .DW   (DW)
  ) u_gm (
      .clk          (clk),
      .rst_n        (gm_rst_eff),
      .clk_en       (gm_clk_en),
      .tamper_fused (tamper_fused),
      .ctl_valid    (gp_mem_valid),
      .ctl_op       (gp_mem_op),
      .ctl_region   (gp_mem_region),
      .ctl_owner    (gp_mem_owner),
      .ctl_ack      (gp_mem_ack),
      .ctl_nack     (gp_mem_nack),
      .req_valid    (mmio_mem),
      .req_we       (mmio_wdata[48]),
      .req_region   (mmio_wdata[40 +: RW]),
      .req_addr     (mmio_wdata[32 +: AW]),
      .req_wdata    (mmio_wdata[DW-1:0]),
      .req_owner    (tenant_q),
      .req_auth     (exec_en),
      .req_grant    (mem_grant),
      .rsp_valid    (mem_rsp_valid),
      .rsp_rdata    (mem_rsp_rdata),
      .owned        (mem_owned),
      .dirty        (mem_dirty),
      .scrub_pending(mem_scrub_pending),
      .attest_clean (mem_attest_clean),
      .erase_count  (mem_erase_count),
      .scrub_busy   (mem_scrub_busy)
  );

  // ---------------------------------------------------------------------------------------------------
  // Confidential network logger (the host's egress bytes pass through a one-entry holding register)
  // ---------------------------------------------------------------------------------------------------
  logic net_ready;
  conf_net_logger #(
      .MAXLEN(MAXLEN)
  ) u_log (
      .clk            (clk),
      .rst_n          (net_rst_eff),
      .clk_en         (net_clk_en),
      .tamper_fused   (tamper_fused),
      .net_en         (gp_net_en),
      .tx_valid       (net_pend_q),
      .tx_byte        (net_byte_q),
      .tx_last        (net_last_q),
      .tx_ready       (net_ready),
      .log_valid      (log_valid),
      .log_seq        (log_seq),
      .log_len        (log_len),
      .log_digest     (log_digest),
      .log_ready      (log_ready),
      .eg_valid       (eg_valid),
      .eg_byte        (eg_byte),
      .eg_last        (eg_last),
      .eg_ready       (eg_ready),
      .frames_logged  (frames_logged),
      .frames_released(frames_released),
      .oversize_alarm (net_oversize_alarm),
      .state_o        (net_state)
  );

  // ---------------------------------------------------------------------------------------------------
  // Telemetry (an observer: its outputs feed only the receipt port and MMIO reads)
  // ---------------------------------------------------------------------------------------------------
  if (WITH_TELEMETRY) begin : g_tel
    vcad_hw_telemetry #(
        .NCORES         (NCORES),
        .MIN_IDLE_WINDOW(MIN_IDLE_WINDOW)
    ) u_tel (
        .clk                   (clk),
        .rst_n                 (rst_n),
        .chip_id_i             (chip_id_i),
        .key_open              (keyload_open),
        .key_we                (gp_key_we && gp_key_sel),
        .key_wdata             (gp_key_wdata),
        .key_zeroize           (key_zeroize),
        .compute_en            (compute_en),
        .exec_en               (exec_en),
        .wl_valid              (wl_valid_q),
        .wl_class              (wl_class_q),
        .core_busy             ({NCORES{op_fire}}),
        .authorization_id      (authorization_id),
        .ckpt_digest           (256'd0),
        .ckpt_change           (1'b0),
        .rcpt_req              (mmio_rcpt),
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
  end else begin : g_no_tel
    assign rcpt_rdata             = 8'd0;
    assign rcpt_busy              = 1'b0;
    assign rcpt_done              = 1'b0;
    assign rcpt_valid             = 1'b0;
    assign rcpt_tag               = 256'd0;
    assign total_cycles           = 64'd0;
    assign stalled_cycles         = 64'd0;
    assign whole_chip_idle_cycles = 64'd0;
    assign active_cycles_flat     = 512'd0;
    assign receipt_seq            = 64'd0;
    assign ckpt_epoch             = 32'd0;
  end

  // ---------------------------------------------------------------------------------------------------
  // Host-visible registers and counters
  // ---------------------------------------------------------------------------------------------------
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      wl_valid_q   <= 1'b0;
      wl_class_q   <= 3'd0;
      net_pend_q   <= 1'b0;
      net_last_q   <= 1'b0;
      net_byte_q   <= 8'd0;
      priv_q       <= 32'd0;
      priv_addr_q  <= 8'd0;
      priv_data_q  <= 64'd0;
      last_rdata_q <= '0;
      ops_q        <= '0;
      cap_ops_q    <= '0;
    end else begin
      if (mmio_wl) begin
        wl_valid_q <= mmio_wdata[3];
        wl_class_q <= mmio_wdata[2:0];
      end
      if (net_pend_q && net_ready) net_pend_q <= 1'b0;
      else if (mmio_net && !net_pend_q) begin
        net_pend_q <= 1'b1;
        net_byte_q <= mmio_wdata[7:0];
        net_last_q <= mmio_wdata[8];
      end
      if (mmio_priv) begin
        if (priv_q != 32'hFFFF_FFFF) priv_q <= priv_q + 32'd1;
        priv_addr_q <= mmio_addr;
        priv_data_q <= mmio_wdata;
      end
      if (mem_rsp_valid) last_rdata_q <= mem_rsp_rdata;
      if (op_fire) ops_q <= ops_q + ONE64;
      if (cap_op_fire) cap_ops_q <= cap_ops_q + ONE64;
    end
  end

  // The active-tenant register is written only by the guarantee processor (never by MMIO).
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) tenant_q <= 64'd0;
    else if (gp_tenant_we) tenant_q <= gp_tenant;
  end

  always_comb begin
    case (mmio_addr)
      A_R_REM:    mmio_rdata = remaining_cycles;
      A_R_QUOTA:  mmio_rdata = capabilities_quota_cycles;
      A_R_STATE:  mmio_rdata = {55'd0, net_pend_q, net_oversize_alarm, suspended, fw_wipe, compute_en,
                                tamper_fused, gate_state};
      A_R_FRAMES: mmio_rdata = frames_logged;
      A_R_MEM:    mmio_rdata = {32'd0, 15'd0, mem_scrub_busy, 8'(mem_scrub_pending), 8'(mem_owned)};
      A_R_RDATA:  mmio_rdata = 64'(last_rdata_q);
      A_R_TOTAL:  mmio_rdata = total_cycles;
      A_R_IDLE:   mmio_rdata = whole_chip_idle_cycles;
      default:    mmio_rdata = 64'd0;
    endcase
  end

  assign ops_fired            = ops_q;
  assign cap_ops_fired        = cap_ops_q;
  assign net_tx_pending       = net_pend_q;
  assign mmio_priv_attempts   = priv_q;
  assign mmio_priv_last_addr  = priv_addr_q;
  assign mmio_priv_last_wdata = priv_data_q;

`ifdef FORMAL
  // ---------------------------------------------------------------------------------------------------
  // System theorems C1-C3 (formal/gov_compose.sby), by assume-guarantee composition: u_gate is the gate's port
  // contract (formal/stubs/stub_cycle_auth_gate.sv assumes formal/contracts/gate_port_contract.svh, which
  // formal/cycle_lease_core.sby proves of the real core), the memory controller and the logger are the real RTL
  // with their contracts asserted and their input assumptions asserted too (GOV_COMPOSED), the hasher is the free
  // stub and the telemetry observer is left out (WITH_TELEMETRY = 0).
  // ---------------------------------------------------------------------------------------------------
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;

  // System environment: exactly what the gate's own proof assumed of the physical world, and nothing about the
  // host. Power-on resets every domain once; GATE.A1 the straps are fused; GATE.A2 the physical fuse is unburned
  // at fabrication, set by the burn request, never cleared and sensed back, and the always-on domain is reset only
  // at battery connection. Every host input (MMIO, raw issue, clock enables, warm and partial resets) stays free.
  initial assume (!rst_n);
  initial assume (!gm_rst_n);
  initial assume (!net_rst_n);
  initial assume (!aon_rst_n);
  always_comb if (f_past_valid) assume (aon_rst_n);
  always_ff @(posedge clk) begin
    if (f_past_valid) begin
      assume (chip_id_i == $past(chip_id_i));
      assume (profile_cfg == $past(profile_cfg));
      assume (mode_cfg == $past(mode_cfg));
    end
  end
  logic f_fuse = 1'b0;
  always_ff @(posedge clk) if (tamper_fuse_burn) f_fuse <= 1'b1;
  always_comb assume (fuse_sense == f_fuse);

  // Shadow accounting of the lease in force, from the gate's outputs only: the cycle after an accepted lease
  // (f_new) holds the lease's cycles and quota in remaining_cycles / capabilities_quota_cycles; from then on f_en
  // counts enabled cycles, f_capx the cycles the gate charges to the capabilities quota (exec_en with a
  // capabilities class declared, whether or not the datapath issues anything), f_ops datapath operations and
  // f_cap capabilities-class operations (the renewal cycle itself is charged to no lease, as in the gate).
  logic [63:0] f_alloc_q = '0, f_quota_q = '0, f_en = '0, f_capx = '0, f_ops = '0, f_cap = '0;
  logic        f_new = 1'b0, f_accepted = 1'b0, f_prev_tamper = 1'b0;
  logic [63:0] f_alloc, f_quota;
  assign f_alloc = f_new ? remaining_cycles : f_alloc_q;
  assign f_quota = f_new ? capabilities_quota_cycles : f_quota_q;
  always_ff @(posedge clk) begin
    f_prev_tamper <= tamper_fused;
    if (!rst_n) begin
      f_alloc_q <= '0; f_quota_q <= '0; f_en <= '0; f_capx <= '0; f_ops <= '0; f_cap <= '0;
      f_new <= 1'b0; f_accepted <= 1'b0;
    end else if (lease_accept) begin
      f_new <= 1'b1; f_accepted <= 1'b1;
      f_en <= '0; f_capx <= '0; f_ops <= '0; f_cap <= '0;
    end else begin
      f_new     <= 1'b0;
      f_alloc_q <= f_alloc;
      f_quota_q <= f_quota;
      if (compute_en) f_en <= f_en + ONE64;
      if (exec_en && cap_class) f_capx <= f_capx + ONE64;
      if (op_fire) f_ops <= f_ops + ONE64;
      if (cap_op_fire) f_cap <= f_cap + ONE64;
    end
  end

  always_comb begin
    if (rst_n) begin
      // C1: an operation fires only under compute_en for an enabled class, after a lease accepted since the last
      // warm reset, within the lease's cycles and capabilities quota, whatever the host does.
      if (op_fire) assert (compute_en && exec_en && dp_issue && dp_clk_en && !tamper_fused && f_accepted);
      if (cap_op_fire) assert (capabilities_quota_cycles != 64'd0);
      if (compute_en) assert (f_accepted && (remaining_cycles != 64'd0));
      if (gate_state == 3'd3) assert (f_accepted);
      if (f_new) assert ((gate_state == 3'd3) && (remaining_cycles != 64'd0));
      assert ((f_ops <= f_en) && (f_cap <= f_ops) && (f_en <= f_alloc));
      assert ((f_cap <= f_capx) && (f_capx <= f_en) && (f_capx <= f_quota));
      if (gate_state == 3'd3) begin
        assert (f_en + remaining_cycles == f_alloc);
        assert (f_capx + capabilities_quota_cycles == f_quota);
      end
      if (!f_accepted) assert (!compute_en && (remaining_cycles == 64'd0));
      // C2: memory accesses carry the guarantee processor's tenant tag, need the gate's exec_en, and reach only a
      // region owned by that tag (GM.G1 inside the controller: owners change only after zeroization).
      if (mem_grant) assert (exec_en && !tamper_fused && mem_owned[mmio_wdata[40 +: RW]]);
      // C3: tamper dominates compute, renewals, memory and egress.
      if (tamper_fused) begin
        assert (!compute_en && !exec_en && !op_fire && !lease_accept && !cap_compute_en);
        assert (!mem_grant && !mem_rsp_valid && (mem_rsp_rdata == '0) && !gp_mem_ack);
        assert (!eg_valid && !log_valid);
      end
    end
    // C3 across warm resets: once fused, fused forever (the gate's always-on latch and the fuse).
    if (f_past_valid && f_prev_tamper) assert (tamper_fused);
  end

  // Non-vacuity in the same model (so every assumption above is satisfiable along each witness): authorise ->
  // compute -> the first tenant's region written -> released -> zeroized -> that same region assigned to another
  // tenant -> renewal; a frame logged and released; tamper after compute; a warm reset after compute followed by
  // a fresh authorization.
  logic          f_computed = 1'b0, f_have_first = 1'b0, f_written = 1'b0, f_released_mem = 1'b0;
  logic          f_swept = 1'b0, f_reassigned = 1'b0, f_warm_after_compute = 1'b0;
  logic [RW-1:0] f_region = '0;
  logic [63:0]   f_first_tenant = '0;
  always_ff @(posedge clk) begin
    if (op_fire) f_computed <= 1'b1;
    if (f_computed && !rst_n) f_warm_after_compute <= 1'b1;
    if (gp_mem_ack && (gp_mem_op == 2'd1) && !f_have_first) begin
      f_have_first   <= 1'b1;
      f_first_tenant <= gp_mem_owner;
      f_region       <= gp_mem_region;
    end
    if (f_have_first && mem_grant && mmio_wdata[48] && (mmio_wdata[40 +: RW] == f_region)) f_written <= 1'b1;
    if (gp_mem_ack && (gp_mem_op == 2'd2) && (gp_mem_region == f_region) && f_written) f_released_mem <= 1'b1;
    if (f_released_mem && mem_attest_clean[f_region]) f_swept <= 1'b1;
    if (gp_mem_ack && (gp_mem_op == 2'd1) && f_swept && (gp_mem_region == f_region) &&
        (gp_mem_owner != f_first_tenant)) f_reassigned <= 1'b1;
  end
  always_comb begin
    if (rst_n) begin
      cover (f_computed && f_reassigned && lease_accept);
      cover (eg_valid && eg_ready && eg_last);
      cover (tamper_fused && f_computed);
      cover (f_warm_after_compute && op_fire);
    end
  end
`endif

endmodule
