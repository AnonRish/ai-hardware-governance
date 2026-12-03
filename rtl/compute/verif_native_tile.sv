// SPDX-License-Identifier: Apache-2.0
// verif_native_tile - a verification-native compute tile (Extension G, ARCHITECTURE.md §19).
//
// Four lanes multiply signed 8-bit weights by signed 8-bit activations; each product, scaled by a per-lane power
// of two (block floating point), is converted exactly to binary32 (fp32_from_int) and added into one binary32
// accumulator by a chain of four round-to-nearest-even adders (fp32_add). What makes the tile verifiable:
//
//   * fixed reduction order (mode FIXED, the reset default): the lanes are always added 0, 1, 2, 3, so the
//     accumulator is a deterministic function of the operand stream - a verifier re-executing the stream gets
//     the same bits (formal/verif_native_tile.sby: two copies with different entropy agree bit for bit);
//   * nondeterministic order (mode NONDET, set by the guarantee processor): the chain starts at lane r, with r
//     from an LFSR stirred every cycle by `nd_entropy` (arbitration / timing noise); the bits then vary from run
//     to run, and the verifier scores the result against exact arithmetic instead (hwgov.verif.difr, DiFR);
//   * single-owner local memory with the Guaranteeable Memory handshake: weights live in guaranteeable_mem_ctrl
//     regions owned by tenant tags; every access carries the guarantee processor's active-tenant register and
//     needs the gate's exec_en; a region reaches another tenant only after zeroization (GM.G1). On a tenant
//     switch or tamper the tile's own state (weights, scales, accumulator, a load in flight) is cleared and the
//     reduction-order LFSR reseeded in the same cycle, so nothing of one tenant - not even the order its
//     history would give the next tenant's sums - reaches another's computation.
//
//   op NOP 0 | WRITEW 1 (region, addr, data) | LOADW 2 (region, addr) | SCALES 3 (data[23:0] = 4 x signed 6-bit)
//   | MAC 4 (data = 4 x signed 8-bit activations) | CLEAR 5
// Every operation is taken in a cycle with exec_en (op_ready); a memory operation the controller refuses is
// reported on `denied`. A loaded word is used by a MAC in the very next cycle (bypass from the read response).
module verif_native_tile #(
    parameter int unsigned NREG  = 2,
    parameter int unsigned WORDS = 8,
    parameter int unsigned RW    = $clog2(NREG),
    parameter int unsigned AW    = $clog2(WORDS)
) (
    input  logic              clk,
    input  logic              rst_n,
    input  logic              exec_en,
    input  logic              tamper_fused,
    // Guarantee processor (trusted)
    input  logic              gp_mem_valid,
    input  logic [1:0]        gp_mem_op,
    input  logic [RW-1:0]     gp_mem_region,
    input  logic [63:0]       gp_mem_owner,
    output logic              gp_mem_ack,
    output logic              gp_mem_nack,
    input  logic              gp_tenant_we,
    input  logic [63:0]       gp_tenant,
    input  logic              gp_mode_we,
    input  logic              gp_mode_nondet,
    // Scheduler (untrusted)
    input  logic              op_valid,
    input  logic [2:0]        op_code,
    input  logic [RW-1:0]     op_region,
    input  logic [AW-1:0]     op_addr,
    input  logic [31:0]       op_data,
    output logic              op_ready,
    output logic              denied,
    input  logic [1:0]        nd_entropy,
    // Results and status
    output logic [31:0]       acc,
    output logic              nondet,
    output logic [63:0]       tenant,
    output logic [NREG-1:0]   mem_owned,
    output logic [NREG-1:0]   mem_dirty,
    output logic [NREG-1:0]   mem_scrub_pending,
    output logic [NREG-1:0]   mem_attest_clean,
    output logic [32*NREG-1:0] mem_erase_count,
    output logic              mem_scrub_busy
);

  localparam logic [2:0] OP_WRITEW = 3'd1;
  localparam logic [2:0] OP_LOADW  = 3'd2;
  localparam logic [2:0] OP_SCALES = 3'd3;
  localparam logic [2:0] OP_MAC    = 3'd4;
  localparam logic [2:0] OP_CLEAR  = 3'd5;
  localparam logic [7:0] LFSR_SEED = 8'h5A;

  logic [63:0] tenant_q;
  logic        nondet_q, pending_q;
  logic [31:0] w_q, acc_q;
  logic [23:0] scales_q;
  logic [7:0]  lfsr_q;

  logic go, is_mem, switch_now, wipe;
  assign go         = op_valid && exec_en && !tamper_fused;
  assign is_mem     = (op_code == OP_WRITEW) || (op_code == OP_LOADW);
  assign switch_now = gp_tenant_we && (gp_tenant != tenant_q);
  assign wipe       = switch_now || tamper_fused;
  assign op_ready   = go;

  // ---------------------------------------------------------------------------------------------------
  // Local memory: the Guaranteeable Memory controller (accesses tagged with the active tenant, need exec_en)
  // ---------------------------------------------------------------------------------------------------
  logic        grant, rsp_valid;
  logic [31:0] rsp_rdata;
  guaranteeable_mem_ctrl #(
      .NREG (NREG),
      .WORDS(WORDS),
      .DW   (32)
  ) u_mem (
      .clk          (clk),
      .rst_n        (rst_n),
      .clk_en       (1'b1),
      .tamper_fused (tamper_fused),
      .ctl_valid    (gp_mem_valid),
      .ctl_op       (gp_mem_op),
      .ctl_region   (gp_mem_region),
      .ctl_owner    (gp_mem_owner),
      .ctl_ack      (gp_mem_ack),
      .ctl_nack     (gp_mem_nack),
      .req_valid    (go && is_mem && !switch_now),
      .req_we       (op_code == OP_WRITEW),
      .req_region   (op_region),
      .req_addr     (op_addr),
      .req_wdata    (op_data),
      .req_owner    (tenant_q),
      .req_auth     (exec_en),
      .req_grant    (grant),
      .rsp_valid    (rsp_valid),
      .rsp_rdata    (rsp_rdata),
      .owned        (mem_owned),
      .dirty        (mem_dirty),
      .scrub_pending(mem_scrub_pending),
      .attest_clean (mem_attest_clean),
      .erase_count  (mem_erase_count),
      .scrub_busy   (mem_scrub_busy)
  );
  assign denied = go && is_mem && !grant;

  // The response of a granted load in flight is accepted only if no tenant switch intervened.
  logic        take_rsp;
  logic [31:0] w_eff;
  assign take_rsp = pending_q && rsp_valid && !wipe;
  assign w_eff    = take_rsp ? rsp_rdata : w_q;

  // ---------------------------------------------------------------------------------------------------
  // Datapath: 4 exact products -> binary32 -> a chain of 4 adders in fixed or rotated order
  // ---------------------------------------------------------------------------------------------------
  logic [3:0][31:0] f;
  for (genvar i = 0; i < 4; i++) begin : g_lane
    logic signed [7:0]  wi, xi;
    logic signed [15:0] prod;
    logic signed [5:0]  si;
    assign wi   = $signed(w_eff[8*i +: 8]);
    assign xi   = $signed(op_data[8*i +: 8]);
    assign si   = $signed(scales_q[6*i +: 6]);
    assign prod = 16'(wi) * 16'(xi);
    fp32_from_int u_conv (
        .p    (prod),
        .scale(si),
        .y    (f[i])
    );
  end

  logic [1:0]       start;
  logic [3:0][31:0] ordered;
  logic [4:0][31:0] chain;
  assign start = nondet_q ? lfsr_q[1:0] : 2'd0;
  // Position k of the chain takes lane (k + start) mod 4. The sum is assigned to a 2-bit net so the wrap is
  // explicit: an index expression's width is tool-dependent in practice (Yosys widened `f[2'(k) + start]`, and
  // lanes 4 and 5 read as zero).
  for (genvar k = 0; k < 4; k++) begin : g_order
    localparam logic [1:0] POS = 2'(unsigned'(k));
    logic [1:0] lane;
    assign lane       = POS + start;
    assign ordered[k] = f[lane];
  end
  assign chain[0] = acc_q;
  for (genvar k = 0; k < 4; k++) begin : g_chain
    fp32_add u_add (
        .a(chain[k]),
        .b(ordered[k]),
        .y(chain[k+1])
    );
  end

  // ---------------------------------------------------------------------------------------------------
  // Registers
  // ---------------------------------------------------------------------------------------------------
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      tenant_q  <= '0;
      nondet_q  <= 1'b0;
      pending_q <= 1'b0;
      w_q       <= '0;
      acc_q     <= '0;
      scales_q  <= '0;
      lfsr_q    <= LFSR_SEED;
    end else begin
      // A wipe reseeds the LFSR too: the order of the next tenant's sums does not depend on what ran before.
      lfsr_q <= wipe ? LFSR_SEED
                     : {lfsr_q[6:0], lfsr_q[7] ^ lfsr_q[5] ^ lfsr_q[4] ^ lfsr_q[3]} ^ {6'd0, nd_entropy};
      if (gp_mode_we) nondet_q <= gp_mode_nondet;
      if (gp_tenant_we) tenant_q <= gp_tenant;
      if (wipe) begin
        w_q       <= '0;
        acc_q     <= '0;
        scales_q  <= '0;
        pending_q <= 1'b0;
      end else begin
        pending_q <= go && (op_code == OP_LOADW) && grant;
        if (take_rsp) w_q <= rsp_rdata;
        if (go) begin
          case (op_code)
            OP_SCALES: scales_q <= op_data[23:0];
            OP_MAC:    acc_q <= chain[4];
            OP_CLEAR:  acc_q <= '0;
            default: ;
          endcase
        end
      end
    end
  end

  assign acc    = acc_q;
  assign nondet = nondet_q;
  assign tenant = tenant_q;

`ifdef FORMAL
  // ---------------------------------------------------------------------------------------------------
  // Isolation (formal/verif_native_tile.sby): the weights and the accumulator only ever hold data of the active
  // tenant; nothing executes without exec_en or under tamper. Ghost tags record whose data each register holds.
  // ---------------------------------------------------------------------------------------------------
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);
  logic f_prev_tamper = 1'b0;
  always_ff @(posedge clk) f_prev_tamper <= tamper_fused;
  always_comb if (f_past_valid && f_prev_tamper) assume (tamper_fused);  // the gate's fuse (GATE.Gb)

  logic [63:0] f_w_owner, f_acc_owner, f_load_owner;
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      f_w_owner    <= '0;
      f_acc_owner  <= '0;
      f_load_owner <= '0;
    end else begin
      if (go && (op_code == OP_LOADW) && grant) f_load_owner <= tenant_q;
      if (take_rsp) f_w_owner <= f_load_owner;
      if (go && (op_code == OP_MAC) && !wipe) f_acc_owner <= tenant_q;
    end
  end
  always_comb begin
    if (rst_n) begin
      if (pending_q) assert (f_load_owner == tenant_q);
      if (w_q != 32'd0) assert (f_w_owner == tenant_q);
      if (acc_q != 32'd0) assert (f_acc_owner == tenant_q);
      if (op_ready || grant || denied) assert (exec_en && !tamper_fused);
      if (tamper_fused) assert (!grant && !rsp_valid);
    end
    // FIXED mode: the reduction order is lanes 0, 1, 2, 3 whatever the entropy. With the structural cut
    // (tests/ext_g_verif: `nd_entropy` reaches the tile's state only through `start`), this makes the
    // accumulator a function of the operand stream alone.
    if (!nondet_q) assert ((start == 2'd0) && (ordered == f));
    // Either mode: the chain adds every lane exactly once, rotated by `start` (an independent restatement as
    // an explicit rotation table, so a mis-elaborated index expression cannot pass).
    case (start)
      2'd0:    assert (ordered == {f[3], f[2], f[1], f[0]});
      2'd1:    assert (ordered == {f[0], f[3], f[2], f[1]});
      2'd2:    assert (ordered == {f[1], f[0], f[3], f[2]});
      default: assert (ordered == {f[2], f[1], f[0], f[3]});
    endcase
  end
  // The accumulator changes only by an executed operation or a wipe (one-cycle-old samples, no $past under the
  // asynchronous reset).
  logic        f_prev_rst = 1'b0, f_prev_go = 1'b0, f_prev_wipe = 1'b0;
  logic [31:0] f_prev_acc = '0;
  always_ff @(posedge clk) begin
    f_prev_rst  <= rst_n;
    f_prev_go   <= go;
    f_prev_wipe <= wipe;
    f_prev_acc  <= acc_q;
  end
  always_comb begin
    if (f_past_valid && rst_n && f_prev_rst && (acc_q != f_prev_acc)) assert (f_prev_go || f_prev_wipe);
    // After a wipe the reduction-order state is the seed, whatever the previous tenant's history.
    if (f_past_valid && rst_n && f_prev_rst && f_prev_wipe) assert (lfsr_q == LFSR_SEED);
  end
  always_comb begin
    if (rst_n) begin
      cover (take_rsp && (rsp_rdata != 32'd0));                       // a weight word loaded
      cover ((acc_q != 32'd0) && (op_code == OP_MAC) && go);          // computing on it
      cover (switch_now && (acc_q != 32'd0));                         // a tenant switch wipes live state
      cover (switch_now && nondet_q && (lfsr_q != LFSR_SEED));        // ... and a stirred reduction order
      cover (denied);  // a refused memory access, of any kind (another tenant's region: co-simulation tests)
    end
  end
`endif

endmodule
