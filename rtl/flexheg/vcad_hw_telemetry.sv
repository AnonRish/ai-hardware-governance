// SPDX-License-Identifier: Apache-2.0
// vcad_hw_telemetry — hardware-attested active vs whole-chip-idle cycle meters (vcad_meter) and RCP1
// receipts (ARCHITECTURE.md §9.6; PAI Step 1 / Step 2.3 and Supplement C "idle compute").
//
// The meters and the whole-chip idle rule live in vcad_meter (formally verified on their own: property (e),
// monotonicity, partition). This module adds the receipt unit: rcpt_req snapshots an RCP1 body (layout:
// specs/protocol_schema.json, assembled at the rcp1_pkg offsets) and MACs it with K_tel using an on-chip
// HMAC-SHA256; the body is readable byte by byte (rcpt_raddr) and the tag is presented when rcpt_valid is
// high. The guarantee processor verifies the MAC and countersigns with its attestation key. The receipt unit is
// verified by co-simulation against the Python reference (bit-exact body and tag).
module vcad_hw_telemetry #(
    parameter int unsigned NCORES          = 4,
    parameter int unsigned MIN_IDLE_WINDOW = 16
) (
    input  logic              clk,
    input  logic              rst_n,
    input  logic [255:0]      chip_id_i,
    // K_tel (written by the key bus only while key_open, i.e. the gate is in KEYLOAD; cleared on tamper)
    input  logic              key_open,
    input  logic              key_we,
    input  logic [255:0]      key_wdata,
    input  logic              key_zeroize,
    // Activity
    input  logic              compute_en,
    input  logic              exec_en,
    input  logic              wl_valid,
    input  logic [2:0]        wl_class,
    input  logic [NCORES-1:0] core_busy,
    input  logic [63:0]       authorization_id,
    input  logic [255:0]      ckpt_digest,
    input  logic              ckpt_change,
    // Receipts
    input  logic              rcpt_req,
    input  logic [7:0]        rcpt_raddr,
    output logic [7:0]        rcpt_rdata,
    output logic              rcpt_busy,
    output logic              rcpt_done,
    output logic              rcpt_valid,
    output logic [255:0]      rcpt_tag,
    // Live meters
    output logic [63:0]       total_cycles,
    output logic [63:0]       stalled_cycles,
    output logic [63:0]       whole_chip_idle_cycles,
    output logic [511:0]      active_cycles_flat,      // class c at [64*c +: 64]
    output logic [63:0]       receipt_seq,
    output logic [31:0]       ckpt_epoch
);

  // Package constants (explicit scope references: Yosys does not accept `import` inside a module body).
  localparam int unsigned RCP1_SIZE       = rcp1_pkg::RCP1_SIZE;
  localparam int unsigned RCP_OFF_MAGIC   = rcp1_pkg::RCP_OFF_MAGIC;
  localparam int unsigned RCP_OFF_CHIP    = rcp1_pkg::RCP_OFF_CHIP;
  localparam int unsigned RCP_OFF_AUTH_ID = rcp1_pkg::RCP_OFF_AUTH_ID;
  localparam int unsigned RCP_OFF_SEQ     = rcp1_pkg::RCP_OFF_SEQ;
  localparam int unsigned RCP_OFF_EPOCH   = rcp1_pkg::RCP_OFF_EPOCH;
  localparam int unsigned RCP_OFF_CKPT    = rcp1_pkg::RCP_OFF_CKPT;
  localparam int unsigned RCP_OFF_ACTIVE  = rcp1_pkg::RCP_OFF_ACTIVE;
  localparam int unsigned RCP_OFF_IDLE    = rcp1_pkg::RCP_OFF_IDLE;
  localparam int unsigned RCP_OFF_STALLED = rcp1_pkg::RCP_OFF_STALLED;
  localparam int unsigned RCP_OFF_TOTAL   = rcp1_pkg::RCP_OFF_TOTAL;
  localparam logic [31:0] RCP1_MAGIC      = rcp1_pkg::RCP1_MAGIC;

  localparam logic [63:0] MAX64  = '1;
  localparam logic [63:0] ONE64  = 64'd1;
  localparam logic [7:0]  LASTB  = 8'(RCP1_SIZE - 1);
  localparam logic [7:0]  NBYTES = 8'(RCP1_SIZE);
  localparam int unsigned BB     = 8 * RCP1_SIZE;  // body bits
  localparam logic [10:0] TOPBIT = 11'(BB - 1);

  // ---------------------------------------------------------------------------------------------------
  // Meters (vcad_meter: formally verified on their own)
  // ---------------------------------------------------------------------------------------------------
  logic [63:0]      total_q, stalled_q, idle_q, seq_q;
  logic [31:0]      epoch_q;
  logic [7:0][63:0] active_q;  // packed: class c = active_q[c]

  vcad_meter #(
      .NCORES         (NCORES),
      .MIN_IDLE_WINDOW(MIN_IDLE_WINDOW)
  ) u_meter (
      .clk                   (clk),
      .rst_n                 (rst_n),
      .compute_en            (compute_en),
      .exec_en               (exec_en),
      .wl_valid              (wl_valid),
      .wl_class              (wl_class),
      .core_busy             (core_busy),
      .ckpt_change           (ckpt_change),
      .total_cycles          (total_q),
      .stalled_cycles        (stalled_q),
      .whole_chip_idle_cycles(idle_q),
      .active_cycles         (active_q),
      .ckpt_epoch            (epoch_q)
  );

  // ---------------------------------------------------------------------------------------------------
  // Receipt: snapshot -> HMAC-SHA256(K_tel) -> byte read port + tag
  // ---------------------------------------------------------------------------------------------------
  typedef enum logic [1:0] {
    T_IDLE  = 2'd0,
    T_START = 2'd1,
    T_MAC   = 2'd2,
    T_WAIT  = 2'd3
  } rcpt_state_t;

  rcpt_state_t   tstate_q;
  // snap_q is kept at full width: its top bit holds the constant magic word's 0 bit, which synthesis would
  // otherwise trim away, leaving the register unpaired in the RTL-versus-netlist proof (ARCHITECTURE.md §20.1).
  (* keep *) logic [BB-1:0] snap_q;
  logic [BB-1:0] body;
  logic [255:0]  key_q, tag_q;
  logic [7:0]    tidx_q;
  logic          valid_q, done_q, seen_done_q;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) key_q <= '0;
    else if (key_zeroize) key_q <= '0;
    else if (key_we && key_open) key_q <= key_wdata;
  end

  logic         mac_start, mac_valid, mac_last, mac_ready, mac_busy, mac_done;
  logic [255:0] mac_tag;
  logic [7:0]   mac_byte;
  logic [10:0]  tmsb, rmsb;

  assign tmsb      = TOPBIT - {tidx_q, 3'b000};
  assign rmsb      = TOPBIT - {rcpt_raddr, 3'b000};
  // tidx_q stops at LASTB, so the guard never fires in operation; it keeps the select defined in every state
  // (an out-of-range part-select is x), which the RTL-versus-netlist induction needs (ARCHITECTURE.md §20.1).
  assign mac_byte  = (tidx_q < NBYTES) ? snap_q[tmsb -: 8] : 8'd0;
  assign mac_start = (tstate_q == T_START);
  assign mac_valid = (tstate_q == T_MAC);
  assign mac_last  = (tstate_q == T_MAC) && (tidx_q == LASTB);

  hmac_sha256 u_hmac (
      .clk      (clk),
      .rst_n    (rst_n),
      .start    (mac_start),
      .key      (key_q),
      .msg_valid(mac_valid),
      .msg_byte (mac_byte),
      .msg_last (mac_last),
      .msg_ready(mac_ready),
      .busy     (mac_busy),
      .done     (mac_done),
      .tag      (mac_tag)
  );

  // RCP1 lists class 0 first (most significant), i.e. the reverse of the packed array's natural order.
  logic [511:0] active_cat;
  assign active_cat = {active_q[0], active_q[1], active_q[2], active_q[3],
                       active_q[4], active_q[5], active_q[6], active_q[7]};

  // The receipt body, assembled field by field at the schema offsets (big-endian, offset 0 = MSB byte).
  always_comb begin
    body = '0;
    body[BB - 1 - 8 * RCP_OFF_MAGIC   -: 32]  = RCP1_MAGIC;
    body[BB - 1 - 8 * RCP_OFF_CHIP    -: 256] = chip_id_i;
    body[BB - 1 - 8 * RCP_OFF_AUTH_ID -: 64]  = authorization_id;
    body[BB - 1 - 8 * RCP_OFF_SEQ     -: 64]  = seq_q + ONE64;
    body[BB - 1 - 8 * RCP_OFF_EPOCH   -: 32]  = epoch_q;
    body[BB - 1 - 8 * RCP_OFF_CKPT    -: 256] = ckpt_digest;
    body[BB - 1 - 8 * RCP_OFF_ACTIVE  -: 512] = active_cat;
    body[BB - 1 - 8 * RCP_OFF_IDLE    -: 64]  = idle_q;
    body[BB - 1 - 8 * RCP_OFF_STALLED -: 64]  = stalled_q;
    body[BB - 1 - 8 * RCP_OFF_TOTAL   -: 64]  = total_q;
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      tstate_q    <= T_IDLE;
      snap_q      <= '0;
      tag_q       <= '0;
      tidx_q      <= '0;
      seq_q       <= '0;
      valid_q     <= 1'b0;
      done_q      <= 1'b0;
      seen_done_q <= 1'b0;
    end else begin
      done_q <= 1'b0;
      if (mac_done) seen_done_q <= 1'b1;
      case (tstate_q)
        T_IDLE: begin
          if (rcpt_req && (seq_q != MAX64)) begin
            snap_q      <= body;
            seq_q       <= seq_q + ONE64;
            valid_q     <= 1'b0;
            tidx_q      <= '0;
            seen_done_q <= 1'b0;
            tstate_q    <= T_START;
          end
        end
        T_START: tstate_q <= T_MAC;
        T_MAC: begin
          if (mac_ready) begin
            if (tidx_q == LASTB) tstate_q <= T_WAIT;
            else tidx_q <= tidx_q + 8'd1;
          end
        end
        T_WAIT: begin
          if (mac_done || seen_done_q) begin
            tag_q    <= mac_tag;
            valid_q  <= 1'b1;
            done_q   <= 1'b1;
            tstate_q <= T_IDLE;
          end else if (!mac_busy) begin
            tag_q    <= '0;  // MAC engine idle without a result: fault; no receipt is presented
            valid_q  <= 1'b0;
            done_q   <= 1'b1;
            tstate_q <= T_IDLE;
          end
        end
        default: tstate_q <= T_IDLE;
      endcase
      if (key_zeroize) begin
        valid_q <= 1'b0;
        tag_q   <= '0;
      end
    end
  end

  assign rcpt_rdata  = (rcpt_raddr < NBYTES) ? snap_q[rmsb -: 8] : 8'd0;
  assign rcpt_busy   = (tstate_q != T_IDLE);
  assign rcpt_done   = done_q;
  assign rcpt_valid  = valid_q;
  assign rcpt_tag    = valid_q ? tag_q : 256'd0;

  assign total_cycles           = total_q;
  assign stalled_cycles         = stalled_q;
  assign whole_chip_idle_cycles = idle_q;
  assign receipt_seq            = seq_q;
  assign ckpt_epoch             = epoch_q;
  assign active_cycles_flat     = {active_q[7], active_q[6], active_q[5], active_q[4],
                                   active_q[3], active_q[2], active_q[1], active_q[0]};

endmodule
