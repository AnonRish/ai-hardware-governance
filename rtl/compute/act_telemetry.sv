// SPDX-License-Identifier: Apache-2.0
// act_telemetry - ACT1 activity receipts over act_tile's counters (Extension F, ARCHITECTURE.md §18).
//
// The receipt unit of vcad_hw_telemetry, for the tile's activity counters: rcpt_req snapshots an ACT1 body
// (layout: specs/protocol_schema.json, assembled at the act1_pkg offsets) in that very cycle and MACs it with
// K_tel using an on-chip HMAC-SHA256; the body is readable byte by byte (rcpt_raddr) and the tag is presented
// while rcpt_valid is high. The magic separates ACT1 from RCP1 under the same key. The power calibrator and the
// VCAD residual detectors take counters only from receipts whose tag verifies.
module act_telemetry #(
    parameter int unsigned LANES = 4
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic [255:0] chip_id_i,
    // K_tel (written by the key bus only while key_open; cleared on tamper)
    input  logic         key_open,
    input  logic         key_we,
    input  logic [255:0] key_wdata,
    input  logic         key_zeroize,
    input  logic [63:0]  authorization_id,
    // Counters (act_tile)
    input  logic [63:0]  total_cycles,
    input  logic [63:0]  active_cycles,
    input  logic [63:0]  whole_chip_idle_cycles,
    input  logic [63:0]  sram_reads,
    input  logic [63:0]  sram_writes,
    input  logic [63:0]  interconnect_flits,
    input  logic [63:0]  mac_ops,
    input  logic [63:0]  stall_cycles,
    // Receipts
    input  logic         rcpt_req,
    input  logic [7:0]   rcpt_raddr,
    output logic [7:0]   rcpt_rdata,
    output logic         rcpt_busy,
    output logic         rcpt_done,
    output logic         rcpt_valid,
    output logic [255:0] rcpt_tag,
    output logic [63:0]  receipt_seq
);

  localparam int unsigned ACT1_SIZE       = act1_pkg::ACT1_SIZE;
  localparam logic [31:0] ACT1_MAGIC      = act1_pkg::ACT1_MAGIC;
  localparam int unsigned ACT_OFF_MAGIC   = act1_pkg::ACT_OFF_MAGIC;
  localparam int unsigned ACT_OFF_CHIP    = act1_pkg::ACT_OFF_CHIP;
  localparam int unsigned ACT_OFF_AUTH_ID = act1_pkg::ACT_OFF_AUTH_ID;
  localparam int unsigned ACT_OFF_SEQ     = act1_pkg::ACT_OFF_SEQ;
  localparam int unsigned ACT_OFF_LANES   = act1_pkg::ACT_OFF_LANES;
  localparam int unsigned ACT_OFF_TOTAL   = act1_pkg::ACT_OFF_TOTAL;
  localparam int unsigned ACT_OFF_ACTIVE  = act1_pkg::ACT_OFF_ACTIVE;
  localparam int unsigned ACT_OFF_IDLE    = act1_pkg::ACT_OFF_IDLE;
  localparam int unsigned ACT_OFF_READS   = act1_pkg::ACT_OFF_READS;
  localparam int unsigned ACT_OFF_WRITES  = act1_pkg::ACT_OFF_WRITES;
  localparam int unsigned ACT_OFF_FLITS   = act1_pkg::ACT_OFF_FLITS;
  localparam int unsigned ACT_OFF_MACS    = act1_pkg::ACT_OFF_MACS;
  localparam int unsigned ACT_OFF_STALLS  = act1_pkg::ACT_OFF_STALLS;

  localparam logic [31:0] LANES32 = LANES;
  localparam logic [63:0] MAX64  = '1;
  localparam logic [63:0] ONE64  = 64'd1;
  localparam logic [7:0]  LASTB  = 8'(ACT1_SIZE - 1);
  localparam logic [7:0]  NBYTES = 8'(ACT1_SIZE);
  localparam int unsigned BB     = 8 * ACT1_SIZE;  // body bits
  localparam logic [10:0] TOPBIT = 11'(BB - 1);

  typedef enum logic [1:0] {
    T_IDLE  = 2'd0,
    T_START = 2'd1,
    T_MAC   = 2'd2,
    T_WAIT  = 2'd3
  } rcpt_state_t;

  rcpt_state_t   tstate_q;
  logic [BB-1:0] snap_q, body;
  logic [255:0]  key_q, tag_q;
  logic [7:0]    tidx_q;
  logic [63:0]   seq_q;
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
  assign mac_byte  = snap_q[tmsb -: 8];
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

  // The receipt body, assembled field by field at the schema offsets (big-endian, offset 0 = MSB byte).
  always_comb begin
    body = '0;
    body[BB - 1 - 8 * ACT_OFF_MAGIC   -: 32]  = ACT1_MAGIC;
    body[BB - 1 - 8 * ACT_OFF_CHIP    -: 256] = chip_id_i;
    body[BB - 1 - 8 * ACT_OFF_AUTH_ID -: 64]  = authorization_id;
    body[BB - 1 - 8 * ACT_OFF_SEQ     -: 64]  = seq_q + ONE64;
    body[BB - 1 - 8 * ACT_OFF_LANES   -: 32]  = LANES32;
    body[BB - 1 - 8 * ACT_OFF_TOTAL   -: 64]  = total_cycles;
    body[BB - 1 - 8 * ACT_OFF_ACTIVE  -: 64]  = active_cycles;
    body[BB - 1 - 8 * ACT_OFF_IDLE    -: 64]  = whole_chip_idle_cycles;
    body[BB - 1 - 8 * ACT_OFF_READS   -: 64]  = sram_reads;
    body[BB - 1 - 8 * ACT_OFF_WRITES  -: 64]  = sram_writes;
    body[BB - 1 - 8 * ACT_OFF_FLITS   -: 64]  = interconnect_flits;
    body[BB - 1 - 8 * ACT_OFF_MACS    -: 64]  = mac_ops;
    body[BB - 1 - 8 * ACT_OFF_STALLS  -: 64]  = stall_cycles;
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
  assign receipt_seq = seq_q;

endmodule
