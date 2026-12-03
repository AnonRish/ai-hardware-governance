// SPDX-License-Identifier: Apache-2.0
// conf_net_logger — confidential network logger on the node's egress path (ARCHITECTURE.md §16.3): store, log,
// then forward. Every frame the node sends is buffered inside the boundary, hashed (SHA-256), and committed to the
// auditor-held log as a record {sequence number, length, digest} before a single byte of it is released to the
// external network. The log carries no payload byte (confidential: a verifier holding a capture of the external
// link checks it against the digests; a verifier without one learns only sizes and counts).
//
//   L_IDLE --tx_valid--> L_RX (hash started) --last byte--> L_HASH --digest--> L_LOG --log_ready--> L_TX
//   L_TX --last byte released--> L_IDLE;  L_RX --frame longer than MAXLEN--> L_DROP (drained, alarm) --> L_IDLE
//   any state --tamper_fused--> L_HALT (buffer cleared, nothing logged or released while tamper_fused)
//
// Tamper (tamper_fused, from the lease gate) blocks egress, logging and frame intake combinationally (so it holds
// even with clk_en low) and clears the buffer at the next enabled edge. A logger reset (warm or partial) clears
// the buffer and the frame in flight, so nothing received before a reset is ever released. Egress additionally
// needs net_en (guarantee-processor configuration). clk_en is a host-controllable clock enable; the digest is
// taken when the hasher is no longer busy (its digest stays valid until the next start), so a frozen logger
// cannot miss the hasher's one-cycle done pulse.
module conf_net_logger #(
    parameter int unsigned MAXLEN = 64,  // largest frame in bytes (power of two, 2 .. 32768); longer ones dropped
    parameter int unsigned LW     = $clog2(MAXLEN) + 1
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         clk_en,
    input  logic         tamper_fused,
    input  logic         net_en,
    // Frames from the node
    input  logic         tx_valid,
    input  logic [7:0]   tx_byte,
    input  logic         tx_last,
    output logic         tx_ready,
    // Log port (auditor-held log): metadata and digest only
    output logic         log_valid,
    output logic [63:0]  log_seq,
    output logic [15:0]  log_len,
    output logic [255:0] log_digest,
    input  logic         log_ready,
    // Egress (external network)
    output logic         eg_valid,
    output logic [7:0]   eg_byte,
    output logic         eg_last,
    input  logic         eg_ready,
    // Status
    output logic [63:0]  frames_logged,
    output logic [63:0]  frames_released,
    output logic         oversize_alarm,
    output logic [2:0]   state_o
);

  typedef enum logic [2:0] {
    L_IDLE = 3'd0,
    L_RX   = 3'd1,
    L_HASH = 3'd2,
    L_LOG  = 3'd3,
    L_TX   = 3'd4,
    L_DROP = 3'd5,
    L_HALT = 3'd6
  } log_state_t;

  localparam int unsigned   IW    = LW - 1;
  localparam int unsigned   MAXI  = MAXLEN;
  localparam logic [LW-1:0] MAXL  = MAXI[LW-1:0];
  localparam logic [LW-1:0] ONEL  = LW'(1);
  localparam logic [63:0]   ONE64 = 64'd1;

  log_state_t             state_q;
  logic [MAXLEN-1:0][7:0] buf_q;  // packed: byte i = buf_q[i]
  logic [LW-1:0]          len_q;  // bytes buffered for the current frame
  logic [LW-1:0]          txi_q;  // next byte to release
  logic [255:0]           digest_q;
  logic [63:0]            seq_q, logged_q, released_q;
  logic                   alarm_q;

  // SHA-256 of the frame, computed while it is received.
  logic         h_start, h_valid, h_ready, h_busy, h_done;
  logic [255:0] h_digest;
  sha256_stream u_hash (
      .clk     (clk),
      .rst_n   (rst_n),
      .start   (h_start),
      .in_valid(h_valid),
      .in_byte (tx_byte),
      .in_last (tx_last),
      .in_ready(h_ready),
      .busy    (h_busy),
      .done    (h_done),
      .digest  (h_digest)
  );

  logic live, room, take, overflow, eg_fire, log_full;
  logic [IW-1:0] txi_idx, len_idx;
  assign live     = clk_en && !tamper_fused;
  assign room     = (len_q < MAXL);
  // A log of 2^64 - 1 records is exhausted: no further frame is taken (egress fails closed; no counter wraps).
  assign log_full = (seq_q == '1);
  assign txi_idx  = txi_q[IW-1:0];
  assign len_idx  = len_q[IW-1:0];
  // Intake: in L_RX a byte is taken when the hasher accepts it and there is room; a byte that does not fit sends
  // the frame to L_DROP, which consumes it and the rest of the frame.
  assign tx_ready = live && (((state_q == L_RX) && h_ready && room) || (state_q == L_DROP));
  assign take     = tx_ready && tx_valid && (state_q == L_RX);
  assign overflow = live && (state_q == L_RX) && tx_valid && !room;
  assign h_start  = live && (state_q == L_IDLE) && tx_valid && !log_full;
  assign h_valid  = take;

  assign eg_valid = live && net_en && (state_q == L_TX);
  assign eg_byte  = eg_valid ? buf_q[txi_idx] : 8'd0;
  assign eg_last  = eg_valid && (txi_q == (len_q - ONEL));
  assign eg_fire  = eg_valid && eg_ready;

  assign log_valid  = live && (state_q == L_LOG);
  assign log_seq    = seq_q;
  assign log_len    = 16'(len_q);
  assign log_digest = log_valid ? digest_q : 256'd0;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q    <= L_IDLE;
      buf_q      <= '0;
      len_q      <= '0;
      txi_q      <= '0;
      digest_q   <= '0;
      seq_q      <= '0;
      logged_q   <= '0;
      released_q <= '0;
      alarm_q    <= 1'b0;
    end else if (clk_en) begin
      if (tamper_fused) begin
        // Tamper: discard the frame in flight and clear the buffer; nothing is logged or released.
        state_q  <= L_HALT;
        buf_q    <= '0;
        len_q    <= '0;
        txi_q    <= '0;
        digest_q <= '0;
      end else begin
        case (state_q)
          L_IDLE: begin
            if (tx_valid && !log_full) begin
              state_q <= L_RX;  // h_start this cycle; the hasher absorbs from the next cycle
              len_q   <= '0;
              txi_q   <= '0;
            end
          end
          L_RX: begin
            if (take) begin
              buf_q[len_idx] <= tx_byte;
              len_q          <= len_q + ONEL;
              if (tx_last) state_q <= L_HASH;
            end else if (overflow) begin
              alarm_q <= 1'b1;
              state_q <= L_DROP;
            end
          end
          L_HASH: begin
            if (h_done || !h_busy) begin
              digest_q <= h_digest;
              state_q  <= L_LOG;
            end
          end
          L_LOG: begin
            if (log_ready) begin
              seq_q    <= seq_q + ONE64;
              logged_q <= logged_q + ONE64;
              state_q  <= L_TX;
            end
          end
          L_TX: begin
            if (eg_fire) begin
              txi_q <= txi_q + ONEL;
              if (eg_last) begin
                released_q <= released_q + ONE64;
                state_q    <= L_IDLE;
              end
            end
          end
          L_DROP: begin
            if (tx_valid && tx_last) state_q <= L_IDLE;
          end
          L_HALT: ;
          default: state_q <= L_HALT;
        endcase
      end
    end
  end

  assign frames_logged   = logged_q;
  assign frames_released = released_q;
  assign oversize_alarm  = alarm_q;
  assign state_o         = state_q;

`ifdef FORMAL
  // ---------------------------------------------------------------------------------------------------
  // Contract (specs/gov_contracts.json, LOG.*). The hasher is the free stub formal/stubs/stub_sha256_stream.sv:
  // every property below holds whatever digest / timing the hash engine produces.
  // ---------------------------------------------------------------------------------------------------
  logic f_past_valid = 1'b0, f_tamper_seen = 1'b0;
  always_ff @(posedge clk) begin
    f_past_valid  <= 1'b1;
    f_tamper_seen <= tamper_fused;
  end
  // LOG.A1: tamper_fused never falls (the gate's always-on latch + fuse). Standalone it is assumed; composed
  // (GOV_COMPOSED, formal/gov_compose.sby) it is asserted, i.e. discharged by the gate's own guarantee.
`ifdef GOV_COMPOSED
  always_comb if (f_past_valid && f_tamper_seen) assert (tamper_fused);
`else
  initial assume (!rst_n);
  always_comb if (f_past_valid && f_tamper_seen) assume (tamper_fused);
`endif

  // Ghost: was the current frame's log record accepted? Set at the log handshake, cleared when a new frame starts
  // and on reset / tamper.
  logic f_logged_cur;
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) f_logged_cur <= 1'b0;
    else if (clk_en) begin
      if (tamper_fused || (state_q == L_IDLE)) f_logged_cur <= 1'b0;
      else if (log_valid && log_ready) f_logged_cur <= 1'b1;
    end
  end

  // A symbolic byte position: the byte taken at that position is the byte released at that position.
  (* anyconst *) logic [IW-1:0] f_k;
  logic          f_have;
  logic [7:0]    f_byte;
  logic [LW-1:0] f_kl;
  assign f_kl = {1'b0, f_k};
  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      f_have <= 1'b0;
      f_byte <= '0;
    end else if (clk_en) begin
      if (tamper_fused || (state_q == L_IDLE)) f_have <= 1'b0;
      else if (take && (len_idx == f_k)) begin
        f_have <= 1'b1;
        f_byte <= tx_byte;
      end
    end
  end

  always_comb begin
    if (rst_n) begin
      // Inductive strengthening.
      assert (state_q <= L_HALT);
      assert ((len_q <= MAXL) && (txi_q <= len_q));
      // LOG.G5 (counters): released <= logged <= released + 1, the sequence number counts records exactly.
      assert ((released_q <= logged_q) && (logged_q - released_q <= ONE64) && (seq_q == logged_q));
      if ((state_q == L_TX) || (state_q == L_LOG) || (state_q == L_HASH)) assert (len_q != '0);
      if (state_q == L_TX) assert ((txi_q < len_q) && f_logged_cur && (logged_q == released_q + ONE64));
      if ((state_q != L_TX) && (state_q != L_HALT)) assert (logged_q == released_q);
      if ((state_q != L_TX) && (state_q != L_IDLE)) assert (!f_logged_cur);
      if ((state_q == L_RX) || (state_q == L_HASH) || (state_q == L_LOG) || (state_q == L_DROP)) begin
        assert (txi_q == '0);  // nothing of the frame in flight has been released yet
      end
      if (state_q == L_HALT) assert (tamper_fused && (len_q == '0));
      // A frame is only started below the log's capacity, so logging it never wraps a counter.
      if ((state_q == L_RX) || (state_q == L_HASH) || (state_q == L_LOG) || (state_q == L_DROP)) begin
        assert (!log_full);
      end
      if (f_have) assert ((buf_q[f_k] == f_byte) && (f_kl < len_q));
      if ((state_q != L_IDLE) && (state_q != L_HALT) && (f_kl < len_q)) assert (f_have);
      // LOG.G1 (log before release): a byte leaves only from L_TX, after this frame's record was accepted.
      if (eg_valid) assert ((state_q == L_TX) && f_logged_cur && net_en && !tamper_fused);
      // LOG.G2 (integrity): the byte released at position f_k is the byte received at position f_k.
      if (eg_valid && (txi_idx == f_k)) assert (eg_byte == f_byte);
      // LOG.G3 (C3): tamper dominates egress, logging and intake, combinationally.
      if (tamper_fused) assert (!eg_valid && !log_valid && !tx_ready && (eg_byte == 8'd0));
      // LOG.G4 (confidentiality): the log port carries no payload; its digest is zero unless a record is valid.
      if (!log_valid) assert (log_digest == 256'd0);
    end
  end

  // Non-vacuity: a frame received, logged and released; a two-byte frame; a frame dropped for size; tamper after
  // a released frame.
  always_comb begin
    if (rst_n) begin
      cover (eg_fire && eg_last && (released_q == 64'd0));
      cover (eg_fire && eg_last && (len_q == LW'(2)));
      cover (alarm_q && (state_q == L_IDLE));
      cover (tamper_fused && (state_q == L_HALT) && (released_q == 64'd1));
    end
  end
`endif

endmodule
