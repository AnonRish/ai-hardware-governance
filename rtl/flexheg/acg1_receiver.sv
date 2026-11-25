// SPDX-License-Identifier: Apache-2.0
// acg1_receiver — receives an ACG1 gate-programming message from the guarantee processor and checks its MAC.
//
//   ACG1 (148 bytes, big-endian) = "ACG1" || ACL1 body (112 bytes) || tag (32 bytes)
//   tag  = HMAC-SHA256(K_gate, bytes [0, 116))          (layout: specs/protocol_schema.json, acg1_pkg)
//
// The guarantee-processor firmware verifies the issuer's Ed25519 signature(s) on the ACL1 lease (asymmetric
// cryptography stays in firmware, as for the AWIC batch gate) and its not_after validity against the secure
// clock, and then hands the gate this MACed copy over the in-enclosure bus. Bytes 0..115 are streamed into an
// on-chip HMAC engine while the fields the core checks are captured in shift registers; bytes 116..147 are the
// tag. When the MAC completes, the tag is compared with a full-width XOR/OR reduction (no early exit) and one
// rx_valid strobe reports {format_ok, tag_ok} with the parsed fields, which stay stable until the next message
// completes. The receiver makes no policy decision: every check beyond the MAC and the framing is done by
// cycle_lease_core.
//
// Framing: a message must be exactly 148 bytes, `ls_last` on byte 147. Short messages and over-long messages
// (drained until `ls_last`) are reported with format_ok = 0. `abort` (suspension or tamper) drops the message
// in flight: no byte is taken in the abort cycle, the rest of the stream is drained and nothing is reported.
//
// MAC freshness: the engine keeps computing after the receiver has given up on a message (over-long framing,
// abort) and may pulse `done` later — even in the cycle in which the next message starts. Only a completion
// after this message's own `start` counts (start clears the completion flag and takes priority over setting
// it), and the tag compare additionally requires a non-zero engine tag (the engine presents zero while busy).
// formal/acg1_receiver.sby proves that a reported tag match is a match with this message's completed MAC
// (Gate 3 audit finding 1).
module acg1_receiver (
    input  logic         clk,
    input  logic         rst_n,
    input  logic [255:0] key,
    input  logic         abort,
    input  logic         ls_valid,
    input  logic [7:0]   ls_byte,
    input  logic         ls_last,
    output logic         ls_ready,
    output logic         rx_valid,
    output logic         rx_format_ok,
    output logic         rx_tag_ok,
    output logic [255:0] rx_chip_id,
    output logic [63:0]  rx_auth_id,
    output logic [7:0]   rx_profile,
    output logic [7:0]   rx_mode,
    output logic [7:0]   rx_mask,
    output logic [7:0]   rx_lag,
    output logic [63:0]  rx_cycles,
    output logic [63:0]  rx_quota,
    output logic [255:0] rx_ckpt,
    output logic [31:0]  rx_ruleset,
    output logic [31:0]  rx_min_fw,
    output logic         busy
);

  // Package constants (explicit scope references: Yosys does not accept `import` inside a module body).
  localparam int unsigned ACG1_SIZE       = acg1_pkg::ACG1_SIZE;
  localparam int unsigned ACG1_MAC_LEN    = acg1_pkg::ACG1_MAC_LEN;
  localparam int unsigned ACG_OFF_LEASE   = acg1_pkg::ACG_OFF_LEASE;
  localparam int unsigned ACG_OFF_TAG     = acg1_pkg::ACG_OFF_TAG;
  localparam int unsigned ACL_OFF_CHIP    = acg1_pkg::ACL_OFF_CHIP;
  localparam int unsigned ACL_OFF_AUTH_ID = acg1_pkg::ACL_OFF_AUTH_ID;
  localparam int unsigned ACL_OFF_PROFILE = acg1_pkg::ACL_OFF_PROFILE;
  localparam int unsigned ACL_OFF_MODE    = acg1_pkg::ACL_OFF_MODE;
  localparam int unsigned ACL_OFF_MASK    = acg1_pkg::ACL_OFF_MASK;
  localparam int unsigned ACL_OFF_LAG     = acg1_pkg::ACL_OFF_LAG;
  localparam int unsigned ACL_OFF_CYCLES  = acg1_pkg::ACL_OFF_CYCLES;
  localparam int unsigned ACL_OFF_QUOTA   = acg1_pkg::ACL_OFF_QUOTA;
  localparam int unsigned ACL_OFF_CKPT    = acg1_pkg::ACL_OFF_CKPT;
  localparam int unsigned ACL_OFF_RULESET = acg1_pkg::ACL_OFF_RULESET;
  localparam int unsigned ACL_OFF_MIN_FW  = acg1_pkg::ACL_OFF_MIN_FW;
  localparam int unsigned ACL_OFF_NOT_AFT = acg1_pkg::ACL_OFF_NOT_AFTER;
  localparam logic [31:0] ACG1_MAGIC      = acg1_pkg::ACG1_MAGIC;
  localparam logic [31:0] ACL1_MAGIC      = acg1_pkg::ACL1_MAGIC;

  typedef enum logic [2:0] {
    R_IDLE  = 3'd0,
    R_START = 3'd1,
    R_MSG   = 3'd2,
    R_TAG   = 3'd3,
    R_WAIT  = 3'd4,
    R_DONE  = 3'd5,
    R_DRAIN = 3'd6
  } rx_state_t;

  // Byte positions inside ACG1.
  localparam logic [7:0] B_CHIP    = 8'(ACG_OFF_LEASE + ACL_OFF_CHIP);
  localparam logic [7:0] B_AUTH    = 8'(ACG_OFF_LEASE + ACL_OFF_AUTH_ID);
  localparam logic [7:0] B_PROFILE = 8'(ACG_OFF_LEASE + ACL_OFF_PROFILE);
  localparam logic [7:0] B_MODE    = 8'(ACG_OFF_LEASE + ACL_OFF_MODE);
  localparam logic [7:0] B_MASK    = 8'(ACG_OFF_LEASE + ACL_OFF_MASK);
  localparam logic [7:0] B_LAG     = 8'(ACG_OFF_LEASE + ACL_OFF_LAG);
  localparam logic [7:0] B_CYCLES  = 8'(ACG_OFF_LEASE + ACL_OFF_CYCLES);
  localparam logic [7:0] B_QUOTA   = 8'(ACG_OFF_LEASE + ACL_OFF_QUOTA);
  localparam logic [7:0] B_CKPT    = 8'(ACG_OFF_LEASE + ACL_OFF_CKPT);
  localparam logic [7:0] B_RULESET = 8'(ACG_OFF_LEASE + ACL_OFF_RULESET);
  localparam logic [7:0] B_MIN_FW  = 8'(ACG_OFF_LEASE + ACL_OFF_MIN_FW);
  localparam logic [7:0] B_NOT_AFT = 8'(ACG_OFF_LEASE + ACL_OFF_NOT_AFT);  // end of min_fw_version
  localparam logic [7:0] B_TAG     = 8'(ACG_OFF_TAG);
  localparam logic [7:0] B_LAST    = 8'(ACG1_SIZE - 1);
  localparam logic [7:0] B_MACLAST = 8'(ACG1_MAC_LEN - 1);
  localparam logic [7:0] B_LEASE   = 8'(ACG_OFF_LEASE);       // first byte of the ACL1 magic
  localparam logic [7:0] B_MAGICS  = 8'(ACG_OFF_LEASE + 4);   // end of both 4-byte magics

  rx_state_t    state_q;
  logic [7:0]   idx_q;
  logic         magic_bad_q, done_seen_q, aborted_q;
  logic         valid_q, format_ok_q, tag_ok_q;
  logic [255:0] chip_q, ckpt_q, tag_q;
  logic [63:0]  auth_q, cycles_q, quota_q;
  logic [7:0]   profile_q, mode_q, mask_q, lag_q;
  logic [31:0]  ruleset_q, min_fw_q;

  // ---------------------------------------------------------------------------------------------------
  // HMAC engine
  // ---------------------------------------------------------------------------------------------------
  logic         mac_start, mac_valid, mac_last, mac_ready, mac_busy, mac_done;
  logic [255:0] mac_tag;

  hmac_sha256 u_hmac (
      .clk      (clk),
      .rst_n    (rst_n),
      .start    (mac_start),
      .key      (key),
      .msg_valid(mac_valid),
      .msg_byte (ls_byte),
      .msg_last (mac_last),
      .msg_ready(mac_ready),
      .busy     (mac_busy),
      .done     (mac_done),
      .tag      (mac_tag)
  );

  logic take, last_byte;
  logic [7:0] exp_magic;
  // Byte k (0..3) of a big-endian 32-bit magic starts at bit 31 - 8k = {~k, 3'b111}.
  assign exp_magic = (idx_q < B_LEASE) ? ACG1_MAGIC[{~idx_q[1:0], 3'b111} -: 8]
                                       : ACL1_MAGIC[{~idx_q[1:0], 3'b111} -: 8];

  always_comb begin
    ls_ready  = 1'b0;
    mac_start = 1'b0;
    mac_valid = 1'b0;
    mac_last  = 1'b0;
    case (state_q)
      R_IDLE:  ls_ready = abort;  // while aborting, bytes are drained instead of starting a message
      R_START: mac_start = 1'b1;
      R_MSG: begin
        ls_ready  = mac_ready && !abort;
        mac_valid = ls_valid && !abort;
        mac_last  = (idx_q == B_MACLAST) || ls_last;
      end
      R_TAG:   ls_ready = !abort;  // the byte on the bus in an abort cycle is left for R_DRAIN
      R_DRAIN: ls_ready = 1'b1;
      R_WAIT, R_DONE: ;
      default: ;
    endcase
  end

  assign take      = ls_valid && ls_ready;
  assign last_byte = (idx_q == B_LAST);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q     <= R_IDLE;
      idx_q       <= '0;
      magic_bad_q <= 1'b0;
      done_seen_q <= 1'b0;
      aborted_q   <= 1'b0;
      valid_q     <= 1'b0;
      format_ok_q <= 1'b0;
      tag_ok_q    <= 1'b0;
      chip_q      <= '0;
      ckpt_q      <= '0;
      tag_q       <= '0;
      auth_q      <= '0;
      cycles_q    <= '0;
      quota_q     <= '0;
      profile_q   <= '0;
      mode_q      <= '0;
      mask_q      <= '0;
      lag_q       <= '0;
      ruleset_q   <= '0;
      min_fw_q    <= '0;
    end else begin
      valid_q <= 1'b0;
      // A completion counts only if it follows this message's start (mac_start restarts the engine).
      if (mac_start) done_seen_q <= 1'b0;
      else if (mac_done) done_seen_q <= 1'b1;
      // Field capture: big-endian shift registers keyed on the byte position.
      if (take && (state_q == R_MSG || state_q == R_TAG)) begin
        if (idx_q < B_MAGICS) magic_bad_q <= magic_bad_q | (ls_byte != exp_magic);
        if (idx_q >= B_CHIP && idx_q < B_AUTH) chip_q <= {chip_q[247:0], ls_byte};
        if (idx_q >= B_AUTH && idx_q < B_PROFILE) auth_q <= {auth_q[55:0], ls_byte};
        if (idx_q == B_PROFILE) profile_q <= ls_byte;
        if (idx_q == B_MODE) mode_q <= ls_byte;
        if (idx_q == B_MASK) mask_q <= ls_byte;
        if (idx_q == B_LAG) lag_q <= ls_byte;
        if (idx_q >= B_CYCLES && idx_q < B_QUOTA) cycles_q <= {cycles_q[55:0], ls_byte};
        if (idx_q >= B_QUOTA && idx_q < B_CKPT) quota_q <= {quota_q[55:0], ls_byte};
        if (idx_q >= B_CKPT && idx_q < B_RULESET) ckpt_q <= {ckpt_q[247:0], ls_byte};
        if (idx_q >= B_RULESET && idx_q < B_MIN_FW) ruleset_q <= {ruleset_q[23:0], ls_byte};
        if (idx_q >= B_MIN_FW && idx_q < B_NOT_AFT) min_fw_q <= {min_fw_q[23:0], ls_byte};
        if (idx_q >= B_TAG) tag_q <= {tag_q[247:0], ls_byte};
      end
      if (abort && state_q != R_IDLE && state_q != R_DRAIN) begin
        // Drop the message in flight; drain whatever is left of it.
        state_q   <= (state_q == R_MSG || state_q == R_TAG) ? R_DRAIN : R_IDLE;
        aborted_q <= 1'b1;
      end else begin
        case (state_q)
          R_IDLE: begin
            if (ls_valid) begin
              if (abort) begin
                aborted_q <= 1'b1;
                if (!ls_last) state_q <= R_DRAIN;
              end else begin
                state_q     <= R_START;
                idx_q       <= '0;
                magic_bad_q <= 1'b0;
                aborted_q   <= 1'b0;
              end
            end
          end
          R_START: state_q <= R_MSG;
          R_MSG: begin
            if (take) begin
              idx_q <= idx_q + 8'd1;
              if (ls_last) begin
                state_q <= R_WAIT;  // short message: framing error (reported after the MAC settles)
              end else if (idx_q == B_MACLAST) begin
                state_q <= R_TAG;
              end
            end
          end
          R_TAG: begin
            if (take) begin
              idx_q <= idx_q + 8'd1;
              if (ls_last) state_q <= R_WAIT;
              else if (last_byte) state_q <= R_DRAIN;  // over-long message
            end
          end
          R_WAIT: begin
            if (mac_done || done_seen_q) begin
              tag_ok_q    <= (mac_tag != '0) && ~|(mac_tag ^ tag_q);
              format_ok_q <= !magic_bad_q && (idx_q == 8'(ACG1_SIZE));
              state_q     <= R_DONE;
            end else if (!mac_busy) begin
              tag_ok_q    <= 1'b0;  // MAC engine idle without a result: fault, fail closed
              format_ok_q <= 1'b0;
              state_q     <= R_DONE;
            end
          end
          R_DONE: begin
            valid_q <= 1'b1;
            state_q <= R_IDLE;
          end
          R_DRAIN: begin
            if (take && ls_last) begin
              state_q <= R_IDLE;
              if (!aborted_q) begin
                valid_q     <= 1'b1;
                format_ok_q <= 1'b0;
                tag_ok_q    <= 1'b0;
              end
            end
          end
          default: state_q <= R_IDLE;
        endcase
      end
    end
  end

  assign rx_valid     = valid_q;
  assign rx_format_ok = format_ok_q;
  assign rx_tag_ok    = tag_ok_q;
  assign rx_chip_id   = chip_q;
  assign rx_auth_id   = auth_q;
  assign rx_profile   = profile_q;
  assign rx_mode      = mode_q;
  assign rx_mask      = mask_q;
  assign rx_lag       = lag_q;
  assign rx_cycles    = cycles_q;
  assign rx_quota     = quota_q;
  assign rx_ckpt      = ckpt_q;
  assign rx_ruleset   = ruleset_q;
  assign rx_min_fw    = min_fw_q;
  assign busy         = (state_q != R_IDLE);

`ifdef ACG1_RECEIVER_FORMAL
  // ---------------------------------------------------------------------------------------------------
  // Formal harness (formal/acg1_receiver.sby). hmac_sha256 is replaced by formal/stubs/stub_hmac_sha256.sv,
  // whose outputs are free in every cycle; they are constrained only by the engine's interface contract,
  // stated against a monitor of the engine's phase:
  //   - start has priority and restarts the engine, abandoning any computation in flight;
  //   - msg_ready only while the engine accepts the message (after start, before the msg_last handshake),
  //     never together with start;
  //   - done pulses at most once per computation, and only after the msg_last handshake;
  //   - tag is zero except from the done cycle until the next start, during which it holds the value it had
  //     with done; busy is unconstrained (correctness must not depend on it).
  // An abandoned computation may therefore complete in any later cycle, including the cycle in which the
  // next message starts. Property: whenever the receiver reports tag_ok, the engine has completed the
  // computation started by this message, over exactly the bytes the receiver handed it, and the received
  // tag equals that result; with format_ok those bytes were exactly ACG1 bytes [0, ACG1_MAC_LEN).
  // ---------------------------------------------------------------------------------------------------
  localparam logic [1:0] E_IDLE = 2'd0, E_ACCEPT = 2'd1, E_COMP = 2'd2, E_DONE = 2'd3;
  localparam logic [7:0] F_MAC_LEN = 8'(ACG1_MAC_LEN);
  localparam logic [7:0] F_SIZE    = 8'(ACG1_SIZE);

  logic [1:0]   f_eng;          // engine phase, as observed on its interface
  logic [255:0] f_result;       // the tag presented with done for the current computation
  logic [7:0]   f_fed;          // bytes handed to the engine since its last start
  logic         f_stale_start;  // the current computation started in a cycle in which a stale done pulsed
  logic         f_tag_valid;

  initial assume (!rst_n);

  assign f_tag_valid = (f_eng == E_DONE) || (f_eng == E_COMP && mac_done);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      f_eng         <= E_IDLE;
      f_result      <= '0;
      f_fed         <= '0;
      f_stale_start <= 1'b0;
    end else if (mac_start) begin
      f_eng         <= E_ACCEPT;
      f_fed         <= '0;
      f_stale_start <= mac_done;
    end else begin
      case (f_eng)
        E_ACCEPT: if (mac_valid && mac_ready) begin
          f_fed <= f_fed + 8'd1;
          if (mac_last) f_eng <= E_COMP;
        end
        E_COMP: if (mac_done) begin
          f_eng    <= E_DONE;
          f_result <= mac_tag;
        end
        default: ;
      endcase
    end
  end

  // Environment: the MAC engine's interface contract.
  always_comb begin
    if (rst_n) begin
      if (mac_ready) assume (f_eng == E_ACCEPT && !mac_start);
      if (mac_done) assume (f_eng == E_COMP);
      if (!f_tag_valid) assume (mac_tag == '0);
      if (f_eng == E_DONE) assume (mac_tag == f_result);
    end
  end

  always_comb begin
    if (rst_n) begin
      // The property: a reported tag match is a match with this message's own, completed MAC.
      if (valid_q && tag_ok_q) begin
        assert (f_eng == E_DONE && tag_q == f_result);
        if (format_ok_q) assert (f_fed == F_MAC_LEN);
      end
`ifndef ACG1_RECEIVER_PROPERTY_ONLY
      // Inductive strengthening.
      if (valid_q) assert (state_q == R_IDLE);
      if (done_seen_q) assert (f_eng == E_DONE);
      if (state_q == R_START) assert (idx_q == 8'd0);
      if (state_q == R_MSG) assert (f_eng == E_ACCEPT && f_fed == idx_q && idx_q <= B_MACLAST);
      if (state_q == R_TAG) begin
        assert (f_eng == E_COMP || f_eng == E_DONE);
        assert (f_fed == F_MAC_LEN && idx_q >= F_MAC_LEN && idx_q <= B_LAST);
      end
      if (state_q == R_WAIT) begin
        assert (f_eng == E_COMP || f_eng == E_DONE);
        assert (idx_q <= F_SIZE && f_fed == ((idx_q < F_MAC_LEN) ? idx_q : F_MAC_LEN));
      end
      if ((state_q == R_TAG || state_q == R_WAIT) && f_eng == E_DONE) assert (done_seen_q);
      if (state_q == R_DONE && tag_ok_q) begin
        assert (f_eng == E_DONE && tag_q == f_result);
        if (format_ok_q) assert (f_fed == F_MAC_LEN);
      end
`endif
    end
  end

  // Non-vacuity witnesses. (Acceptance of a full-length ACG1 needs a >= 150-step trace; a BMC cover of it did
  // not finish within an hour, so that witness comes from co-simulation with the real HMAC engine instead:
  // tests/ext_a_cycle_auth/test_rtl_cycle_auth.py, a genuine lease started at a stale completion.)
  always_comb begin
    if (rst_n) begin
      cover (mac_start && mac_done);                  // the attack timing is reachable in this environment
      cover (valid_q && !tag_ok_q && f_stale_start);  // a message started then is reported, not hung
      cover (state_q == R_DRAIN && f_eng == E_COMP);  // an abandoned computation still running
    end
  end
`endif

endmodule
