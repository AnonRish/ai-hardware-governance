// SPDX-License-Identifier: Apache-2.0
// hmac_sha256 — RFC 2104 HMAC-SHA256 with a 32-byte key over a byte-stream message.
//
// tag = SHA256((K0 ^ opad) || SHA256((K0 ^ ipad) || msg)), K0 = key zero-padded to 64 bytes.
// Pulse `start` (key sampled that cycle), stream the message with valid/ready, mark the last byte with
// `msg_last` (messages are >= 1 byte). `done` pulses when `tag` is valid; `tag` holds until next start.
// The key register is internal and is never routed to any output.
module hmac_sha256 (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         start,
    input  logic [255:0] key,
    input  logic         msg_valid,
    input  logic [7:0]   msg_byte,
    input  logic         msg_last,
    output logic         msg_ready,
    output logic         busy,
    output logic         done,
    output logic [255:0] tag
);

  typedef enum logic [2:0] {
    H_IDLE       = 3'd0,
    H_INNER_KEY  = 3'd1,
    H_INNER_MSG  = 3'd2,
    H_INNER_WAIT = 3'd3,
    H_OUTER_KEY  = 3'd4,
    H_OUTER_DIG  = 3'd5,
    H_OUTER_WAIT = 3'd6,
    H_DONE       = 3'd7
  } hstate_t;

  hstate_t      state_q;
  logic [255:0] key_q;
  logic [255:0] inner_q;
  logic [6:0]   idx_q;
  logic         done_q;

  logic         sha_start, sha_valid, sha_last, sha_ready, sha_busy, sha_done;
  logic [7:0]   sha_byte;
  logic [255:0] sha_digest;

  sha256_stream u_sha (
      .clk     (clk),
      .rst_n   (rst_n),
      .start   (sha_start),
      .in_valid(sha_valid),
      .in_byte (sha_byte),
      .in_last (sha_last),
      .in_ready(sha_ready),
      .busy    (sha_busy),
      .done    (sha_done),
      .digest  (sha_digest)
  );

  // Byte i (big-endian) of a 32-byte value starts at bit 255-8i == {~i, 3'b111} for i in 0..31.
  logic [7:0] byte_msb;
  assign byte_msb = {~idx_q[4:0], 3'b111};

  // Byte i of the zero-padded 64-byte key block.
  logic [7:0] key_byte;
  assign key_byte = (idx_q < 7'd32) ? key_q[byte_msb -: 8] : 8'h00;

  always_comb begin
    sha_start = 1'b0;
    sha_valid = 1'b0;
    sha_byte  = 8'h00;
    sha_last  = 1'b0;
    msg_ready = 1'b0;
    case (state_q)
      H_IDLE, H_INNER_WAIT, H_OUTER_WAIT, H_DONE: ;
      H_INNER_KEY: begin
        sha_valid = 1'b1;
        sha_byte  = key_byte ^ 8'h36;
      end
      H_INNER_MSG: begin
        sha_valid = msg_valid;
        sha_byte  = msg_byte;
        sha_last  = msg_last;
        msg_ready = sha_ready;
      end
      H_OUTER_KEY: begin
        sha_valid = 1'b1;
        sha_byte  = key_byte ^ 8'h5c;
      end
      H_OUTER_DIG: begin
        sha_valid = 1'b1;
        sha_byte  = inner_q[byte_msb -: 8];
        sha_last  = (idx_q == 7'd31);
      end
      default: ;  // unreachable: every 3-bit encoding is a named state
    endcase
    if (start) begin
      sha_start = 1'b1;
      sha_valid = 1'b0;
      msg_ready = 1'b0;
    end else if (state_q == H_INNER_WAIT && sha_done) begin
      sha_start = 1'b1;  // begin the outer hash immediately after the inner digest is ready
    end
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q <= H_IDLE;
      key_q   <= '0;
      inner_q <= '0;
      idx_q   <= '0;
      done_q  <= 1'b0;
    end else begin
      done_q <= 1'b0;
      if (start) begin
        key_q   <= key;
        idx_q   <= '0;
        state_q <= H_INNER_KEY;
      end else begin
        case (state_q)
          H_IDLE: ;
          H_INNER_KEY: if (sha_ready) begin
            if (idx_q == 7'd63) begin
              idx_q   <= '0;
              state_q <= H_INNER_MSG;
            end else begin
              idx_q <= idx_q + 7'd1;
            end
          end
          H_INNER_MSG: if (msg_valid && sha_ready && msg_last) state_q <= H_INNER_WAIT;
          H_INNER_WAIT: if (sha_done) begin
            inner_q <= sha_digest;
            idx_q   <= '0;
            state_q <= H_OUTER_KEY;
          end
          H_OUTER_KEY: if (sha_ready) begin
            if (idx_q == 7'd63) begin
              idx_q   <= '0;
              state_q <= H_OUTER_DIG;
            end else begin
              idx_q <= idx_q + 7'd1;
            end
          end
          H_OUTER_DIG: if (sha_ready) begin
            if (idx_q == 7'd31) begin
              state_q <= H_OUTER_WAIT;
            end else begin
              idx_q <= idx_q + 7'd1;
            end
          end
          H_OUTER_WAIT: if (sha_done) begin
            state_q <= H_DONE;
            done_q  <= 1'b1;
          end
          H_DONE: ;
          default: state_q <= H_IDLE;
        endcase
      end
    end
  end

  assign busy = ((state_q != H_IDLE) && (state_q != H_DONE)) || sha_busy;
  assign done = done_q;
  // Intermediate chaining values (key-derived) are never presented: tag is zero until H_DONE.
  assign tag  = (state_q == H_DONE) ? sha_digest : 256'd0;

endmodule
