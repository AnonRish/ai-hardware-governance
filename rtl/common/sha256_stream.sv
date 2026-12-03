// SPDX-License-Identifier: Apache-2.0
// sha256_stream — byte-stream SHA-256 with hardware padding (FIPS 180-4 §5.1.1).
//
// Protocol: pulse `start` to begin a new message (aborts any message in progress). Then present bytes
// with `in_valid`; a byte is consumed in a cycle where `in_valid && in_ready`. Mark the final byte
// with `in_last` (messages are >= 1 byte). The core then appends 0x80, zero fill and the 64-bit
// big-endian bit length, compresses, and pulses `done`; `digest` stays valid until the next `start`.
// Bytes are packed big-endian: the first byte of a block lands in block[511:504].
module sha256_stream (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         start,
    input  logic         in_valid,
    input  logic [7:0]   in_byte,
    input  logic         in_last,
    output logic         in_ready,
    output logic         busy,
    output logic         done,
    output logic [255:0] digest
);

  localparam logic [255:0] SHA256_IV = {
    32'h6a09e667, 32'hbb67ae85, 32'h3c6ef372, 32'ha54ff53a,
    32'h510e527f, 32'h9b05688c, 32'h1f83d9ab, 32'h5be0cd19
  };

  typedef enum logic [2:0] {
    S_IDLE     = 3'd0,
    S_ABSORB   = 3'd1,
    S_COMPRESS = 3'd2,
    S_PAD      = 3'd3,
    S_DONE     = 3'd4
  } state_t;

  state_t      state_q;
  state_t      after_compress_q;   // state to enter once the in-flight compression completes
  logic [503:0] block_q;           // bytes 0..62 of the block; byte 63 goes straight into core_block
  logic [5:0]  fill_q;             // bytes already placed in block_q
  logic [31:0] len_bytes_q;        // message length in bytes (supports < 4 GiB)
  logic        pad80_done_q;       // 0x80 terminator already appended
  logic        len_here_q;         // the 64-bit length field goes in the current block
  logic [255:0] h_q;
  logic        done_q;

  logic         core_start;
  logic [511:0] core_block;
  logic         core_done;
  logic [255:0] core_h_out;

  sha256_core u_core (
      .clk  (clk),
      .rst_n(rst_n),
      .start(core_start),
      .h_in (h_q),
      .block(core_block),
      .done (core_done),
      .h_out(core_h_out)
  );

  // 64-bit big-endian message bit length.
  logic [63:0] bit_len;
  assign bit_len = {29'd0, len_bytes_q, 3'b000};

  // Byte appended during padding, as a function of the current fill position.
  logic [7:0] pad_byte;
  logic [2:0] len_byte_idx;
  assign len_byte_idx = fill_q[2:0];
  always_comb begin
    if (!pad80_done_q) begin
      pad_byte = 8'h80;
    end else if (len_here_q && fill_q >= 6'd56) begin
      // Length byte k (k = fill - 56) is bit_len[63-8k -: 8]; 63-8k == {~k, 3'b111} for k in 0..7.
      pad_byte = bit_len[{~len_byte_idx, 3'b111} -: 8];
    end else begin
      pad_byte = 8'h00;
    end
  end

  logic accept;
  assign accept   = (state_q == S_ABSORB) && in_valid;
  assign in_ready = (state_q == S_ABSORB);

  // The block handed to the core is the current block with the byte of this cycle shifted in.
  logic [7:0] byte_now;
  assign byte_now   = (state_q == S_PAD) ? pad_byte : in_byte;
  assign core_block = {block_q, byte_now};
  assign core_start = ((state_q == S_ABSORB) && in_valid && (fill_q == 6'd63)) ||
                      ((state_q == S_PAD) && (fill_q == 6'd63));

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q          <= S_IDLE;
      after_compress_q <= S_IDLE;
      block_q          <= '0;
      fill_q           <= '0;
      len_bytes_q      <= '0;
      pad80_done_q     <= 1'b0;
      len_here_q       <= 1'b0;
      h_q              <= SHA256_IV;
      done_q           <= 1'b0;
    end else begin
      done_q <= 1'b0;
      if (start) begin
        state_q      <= S_ABSORB;
        block_q      <= '0;
        fill_q       <= '0;
        len_bytes_q  <= '0;
        pad80_done_q <= 1'b0;
        len_here_q   <= 1'b0;
        h_q          <= SHA256_IV;
      end else begin
        case (state_q)
          S_IDLE: ;
          S_ABSORB: begin
            if (accept) begin
              block_q     <= {block_q[495:0], in_byte};
              fill_q      <= fill_q + 6'd1;
              len_bytes_q <= len_bytes_q + 32'd1;
              if (fill_q == 6'd63) begin
                state_q          <= S_COMPRESS;
                after_compress_q <= in_last ? S_PAD : S_ABSORB;
              end else if (in_last) begin
                state_q <= S_PAD;
              end
            end
          end
          S_PAD: begin
            block_q <= {block_q[495:0], pad_byte};
            fill_q  <= fill_q + 6'd1;
            if (!pad80_done_q) begin
              pad80_done_q <= 1'b1;
              len_here_q   <= (fill_q <= 6'd55);
            end
            if (fill_q == 6'd63) begin
              state_q          <= S_COMPRESS;
              after_compress_q <= len_here_q ? S_DONE : S_PAD;
            end
          end
          S_COMPRESS: begin
            if (core_done) begin
              h_q    <= core_h_out;
              fill_q <= '0;
              if (after_compress_q == S_DONE) begin
                state_q <= S_DONE;
                done_q  <= 1'b1;
              end else begin
                if (after_compress_q == S_PAD && pad80_done_q) begin
                  len_here_q <= 1'b1;  // second padding block always carries the length
                end
                state_q <= after_compress_q;
              end
            end
          end
          S_DONE: ;
          default: state_q <= S_IDLE;
        endcase
      end
    end
  end

  assign busy   = (state_q == S_ABSORB) || (state_q == S_PAD) || (state_q == S_COMPRESS);
  assign done   = done_q;
  assign digest = h_q;

endmodule
