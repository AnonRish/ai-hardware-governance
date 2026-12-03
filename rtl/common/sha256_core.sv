// SPDX-License-Identifier: Apache-2.0
// sha256_core — iterative FIPS 180-4 SHA-256 compression function, one round per clock cycle.
//
// A `start` pulse loads chaining value `h_in` and message block `block` (word W0 in
// block[511:480]) and restarts the core even if a compression is in flight. Exactly 64 cycles later
// `done` pulses for one cycle with `h_out = h_in + compress(h_in, block)` (word-wise mod 2^32).
// The message schedule is computed on the fly with a 16-word sliding window, so no 64-word schedule
// RAM exists. Callers sequence on `done`; there is no separate busy output.
module sha256_core (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         start,
    input  logic [255:0] h_in,
    input  logic [511:0] block,
    output logic         done,
    output logic [255:0] h_out
);

  // ---------------------------------------------------------------------------------------------
  // Round constants K[0..63] (FIPS 180-4 §4.2.2)
  // ---------------------------------------------------------------------------------------------
  function automatic logic [31:0] k_const(input logic [5:0] idx);
    logic [31:0] k;
    case (idx)
      6'd0:  k = 32'h428a2f98;  6'd1:  k = 32'h71374491;  6'd2:  k = 32'hb5c0fbcf;  6'd3:  k = 32'he9b5dba5;
      6'd4:  k = 32'h3956c25b;  6'd5:  k = 32'h59f111f1;  6'd6:  k = 32'h923f82a4;  6'd7:  k = 32'hab1c5ed5;
      6'd8:  k = 32'hd807aa98;  6'd9:  k = 32'h12835b01;  6'd10: k = 32'h243185be;  6'd11: k = 32'h550c7dc3;
      6'd12: k = 32'h72be5d74;  6'd13: k = 32'h80deb1fe;  6'd14: k = 32'h9bdc06a7;  6'd15: k = 32'hc19bf174;
      6'd16: k = 32'he49b69c1;  6'd17: k = 32'hefbe4786;  6'd18: k = 32'h0fc19dc6;  6'd19: k = 32'h240ca1cc;
      6'd20: k = 32'h2de92c6f;  6'd21: k = 32'h4a7484aa;  6'd22: k = 32'h5cb0a9dc;  6'd23: k = 32'h76f988da;
      6'd24: k = 32'h983e5152;  6'd25: k = 32'ha831c66d;  6'd26: k = 32'hb00327c8;  6'd27: k = 32'hbf597fc7;
      6'd28: k = 32'hc6e00bf3;  6'd29: k = 32'hd5a79147;  6'd30: k = 32'h06ca6351;  6'd31: k = 32'h14292967;
      6'd32: k = 32'h27b70a85;  6'd33: k = 32'h2e1b2138;  6'd34: k = 32'h4d2c6dfc;  6'd35: k = 32'h53380d13;
      6'd36: k = 32'h650a7354;  6'd37: k = 32'h766a0abb;  6'd38: k = 32'h81c2c92e;  6'd39: k = 32'h92722c85;
      6'd40: k = 32'ha2bfe8a1;  6'd41: k = 32'ha81a664b;  6'd42: k = 32'hc24b8b70;  6'd43: k = 32'hc76c51a3;
      6'd44: k = 32'hd192e819;  6'd45: k = 32'hd6990624;  6'd46: k = 32'hf40e3585;  6'd47: k = 32'h106aa070;
      6'd48: k = 32'h19a4c116;  6'd49: k = 32'h1e376c08;  6'd50: k = 32'h2748774c;  6'd51: k = 32'h34b0bcb5;
      6'd52: k = 32'h391c0cb3;  6'd53: k = 32'h4ed8aa4a;  6'd54: k = 32'h5b9cca4f;  6'd55: k = 32'h682e6ff3;
      6'd56: k = 32'h748f82ee;  6'd57: k = 32'h78a5636f;  6'd58: k = 32'h84c87814;  6'd59: k = 32'h8cc70208;
      6'd60: k = 32'h90befffa;  6'd61: k = 32'ha4506ceb;  6'd62: k = 32'hbef9a3f7;  6'd63: k = 32'hc67178f2;
      default: k = 32'h00000000;  // unreachable: all 64 encodings are listed
    endcase
    k_const = k;
  endfunction

  // Function results are assigned to the function name (Yosys does not accept `return`).
  function automatic logic [31:0] rotr(input logic [31:0] x, input logic [4:0] n);
    rotr = (x >> n) | (x << (6'd32 - {1'b0, n}));
  endfunction

  function automatic logic [31:0] big_sigma0(input logic [31:0] x);
    big_sigma0 = rotr(x, 5'd2) ^ rotr(x, 5'd13) ^ rotr(x, 5'd22);
  endfunction

  function automatic logic [31:0] big_sigma1(input logic [31:0] x);
    big_sigma1 = rotr(x, 5'd6) ^ rotr(x, 5'd11) ^ rotr(x, 5'd25);
  endfunction

  function automatic logic [31:0] small_sigma0(input logic [31:0] x);
    small_sigma0 = rotr(x, 5'd7) ^ rotr(x, 5'd18) ^ (x >> 3);
  endfunction

  function automatic logic [31:0] small_sigma1(input logic [31:0] x);
    small_sigma1 = rotr(x, 5'd17) ^ rotr(x, 5'd19) ^ (x >> 10);
  endfunction

  // ---------------------------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------------------------
  logic [31:0] a_q, b_q, c_q, d_q, e_q, f_q, g_q, h_q;
  logic [15:0][31:0] w_q;  // sliding schedule window, w_q[0] == W_t
  logic [255:0] h_save_q;
  logic [5:0] round_q;
  logic busy_q, done_q;
  logic [255:0] h_out_q;

  // Combinational round function (uses W_t = w_q[0], K_t = k_const(round_q)).
  // The multi-operand sums are built from kept two-operand partial sums, and every adder output is a kept net
  // (the round's t1, t2, new a and e, the schedule word, the final chaining additions). Synthesis may restructure
  // each 32-bit adder but cannot fold the chain into one carry-save tree, so the RTL-versus-netlist equivalence
  // check pairs every sum by name and proves one two-operand adder at a time (ARCHITECTURE.md §20.1). The
  // function is unchanged (addition mod 2^32 is associative).
  logic [31:0] ch, maj;
  (* keep *) logic [31:0] t1_a, t1_b, t1_c, t1, t2, a_n, e_n, w_a, w_b, w_next;
  (* keep *) logic [255:0] h_fin;
  assign ch     = (e_q & f_q) ^ (~e_q & g_q);
  assign maj    = (a_q & b_q) ^ (a_q & c_q) ^ (b_q & c_q);
  assign t1_a   = h_q + big_sigma1(e_q);
  assign t1_b   = t1_a + ch;
  assign t1_c   = t1_b + k_const(round_q);
  assign t1     = t1_c + w_q[0];
  assign t2     = big_sigma0(a_q) + maj;
  assign a_n    = t1 + t2;
  assign e_n    = d_q + t1;
  assign w_a    = small_sigma1(w_q[14]) + w_q[9];
  assign w_b    = w_a + small_sigma0(w_q[1]);
  assign w_next = w_b + w_q[0];
  assign h_fin  = {h_save_q[255:224] + a_n,
                   h_save_q[223:192] + a_q,
                   h_save_q[191:160] + b_q,
                   h_save_q[159:128] + c_q,
                   h_save_q[127:96]  + e_n,
                   h_save_q[95:64]   + e_q,
                   h_save_q[63:32]   + f_q,
                   h_save_q[31:0]    + g_q};

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      a_q <= '0; b_q <= '0; c_q <= '0; d_q <= '0;
      e_q <= '0; f_q <= '0; g_q <= '0; h_q <= '0;
      w_q      <= '0;
      h_save_q <= '0;
      round_q  <= '0;
      busy_q   <= 1'b0;
      done_q   <= 1'b0;
      h_out_q  <= '0;
    end else begin
      done_q <= 1'b0;
      if (start) begin
        {a_q, b_q, c_q, d_q, e_q, f_q, g_q, h_q} <= h_in;
        for (int i = 0; i < 16; i++) w_q[i] <= block[511 - 32 * i -: 32];
        h_save_q <= h_in;
        round_q  <= '0;
        busy_q   <= 1'b1;
      end else if (busy_q) begin
        h_q <= g_q;
        g_q <= f_q;
        f_q <= e_q;
        e_q <= e_n;
        d_q <= c_q;
        c_q <= b_q;
        b_q <= a_q;
        a_q <= a_n;
        for (int i = 0; i < 15; i++) w_q[i] <= w_q[i + 1];
        w_q[15] <= w_next;
        round_q <= round_q + 6'd1;
        if (round_q == 6'd63) begin
          busy_q  <= 1'b0;
          done_q  <= 1'b1;
          h_out_q <= h_fin;
        end
      end
    end
  end

  assign done  = done_q;
  assign h_out = h_out_q;

endmodule
