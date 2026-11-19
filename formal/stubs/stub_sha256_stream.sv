// SPDX-License-Identifier: Apache-2.0
// Formal abstraction of sha256_stream: every output is an unconstrained free variable in every cycle.
// Safety properties proven against this stub hold for ANY hasher behaviour (including a faulty or
// adversarial one), which over-approximates the real FIPS 180-4 core. Functional correctness of the
// real core is established separately by NIST/RFC vector co-simulation.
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
  (* anyseq *) logic         f_in_ready;
  (* anyseq *) logic         f_busy;
  (* anyseq *) logic         f_done;
  (* anyseq *) logic [255:0] f_digest;
  assign in_ready = f_in_ready;
  assign busy     = f_busy;
  assign done     = f_done;
  assign digest   = f_digest;
endmodule
