// SPDX-License-Identifier: Apache-2.0
// Formal abstraction of hmac_sha256: unconstrained outputs every cycle (see stub_sha256_stream.sv).
// Gate properties proven against this stub hold whatever tag the MAC engine produces, i.e. they rely
// only on the comparison/counter logic, never on the MAC being computed correctly.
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
  (* anyseq *) logic         f_msg_ready;
  (* anyseq *) logic         f_busy;
  (* anyseq *) logic         f_done;
  (* anyseq *) logic [255:0] f_tag;
  assign msg_ready = f_msg_ready;
  assign busy      = f_busy;
  assign done      = f_done;
  assign tag       = f_tag;
endmodule
