// SPDX-License-Identifier: Apache-2.0
// awic_wmem — on-chip weight store: one synchronous write port, one synchronous read port.
//
// The write port is driven exclusively by awic_weight_auth (load and wipe); the read port exclusively
// by the hardwired inference sequencer. There is no host-visible read path: nothing outside the
// inference datapath can observe the contents (GEMM-laundering auditor rules R1/R4).
module awic_wmem #(
    parameter int unsigned DEPTH = 832,
    parameter int unsigned AW    = 10
) (
    input  logic          clk,
    input  logic          we,
    input  logic [AW-1:0] waddr,
    input  logic [7:0]    wdata,
    input  logic [AW-1:0] raddr,
    output logic [7:0]    rdata
);

  (* hwgov_class = "weight_mem" *) logic [7:0] mem [DEPTH];

  always_ff @(posedge clk) begin
    if (we) mem[waddr] <= wdata;
    rdata <= mem[raddr];
  end

endmodule
