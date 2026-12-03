// SPDX-License-Identifier: Apache-2.0
// act_node - act_tile with its ACT1 receipt unit (Extension F, ARCHITECTURE.md §18): what the guarantee
// processor and the auditor see of one tile. The power calibration runs the gate-level netlist of act_tile in
// lockstep with this RTL node and takes every counter from a verified ACT1 receipt (and checks that the
// netlist's counters agree with the RTL's at every receipt).
module act_node #(
    parameter int unsigned LANES           = 4,
    parameter int unsigned DW              = 8,
    parameter int unsigned AW              = 5,
    parameter int unsigned MIN_IDLE_WINDOW = 8
) (
    input  logic                clk,
    input  logic                rst_n,
    input  logic [255:0]        chip_id_i,
    input  logic                key_open,
    input  logic                key_we,
    input  logic [255:0]        key_wdata,
    input  logic                key_zeroize,
    input  logic [63:0]         authorization_id,
    input  logic                exec_en,
    input  logic                op_valid,
    input  logic [2:0]          op_code,
    input  logic [AW-1:0]       op_addr,
    input  logic [LANES*DW-1:0] op_data,
    output logic                op_ready,
    output logic                fo_valid,
    output logic [LANES*DW-1:0] fo_data,
    input  logic                fo_ready,
    input  logic                fi_valid,
    input  logic [LANES*DW-1:0] fi_data,
    output logic                fi_ready,
    output logic                clk_gate_en,
    input  logic                rcpt_req,
    input  logic [7:0]          rcpt_raddr,
    output logic [7:0]          rcpt_rdata,
    output logic                rcpt_busy,
    output logic                rcpt_done,
    output logic                rcpt_valid,
    output logic [255:0]        rcpt_tag,
    output logic [63:0]         receipt_seq,
    output logic [63:0]         total_cycles,
    output logic [63:0]         active_cycles,
    output logic [63:0]         whole_chip_idle_cycles,
    output logic [63:0]         sram_reads,
    output logic [63:0]         sram_writes,
    output logic [63:0]         interconnect_flits,
    output logic [63:0]         mac_ops,
    output logic [63:0]         stall_cycles
);

  act_tile #(
      .LANES          (LANES),
      .DW             (DW),
      .AW             (AW),
      .MIN_IDLE_WINDOW(MIN_IDLE_WINDOW)
  ) u_tile (
      .clk                   (clk),
      .rst_n                 (rst_n),
      .exec_en               (exec_en),
      .op_valid              (op_valid),
      .op_code               (op_code),
      .op_addr               (op_addr),
      .op_data               (op_data),
      .op_ready              (op_ready),
      .fo_valid              (fo_valid),
      .fo_data               (fo_data),
      .fo_ready              (fo_ready),
      .fi_valid              (fi_valid),
      .fi_data               (fi_data),
      .fi_ready              (fi_ready),
      .clk_gate_en           (clk_gate_en),
      .total_cycles          (total_cycles),
      .active_cycles         (active_cycles),
      .whole_chip_idle_cycles(whole_chip_idle_cycles),
      .sram_reads            (sram_reads),
      .sram_writes           (sram_writes),
      .interconnect_flits    (interconnect_flits),
      .mac_ops               (mac_ops),
      .stall_cycles          (stall_cycles)
  );

  act_telemetry #(
      .LANES(LANES)
  ) u_tel (
      .clk                   (clk),
      .rst_n                 (rst_n),
      .chip_id_i             (chip_id_i),
      .key_open              (key_open),
      .key_we                (key_we),
      .key_wdata             (key_wdata),
      .key_zeroize           (key_zeroize),
      .authorization_id      (authorization_id),
      .total_cycles          (total_cycles),
      .active_cycles         (active_cycles),
      .whole_chip_idle_cycles(whole_chip_idle_cycles),
      .sram_reads            (sram_reads),
      .sram_writes           (sram_writes),
      .interconnect_flits    (interconnect_flits),
      .mac_ops               (mac_ops),
      .stall_cycles          (stall_cycles),
      .rcpt_req              (rcpt_req),
      .rcpt_raddr            (rcpt_raddr),
      .rcpt_rdata            (rcpt_rdata),
      .rcpt_busy             (rcpt_busy),
      .rcpt_done             (rcpt_done),
      .rcpt_valid            (rcpt_valid),
      .rcpt_tag              (rcpt_tag),
      .receipt_seq           (receipt_seq)
  );

endmodule
