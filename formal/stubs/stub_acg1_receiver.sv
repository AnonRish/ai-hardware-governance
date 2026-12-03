// SPDX-License-Identifier: Apache-2.0
// Formal abstraction of acg1_receiver for the composed boundary proof (formal/gov_compose.sby): every output is
// unconstrained in every cycle, i.e. the lease core may be presented with ANY parsed message and ANY
// format / tag verdict at ANY time. The composed properties therefore hold for every message the guarantee
// processor's ACG1 stream could deliver and every MAC outcome; that a reported tag match is a match with the
// message's own HMAC under K_gate is the receiver's own proof (formal/acg1_receiver.sby), and that only the key
// holder can produce such a tag is the HMAC unforgeability assumption (THREAT_MODEL_AND_ASSUMPTIONS.md §8).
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
  (* anyseq *) logic         f_ls_ready, f_rx_valid, f_rx_format_ok, f_rx_tag_ok, f_busy;
  (* anyseq *) logic [255:0] f_rx_chip_id, f_rx_ckpt;
  (* anyseq *) logic [63:0]  f_rx_auth_id, f_rx_cycles, f_rx_quota;
  (* anyseq *) logic [7:0]   f_rx_profile, f_rx_mode, f_rx_mask, f_rx_lag;
  (* anyseq *) logic [31:0]  f_rx_ruleset, f_rx_min_fw;
  assign ls_ready     = f_ls_ready;
  assign rx_valid     = f_rx_valid;
  assign rx_format_ok = f_rx_format_ok;
  assign rx_tag_ok    = f_rx_tag_ok;
  assign rx_chip_id   = f_rx_chip_id;
  assign rx_auth_id   = f_rx_auth_id;
  assign rx_profile   = f_rx_profile;
  assign rx_mode      = f_rx_mode;
  assign rx_mask      = f_rx_mask;
  assign rx_lag       = f_rx_lag;
  assign rx_cycles    = f_rx_cycles;
  assign rx_quota     = f_rx_quota;
  assign rx_ckpt      = f_rx_ckpt;
  assign rx_ruleset   = f_rx_ruleset;
  assign rx_min_fw    = f_rx_min_fw;
  assign busy         = f_busy;
endmodule
