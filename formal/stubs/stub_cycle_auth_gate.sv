// SPDX-License-Identifier: Apache-2.0
// Formal abstraction of cycle_auth_gate for the composed boundary proof (formal/gov_compose.sby; ARCHITECTURE.md
// §17.4). Every output is free in every cycle. The only constraints are the gate's port contract
// (formal/contracts/gate_port_contract.svh), ASSUMED here and PROVED of the real lease core, whose ports the gate
// wires straight through, in formal/cycle_lease_core.sby. Outputs the contract does not mention (class_en, the
// lease fields, lag policy, replay high-water mark, key_zeroize, fw_wipe, suspended, lease_reject, ls_ready,
// rx_busy, the fuse-burn request ...) are completely unconstrained, so the composed theorems hold whatever values
// they take. The key register's isolation (GATE.Gkey) is proved of the real gate in formal/cycle_auth_gate.sby.
module cycle_auth_gate #(
    parameter int unsigned REPLAY_W = 64
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         aon_rst_n,
    input  logic [255:0] chip_id_i,
    input  logic [7:0]   profile_cfg,
    input  logic [7:0]   mode_cfg,
    input  logic [31:0]  fw_version_i,
    input  logic         fuse_sense,
    output logic         tamper_fuse_burn,
    input  logic         key_we,
    input  logic [255:0] key_wdata,
    input  logic         floor_we,
    input  logic [63:0]  floor_id,
    input  logic [31:0]  floor_ruleset,
    input  logic         key_lock,
    output logic         keyload_open,
    input  logic         ls_valid,
    input  logic [7:0]   ls_byte,
    input  logic         ls_last,
    output logic         ls_ready,
    input  logic         tamper_trip,
    input  logic         suspend_req,
    input  logic         wl_valid,
    input  logic [2:0]   wl_class,
    input  logic [255:0] wl_ckpt_digest,
    output logic         compute_en,
    output logic [7:0]   class_en,
    output logic         exec_en,
    output logic         cap_compute_en,
    output logic [63:0]  remaining_cycles,
    output logic [63:0]  capabilities_quota_cycles,
    output logic [7:0]   allowed_workload_mask,
    output logic [7:0]   lag_policy,
    output logic [255:0] cleared_ckpt_digest,
    output logic [63:0]  authorization_id,
    output logic [31:0]  ruleset_version,
    output logic [63:0]  replay_hwm,
    output logic         tamper_fused,
    output logic         fw_wipe,
    output logic         key_zeroize,
    output logic         suspended,
    output logic         lease_accept,
    output logic         lease_reject,
    output logic [3:0]   reject_reason,
    output logic [2:0]   state_o,
    output logic         rx_busy
);
  (* anyseq *) logic         f_burn, f_open, f_ls_ready, f_ce, f_exec, f_cap, f_fused, f_wipe, f_zero, f_susp;
  (* anyseq *) logic         f_accept, f_reject, f_rx_busy;
  (* anyseq *) logic [7:0]   f_class_en, f_mask, f_lag;
  (* anyseq *) logic [63:0]  f_rem, f_quota, f_auth, f_hwm;
  (* anyseq *) logic [255:0] f_ckpt;
  (* anyseq *) logic [31:0]  f_ruleset;
  (* anyseq *) logic [3:0]   f_reason;
  (* anyseq *) logic [2:0]   f_state;
  assign tamper_fuse_burn          = f_burn;
  assign keyload_open              = f_open;
  assign ls_ready                  = f_ls_ready;
  assign compute_en                = f_ce;
  assign class_en                  = f_class_en;
  assign exec_en                   = f_exec;
  assign cap_compute_en            = f_cap;
  assign remaining_cycles          = f_rem;
  assign capabilities_quota_cycles = f_quota;
  assign allowed_workload_mask     = f_mask;
  assign lag_policy                = f_lag;
  assign cleared_ckpt_digest       = f_ckpt;
  assign authorization_id          = f_auth;
  assign ruleset_version           = f_ruleset;
  assign replay_hwm                = f_hwm;
  assign tamper_fused              = f_fused;
  assign fw_wipe                   = f_wipe;
  assign key_zeroize               = f_zero;
  assign suspended                 = f_susp;
  assign lease_accept              = f_accept;
  assign lease_reject              = f_reject;
  assign reject_reason             = f_reason;
  assign state_o                   = f_state;
  assign rx_busy                   = f_rx_busy;

`define GATE_CONTRACT_ASSUME
`include "gate_port_contract.svh"
`undef GATE_CONTRACT_ASSUME
endmodule
