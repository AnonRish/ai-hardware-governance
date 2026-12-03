// SPDX-License-Identifier: Apache-2.0
// rcp1_pkg — byte layout of the RCP1 hardware workload receipt (specs/protocol_schema.json, message RCP1).
// vcad_hw_telemetry assembles the receipt body field by field at these offsets, so the silicon layout is
// literally the schema's; tests/ext_a_cycle_auth/test_schema_consistency.py compares them with the schema.
package rcp1_pkg;

  localparam int unsigned RCP1_SIZE = 176;

  localparam int unsigned RCP_OFF_MAGIC   = 0;
  localparam int unsigned RCP_OFF_CHIP    = 4;
  localparam int unsigned RCP_OFF_AUTH_ID = 36;
  localparam int unsigned RCP_OFF_SEQ     = 44;
  localparam int unsigned RCP_OFF_EPOCH   = 52;
  localparam int unsigned RCP_OFF_CKPT    = 56;
  localparam int unsigned RCP_OFF_ACTIVE  = 88;   // 8 x u64, class 0 first
  localparam int unsigned RCP_OFF_IDLE    = 152;
  localparam int unsigned RCP_OFF_STALLED = 160;
  localparam int unsigned RCP_OFF_TOTAL   = 168;

  localparam logic [31:0] RCP1_MAGIC = 32'h5243_5031;  // "RCP1"

endpackage
