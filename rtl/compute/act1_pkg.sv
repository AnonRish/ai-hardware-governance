// SPDX-License-Identifier: Apache-2.0
// act1_pkg - ACT1 activity-receipt layout (specs/protocol_schema.json, message ACT1; checked against the schema by
// tests/ext_f_power/test_act_rtl.py). Offsets are byte offsets from the start of the body, big-endian fields.
package act1_pkg;
  localparam int unsigned ACT1_SIZE         = 120;
  localparam logic [31:0] ACT1_MAGIC        = 32'h4143_5431;  // "ACT1"
  localparam int unsigned ACT_OFF_MAGIC     = 0;
  localparam int unsigned ACT_OFF_CHIP      = 4;
  localparam int unsigned ACT_OFF_AUTH_ID   = 36;
  localparam int unsigned ACT_OFF_SEQ       = 44;
  localparam int unsigned ACT_OFF_LANES     = 52;
  localparam int unsigned ACT_OFF_TOTAL     = 56;
  localparam int unsigned ACT_OFF_ACTIVE    = 64;
  localparam int unsigned ACT_OFF_IDLE      = 72;
  localparam int unsigned ACT_OFF_READS     = 80;
  localparam int unsigned ACT_OFF_WRITES    = 88;
  localparam int unsigned ACT_OFF_FLITS     = 96;
  localparam int unsigned ACT_OFF_MACS      = 104;
  localparam int unsigned ACT_OFF_STALLS    = 112;
endpackage
