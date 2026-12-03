// SPDX-License-Identifier: Apache-2.0
// acg1_pkg — byte layout of the ACG1 gate-programming message and the ACL1 lease body it carries.
//
// Normative copy of specs/protocol_schema.json (messages ACG1, ACL1; schema version 2); every message starts
// with its 4-byte magic at offset 0. tests/ext_a_cycle_auth/test_schema_consistency.py parses this file and
// compares every value with the schema, so the RTL, the Rust firmware and the Python reference cannot drift
// apart silently.
package acg1_pkg;

  localparam int unsigned ACG1_SIZE    = 148;
  localparam int unsigned ACG1_MAC_LEN = 116;  // HMAC input: bytes [0, 116) of ACG1

  // ACG1 = "ACG1" || ACL1 body || tag (offsets relative to the start of ACG1). The ACL1 body (112 bytes in
  // schema version 2) spans [ACG_OFF_LEASE, ACG_OFF_TAG); the RTL needs only these offsets, and the schema
  // test checks ACG_OFF_TAG - ACG_OFF_LEASE against the ACL1 size.
  localparam int unsigned ACG_OFF_LEASE = 4;
  localparam int unsigned ACG_OFF_TAG   = 116;

  // ACL1 field offsets relative to the ACL1 body (add ACG_OFF_LEASE for the position inside ACG1)
  localparam int unsigned ACL_OFF_CHIP      = 4;
  localparam int unsigned ACL_OFF_AUTH_ID   = 36;
  localparam int unsigned ACL_OFF_PROFILE   = 44;
  localparam int unsigned ACL_OFF_MODE      = 45;
  localparam int unsigned ACL_OFF_MASK      = 46;
  localparam int unsigned ACL_OFF_LAG       = 47;
  localparam int unsigned ACL_OFF_CYCLES    = 48;
  localparam int unsigned ACL_OFF_QUOTA     = 56;
  localparam int unsigned ACL_OFF_CKPT      = 64;
  localparam int unsigned ACL_OFF_RULESET   = 96;
  localparam int unsigned ACL_OFF_MIN_FW    = 100;
  // not_after is checked by the guarantee processor against its secure clock (the gate has no clock); the
  // gate only authenticates it as part of the MACed body.
  localparam int unsigned ACL_OFF_NOT_AFTER = 104;

  localparam logic [31:0] ACG1_MAGIC = 32'h4143_4731;  // "ACG1"
  localparam logic [31:0] ACL1_MAGIC = 32'h4143_4C31;  // "ACL1"

endpackage
