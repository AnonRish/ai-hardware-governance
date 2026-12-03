// SPDX-License-Identifier: Apache-2.0
// cycle_auth_pkg — enumerations of the Annex C cycle-lease gate (specs/protocol_schema.json "enums"):
// enforcement modes accepted by silicon, deployment-lag policies and workload classes. Checked against the
// schema by tests/ext_a_cycle_auth/test_schema_consistency.py. (Mode 0, LEGACY_QUORUM_BRICK, never accepts a
// lease and is therefore not listed; key profiles are compared byte-for-byte with the profile strap.) The
// class predicates built on these codes live in cycle_lease_core.
package cycle_auth_pkg;

  localparam logic [7:0] MODE_ANNEX_C_CYCLE_LEASE = 8'd1;
  localparam logic [7:0] MODE_VCAD_QUOTA_GATED    = 8'd2;

  localparam logic [7:0] LAG_NONE                     = 8'd0;
  localparam logic [7:0] LAG_INTERNAL                 = 8'd1;
  localparam logic [7:0] LAG_UNIFORM                  = 8'd2;
  localparam logic [7:0] LAG_INTERNAL_SAFETY_CARVEOUT = 8'd3;

  localparam logic [2:0] WL_EXTERNAL_INFERENCE        = 3'd0;
  localparam logic [2:0] WL_SAFEGUARD_MONITOR         = 3'd1;
  localparam logic [2:0] WL_INTERNAL_INFERENCE_NONCAP = 3'd2;
  localparam logic [2:0] WL_NARROW_PRODUCT_DEV        = 3'd3;
  localparam logic [2:0] WL_NON_CAP_SAFETY_RND        = 3'd4;
  localparam logic [2:0] WL_CAPABILITIES_RND          = 3'd5;
  localparam logic [2:0] WL_UNKNOWN_OR_AMBIGUOUS      = 3'd6;
  localparam logic [2:0] WL_RESERVED_7                = 3'd7;

  localparam logic [7:0] CANONICAL_MODE1_MASK = 8'hFF;

endpackage
