// SPDX-License-Identifier: Apache-2.0
// awic_load_pkg — constants that exist only on chips with LOADABLE (authenticated) weights.
// The hardwired-weight HWIC has no weight-load path, so it does not import this package.
package awic_load_pkg;

  // Third operation of the W-inference-only machine on an AWIC: load the authenticated model.
  localparam logic [3:0] OP_LOAD_WEIGHTS = 4'h1;

  // SHA-256 of models/toy_v1/weights.bin (the whitelisted reference model). Stands in for a
  // mask-programmed / OTP-fused digest; tests assert it equals the manifest digest.
  localparam logic [255:0] TOY_V1_DIGEST =
      256'h853fc5ea786747a287415654ea753d07217bbd82eff76e066debd05af5c80793;

endpackage
