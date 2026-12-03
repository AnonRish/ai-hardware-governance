// SPDX-License-Identifier: Apache-2.0
// cycle_lease_core — Annex C cycle-lease enforcement: exact-cycle reversible stall, irreversible tamper fuse,
// workload-class quota / mask / deployment-lag gating (ARCHITECTURE.md §9.2-§9.5).
//
// Sources: FLI Annex C.1 / C.2 (pp. 25-26) and commentary (2)-(4) (pp. 73-74); MIRI26 Notes on Art. XV
// (multi-party profile); PAI Supplement C (capabilities by default), Supplement D (deployment lags).
//
//   BOOT --fuse_sense | latched tamper--> FUSED         (absorbing; the physical fuse survives resets)
//   BOOT --> KEYLOAD --floor written, then key_lock (non-zero key)--> STALLED --lease ok--> AUTH
//   AUTH --rem 1->0 | suspend--> STALLED
//   any state --tamper_trip--> FUSED                    (compute_en drops in the same cycle)
//
// Persistence across resets (Gate 3 audit findings 2 and 8). The functional reset rst_n clears every lease
// register; what must survive it does so outside the gate or in the always-on domain:
//   * the guarantee processor persists its anti-replay window, ruleset floor and suspension state in
//     rollback-protected NV storage and, after every gate reset, writes the replay floor (every ID <= floor is
//     treated as used) and the ruleset floor through floor_we in KEYLOAD; the gate refuses to lock until a
//     floor has been written, so a forgotten restore fails closed;
//   * the tamper latch (which also drives the fuse-burn request) is in the always-on, battery-backed domain:
//     only aon_rst_n (battery connection) clears it, a tamper during a functional reset still latches, and a
//     reset right after a one-cycle tamper pulse can no longer withdraw the burn request.
//
// A lease (parsed and MAC-checked by acg1_receiver) is accepted only if: format and tag ok; it names this
// chip; its key profile and mode equal the chip's straps (mode 1 or 2); a mode-1 lease is canonical (mask
// 0xFF, quota = cycles, no lag policy); lag policy <= 3; 1 <= cycles; quota <= cycles; ruleset does not roll
// back (also against the restored ruleset floor); min firmware <= running firmware; the authorization ID is
// fresh (auth_replay_window). An accepted lease replaces the previous one. Every cycle with compute_en = 1
// consumes one cycle of the current lease, with two exceptions that are charged to no lease: the cycle in which
// a renewal is accepted (the old lease's remaining cycles are discarded, the new lease starts counting in the
// next cycle) and the cycle in which a suspension is sampled. Every cycle in which a capabilities-class
// operation executes under a lease also consumes one quota cycle. Expiry and suspension only ever stall
// (reversibly); only tamper_trip latches tamper_q and burns the fuse.
//
// Fault-injection hardening (Extension I, Test #22; ARCHITECTURE.md §17.5). The gate state, the remaining-cycle
// counter and the capabilities quota each have a complement shadow register (state_n_q = ~state_q, rem_n_q =
// ~rem_q, quota_n_q = ~quota_q) updated by independent logic (the shadow counters count up, rem_n + 1 =
// ~(rem - 1)), and AUTH with rem = 0 is an invariant violation. Any mismatch (fault_now) is treated like an illegal
// state encoding: compute_en drops in the same cycle, the always-on tamper latch is set and the gate fuses.
// compute_en also requires rem != 0, so a single flipped state bit (STALLED -> AUTH) can no longer authorise
// compute with an empty (wrapping) counter. The tamper latch itself is a complementary pair (tamper_n_q =
// ~tamper_q, both always-on): a fault on either flip-flop makes them equal, which reads as a latched tamper and
// re-latches both, so no single fault clears a latched tamper or withdraws the fuse-burn request, not even for
// the cycles a physical fuse takes to burn. In fault-free operation the shadows always agree (formally proved),
// so the gate's behaviour is unchanged; a fault that corrupts a register and its shadow consistently (two
// coordinated faults) is outside what this detects (THREAT_MODEL_AND_ASSUMPTIONS.md §8). Not shadowed (their
// faults are analysed in §8.7): suspended_q, floor_loaded_q, auth_q, ruleset_q, the lease's mask / lag /
// checkpoint registers and the anti-replay window's high-water mark.
module cycle_lease_core #(
    parameter int unsigned REPLAY_W = 64
) (
    input  logic         clk,
    input  logic         rst_n,
    input  logic         aon_rst_n,  // always-on domain (tamper latch): battery-connection reset only
    // Straps / fuse interface
    input  logic [255:0] chip_id_i,
    input  logic [7:0]   profile_cfg,
    input  logic [7:0]   mode_cfg,
    input  logic [31:0]  fw_version_i,
    input  logic         fuse_sense,
    output logic         tamper_fuse_burn,
    // Key provisioning (KEYLOAD only)
    input  logic         key_nonzero,
    input  logic         floor_we,
    input  logic [63:0]  floor_id,       // persisted replay high-water mark (IDs <= floor are used)
    input  logic [31:0]  floor_ruleset,  // persisted ruleset floor
    input  logic         key_lock,
    output logic         keyload_open,
    output logic         key_zeroize,
    // Parsed lease from acg1_receiver
    input  logic         rx_valid,
    input  logic         rx_format_ok,
    input  logic         rx_tag_ok,
    input  logic [255:0] rx_chip_id,
    input  logic [63:0]  rx_auth_id,
    input  logic [7:0]   rx_profile,
    input  logic [7:0]   rx_mode,
    input  logic [7:0]   rx_mask,
    input  logic [7:0]   rx_lag,
    input  logic [63:0]  rx_cycles,
    input  logic [63:0]  rx_quota,
    input  logic [255:0] rx_ckpt,
    input  logic [31:0]  rx_ruleset,
    input  logic [31:0]  rx_min_fw,
    output logic         rx_abort,
    // Enforcement inputs
    input  logic         tamper_trip,
    input  logic         suspend_req,
    // Workload interface (declared by the scheduler; silicon meters and gates the declared class)
    input  logic         wl_valid,
    input  logic [2:0]   wl_class,
    input  logic [255:0] wl_ckpt_digest,
    // Enables
    output logic         compute_en,
    output logic [7:0]   class_en,
    output logic         exec_en,
    output logic         cap_compute_en,
    // Lease state
    output logic [63:0]  remaining_cycles,
    output logic [63:0]  capabilities_quota_cycles,
    output logic [7:0]   allowed_workload_mask,
    output logic [7:0]   lag_policy,
    output logic [255:0] cleared_ckpt_digest,
    output logic [63:0]  authorization_id,
    output logic [31:0]  ruleset_version,
    output logic [63:0]  replay_hwm,
    // Status
    output logic         tamper_fused,
    output logic         fw_wipe,
    output logic         suspended,
    output logic         lease_accept,
    output logic         lease_reject,
    output logic [3:0]   reject_reason,
    output logic [2:0]   state_o
);

  // Package constants (explicit scope references: Yosys does not accept `import` inside a module body).
  localparam logic [7:0] MODE_ANNEX_C_CYCLE_LEASE     = cycle_auth_pkg::MODE_ANNEX_C_CYCLE_LEASE;
  localparam logic [7:0] MODE_VCAD_QUOTA_GATED        = cycle_auth_pkg::MODE_VCAD_QUOTA_GATED;
  localparam logic [7:0] LAG_NONE                     = cycle_auth_pkg::LAG_NONE;
  localparam logic [7:0] LAG_INTERNAL                 = cycle_auth_pkg::LAG_INTERNAL;
  localparam logic [7:0] LAG_UNIFORM                  = cycle_auth_pkg::LAG_UNIFORM;
  localparam logic [7:0] LAG_INTERNAL_SAFETY_CARVEOUT = cycle_auth_pkg::LAG_INTERNAL_SAFETY_CARVEOUT;
  localparam logic [2:0] WL_EXTERNAL_INFERENCE        = cycle_auth_pkg::WL_EXTERNAL_INFERENCE;
  localparam logic [2:0] WL_SAFEGUARD_MONITOR         = cycle_auth_pkg::WL_SAFEGUARD_MONITOR;
  localparam logic [2:0] WL_INTERNAL_INFERENCE_NONCAP = cycle_auth_pkg::WL_INTERNAL_INFERENCE_NONCAP;
  localparam logic [2:0] WL_NARROW_PRODUCT_DEV        = cycle_auth_pkg::WL_NARROW_PRODUCT_DEV;
  localparam logic [2:0] WL_NON_CAP_SAFETY_RND        = cycle_auth_pkg::WL_NON_CAP_SAFETY_RND;
  localparam logic [2:0] WL_CAPABILITIES_RND          = cycle_auth_pkg::WL_CAPABILITIES_RND;
  localparam logic [2:0] WL_UNKNOWN_OR_AMBIGUOUS      = cycle_auth_pkg::WL_UNKNOWN_OR_AMBIGUOUS;
  localparam logic [2:0] WL_RESERVED_7                = cycle_auth_pkg::WL_RESERVED_7;
  localparam logic [7:0] CANONICAL_MODE1_MASK         = cycle_auth_pkg::CANONICAL_MODE1_MASK;

  // PAI Supplement C: activities are capabilities by default — unknown / ambiguous and reserved codes included.
  function automatic logic is_cap_class(input logic [2:0] c);
    is_cap_class = (c == WL_CAPABILITIES_RND) || (c == WL_UNKNOWN_OR_AMBIGUOUS) || (c == WL_RESERVED_7);
  endfunction

  // PAI Supplement D "internal deployment": everything except serving external customers and running
  // safeguard monitors on that traffic.
  function automatic logic is_internal_class(input logic [2:0] c);
    is_internal_class = (c == WL_INTERNAL_INFERENCE_NONCAP) || (c == WL_NARROW_PRODUCT_DEV) ||
                        (c == WL_NON_CAP_SAFETY_RND) || is_cap_class(c);
  endfunction

  function automatic logic is_external_class(input logic [2:0] c);
    is_external_class = (c == WL_EXTERNAL_INFERENCE) || (c == WL_SAFEGUARD_MONITOR);
  endfunction

  typedef enum logic [2:0] {
    G_BOOT    = 3'd0,
    G_KEYLOAD = 3'd1,
    G_STALLED = 3'd2,
    G_AUTH    = 3'd3,
    G_FUSED   = 3'd4
  } gate_state_t;

  // Reject reason codes (also in hwgov.annexc.gate_model.Reject).
  localparam logic [3:0] RJ_NONE      = 4'd0;
  localparam logic [3:0] RJ_FORMAT    = 4'd1;
  localparam logic [3:0] RJ_TAG       = 4'd2;
  localparam logic [3:0] RJ_CHIP      = 4'd3;
  localparam logic [3:0] RJ_PROFILE   = 4'd4;
  localparam logic [3:0] RJ_MODE      = 4'd5;
  localparam logic [3:0] RJ_CANONICAL = 4'd6;
  localparam logic [3:0] RJ_CYCLES    = 4'd7;
  localparam logic [3:0] RJ_RULESET   = 4'd8;
  localparam logic [3:0] RJ_FIRMWARE  = 4'd9;
  localparam logic [3:0] RJ_REPLAY    = 4'd10;
  localparam logic [3:0] RJ_STATE     = 4'd11;

  localparam logic [63:0] ONE64 = 64'd1;

  gate_state_t  state_q;
  logic [2:0]   state_n_q;       // complement shadow of state_q (fault detection)
  logic         tamper_q;        // always-on domain: latched tamper = fuse-burn request
  logic         tamper_n_q;      // always-on domain: complement shadow of tamper_q (fault detection)
  logic         suspended_q, floor_loaded_q;
  logic [63:0]  rem_q, quota_q, auth_q;
  logic [63:0]  rem_n_q, quota_n_q;  // complement shadows of rem_q / quota_q (fault detection)
  logic [7:0]   mask_q, lag_q;
  logic [255:0] ckpt_q;
  logic [31:0]  ruleset_q;
  logic [3:0]   reason_q;

  // ---------------------------------------------------------------------------------------------------
  // Fault detection (shadow mismatch, or authorised with an empty counter)
  // ---------------------------------------------------------------------------------------------------
  logic [2:0] state_bits;
  logic       fault_now;
  assign state_bits = state_q;
  assign fault_now  = rst_n && ((rem_n_q != ~rem_q) || (quota_n_q != ~quota_q) || (state_n_q != ~state_bits) ||
                                ((state_q == G_AUTH) && (rem_q == 64'd0)));

  // ---------------------------------------------------------------------------------------------------
  // Anti-replay store
  // ---------------------------------------------------------------------------------------------------
  logic fresh;
  auth_replay_window #(
      .W(REPLAY_W)
  ) u_window (
      .clk     (clk),
      .rst_n   (rst_n),
      .floor_we(floor_we && (state_q == G_KEYLOAD)),
      .floor_id(floor_id),
      .check_id(rx_auth_id),
      .fresh   (fresh),
      .commit  (lease_accept),
      .hwm     (replay_hwm)
  );

  // ---------------------------------------------------------------------------------------------------
  // Lease checks (combinational, evaluated in the rx_valid cycle)
  // ---------------------------------------------------------------------------------------------------
  logic       mode_ok, canonical_ok, lease_state_ok;
  logic [3:0] reason;

  assign mode_ok        = (rx_mode == mode_cfg) &&
                          ((mode_cfg == MODE_ANNEX_C_CYCLE_LEASE) || (mode_cfg == MODE_VCAD_QUOTA_GATED));
  assign canonical_ok   = (rx_lag <= LAG_INTERNAL_SAFETY_CARVEOUT) &&
                          ((rx_mode != MODE_ANNEX_C_CYCLE_LEASE) ||
                           ((rx_mask == CANONICAL_MODE1_MASK) && (rx_quota == rx_cycles) && (rx_lag == LAG_NONE)));
  assign lease_state_ok = (state_q == G_STALLED) || (state_q == G_AUTH);

  always_comb begin
    if (!rx_format_ok) reason = RJ_FORMAT;
    else if (!rx_tag_ok) reason = RJ_TAG;
    else if (rx_chip_id != chip_id_i) reason = RJ_CHIP;
    else if (rx_profile != profile_cfg) reason = RJ_PROFILE;
    else if (!mode_ok) reason = RJ_MODE;
    else if (!canonical_ok) reason = RJ_CANONICAL;
    else if ((rx_cycles == 64'd0) || (rx_quota > rx_cycles)) reason = RJ_CYCLES;
    else if (rx_ruleset < ruleset_q) reason = RJ_RULESET;
    else if (rx_min_fw > fw_version_i) reason = RJ_FIRMWARE;
    else if (!fresh) reason = RJ_REPLAY;
    else if (!lease_state_ok) reason = RJ_STATE;
    else reason = RJ_NONE;
  end

  logic event_ok;
  assign event_ok     = !tamper_trip && !suspend_req && !fault_now;
  assign lease_accept = rx_valid && event_ok && (reason == RJ_NONE);
  assign lease_reject = rx_valid && event_ok && (reason != RJ_NONE);

  // ---------------------------------------------------------------------------------------------------
  // Enables
  // ---------------------------------------------------------------------------------------------------
  // The tamper latch reads as set when tamper_q is set or when the pair disagrees with its complement encoding
  // (a fault on either flip-flop): a single fault can only ever set it.
  logic tamper_pair_bad, tamper_latched;
  assign tamper_pair_bad = (tamper_n_q == tamper_q);
  assign tamper_latched  = tamper_q || tamper_pair_bad;
  assign tamper_fused    = tamper_latched || fuse_sense;
  assign compute_en   = (state_q == G_AUTH) && (rem_q != 64'd0) && !fault_now && !tamper_trip && !tamper_fused;

  logic ckpt_match;
  assign ckpt_match = (wl_ckpt_digest == ckpt_q);

  function automatic logic ckpt_ok(input logic [7:0] lag, input logic [2:0] c, input logic match);
    case (lag)
      LAG_NONE:                     ckpt_ok = 1'b1;
      LAG_INTERNAL:                 ckpt_ok = is_external_class(c) || match;
      LAG_UNIFORM:                  ckpt_ok = match;
      LAG_INTERNAL_SAFETY_CARVEOUT: ckpt_ok = !is_internal_class(c) || (c == WL_NON_CAP_SAFETY_RND) || match;
      default:                      ckpt_ok = 1'b0;
    endcase
  endfunction

  always_comb begin
    for (int unsigned i = 0; i < 8; i++) begin
      class_en[i] = compute_en && mask_q[i] && (!is_cap_class(3'(i)) || (quota_q != 64'd0)) &&
                    ckpt_ok(lag_q, 3'(i), ckpt_match);
    end
  end

  assign exec_en        = wl_valid && class_en[wl_class];
  assign cap_compute_en = class_en[WL_CAPABILITIES_RND];

  logic cap_exec;
  assign cap_exec = exec_en && is_cap_class(wl_class);

  // ---------------------------------------------------------------------------------------------------
  // State machine
  // ---------------------------------------------------------------------------------------------------
  // Tamper latch, always-on domain: set by physical tamper (or an illegal state encoding, a register fault or a
  // fault on the latch pair itself, i.e. fault injection) in any cycle, including while the functional reset is
  // asserted; cleared only by aon_rst_n. Both flip-flops are written together, so a disagreeing pair heals into
  // the latched encoding at the next edge.
  logic illegal_state;
  assign illegal_state = rst_n && (state_q > G_FUSED);

  always_ff @(posedge clk or negedge aon_rst_n) begin
    if (!aon_rst_n) begin
      tamper_q   <= 1'b0;
      tamper_n_q <= 1'b1;
    end else if (tamper_trip || illegal_state || fault_now || tamper_pair_bad) begin
      tamper_q   <= 1'b1;
      tamper_n_q <= 1'b0;
    end
  end

  localparam logic [2:0]  N_BOOT    = ~G_BOOT;
  localparam logic [2:0]  N_KEYLOAD = ~G_KEYLOAD;
  localparam logic [2:0]  N_STALLED = ~G_STALLED;
  localparam logic [2:0]  N_AUTH    = ~G_AUTH;
  localparam logic [2:0]  N_FUSED   = ~G_FUSED;
  localparam logic [63:0] ALL1      = '1;

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q        <= G_BOOT;
      state_n_q      <= N_BOOT;
      suspended_q    <= 1'b0;
      floor_loaded_q <= 1'b0;
      rem_q          <= '0;
      rem_n_q        <= ALL1;
      quota_q        <= '0;
      quota_n_q      <= ALL1;
      auth_q         <= '0;
      mask_q         <= '0;
      lag_q          <= '0;
      ckpt_q         <= '0;
      ruleset_q      <= '0;
      reason_q       <= RJ_NONE;
    end else if (tamper_trip || tamper_fused || (state_q > G_FUSED) || fault_now) begin
      // Tamper now, a latched tamper, a burned fuse, an illegal state encoding or a detected register fault:
      // irreversible.
      state_q   <= G_FUSED;
      state_n_q <= N_FUSED;
      rem_q     <= '0;
      rem_n_q   <= ALL1;
      quota_q   <= '0;
      quota_n_q <= ALL1;
      mask_q    <= '0;
    end else begin
      if (lease_reject) reason_q <= reason;
      case (state_q)
        G_BOOT: begin
          state_q   <= G_KEYLOAD;
          state_n_q <= N_KEYLOAD;
        end
        G_KEYLOAD: begin
          // The persisted floors must be restored before the gate may lock (fail closed if forgotten).
          if (floor_we) begin
            floor_loaded_q <= 1'b1;
            if (floor_ruleset > ruleset_q) ruleset_q <= floor_ruleset;
          end
          if (key_lock && key_nonzero && floor_loaded_q) begin
            state_q   <= G_STALLED;
            state_n_q <= N_STALLED;
          end
        end
        G_STALLED, G_AUTH: begin
          if (suspend_req) begin
            // Art. 6 / 7.11 / 8 / 16 suspension: discard the lease; only a fresh lease resumes (Art. 6.3).
            state_q     <= G_STALLED;
            state_n_q   <= N_STALLED;
            suspended_q <= 1'b1;
            rem_q       <= '0;
            rem_n_q     <= ALL1;
            quota_q     <= '0;
            quota_n_q   <= ALL1;
          end else if (lease_accept) begin
            state_q     <= G_AUTH;
            state_n_q   <= N_AUTH;
            suspended_q <= 1'b0;
            rem_q       <= rx_cycles;
            rem_n_q     <= ~rx_cycles;
            quota_q     <= rx_quota;
            quota_n_q   <= ~rx_quota;
            auth_q      <= rx_auth_id;
            mask_q      <= rx_mask;
            lag_q       <= rx_lag;
            ckpt_q      <= rx_ckpt;
            ruleset_q   <= rx_ruleset;
            reason_q    <= RJ_NONE;
          end else if (compute_en) begin
            rem_q   <= rem_q - ONE64;
            rem_n_q <= rem_n_q + ONE64;  // independent shadow arithmetic: ~(rem - 1) = ~rem + 1
            if (cap_exec) begin
              quota_q   <= quota_q - ONE64;
              quota_n_q <= quota_n_q + ONE64;
            end
            if (rem_q == ONE64) begin  // the next cycle has no authorization
              state_q   <= G_STALLED;
              state_n_q <= N_STALLED;
            end
          end
        end
        G_FUSED: begin
          rem_q     <= '0;
          rem_n_q   <= ALL1;
          quota_q   <= '0;
          quota_n_q <= ALL1;
        end
        default: begin
          state_q   <= G_FUSED;
          state_n_q <= N_FUSED;
        end
      endcase
    end
  end

  // The burn request is the always-on latch itself: it is held (also through functional resets, and through a
  // fault on either latch flip-flop) until the battery-backed domain is reset, so the physical fuse always gets
  // burned.
  assign tamper_fuse_burn          = tamper_latched;
  assign keyload_open              = (state_q == G_KEYLOAD);
  assign key_zeroize               = tamper_trip || tamper_fused || fault_now || (state_q == G_FUSED);
  assign fw_wipe                   = tamper_fused || (state_q == G_FUSED);
  assign rx_abort                  = suspend_req || tamper_trip || tamper_fused || fault_now || !lease_state_ok;
  assign remaining_cycles          = rem_q;
  assign capabilities_quota_cycles = quota_q;
  assign allowed_workload_mask     = mask_q;
  assign lag_policy                = lag_q;
  assign cleared_ckpt_digest       = ckpt_q;
  assign authorization_id          = auth_q;
  assign ruleset_version           = ruleset_q;
  assign suspended                 = suspended_q;
  assign reject_reason             = reason_q;
  assign state_o                   = state_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  // GATE.A1: the straps are fixed in a given chip.
  always_ff @(posedge clk) begin
    if (f_past_valid) begin
      assume (chip_id_i == $past(chip_id_i));
      assume (profile_cfg == $past(profile_cfg));
      assume (mode_cfg == $past(mode_cfg));
    end
  end

  // GATE.A2: environment model of the physical tamper fuse: unburned at fabrication, set by the burn output, never
  // cleared - not by any reset, not by anything else - and sensed back by the chip. The always-on domain is
  // reset once, at battery connection (the first cycle), and never again; the functional reset is free.
  logic f_fuse = 1'b0;
  always_ff @(posedge clk) if (tamper_fuse_burn) f_fuse <= 1'b1;
  always_comb assume (fuse_sense == f_fuse);
  initial assume (!aon_rst_n);
  always_comb if (f_past_valid) assume (aon_rst_n);

  // A tamper observed while the functional reset is asserted (for the cover below).
  logic f_tamper_in_reset = 1'b0;
  always_ff @(posedge clk) if (aon_rst_n && !rst_n && tamper_trip) f_tamper_in_reset <= 1'b1;

  // Shadow accounting of the current lease (independent of rem_q / quota_q).
  logic [63:0] f_cycles = '0, f_quota = '0, f_used = '0, f_cap_used = '0;
  logic        f_fused_ever = 1'b0;   // not reset: has this chip ever been observed fused?
  logic        f_expired = 1'b0, f_was_suspended = 1'b0, f_was_auth = 1'b0;
  always_ff @(posedge clk) begin
    if (rst_n && tamper_fused) f_fused_ever <= 1'b1;
    if (!rst_n) begin
      f_cycles <= '0; f_quota <= '0; f_used <= '0; f_cap_used <= '0;
      f_expired <= 1'b0; f_was_suspended <= 1'b0; f_was_auth <= 1'b0;
    end else if (!tamper_trip && (state_q == G_STALLED || state_q == G_AUTH) && !suspend_req && lease_accept) begin
      f_cycles <= rx_cycles; f_quota <= rx_quota; f_used <= '0; f_cap_used <= '0;
    end else begin
      if (compute_en) f_used <= f_used + ONE64;
      if (cap_exec) f_cap_used <= f_cap_used + ONE64;
      if (state_q == G_AUTH && compute_en && rem_q == ONE64 && !suspend_req) f_expired <= 1'b1;
      if (suspend_req && (state_q == G_AUTH || state_q == G_STALLED)) f_was_suspended <= 1'b1;
      if (state_q == G_AUTH) f_was_auth <= 1'b1;
    end
  end

  always_comb begin
    // GATE.Gfault (always-on half): the tamper latch pair keeps its complement encoding in every fault-free
    // state, through functional resets too (the pair's fault response is unreachable).
    assert ((tamper_n_q == ~tamper_q) && !tamper_pair_bad);
    // Once observed fused, the physical fuse is burned (holds through resets; inductive strengthening).
    assert (!f_fused_ever || f_fuse);
    if (f_fused_ever) assert (!compute_en && tamper_fused);
    if (rst_n) begin
      assert (state_q <= G_FUSED);
      // GATE.Gfault: the fault-detection shadows agree in every fault-free state (the fault response is unreachable).
      assert ((state_n_q == ~state_bits) && (rem_n_q == ~rem_q) && (quota_n_q == ~quota_q) && !fault_now);
      // Lease bookkeeping invariants (inductive strengthening).
      if (state_q == G_AUTH) begin
        assert (rem_q != 64'd0);
        assert (f_used + rem_q == f_cycles);          // exactly allowed_cycles enabled cycles per lease
        assert (f_cap_used + quota_q == f_quota);     // exactly cap_quota_cycles capabilities cycles
        assert (!tamper_q && !f_fuse);
        assert ((mode_cfg == MODE_ANNEX_C_CYCLE_LEASE) || (mode_cfg == MODE_VCAD_QUOTA_GATED));
      end else begin
        assert (rem_q == 64'd0);
      end
      assert (f_used <= f_cycles);
      assert (f_cap_used <= f_quota);
      if (state_q == G_STALLED || state_q == G_KEYLOAD) assert (!tamper_q && !f_fuse);
      // A latched tamper or a burned fuse holds the gate in FUSED (BOOT only right after a functional reset).
      if (tamper_q || f_fuse) assert (state_q == G_BOOT || state_q == G_FUSED);
      if (state_q == G_FUSED) assert (tamper_q || f_fuse);
      // The gate only ever leaves KEYLOAD after the persisted floors were restored.
      if (state_q == G_STALLED || state_q == G_AUTH) assert (floor_loaded_q);

      // (a) GATE.Ga: no compute without lease cycles, never while (or after ever having been) fused.
      if (compute_en) assert ((rem_q != 64'd0) && !tamper_fused && !tamper_trip);
      if (remaining_cycles == 64'd0) assert (!compute_en);
      // (d) GATE.Gd: capabilities quota and workload mask are enforced on every enable.
      if (cap_compute_en) assert (compute_en && (quota_q != 64'd0) && mask_q[WL_CAPABILITIES_RND]);
      if (exec_en) begin
        assert (compute_en && mask_q[wl_class]);
        if (is_cap_class(wl_class)) assert (quota_q != 64'd0);
        if (lag_q == LAG_UNIFORM) assert (ckpt_match);
        if ((lag_q == LAG_INTERNAL) && is_internal_class(wl_class)) assert (ckpt_match);
        if ((lag_q == LAG_INTERNAL_SAFETY_CARVEOUT) && is_internal_class(wl_class) &&
            (wl_class != WL_NON_CAP_SAFETY_RND)) assert (ckpt_match);
      end
      if (capabilities_quota_cycles == 64'd0) assert (!cap_compute_en);
      // A lease is accepted only when every check passes.
      if (lease_accept) begin
        assert (rx_format_ok && rx_tag_ok && fresh && (rx_chip_id == chip_id_i) && (rx_profile == profile_cfg));
        assert (mode_ok && canonical_ok && (rx_cycles != 64'd0) && (rx_quota <= rx_cycles));
        assert ((rx_ruleset >= ruleset_q) && (rx_min_fw <= fw_version_i) && lease_state_ok);
      end
    end
  end

  always_ff @(posedge clk) begin
    if (f_past_valid && $past(aon_rst_n)) begin
      // (b) GATE.Gb: tamper latches irreversibly, across functional resets too: a tamper in any cycle (even while rst_n
      // is asserted) is fused from the next cycle on, and a fused gate stays fused ...
      if ($past(tamper_trip)) assert (tamper_q && tamper_fuse_burn && tamper_fused);
      if ($past(tamper_fused)) assert (tamper_fused);
      // ... and only physical tamper sets the latch: expiry, suspension, rejection or reset never do.
      if (tamper_q && !$past(tamper_q)) assert ($past(tamper_trip));
    end
    if (f_past_valid && rst_n && $past(rst_n)) begin
      // Exact stall: the cycle after the last lease cycle has no authorization (zero trailing ops).
      if ($past(compute_en) && ($past(rem_q) == ONE64) && !$past(lease_accept)) assert (!compute_en);
      // Authorization is only ever (re)established by an accepted lease.
      if ((state_q == G_AUTH) && ($past(state_q) != G_AUTH)) assert ($past(lease_accept));
      if (rem_q > $past(rem_q)) assert ($past(lease_accept));
      if (auth_q != $past(auth_q)) assert ($past(lease_accept));
      assert (ruleset_q >= $past(ruleset_q));  // rulesets never roll back while powered
      // A suspension stalls compute from the next cycle on.
      if ($past(suspend_req) && !$past(tamper_trip)) assert (!compute_en);
    end
    if (f_past_valid && $past(f_fused_ever)) assert (tamper_fused);  // across resets too
  end

  // Non-vacuity: every interesting behaviour is reachable.
  always_comb begin
    if (rst_n) begin
      cover (lease_accept);
      cover (compute_en);
      cover (cap_compute_en);
      cover (lease_accept && f_expired);                         // renewal recovery after an exact stall
      cover (lease_accept && f_was_suspended);                   // recovery after an Art. 6/8 suspension
      cover (lease_accept && (state_q == G_AUTH));               // seamless renewal while running
      cover (tamper_fused && f_was_auth);                        // irreversible fuse after real compute
      cover (exec_en && (wl_class == WL_EXTERNAL_INFERENCE) && (quota_q == 64'd0));  // quota out, serving on
      cover (lease_reject && (reason == RJ_REPLAY));             // replay refused
      cover (lease_reject && (reason == RJ_CHIP));               // wrong target chip refused
      cover (lease_reject && (reason == RJ_RULESET));            // ruleset below the restored floor refused
      cover (state_q == G_FUSED && f_tamper_in_reset);           // a tamper during reset still fuses
    end
  end
  always_ff @(posedge clk) begin
    if (f_past_valid && rst_n && $past(rst_n)) begin
      cover ($past(state_q) == G_AUTH && state_q == G_STALLED && $past(rem_q) == ONE64);  // exact stall
    end
  end

  // The gate's port contract (GATE.Ga / GATE.Gb / GATE.Gd at the ports cycle_auth_gate passes straight through),
  // asserted here for every input behaviour; formal/gov_compose.sby assumes exactly this text for its abstraction
  // of the gate (formal/stubs/stub_cycle_auth_gate.sv).
`include "gate_port_contract.svh"
`endif

endmodule
