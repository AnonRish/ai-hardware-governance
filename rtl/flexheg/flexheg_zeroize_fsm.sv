// SPDX-License-Identifier: Apache-2.0
// flexheg_zeroize_fsm — firmware-independent, fail-closed zeroization & accelerator interlock.
//
// The last line of defence of the FlexHEG secure processor (A27 App. S; MIRI p. 68: "secure enclosure
// to detect physical tampering, a self-disablement mechanism ... an accelerator interlock"; A40
// App. T: chips "require regular messages of 'continue' ... these chips become bricks").
//
//   BOOT --(brick fuse clear)--> PROVISION --arm (all sensors healthy)--> ARMED --(any trip)--> BRICKED
//   BOOT --(brick fuse burned)--> BRICKED                                 (BRICKED absorbing, fuse-backed)
//
// Trip conditions while ARMED: tamper-mesh open, lid open, light detected, temperature or voltage
// out of range, battery integrity lost, main power lost without battery backup, or the heartbeat
// watchdog expiring (no verified quorum "continue" kick within WDT_CYCLES). On a trip the interlock
// drops and the key read port is masked in the SAME cycle; the key registers are cleared at the next
// clock edge and the brick fuse is burned. Reset always enters BOOT (constant reset value), which
// senses the brick fuse: a previously burned fuse leads straight to BRICKED, so power cycling cannot
// recover a bricked device. BOOT holds the interlock closed. Keys are writable only while PROVISION.
module flexheg_zeroize_fsm #(
    parameter int unsigned WDT_CYCLES = 1024,
    parameter int unsigned KEY_WORDS  = 8
) (
    input  logic                   clk,
    input  logic                   rst_n,
    input  logic                   brick_fuse_in,
    output logic                   brick_fuse_burn,
    input  logic                   mesh_ok,
    input  logic                   lid_closed,
    input  logic                   light_dark,
    input  logic                   temp_ok,
    input  logic                   volt_ok,
    input  logic                   battery_ok,
    input  logic                   main_power_ok,
    input  logic                   hb_kick,
    input  logic                   arm,
    input  logic                   key_we,
    input  logic [2:0]             key_waddr,
    input  logic [31:0]            key_wdata,
    input  logic [2:0]             key_raddr,
    output logic [31:0]            key_rdata,
    output logic                   accel_enable,
    output logic                   keys_zero,
    output logic [1:0]             state_o,
    output logic [7:0]             cause_o
);

  typedef enum logic [1:0] {
    Z_BOOT      = 2'd0,
    Z_PROVISION = 2'd1,
    Z_ARMED     = 2'd2,
    Z_BRICKED   = 2'd3
  } z_state_t;

  localparam int unsigned   WDT_W        = $clog2(WDT_CYCLES + 1);
  localparam int unsigned   WDT_I        = WDT_CYCLES;
  localparam logic [WDT_W-1:0] WDT_RELOAD = WDT_I[WDT_W-1:0];

  // Cause bits: [0] mesh [1] lid [2] light [3] temp [4] volt [5] battery [6] power [7] watchdog
  z_state_t                 state_q;
  logic [WDT_W-1:0]         wdt_q;
  logic [KEY_WORDS-1:0][31:0] key_q;
  logic [7:0]               cause_q;
  logic                     burn_q;

  logic sensors_ok;
  logic [7:0] trip_vec;
  assign trip_vec = {
    (wdt_q == '0),
    (!main_power_ok && !battery_ok),
    !battery_ok,
    !volt_ok,
    !temp_ok,
    !light_dark,
    !lid_closed,
    !mesh_ok
  };
  assign sensors_ok = ~|trip_vec[6:0];

  logic trip_now;
  assign trip_now = (state_q == Z_ARMED) && (|trip_vec);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_q <= Z_BOOT;
      wdt_q   <= WDT_RELOAD;
      key_q   <= '0;
      cause_q <= '0;
      burn_q  <= 1'b0;
    end else begin
      case (state_q)
        Z_BOOT: begin
          state_q <= brick_fuse_in ? Z_BRICKED : Z_PROVISION;
          burn_q  <= brick_fuse_in;
        end
        Z_PROVISION: begin
          if (key_we) key_q[key_waddr] <= key_wdata;
          if (arm && sensors_ok) begin
            state_q <= Z_ARMED;
            wdt_q   <= WDT_RELOAD;
          end
        end
        Z_ARMED: begin
          if (trip_now) begin
            state_q <= Z_BRICKED;
            key_q   <= '0;
            cause_q <= cause_q | trip_vec;
            burn_q  <= 1'b1;
          end else if (hb_kick) begin
            wdt_q <= WDT_RELOAD;
          end else begin
            wdt_q <= wdt_q - 1'b1;
          end
        end
        Z_BRICKED: begin
          key_q  <= '0;
          burn_q <= 1'b1;
        end
        default: begin
          state_q <= Z_BRICKED;  // illegal encoding (fault injection): fail closed
          key_q   <= '0;
          burn_q  <= 1'b1;
        end
      endcase
    end
  end

  assign accel_enable    = (state_q == Z_ARMED) && !trip_now;
  assign key_rdata       = (state_q == Z_ARMED && !trip_now) ? key_q[key_raddr] : 32'd0;
  assign keys_zero       = (key_q == '0);
  assign brick_fuse_burn = burn_q;
  assign state_o         = state_q;
  assign cause_o         = cause_q;

`ifdef FORMAL
  logic f_past_valid = 1'b0;
  always_ff @(posedge clk) f_past_valid <= 1'b1;
  initial assume (!rst_n);

  always_comb begin
    if (rst_n) begin
      // BOOT never exposes keys or opens the interlock.
      if (state_q == Z_BOOT) assert (!accel_enable && (key_rdata == 32'd0));
      // The interlock is open only while armed, with every sensor healthy and the watchdog alive.
      if (accel_enable) assert ((state_q == Z_ARMED) && sensors_ok && (wdt_q != '0));
      // Any trip closes the interlock and masks the key port in the same cycle.
      if ((state_q == Z_ARMED) && (|trip_vec)) assert (!accel_enable && (key_rdata == 32'd0));
      // A bricked device holds no keys, exposes no keys and never enables the accelerator.
      if (state_q == Z_BRICKED) assert (keys_zero && !accel_enable && (key_rdata == 32'd0));
      cover (accel_enable);
      cover ((state_q == Z_BRICKED) && cause_q[7]);
      cover ((state_q == Z_BRICKED) && cause_q[0]);
    end
  end

  always_ff @(posedge clk) begin
    if (f_past_valid && rst_n && $past(rst_n)) begin
      // BRICKED is absorbing.
      if ($past(state_q) == Z_BRICKED) assert (state_q == Z_BRICKED);
      // Every trip while armed bricks the device on the next edge, records its cause, burns the fuse.
      if ($past(trip_now)) begin
        assert (state_q == Z_BRICKED);
        assert (keys_zero);
        assert ((cause_q & $past(trip_vec)) == $past(trip_vec));
        assert (brick_fuse_burn);
      end
      // Keys change only while provisioning.
      if (key_q != $past(key_q)) assert (($past(state_q) == Z_PROVISION) || (state_q == Z_BRICKED));
      // The watchdog is only ever reloaded by a verified heartbeat kick (or arming).
      if ((state_q == Z_ARMED) && ($past(state_q) == Z_ARMED) && (wdt_q > $past(wdt_q)))
        assert ($past(hb_kick));
      // A burned brick fuse is honoured at boot: power cycling cannot un-brick the device.
      if (($past(state_q) == Z_BOOT) && $past(brick_fuse_in)) assert (state_q == Z_BRICKED);
      // ARMED is only reachable from PROVISION with every sensor healthy.
      if ((state_q == Z_ARMED) && ($past(state_q) != Z_ARMED))
        assert (($past(state_q) == Z_PROVISION) && $past(arm) && $past(sensors_ok));
    end
  end
`endif

endmodule
