//! Fail-closed evaluation of the anti-tamper and power-integrity sensor channels.
//!
//! Mirrors the trip vector of `rtl/flexheg/flexheg_zeroize_fsm.sv` (cause bit numbering is identical).
//! Any reading outside its limits is a trip; there is no debouncing leniency and no "unknown" state.

/// Tamper-mesh continuity broken.
pub const CAUSE_MESH: u16 = 1 << 0;
/// Lid / enclosure switch open.
pub const CAUSE_LID: u16 = 1 << 1;
/// Light detected inside the enclosure.
pub const CAUSE_LIGHT: u16 = 1 << 2;
/// Temperature outside the operating window (cold-boot / heating attacks).
pub const CAUSE_TEMP: u16 = 1 << 3;
/// Supply voltage outside the window (glitching).
pub const CAUSE_VOLT: u16 = 1 << 4;
/// Backup battery below the minimum that guarantees monitoring.
pub const CAUSE_BATTERY: u16 = 1 << 5;
/// Main power lost while the battery cannot sustain monitoring.
pub const CAUSE_POWER: u16 = 1 << 6;
/// No verified quorum "continue" heartbeat before the deadline.
pub const CAUSE_HEARTBEAT: u16 = 1 << 7;
/// The secure clock moved backwards.
pub const CAUSE_CLOCK: u16 = 1 << 8;

/// One snapshot of all sensor channels.
// Each boolean is an independent digital sensor line in hardware; packing them into an enum or
// bitfield would obscure the one-to-one mapping to the RTL trip vector.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorReadings {
    /// Tamper-mesh loop continuity.
    pub mesh_ok: bool,
    /// Lid switch closed.
    pub lid_closed: bool,
    /// Photodiode reports darkness.
    pub light_dark: bool,
    /// Temperature in milli-degrees Celsius.
    pub temp_mc: i32,
    /// Core supply in millivolts.
    pub volt_mv: u32,
    /// Backup battery in millivolts.
    pub battery_mv: u32,
    /// Main power present.
    pub main_power_ok: bool,
}

impl SensorReadings {
    /// Nominal healthy readings (used as a test fixture and as the simulator's default).
    pub const NOMINAL: Self = Self {
        mesh_ok: true,
        lid_closed: true,
        light_dark: true,
        temp_mc: 35_000,
        volt_mv: 850,
        battery_mv: 3_600,
        main_power_ok: true,
    };
}

/// Operating limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensorLimits {
    /// Minimum temperature (m°C).
    pub temp_min_mc: i32,
    /// Maximum temperature (m°C).
    pub temp_max_mc: i32,
    /// Minimum core voltage (mV).
    pub volt_min_mv: u32,
    /// Maximum core voltage (mV).
    pub volt_max_mv: u32,
    /// Minimum battery voltage that guarantees monitoring (mV).
    pub battery_min_mv: u32,
}

impl Default for SensorLimits {
    fn default() -> Self {
        Self {
            temp_min_mc: -10_000,
            temp_max_mc: 85_000,
            volt_min_mv: 750,
            volt_max_mv: 950,
            battery_min_mv: 3_000,
        }
    }
}

/// Evaluate all channels; returns the set of tripped causes (0 = healthy).
pub fn evaluate(readings: &SensorReadings, limits: &SensorLimits) -> u16 {
    let mut cause = 0;
    if !readings.mesh_ok {
        cause |= CAUSE_MESH;
    }
    if !readings.lid_closed {
        cause |= CAUSE_LID;
    }
    if !readings.light_dark {
        cause |= CAUSE_LIGHT;
    }
    if readings.temp_mc < limits.temp_min_mc || readings.temp_mc > limits.temp_max_mc {
        cause |= CAUSE_TEMP;
    }
    if readings.volt_mv < limits.volt_min_mv || readings.volt_mv > limits.volt_max_mv {
        cause |= CAUSE_VOLT;
    }
    let battery_low = readings.battery_mv < limits.battery_min_mv;
    if battery_low {
        cause |= CAUSE_BATTERY;
    }
    if !readings.main_power_ok && battery_low {
        cause |= CAUSE_POWER;
    }
    cause
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nominal_is_healthy_and_each_channel_trips() {
        let limits = SensorLimits::default();
        assert_eq!(evaluate(&SensorReadings::NOMINAL, &limits), 0);
        let cases: [(SensorReadings, u16); 7] = [
            (
                SensorReadings {
                    mesh_ok: false,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_MESH,
            ),
            (
                SensorReadings {
                    lid_closed: false,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_LID,
            ),
            (
                SensorReadings {
                    light_dark: false,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_LIGHT,
            ),
            (
                SensorReadings {
                    temp_mc: -40_000,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_TEMP,
            ),
            (
                SensorReadings {
                    volt_mv: 1_200,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_VOLT,
            ),
            (
                SensorReadings {
                    battery_mv: 2_000,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_BATTERY,
            ),
            (
                SensorReadings {
                    battery_mv: 2_000,
                    main_power_ok: false,
                    ..SensorReadings::NOMINAL
                },
                CAUSE_BATTERY | CAUSE_POWER,
            ),
        ];
        for (readings, expected) in cases {
            assert_eq!(evaluate(&readings, &limits), expected);
        }
        // Main power loss alone is tolerated while the battery is healthy.
        let on_battery = SensorReadings {
            main_power_ok: false,
            ..SensorReadings::NOMINAL
        };
        assert_eq!(evaluate(&on_battery, &limits), 0);
    }
}
