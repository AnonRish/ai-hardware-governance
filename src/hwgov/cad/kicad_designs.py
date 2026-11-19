"""The three FlexHEG electrical drafts as netlists (see ``cad/kicad/*/``).

1. ``compliance_bus_opto``   — opto-isolated, galvanically separated compliance bus between the trusted
   (secure-processor) chamber and the untrusted (accelerator) chamber: two optocoupler channels and an
   isolated DC-DC so no conductive signal or ground crosses the bulkhead.
2. ``power_isolation_guard`` — fused, TVS-protected input, isolated DC-DC, ideal-diode OR-ing of main and
   backup battery, and comparators producing MAIN_PWR_OK / BATTERY_OK for the zeroization FSM.
3. ``tamper_mesh_monitor``   — continuous resistive mesh loop biased into a window comparator (open loop
   or short to the shield both trip), wired-AND into a set/reset latch whose TAMPER_LATCHED output feeds
   the fail-closed zeroization FSM; only the secure processor can re-arm it at provisioning.

Component values are placeholders for EE review (status DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW).
"""

from __future__ import annotations

from hwgov.cad.kicad_sch import Component, Schematic

_X = [30.48 + 33.02 * i for i in range(8)]  # column centres (multiples of 2.54)
_Y = [50.8 + 30.48 * j for j in range(6)]  # row centres


def _c(ref: str, symbol: str, value: str, col: int, row: int, nets: dict[str, str | None]) -> Component:
    return Component(ref, symbol, value, _X[col], _Y[row], nets)


COMPLIANCE_BUS = Schematic(
    "compliance_bus_opto",
    "FlexHEG opto-isolated compliance bus",
    "Two optocoupler channels + isolated DC-DC: no galvanic path across the chamber bulkhead",
    (
        _c("J1", "Conn_4", "SECURE_PROC_UART", 0, 1, {"1": "VCC_SP", "2": "GND_SP", "3": "TX_SP", "4": "RX_SP"}),
        _c("PS1", "DCDC", "ISO_DCDC_3V3_3V3_5kV", 2, 0, {"1": "VCC_SP", "2": "GND_SP", "3": "VCC_ISO", "4": "GND_ISO"}),
        _c("R1", "R", "330", 1, 1, {"1": "TX_SP", "2": "TX_LED_A"}),
        _c("U1", "OPTO", "OPTO_5kV", 2, 1, {"1": "TX_LED_A", "2": "GND_SP", "3": "RX_ISO", "4": "GND_ISO"}),
        _c("R2", "R", "4k7", 3, 1, {"1": "VCC_ISO", "2": "RX_ISO"}),
        _c("R3", "R", "330", 3, 2, {"1": "TX_ISO", "2": "RX_LED_A"}),
        _c("U2", "OPTO", "OPTO_5kV", 2, 2, {"1": "RX_LED_A", "2": "GND_ISO", "3": "RX_SP", "4": "GND_SP"}),
        _c("R4", "R", "4k7", 1, 2, {"1": "VCC_SP", "2": "RX_SP"}),
        _c("C1", "C", "100n", 1, 0, {"1": "VCC_SP", "2": "GND_SP"}),
        _c("C2", "C", "100n", 3, 0, {"1": "VCC_ISO", "2": "GND_ISO"}),
        _c("J2", "Conn_4", "ACCEL_COMPLIANCE_PORT", 4, 1, {"1": "VCC_ISO", "2": "GND_ISO", "3": "RX_ISO", "4": "TX_ISO"}),
    ),
)

POWER_GUARD = Schematic(
    "power_isolation_guard",
    "FlexHEG galvanic power-isolation guard",
    "Fused/TVS input, isolated DC-DC, battery OR-ing, MAIN_PWR_OK and BATTERY_OK monitors",
    (
        _c("J1", "Conn_2", "12V_IN", 0, 0, {"1": "VIN_12V", "2": "GND_IN"}),
        _c("F1", "F", "2A_SLOW", 1, 0, {"1": "VIN_12V", "2": "VIN_FUSED"}),
        _c("D1", "D_TVS", "SMBJ15A", 1, 1, {"1": "GND_IN", "2": "VIN_FUSED"}),
        _c("PS1", "DCDC", "ISO_DCDC_12V_5V_5kV", 2, 0, {"1": "VIN_FUSED", "2": "GND_IN", "3": "V5_MAIN", "4": "GND_SEC"}),
        _c("U1", "IDEAL_DIODE", "IDEAL_DIODE_CTRL", 3, 0, {"1": "V5_MAIN", "2": "GND_SEC", "3": "V5_SEC"}),
        _c("BT1", "BATT", "LI_PRIMARY_BACKUP", 2, 2, {"1": "VBAT", "2": "GND_SEC"}),
        _c("U2", "IDEAL_DIODE", "IDEAL_DIODE_CTRL", 3, 2, {"1": "VBAT", "2": "GND_SEC", "3": "V5_SEC"}),
        _c("C1", "C", "10u", 4, 0, {"1": "V5_SEC", "2": "GND_SEC"}),
        _c("U3", "VREF", "1V2_REF", 4, 1, {"1": "V5_SEC", "2": "GND_SEC", "3": "VREF_1V2"}),
        _c("R1", "R", "30k", 0, 2, {"1": "V5_MAIN", "2": "PG_SENSE"}),
        _c("R2", "R", "10k", 0, 3, {"1": "PG_SENSE", "2": "GND_SEC"}),
        _c("U4", "COMP", "COMP_OD", 1, 3, {"1": "PG_SENSE", "2": "VREF_1V2", "3": "GND_SEC", "4": "MAIN_PWR_OK", "5": "V5_SEC"}),
        _c("R3", "R", "10k", 2, 3, {"1": "V5_SEC", "2": "MAIN_PWR_OK"}),
        _c("R4", "R", "20k", 0, 4, {"1": "VBAT", "2": "BAT_SENSE"}),
        _c("R5", "R", "10k", 0, 5, {"1": "BAT_SENSE", "2": "GND_SEC"}),
        _c("U5", "COMP", "COMP_OD", 1, 5, {"1": "BAT_SENSE", "2": "VREF_1V2", "3": "GND_SEC", "4": "BATTERY_OK", "5": "V5_SEC"}),
        _c("R6", "R", "10k", 2, 5, {"1": "V5_SEC", "2": "BATTERY_OK"}),
        _c("J2", "Conn_4", "TO_ZEROIZE_FSM", 4, 3, {"1": "V5_SEC", "2": "GND_SEC", "3": "MAIN_PWR_OK", "4": "BATTERY_OK"}),
    ),
)

TAMPER_MESH = Schematic(
    "tamper_mesh_monitor",
    "FlexHEG continuous tamper-mesh loop monitor",
    "Window comparator on a biased mesh loop + latch: open circuit or short to shield trips TAMPER_LATCHED",
    (
        _c("J1", "Conn_3", "MESH_LOOP", 0, 1, {"1": "MESH_A", "2": "MESH_B", "3": "MESH_SHIELD"}),
        _c("R1", "R", "10k", 1, 0, {"1": "VCC", "2": "MESH_A"}),
        _c("R2", "R", "10k", 1, 2, {"1": "MESH_B", "2": "GND"}),
        _c("D1", "D_TVS", "ESD_5V", 0, 0, {"1": "GND", "2": "MESH_A"}),
        _c("D2", "D_TVS", "ESD_5V", 0, 2, {"1": "GND", "2": "MESH_B"}),
        _c("R8", "R", "100k", 0, 3, {"1": "MESH_SHIELD", "2": "GND"}),
        _c("R7", "R", "1k", 2, 0, {"1": "MESH_A", "2": "MESH_SENSE"}),
        _c("C1", "C", "100n", 2, 1, {"1": "MESH_SENSE", "2": "GND"}),
        _c("R3", "R", "33k", 4, 0, {"1": "VCC", "2": "V_HI"}),
        _c("R4", "R", "15k", 4, 1, {"1": "V_HI", "2": "V_LO"}),
        _c("R5", "R", "33k", 4, 2, {"1": "V_LO", "2": "GND"}),
        _c("U1", "COMP", "COMP_OD", 3, 1, {"1": "V_HI", "2": "MESH_SENSE", "3": "GND", "4": "MESH_OK", "5": "VCC"}),
        _c("U2", "COMP", "COMP_OD", 3, 3, {"1": "MESH_SENSE", "2": "V_LO", "3": "GND", "4": "MESH_OK", "5": "VCC"}),
        _c("R6", "R", "10k", 5, 1, {"1": "VCC", "2": "MESH_OK"}),
        _c("U3", "LATCH", "SR_LATCH", 5, 3, {"1": "MESH_OK", "2": "ARM_RESET", "3": "GND", "4": "TAMPER_LATCHED", "5": "VCC"}),
        _c("C2", "C", "100n", 5, 0, {"1": "VCC", "2": "GND"}),
        _c("J2", "Conn_4", "TO_ZEROIZE_FSM", 6, 3, {"1": "VCC", "2": "GND", "3": "TAMPER_LATCHED", "4": "ARM_RESET"}),
    ),
)

DESIGNS: tuple[Schematic, ...] = (COMPLIANCE_BUS, POWER_GUARD, TAMPER_MESH)
