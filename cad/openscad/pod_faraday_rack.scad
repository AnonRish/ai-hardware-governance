// SPDX-License-Identifier: Apache-2.0
// Pod-level RF-shielded (Faraday) rack enclosure — parametric mechanical draft.
// STATUS: DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW
//
// Purpose (MIRI p. 122): even a ~500 Mb/s covert radio link could let an interconnect-limited pod join a
// distributed training run, so "enclosing each pod in a Faraday cage" blocks radio devices covertly
// placed in the pod. Features:
//   * continuous conductive shell (welded/folded sheet), single door with a gasket channel;
//   * honeycomb waveguide-below-cutoff ventilation panels (airflow without an RF aperture);
//   * an I/O plate whose ONLY penetrations are dielectric fibre feed-throughs inside metal
//     waveguide-below-cutoff sleeves (no galvanic signal or antenna path), plus a filtered
//     power-entry cut-out.
// Waveguide-below-cutoff (circular approximation): cutoff f_c ~= 175.7 / d[mm] GHz; attenuation for
// f << f_c is ~= 32 * t / d dB. With d = 6 mm (f_c ~= 29 GHz) and t = 30 mm, ~160 dB at low GHz.
// The achieved shielding effectiveness must be MEASURED (IEEE 299 / MIL-STD-188-125 style) in an RF
// chamber — this file is geometry only.

/* [Rack, mm] */
rack_w = 600;
rack_d = 1000;
rack_h = 2000;
sheet = 2;

/* [Door] */
door_margin = 60;
gasket_w = 6;
gasket_d = 3;

/* [Honeycomb vent panel] */
vent_cell = 6;          // across-flats hex cell
vent_web = 1;
vent_depth = 30;        // waveguide length t
vent_cols = 10;
vent_rows = 6;

/* [I/O plate] */
fibre_ports = 4;
fibre_sleeve_d = 6;
fibre_sleeve_l = 40;

$fn = 6;

module shell() {
    difference() {
        cube([rack_w, rack_d, rack_h]);
        translate([sheet, sheet, sheet]) cube([rack_w - 2 * sheet, rack_d - 2 * sheet, rack_h - 2 * sheet]);
        // door opening in the front face (y = 0)
        translate([door_margin, -1, door_margin]) cube([rack_w - 2 * door_margin, sheet + 2, rack_h - 2 * door_margin]);
        // vent apertures (closed by honeycomb panels) in the roof
        for (k = [0 : 1])
            translate([rack_w / 2 - 110 + k * 120, rack_d / 2 - 50, rack_h - sheet - 1]) cube([100, 100, sheet + 2]);
        // rear I/O plate aperture
        translate([rack_w / 2 - 100, rack_d - sheet - 1, 100]) cube([200, sheet + 2, 120]);
    }
}

module door() {
    difference() {
        cube([rack_w - 2 * door_margin + 2 * 20, sheet + 8, rack_h - 2 * door_margin + 2 * 20]);
        // continuous gasket channel (conductive EMI gasket) around the perimeter
        translate([10, -1, 10]) difference() {
            cube([rack_w - 2 * door_margin + 20, gasket_d + 1, rack_h - 2 * door_margin + 20]);
            translate([gasket_w, -1, gasket_w])
                cube([rack_w - 2 * door_margin + 20 - 2 * gasket_w, gasket_d + 3, rack_h - 2 * door_margin + 20 - 2 * gasket_w]);
        }
    }
}

module honeycomb_panel() {
    pitch_x = vent_cell + vent_web;
    pitch_y = (vent_cell + vent_web) * sqrt(3) / 2;
    difference() {
        cube([100, 100, vent_depth]);
        for (r = [0 : vent_rows - 1], c = [0 : vent_cols - 1])
            translate([8 + c * pitch_x + (r % 2) * pitch_x / 2, 8 + r * pitch_y * 2, -1])
                cylinder(d = vent_cell / cos(30), h = vent_depth + 2);
    }
}

module io_plate() {
    difference() {
        union() {
            cube([200, 6, 120]);
            // waveguide-below-cutoff sleeves around each fibre feed-through
            for (i = [0 : fibre_ports - 1])
                translate([30 + i * 45, 6, 80]) rotate([-90, 0, 0]) cylinder(d = fibre_sleeve_d + 4, h = fibre_sleeve_l, $fn = 24);
        }
        for (i = [0 : fibre_ports - 1])
            translate([30 + i * 45, -1, 80]) rotate([-90, 0, 0]) cylinder(d = fibre_sleeve_d, h = fibre_sleeve_l + 8, $fn = 24);
        // filtered power-entry module cut-out (IEC inlet with integral EMI filter)
        translate([60, -1, 20]) cube([80, 8, 35]);
    }
}

shell();
translate([door_margin - 20, -sheet - 30, door_margin - 20]) door();
for (k = [0 : 1]) translate([rack_w / 2 - 110 + k * 120, rack_d / 2 - 50, rack_h + 40]) honeycomb_panel();
translate([rack_w / 2 - 100, rack_d + 60, 100]) io_plate();
