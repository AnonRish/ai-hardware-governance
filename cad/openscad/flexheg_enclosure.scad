// SPDX-License-Identifier: Apache-2.0
// FlexHEG dual-chamber secure enclosure — parametric mechanical draft.
// STATUS: DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW
//
// Concept (A27 App. S; MIRI p. 27 "a high-tech box encompassing a GPU or server, with an additional
// computer inside, and the box destroys the GPU if tampered with"; MIRI p. 68 secure enclosure,
// self-disablement, secure processor, accelerator interlock):
//   * UNTRUSTED chamber (x < bulkhead_x): accelerator + memory.
//   * TRUSTED chamber (x > bulkhead_x): secure processor, HSM, battery, tamper electronics.
//   * Solid bulkhead between them; the only crossings are opto-isolated light-pipe channels
//     (compliance bus) — no galvanic signal path crosses the bulkhead.
//   * Serpentine tamper-mesh grooves on the floor and walls carry a continuous conductive loop
//     (monitored by cad/kicad/tamper_mesh_monitor); opening or drilling the shell breaks the loop.
//   * Lid with lid-switch boss and tamper-evident seal bosses.
// Physical validation (EMI, thermal, drilling/milling/X-ray resistance, mesh pitch vs drill size) is
// out of scope of this draft and listed in FOUNDRY_AND_LAB_HANDOFF.md.

/* [Overall dimensions, mm] */
outer_l = 320;
outer_w = 180;
outer_h = 60;
wall = 4;
floor_t = 4;
bulkhead_x = 220;      // inner position of the bulkhead (compute chamber length)
bulkhead_t = 6;

/* [Opto-isolated pass-through] */
opto_channels = 6;
opto_d = 3.2;           // light-pipe bore
opto_pitch = 12;
opto_z = 30;

/* [Tamper mesh relief] */
mesh_groove_w = 1.2;
mesh_groove_d = 0.8;
mesh_pitch = 8;

/* [Lid] */
lid_t = 4;
lid_gap = 12;           // exploded-view gap above the base
seal_boss_d = 8;

$fn = 24;

module shell() {
    difference() {
        cube([outer_l, outer_w, outer_h]);
        // compute chamber cavity
        translate([wall, wall, floor_t])
            cube([bulkhead_x - wall, outer_w - 2 * wall, outer_h]);
        // trusted chamber cavity
        translate([bulkhead_x + bulkhead_t, wall, floor_t])
            cube([outer_l - bulkhead_x - bulkhead_t - wall, outer_w - 2 * wall, outer_h]);
        // opto light-pipe channels through the bulkhead (the only crossings)
        for (i = [0 : opto_channels - 1])
            translate([bulkhead_x - 1, outer_w / 2 - (opto_channels - 1) * opto_pitch / 2 + i * opto_pitch, opto_z])
                rotate([0, 90, 0]) cylinder(d = opto_d, h = bulkhead_t + 2);
        // serpentine tamper-mesh groove in the compute-chamber floor
        mesh_serpentine(wall + 4, wall + 4, bulkhead_x - wall - 8, outer_w - 2 * wall - 8, floor_t - mesh_groove_d);
        // serpentine tamper-mesh groove in the trusted-chamber floor
        mesh_serpentine(bulkhead_x + bulkhead_t + 4, wall + 4,
                        outer_l - bulkhead_x - bulkhead_t - wall - 8, outer_w - 2 * wall - 8, floor_t - mesh_groove_d);
        // fibre / power entry in the untrusted chamber end wall only
        translate([-1, outer_w / 2, floor_t + 20]) rotate([0, 90, 0]) cylinder(d = 16, h = wall + 2);
    }
    // battery cradle and secure-processor standoffs in the trusted chamber
    translate([bulkhead_x + bulkhead_t + 10, wall + 10, floor_t]) battery_cradle();
    for (p = [[bulkhead_x + 40, wall + 70], [bulkhead_x + 80, wall + 70], [bulkhead_x + 40, wall + 130], [bulkhead_x + 80, wall + 130]])
        translate([p[0], p[1], floor_t]) standoff();
}

// One continuous serpentine groove: parallel runs joined alternately at the ends.
module mesh_serpentine(x0, y0, len_x, len_y, z0) {
    runs = floor(len_y / mesh_pitch);
    for (i = [0 : runs - 1]) {
        translate([x0, y0 + i * mesh_pitch, z0]) cube([len_x, mesh_groove_w, mesh_groove_d + 1]);
        if (i < runs - 1) {
            end_x = (i % 2 == 0) ? x0 + len_x - mesh_groove_w : x0;
            translate([end_x, y0 + i * mesh_pitch, z0]) cube([mesh_groove_w, mesh_pitch + mesh_groove_w, mesh_groove_d + 1]);
        }
    }
}

module battery_cradle() {
    difference() {
        cube([24, 60, 14]);
        translate([3, 3, 3]) cube([18, 54, 12]);
    }
}

module standoff() {
    difference() {
        cylinder(d = 7, h = 8);
        translate([0, 0, 2]) cylinder(d = 2.6, h = 7);
    }
}

module lid() {
    difference() {
        union() {
            cube([outer_l, outer_w, lid_t]);
            // lid-switch actuator boss over the trusted chamber
            translate([bulkhead_x + 50, outer_w / 2, -6]) cylinder(d = 10, h = 6);
            // seal bosses at the four corners
            for (c = [[10, 10], [outer_l - 10, 10], [10, outer_w - 10], [outer_l - 10, outer_w - 10]])
                translate([c[0], c[1], lid_t]) cylinder(d = seal_boss_d, h = 4);
        }
        // seal-wire holes through the bosses
        for (c = [[10, 10], [outer_l - 10, 10], [10, outer_w - 10], [outer_l - 10, outer_w - 10]])
            translate([c[0] - 6, c[1], lid_t + 2]) rotate([0, 90, 0]) cylinder(d = 1.6, h = 12);
        // serpentine mesh relief on the underside of the lid
        mesh_serpentine(wall + 4, wall + 4, outer_l - 2 * wall - 8, outer_w - 2 * wall - 8, -1);
    }
}

shell();
translate([0, 0, outer_h + lid_gap]) lid();
