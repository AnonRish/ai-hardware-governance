// SPDX-License-Identifier: Apache-2.0
// Camera-observable mechanical dual-mode bandwidth switch — parametric mechanical draft.
// STATUS: DRAFT_REQUIRES_EE_ME_AND_SECURITY_LAB_REVIEW
//
// MIRI p. 121: "special networking equipment with a physical switch that only allows either very low
// bandwidth (e.g. 1 Mb/s) or standard high bandwidth (e.g. 400 Gb/s) communication with a pod, in a way
// that is clearly physically verifiable", used for scheduled model-load windows (e.g. once per 48 h).
// Mechanism:
//   * a rotary lever with exactly two detented positions, 90 degrees apart: INFERENCE (1 Mb/s path
//     only) and MAINTENANCE (400 Gb/s path);
//   * the lever carries an opaque shutter blade that PHYSICALLY occludes the high-bandwidth fibre
//     bore in the INFERENCE position (mechanical, not software, separation);
//   * large high-contrast position flags and four camera fiducials (asymmetric square markers) let a
//     monitoring camera read the lever angle unambiguously;
//   * a lock bar with seal holes takes a numbered tamper-evident wire seal in each position.
// The electronic window authorization (quorum WIN1 ticket -> rtl/interconnect/pod_rate_limiter) is the
// complementary control; the mechanical switch makes the state auditable without trusting software.

/* [Base, mm] */
base_l = 180;           // both detent posts (70 mm from the pivot) must stand on the base
base_w = 180;
base_t = 8;

/* [Fibre bores] */
lowbw_bore_d = 3;       // 1 Mb/s path (always open)
highbw_bore_d = 6;      // 400 Gb/s path (shuttered)
bore_y = 40;

/* [Lever] */
pivot_d = 12;
lever_len = 110;
lever_w = 18;
lever_t = 6;
blade_r = 50;           // shutter-blade radius from the pivot (covers the high-bandwidth bore)

/* [Markers] */
fiducial = 14;

$fn = 32;

pivot = [base_l / 2, base_w / 2];

module base() {
    difference() {
        union() {
            cube([base_l, base_w, base_t]);
            // detent posts at 0 deg (INFERENCE) and 90 deg (MAINTENANCE)
            for (a = [0, 90]) translate([pivot[0] + 70 * cos(a), pivot[1] + 70 * sin(a) - 0, base_t])
                cylinder(d = 6, h = 6);
            // pivot post
            translate([pivot[0], pivot[1], base_t]) cylinder(d = pivot_d, h = 14);
            // seal lock bars next to each lever position
            for (a = [0, 90]) translate([pivot[0] + 52 * cos(a + 20) - 4, pivot[1] + 52 * sin(a + 20) - 4, base_t])
                difference() { cube([8, 8, 16]); translate([-1, 4, 11]) rotate([0, 90, 0]) cylinder(d = 2, h = 10); }
        }
        // fibre bores through the base: low-bandwidth (never obstructed) and high-bandwidth (shuttered)
        translate([20, bore_y, -1]) cylinder(d = lowbw_bore_d, h = base_t + 2);
        translate([pivot[0] + blade_r, pivot[1], -1]) cylinder(d = highbw_bore_d, h = base_t + 2);
        // camera fiducials: asymmetric square recesses at the corners (different inner patterns)
        for (i = [0 : 3]) translate([[6, base_l - 6 - fiducial, 6, base_l - 6 - fiducial][i],
                                     [6, 6, base_w - 6 - fiducial, base_w - 6 - fiducial][i], base_t - 1.5])
            difference() {
                cube([fiducial, fiducial, 2]);
                translate([3, 3, -1]) cube([4 + i, 4 + (3 - i), 4]);
            }
    }
}

module lever(angle) {
    translate([pivot[0], pivot[1], base_t + 14]) rotate([0, 0, angle]) difference() {
        union() {
            cylinder(d = pivot_d + 10, h = lever_t);
            translate([0, -lever_w / 2, 0]) cube([lever_len, lever_w, lever_t]);
            // opaque shutter blade: in INFERENCE (angle 0) it sits over the high-bandwidth bore
            translate([blade_r - 8, -10, -12]) cube([16, 20, 12]);
            // high-contrast position flag at the tip
            translate([lever_len - 20, -20, lever_t]) cube([20, 40, 3]);
        }
        translate([0, 0, -1]) cylinder(d = pivot_d + 0.4, h = lever_t + 2);
    }
}

base();
lever(0);   // shown in the INFERENCE position (high-bandwidth bore occluded)
