/* SPDX-License-Identifier: Apache-2.0 */
/*
 * pod_limiter_maps.h — map value layouts shared by pod_limiter.bpf.c, the native layout checks in
 * test_tb_core.c and hwgov/interconnect/tc_config.py (dir_config packs as "<QQQQQQQII", 64 bytes).
 */
#ifndef HWGOV_POD_LIMITER_MAPS_H
#define HWGOV_POD_LIMITER_MAPS_H

#include "tb_core.h"

enum { DIR_EGRESS = 0, DIR_INGRESS = 1, N_DIRS = 2 };

struct dir_config {
    struct tb_config normal;  /* per-CPU share of the treaty cap */
    struct tb_config window;  /* per-CPU share of the maintenance-window rate */
    tb_u64 window_until_ns;   /* ktime; 0 = no window */
    tb_u32 armed;             /* 0 = fail-closed (drop all) */
    tb_u32 blocked;           /* 1 = direction closed (unidirectional mode) */
};

struct dir_counters {
    tb_u64 passed_bytes;
    tb_u64 passed_pkts;
    tb_u64 dropped_bytes;
    tb_u64 dropped_pkts;
    tb_u64 blocked_attempts;
};

#endif /* HWGOV_POD_LIMITER_MAPS_H */
