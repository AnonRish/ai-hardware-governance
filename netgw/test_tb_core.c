/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_tb_core.c — native self-checking tests for the shared token-bucket policer (tb_core.h).
 * Built with warnings as errors (MSVC /W4 /WX, or -Wall -Wextra -Werror); prints a summary line
 * "TB_CORE_TESTS passed=<n> failed=<m>" and exits non-zero on any failure.
 */
#include <stddef.h>
#include <stdio.h>

#include "pod_limiter_maps.h"

static int g_passed;
static int g_failed;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (cond) {                                                              \
            ++g_passed;                                                          \
        } else {                                                                 \
            ++g_failed;                                                          \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
        }                                                                        \
    } while (0)

#define MS 1000000ULL

/* Offer `len`-byte packets every `gap_ns` for `duration_ns`; return the bytes that passed. */
static tb_u64 saturate(struct tb_state *st, const struct tb_config *cfg, tb_u64 start, tb_u64 duration_ns,
                       tb_u64 gap_ns, tb_u32 len)
{
    tb_u64 passed = 0;
    tb_u64 t;
    for (t = start; t < start + duration_ns; t += gap_ns) {
        if (tb_admit(st, cfg, t, len) == TB_PASS) {
            passed += len;
        }
    }
    return passed;
}

static void test_config(void)
{
    struct tb_config cfg;
    CHECK(tb_config_init(&cfg, 125000, 16384) == 0);
    /* 125,000 B/s = 0.000125 B/ns; Q32 rounded down: floor(0.000125 * 2^32) = 536870. */
    CHECK(cfg.rate_q32 == 536870ULL);
    CHECK(cfg.burst_q32 == (16384ULL << 32));
    CHECK(tb_config_init(&cfg, 50000000000ULL, 16384) == 0); /* 400 Gb/s window */
    CHECK(cfg.rate_q32 == (50ULL << 32));
    CHECK(tb_config_init(&cfg, 125000, 0) != 0);              /* empty bucket rejected */
    CHECK(tb_config_init(&cfg, 125000, 1ULL << 30) != 0);     /* burst too large */
    CHECK(tb_config_init(&cfg, 1ULL << 62, 16384) != 0);      /* rate overflow rejected */
    CHECK(tb_config_init(&cfg, 0, 16384) == 0 && cfg.rate_q32 == 0); /* zero rate is valid: fail-closed */
}

static void test_fail_closed_start_and_refill(void)
{
    struct tb_config cfg;
    struct tb_state st;
    tb_config_init(&cfg, 125000, 16384);
    tb_state_init(&st, 0);
    CHECK(tb_admit(&st, &cfg, 0, 1000) == TB_DROP);           /* no credit at start */
    CHECK(tb_admit(&st, &cfg, 8 * MS, 1000) == TB_DROP);      /* 8 ms -> 999.99 B (rounded down) */
    CHECK(tb_admit(&st, &cfg, 8 * MS + 1000, 1000) == TB_PASS);
    CHECK(tb_admit(&st, &cfg, 8 * MS + 1000, 1) == TB_DROP);  /* bucket now ~empty */
}

static void test_long_run_conformance(void)
{
    struct tb_config cfg;
    struct tb_state st;
    const tb_u64 duration = 10ULL * 1000 * MS; /* 10 s of a 1500-byte packet every microsecond */
    tb_u64 passed;
    tb_config_init(&cfg, 125000, 16384);
    tb_state_init(&st, 0);
    passed = saturate(&st, &cfg, 0, duration, 1000, 1500);
    CHECK(passed <= 16384ULL + 125000ULL * 10); /* never above burst + rate * T */
    CHECK(passed >= 125000ULL * 10 - 1500);     /* and the cap is usable (>= rate * T - one packet) */
}

static void test_asymmetric_profile(void)
{
    struct tb_config in_cfg;
    struct tb_config out_cfg;
    struct tb_state in_st;
    struct tb_state out_st;
    tb_u64 in_bytes;
    tb_u64 out_bytes;
    tb_config_init(&in_cfg, 85000, 16384);  /* MIRI p. 125: prefill ingress */
    tb_config_init(&out_cfg, 17000, 16384); /* decode egress */
    tb_state_init(&in_st, 0);
    tb_state_init(&out_st, 0);
    in_bytes = saturate(&in_st, &in_cfg, 0, 20ULL * 1000 * MS, 10000, 512);
    out_bytes = saturate(&out_st, &out_cfg, 0, 20ULL * 1000 * MS, 10000, 512);
    CHECK(in_bytes <= 16384ULL + 85000ULL * 20 && in_bytes >= 85000ULL * 20 - 512);
    CHECK(out_bytes <= 16384ULL + 17000ULL * 20 && out_bytes >= 17000ULL * 20 - 512);
}

static void test_clock_and_overflow_safety(void)
{
    struct tb_config cfg;
    struct tb_state st;
    tb_config_init(&cfg, 125000, 16384);
    tb_state_init(&st, 1000 * MS);
    CHECK(tb_admit(&st, &cfg, 0, 100) == TB_DROP); /* clock went backwards: no credit created */
    CHECK(st.last_ns == 1000 * MS);
    /* One hour idle: bucket saturates at the burst (no wrap-around), then exactly 16 KiB drains it. */
    CHECK(tb_admit(&st, &cfg, 3600ULL * 1000 * MS, 16384) == TB_PASS);
    CHECK(tb_admit(&st, &cfg, 3600ULL * 1000 * MS, 1) == TB_DROP);
    /* Same with the 50 GB/s window rate after ~584 years of idle time (u64 nanosecond horizon). */
    tb_config_init(&cfg, 50000000000ULL, 16384);
    tb_state_init(&st, 0);
    CHECK(tb_admit(&st, &cfg, ~0ULL - 1, 16384) == TB_PASS);
    CHECK(st.tokens_q32 == 0);
}

static void test_malformed_and_oversize(void)
{
    struct tb_config cfg;
    struct tb_state st;
    tb_config_init(&cfg, 125000, 16384);
    tb_state_init(&st, 0);
    CHECK(tb_admit(&st, &cfg, 3600ULL * 1000 * MS, 0) == TB_DROP);     /* zero-length */
    CHECK(tb_admit(&st, &cfg, 3600ULL * 1000 * MS, 16385) == TB_DROP); /* longer than the bucket */
    CHECK(tb_admit(&st, &cfg, 3600ULL * 1000 * MS, 16384) == TB_PASS); /* credit untouched by drops */
}

static void test_zero_rate_is_fail_closed(void)
{
    struct tb_config cfg;
    struct tb_state st;
    tb_config_init(&cfg, 0, 16384);
    tb_state_init(&st, 0);
    CHECK(saturate(&st, &cfg, 0, 1000 * MS, 1000, 64) == 0);
}

static void test_window_rate(void)
{
    struct tb_config cfg;
    struct tb_state st;
    tb_u64 passed;
    tb_config_init(&cfg, 50000000000ULL, 1 << 20);
    tb_state_init(&st, 0);
    passed = saturate(&st, &cfg, 0, 10 * MS, 100, 4096); /* 10 ms, offered 40.96 GB/s worth */
    CHECK(passed <= (1ULL << 20) + 50000000000ULL / 100);
    CHECK(passed >= 4096ULL * (10 * MS / 100) - (1ULL << 20)); /* offered load below the window rate */
}

/* Map value layouts must match tc_config._DIR_CONFIG ("<QQQQQQQII") and the eBPF map value sizes;
 * checked at compile time so a layout drift fails the strict build. */
_Static_assert(sizeof(struct dir_config) == 64, "dir_config must be 64 bytes");
_Static_assert(offsetof(struct dir_config, window) == 24, "dir_config.window offset");
_Static_assert(offsetof(struct dir_config, window_until_ns) == 48, "dir_config.window_until_ns offset");
_Static_assert(offsetof(struct dir_config, armed) == 56, "dir_config.armed offset");
_Static_assert(offsetof(struct dir_config, blocked) == 60, "dir_config.blocked offset");
_Static_assert(sizeof(struct dir_counters) == 40, "dir_counters must be 40 bytes");

int main(void)
{
    test_config();
    test_fail_closed_start_and_refill();
    test_long_run_conformance();
    test_asymmetric_profile();
    test_clock_and_overflow_safety();
    test_malformed_and_oversize();
    test_zero_rate_is_fail_closed();
    test_window_rate();
    printf("TB_CORE_TESTS passed=%d failed=%d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
