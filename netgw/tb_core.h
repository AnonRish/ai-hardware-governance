/* SPDX-License-Identifier: Apache-2.0 */
/*
 * tb_core.h — fixed-point token-bucket policer shared by the eBPF TC program (pod_limiter.bpf.c) and
 * the native test/ctypes builds (test_tb_core.c, tb_dll.c).
 *
 * Software-gateway counterpart of rtl/interconnect/pod_rate_limiter.sv for hosts at a pod boundary
 * (MIRI pp. 121-129: 125 KB/s per direction, or 85 KB/s ingress / 17 KB/s egress; a 400 Gb/s
 * maintenance window). The eBPF hook cannot queue, so this is a *policer*: non-conformant packets are
 * dropped (the RTL shapes by backpressure instead).
 *
 * Units: bucket level and rate are Q32.32 fixed point — bytes and bytes per nanosecond. Configuration
 * (which needs division) is computed once in user space by tb_config_init(); the per-packet path
 * (tb_admit) uses only add / multiply / compare, which the eBPF verifier accepts without loops.
 *
 * Overflow safety: elapsed time is clamped to fill_ns (time to fill an empty bucket), so
 * elapsed * rate <= burst + rate; tb_config_init() rejects bursts >= 2^30 bytes and rates whose
 * Q32 value would reach 2^62, keeping every intermediate below 2^64.
 */
#ifndef HWGOV_TB_CORE_H
#define HWGOV_TB_CORE_H

#if defined(__bpf__)
typedef unsigned long long tb_u64;
typedef unsigned int tb_u32;
#else
#include <stdint.h>
typedef uint64_t tb_u64;
typedef uint32_t tb_u32;
#endif

#define TB_NS_PER_S 1000000000ULL
#define TB_MAX_BURST_BYTES (1ULL << 30)
#define TB_MAX_RATE_Q32 (1ULL << 62)

enum tb_verdict { TB_PASS = 0, TB_DROP = 1 };

struct tb_config {
    tb_u64 rate_q32;  /* bytes per nanosecond, Q32.32, rounded down (never above the cap) */
    tb_u64 burst_q32; /* bucket depth in bytes, Q32.32 */
    tb_u64 fill_ns;   /* time for an empty bucket to fill; elapsed time is clamped to it */
};

struct tb_state {
    tb_u64 tokens_q32; /* current level, Q32.32 bytes */
    tb_u64 last_ns;    /* latest timestamp seen (monotonic) */
};

/* User-space only: derive the fixed-point configuration. Returns 0 on success, -1 if out of range.
 * A zero rate is valid and fail-closed: the bucket never refills. */
static inline int tb_config_init(struct tb_config *cfg, tb_u64 bytes_per_s, tb_u64 burst_bytes)
{
    tb_u64 whole = bytes_per_s / TB_NS_PER_S;
    tb_u64 part = bytes_per_s % TB_NS_PER_S;
    if (burst_bytes == 0 || burst_bytes >= TB_MAX_BURST_BYTES || whole >= (1ULL << 30)) {
        return -1;
    }
    cfg->rate_q32 = (whole << 32) + ((part << 32) / TB_NS_PER_S);
    if (cfg->rate_q32 >= TB_MAX_RATE_Q32) {
        return -1;
    }
    cfg->burst_q32 = burst_bytes << 32;
    cfg->fill_ns = cfg->rate_q32 ? cfg->burst_q32 / cfg->rate_q32 + 1 : ~0ULL;
    return 0;
}

static inline void tb_state_init(struct tb_state *st, tb_u64 now_ns)
{
    st->tokens_q32 = 0; /* fail-closed start: credit must accrue first */
    st->last_ns = now_ns;
}

/* Refill to now_ns (time never runs backwards), then admit `len` bytes if the bucket covers them. */
static inline int tb_admit(struct tb_state *st, const struct tb_config *cfg, tb_u64 now_ns, tb_u32 len)
{
    tb_u64 elapsed = now_ns > st->last_ns ? now_ns - st->last_ns : 0;
    tb_u64 tokens;
    tb_u64 need = (tb_u64)len << 32;

    if (elapsed > cfg->fill_ns) {
        elapsed = cfg->fill_ns;
    }
    tokens = st->tokens_q32 + elapsed * cfg->rate_q32;
    if (tokens > cfg->burst_q32) {
        tokens = cfg->burst_q32;
    }
    if (now_ns > st->last_ns) {
        st->last_ns = now_ns;
    }
    if (len == 0 || need > cfg->burst_q32 || tokens < need) {
        st->tokens_q32 = tokens; /* malformed, never conformant, or not enough credit: drop */
        return TB_DROP;
    }
    st->tokens_q32 = tokens - need;
    return TB_PASS;
}

#endif /* HWGOV_TB_CORE_H */
