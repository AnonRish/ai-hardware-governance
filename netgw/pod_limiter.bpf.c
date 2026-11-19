/* SPDX-License-Identifier: Apache-2.0 */
/*
 * pod_limiter.bpf.c — TC (clsact) eBPF policer for a pod-boundary host interface.
 *
 * STATUS: [UNEXECUTED_OFFLINE] — written for `clang -O2 -g -target bpf -c pod_limiter.bpf.c`; no clang,
 * kernel or `tc` was available in the build environment, so this file has NOT been compiled or loaded.
 * Its arithmetic core (tb_core.h) IS compiled and tested natively (see VERIFICATION_REPORT.md).
 *
 * Assurance level: a software gateway is defence in depth / an interim measure. Anyone with root on the
 * host can detach the program or rewrite its maps; the security boundary is the RTL limiter inside the
 * FlexHEG enclosure (rtl/interconnect/pod_rate_limiter.sv).
 *
 * Behaviour (per direction, per CPU):
 *   - fail-closed: until user space marks the config `armed`, every packet is dropped;
 *   - token-bucket policing at the configured rate; each CPU holds rate/N_CPUS (configured by the loader),
 *     so the aggregate can never exceed the cap even when traffic spreads over CPUs;
 *   - maintenance window: while bpf_ktime_get_ns() < window_until_ns the window configuration applies
 *     (window_until_ns is written by the ticket-verifying daemon, see hwgov/interconnect/tc_config.py);
 *   - unidirectional mode: the blocked direction drops everything and counts reverse attempts.
 *
 * Self-contained (no kernel headers): only the UAPI pieces used here are declared below; struct
 * __sk_buff is a prefix of the UAPI layout (only `len` at offset 0 is read).
 */

#include "pod_limiter_maps.h"

typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) __typeof__(val) *name

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

struct __sk_buff {
    __u32 len;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, N_DIRS);
    __type(key, __u32);
    __type(value, struct dir_config);
} hwgov_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, N_DIRS);
    __type(key, __u32);
    __type(value, struct tb_state);
} hwgov_bucket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, N_DIRS);
    __type(key, __u32);
    __type(value, struct dir_counters);
} hwgov_counters SEC(".maps");

static __attribute__((always_inline)) int police(struct __sk_buff *skb, __u32 dir)
{
    struct dir_config *cfg = bpf_map_lookup_elem(&hwgov_config, &dir);
    struct tb_state *st = bpf_map_lookup_elem(&hwgov_bucket, &dir);
    struct dir_counters *cnt = bpf_map_lookup_elem(&hwgov_counters, &dir);
    __u64 now;
    int verdict;

    if (!cfg || !st || !cnt) {
        return TC_ACT_SHOT; /* maps missing: fail closed */
    }
    if (!cfg->armed || cfg->blocked) {
        if (cfg->blocked) {
            cnt->blocked_attempts += 1;
        }
        cnt->dropped_bytes += skb->len;
        cnt->dropped_pkts += 1;
        return TC_ACT_SHOT;
    }
    now = bpf_ktime_get_ns();
    verdict = tb_admit(st, now < cfg->window_until_ns ? &cfg->window : &cfg->normal, now, skb->len);
    if (verdict == TB_PASS) {
        cnt->passed_bytes += skb->len;
        cnt->passed_pkts += 1;
        return TC_ACT_OK;
    }
    cnt->dropped_bytes += skb->len;
    cnt->dropped_pkts += 1;
    return TC_ACT_SHOT;
}

SEC("tc")
int hwgov_egress(struct __sk_buff *skb)
{
    return police(skb, DIR_EGRESS);
}

SEC("tc")
int hwgov_ingress(struct __sk_buff *skb)
{
    return police(skb, DIR_INGRESS);
}

char LICENSE[] SEC("license") = "Apache-2.0";
