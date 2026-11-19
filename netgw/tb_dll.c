/* SPDX-License-Identifier: Apache-2.0 */
/* tb_dll.c — exports the tb_core.h policer for the Python ctypes cross-check (tests/m3_boundary). */
#include "tb_core.h"

int hwgov_tb_config_init(struct tb_config *cfg, tb_u64 bytes_per_s, tb_u64 burst_bytes)
{
    return tb_config_init(cfg, bytes_per_s, burst_bytes);
}

void hwgov_tb_state_init(struct tb_state *st, tb_u64 now_ns)
{
    tb_state_init(st, now_ns);
}

int hwgov_tb_admit(struct tb_state *st, const struct tb_config *cfg, tb_u64 now_ns, tb_u32 len)
{
    return tb_admit(st, cfg, now_ns, len);
}
