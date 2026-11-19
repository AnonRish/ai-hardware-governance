"""Pod interconnect limits (MIRI pp. 93, 121-129; A40 pp. 9-10; HP §3.3.3).

* ``limiter_model`` — bit-exact twin of ``rtl/interconnect/pod_rate_limiter.sv`` and its parameter profiles;
* ``traffic`` — offered-load generators (inference prefill/decode, DiLoCo / CocktailSGD synchronisation,
  pipeline-parallel training) and a packet-source driver with hold-while-stalled semantics;
* ``bandwidth`` — the distributed-training / inference bandwidth calculator reproducing MIRI's figures;
* ``tc_config`` — Linux ``tc`` (HTB + police + u32) and eBPF-map configuration for the software gateway.
"""
