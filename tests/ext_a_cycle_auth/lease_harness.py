"""Annex C extension of the `flexheg-sim` harness: Python owns the lease authorities and signs every lease
and suspension order; the Rust firmware must verify them (cross-implementation check of ACL1/SUS1/ACG1).

Like a real authority, the harness gives every lease a validity end (``valid_until``, far in the future unless
a test sets ``not_after``) and every suspension order the next unissued authorization ID as its revocation
floor, so no lease issued before the order can lift it."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.annexc.lease import CTX_LEASE, CTX_SUSPEND, Lease, SuspensionOrder, sign_quorum
from hwgov.annexc.schema import EnforcementMode, KeyProfile, LagPolicy, SuspensionArticle
from hwgov.wire import public_bytes
from tests.m2_flexheg.fw_harness import Authorities, FirmwareSim


def lease_key(label: str, index: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"hwgov-test:lease:{label}:{index}".encode()).digest()
    )


@dataclass
class LeaseAuthorities:
    profile: KeyProfile
    keys: list[Ed25519PrivateKey] = field(default_factory=list)
    threshold: int = 1

    @classmethod
    def for_profile(cls, profile: KeyProfile) -> LeaseAuthorities:
        if profile == KeyProfile.MULTI_PARTY_QUORUM:
            return cls(profile, [lease_key("party", i) for i in range(3)], 2)
        label = "state" if profile == KeyProfile.DOMESTIC_STATE else "agency"
        return cls(profile, [lease_key(label, 0)], 1)

    def config(self, mode: EnforcementMode) -> str:
        keys = ",".join(public_bytes(k).hex() for k in self.keys)
        return (
            f"mode={int(mode)} lease_profile={int(self.profile)} lease_keys={keys} lease_t={self.threshold}"
        )


class LeaseFirmware(FirmwareSim):
    """A `flexheg-sim` device provisioned in one of the lease modes."""

    def __init__(self, auth: Authorities, mode: EnforcementMode, profile: KeyProfile, **kwargs: int) -> None:
        self.lease_auth = LeaseAuthorities.for_profile(profile)
        self.mode = mode
        super().__init__(auth, extra_config=self.lease_auth.config(mode), **kwargs)
        self.device_id = b""
        self.attest_pub = b""
        self.next_auth_id = 1
        self.next_order_id = 1
        self.valid_until = 10**12

    def provision_device(self) -> None:
        ids = self.provision()
        self.device_id = bytes.fromhex(ids["device_id"])
        self.attest_pub = bytes.fromhex(ids["attest_pub"])

    def power_cycle(self) -> None:
        """Power off and on: secure boot restores the persisted state, the keys are re-derived."""
        assert self.reboot() == "OK"
        device_id = self.device_id
        self.provision_device()
        assert self.device_id == device_id  # same PUF, same device

    def lease(
        self,
        cycles: int,
        *,
        auth_id: int | None = None,
        mask: int = 0xFF,
        quota: int | None = None,
        lag: LagPolicy = LagPolicy.NONE,
        cleared: bytes = bytes(32),
        chip: bytes | None = None,
        profile: KeyProfile | None = None,
        ruleset: int = 1,
        min_fw: int = 1,
        not_after: int | None = None,
    ) -> Lease:
        ident = self.next_auth_id if auth_id is None else auth_id
        self.next_auth_id = max(self.next_auth_id, ident + 1)
        if self.mode == EnforcementMode.ANNEX_C_CYCLE_LEASE:
            mask, quota, lag = 0xFF, cycles, LagPolicy.NONE
        return Lease(
            chip if chip is not None else self.device_id,
            ident,
            profile if profile is not None else self.lease_auth.profile,
            self.mode,
            mask,
            lag,
            cycles,
            cycles if quota is None else quota,
            cleared,
            ruleset,
            min_fw,
            self.valid_until if not_after is None else not_after,
        )

    def signed(self, body: bytes, context: bytes, signers: list[int] | None = None) -> bytes:
        chosen = list(range(self.lease_auth.threshold)) if signers is None else signers
        return sign_quorum(body, context, self.lease_auth.keys, chosen)

    def send_lease(self, lease: Lease | bytes, signers: list[int] | None = None) -> str:
        body = lease.body() if isinstance(lease, Lease) else lease
        return self.cmd("LEASE " + self.signed(body, CTX_LEASE, signers).hex())

    def send_suspension(
        self,
        article: SuspensionArticle,
        *,
        order_id: int | None = None,
        min_authorization_id: int | None = None,
    ) -> str:
        ident = self.next_order_id if order_id is None else order_id
        if order_id is None:
            self.next_order_id += 1
        floor = self.next_auth_id if min_authorization_id is None else min_authorization_id
        order = SuspensionOrder(
            self.device_id, ident, article, 1_000, hashlib.sha256(b"finding").digest(), floor
        )
        return self.cmd("SUSPEND " + self.signed(order.body(), CTX_SUSPEND).hex())

    def run(self, workload_class: int, cycles: int, ckpt: bytes = bytes(32)) -> str:
        return self.cmd(f"RUN class={workload_class} ckpt={ckpt.hex()} cycles={cycles}")
