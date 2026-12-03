"""Python test harness for the Rust `flexheg-sim` firmware simulator.

Python owns every authority key and signs every message independently (``hwgov.wire`` +
``cryptography``); the Rust firmware must verify them. This cross-implementation setup checks the
byte-exact wire formats as well as the firmware's security logic.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hwgov.awic.classifier_tee import ClassifierPolicy, CpuTeeClassifier
from hwgov.awic.weights import load_reference
from hwgov.sim import repo_root
from hwgov.wire import (
    CTX_FWUPDATE,
    CTX_HEARTBEAT,
    CTX_LICENSE,
    CTX_WINDOW,
    FirmwareUpdate,
    Heartbeat,
    License,
    WindowTicket,
    encode_signatures,
    public_bytes,
    sign,
)

FIRMWARE_DIR = repo_root() / "firmware" / "flexheg"
FLEET_ID = bytes.fromhex("f1" * 32)
POD_ID = bytes.fromhex("01" * 16)
PUF_IDENTITY = bytes.fromhex("5e" * 32)
PUF_SEED = bytes.fromhex("c0ffee" * 10 + "c0de")  # 32 bytes
MAX_PERIOD = 3600


def _key(label: str, index: int) -> Ed25519PrivateKey:
    """Deterministic test key (SHA-256 of a label; never use outside tests)."""
    return Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"hwgov-test:{label}:{index}".encode()).digest()
    )


def _hex_keys(keys: list[Ed25519PrivateKey]) -> str:
    return ",".join(public_bytes(k).hex() for k in keys)


@cache
def simulator_binary() -> Path:
    """Build (if needed) and return the release `flexheg-sim` binary."""
    proc = subprocess.run(
        ["cargo", "build", "--release", "--bin", "flexheg-sim"],
        cwd=FIRMWARE_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stderr[-4000:]}")
    suffix = ".exe" if os.name == "nt" else ""
    return FIRMWARE_DIR / "target" / "release" / f"flexheg-sim{suffix}"


@dataclass
class Authorities:
    """All signing parties of the scenario (deterministic keys)."""

    heartbeat: list[Ed25519PrivateKey] = field(default_factory=lambda: [_key("hb", i) for i in range(3)])
    issuers: list[Ed25519PrivateKey] = field(default_factory=lambda: [_key("lic", i) for i in range(3)])
    release: list[Ed25519PrivateKey] = field(default_factory=lambda: [_key("rel", i) for i in range(2)])
    classifier: CpuTeeClassifier = field(
        default_factory=lambda: CpuTeeClassifier(
            _key("cls", 0), ClassifierPolicy(), load_reference().digest()
        )
    )


def signed(keys: list[Ed25519PrivateKey], signers: list[int], context: bytes, body: bytes) -> bytes:
    return body + encode_signatures([(i, sign(keys[i], context, body)) for i in signers])


class FirmwareSim:
    """One running `flexheg-sim` process."""

    def __init__(
        self,
        auth: Authorities,
        *,
        fw: int = 2,
        burned: int = 0,
        hb_threshold: int = 3,
        extra_config: str = "",
    ) -> None:
        self.auth = auth
        self.proc = subprocess.Popen(
            [str(simulator_binary())],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self.hb_epoch = 0
        self.license_seq = 0
        self.boot_counter = 7
        config = " ".join(
            [
                "CONFIG",
                f"fleet={FLEET_ID.hex()}",
                f"pod={POD_ID.hex()}",
                f"hb_keys={_hex_keys(auth.heartbeat)} hb_t={hb_threshold} hb_max={MAX_PERIOD}",
                f"lic_keys={_hex_keys(auth.issuers)} lic_t=2",
                f"rel_keys={_hex_keys(auth.release)} rel_t=2",
                f"cls_keys={auth.classifier.public_key.hex()} cls_meas={auth.classifier.measurement.hex()}",
                f"model={auth.classifier.model_id.hex()}",
                f"fw={fw} boot={self.boot_counter} fuses=32 burned={burned} min_policy=1",
            ]
        )
        if extra_config:  # Annex C modes (Extension A); empty = the original legacy device
            config += " " + extra_config
        self.config_reply = self.cmd(config)

    def cmd(self, line: str) -> str:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        reply = self.proc.stdout.readline().strip()
        if not reply:
            raise RuntimeError(f"simulator died on: {line[:80]}")
        return reply

    def close(self) -> None:
        if self.proc.poll() is None:
            assert self.proc.stdin is not None
            self.proc.stdin.write("EXIT\n")
            self.proc.stdin.flush()
            self.proc.wait(timeout=10)

    # -- convenience -------------------------------------------------------------------------------
    @staticmethod
    def fields(reply: str) -> dict[str, str]:
        return dict(part.split("=", 1) for part in reply.split()[1:] if "=" in part)

    def status(self) -> dict[str, str]:
        return self.fields(self.cmd("STATUS"))

    def reboot(self) -> str:
        """Power cycle: RAM and keys are lost; the fuses and the rollback-protected store survive, and secure
        boot runs with the next boot counter (call ``provision`` again to re-derive the keys)."""
        reply = self.cmd(f"REBOOT boot={self.boot_counter + 1}")
        if reply == "OK":
            self.boot_counter += 1
        return reply

    def provision(self, identity: bytes = PUF_IDENTITY, noise_ppm: int = 20_000) -> dict[str, str]:
        helper = self.fields(self.cmd(f"ENROLL identity={PUF_IDENTITY.hex()} seed={PUF_SEED.hex()}"))[
            "helper"
        ]
        return self.fields(
            self.cmd(
                f"PROVISION identity={identity.hex()} helper={helper} noise_ppm={noise_ppm} noise_seed=99"
            )
        )

    def heartbeat_message(
        self,
        now: int,
        *,
        signers: list[int] | None = None,
        epoch: int | None = None,
        valid_for: int = 600,
        fleet_id: bytes = FLEET_ID,
        policy_version: int = 1,
    ) -> bytes:
        body = Heartbeat(
            fleet_id=fleet_id,
            epoch=epoch if epoch is not None else self.hb_epoch + 1,
            issued_at=now,
            valid_until=now + valid_for,
            policy_version=policy_version,
            nonce=os.urandom(16),
        ).body()
        return signed(self.auth.heartbeat, signers if signers is not None else [0, 1, 2], CTX_HEARTBEAT, body)

    def send_heartbeat(
        self,
        now: int,
        *,
        signers: list[int] | None = None,
        epoch: int | None = None,
        valid_for: int = 600,
        fleet_id: bytes = FLEET_ID,
    ) -> str:
        message = self.heartbeat_message(
            now, signers=signers, epoch=epoch, valid_for=valid_for, fleet_id=fleet_id
        )
        reply = self.cmd("HEARTBEAT " + message.hex())
        if reply.startswith("OK"):
            self.hb_epoch = int(self.fields(reply)["epoch"])
        return reply

    def snapshot(self, digest: bytes = b"\x11" * 32) -> tuple[bytes, bytes, bytes]:
        nonce = os.urandom(16)
        reply = self.fields(self.cmd(f"SNAPSHOT nonce={nonce.hex()} digest={digest.hex()}"))
        return nonce, bytes.fromhex(reply["body"]), bytes.fromhex(reply["sig"])

    def license_message(
        self,
        device_id: bytes,
        now: int,
        nonce: bytes,
        digest: bytes,
        *,
        signers: tuple[int, ...] = (0, 1),
        seq: int | None = None,
        budget: int = 1000,
        lifetime: int = 10_000,
        min_fw: int = 1,
    ) -> bytes:
        body = License(
            device_id=device_id,
            license_seq=seq if seq is not None else self.license_seq + 1,
            not_before=now,
            not_after=now + lifetime,
            flop_budget_pflop=budget,
            policy_version=1,
            min_fw_version=min_fw,
            snapshot_nonce=nonce,
            snapshot_digest=digest,
        ).body()
        return signed(self.auth.issuers, list(signers), CTX_LICENSE, body)

    def send_license(self, message: bytes) -> str:
        reply = self.cmd("LICENSE " + message.hex())
        if reply.startswith("OK"):
            self.license_seq = License.parse(message[: License.SIZE]).license_seq
        return reply

    def firmware_message(self, version: int, signers: tuple[int, ...] = (0, 1)) -> bytes:
        body = FirmwareUpdate(version, bytes([version]) * 32).body()
        return signed(self.auth.release, list(signers), CTX_FWUPDATE, body)

    def window_message(self, seq: int, start: int, duration: int, pod_id: bytes = POD_ID) -> bytes:
        body = WindowTicket(pod_id, seq, start, duration).body()
        return signed(self.auth.heartbeat, [0, 1, 2], CTX_WINDOW, body)

    def bring_up(self, now: int = 1000) -> dict[str, str]:
        """Provision, take a snapshot, install a license and a heartbeat -> Operational."""
        ids = self.provision()
        assert self.cmd(f"TIME {now}") == "OK"
        nonce, _, _ = self.snapshot()
        device_id = bytes.fromhex(ids["device_id"])
        assert self.send_license(self.license_message(device_id, now, nonce, b"\x11" * 32)).startswith("OK")
        assert self.send_heartbeat(now).startswith("OK")
        return ids
