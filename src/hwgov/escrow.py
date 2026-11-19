"""Cryptographic escrow for treaty declarations (MIRI p. 115; Philippe, Glaser & Felten 2019): "declare and
encrypt a set of information and then selectively show/decrypt subsets of that information to a verifying
party later. ... the proving party must commit to their full story at the beginning but only needs to
reveal the story incrementally".

* Commitment: Merkle tree over salted item commitments  leaf_i = H(0x00 || i || salt_i || H(item_i));
  the signed public commitment carries the declaration id, item count and root.
* Disclosure: (index, item, salt, Merkle path) — verifiable against the public root alone; hiding of
  undisclosed items rests on the 32-byte random salts.
* Escrow agent: the full opening is also sealed (X25519 + AES-GCM, ``hwgov.router.sealing``) to a dispute
  agent, and the ciphertext digest is bound into the signed commitment so the agent cannot be handed a
  different story than the one committed.
* Equivocation: two validly signed commitments with the same declaration id and different roots are
  themselves a transferable proof of cheating.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from hwgov.router.sealing import SealedPayload, open_sealed, seal
from hwgov.wire import sign, verify

CTX_ESCROW = b"HWGOV-ESCROW-COMMIT-v1"
AGENT_ID = b"escrow-agent"


def _leaf(index: int, salt: bytes, item: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + struct.pack(">I", index) + salt + hashlib.sha256(item).digest()).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _levels(leaves: list[bytes]) -> list[list[bytes]]:
    size = 1
    while size < len(leaves):
        size *= 2
    level = leaves + [hashlib.sha256(b"\x02empty").digest()] * (size - len(leaves))
    levels = [level]
    while len(level) > 1:
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


@dataclass(frozen=True)
class Commitment:
    declaration_id: bytes
    count: int
    root: bytes
    escrow_digest: bytes
    signature: bytes

    def body(self) -> bytes:
        return self.declaration_id + struct.pack(">I", self.count) + self.root + self.escrow_digest


@dataclass(frozen=True)
class Opening:
    items: tuple[bytes, ...]
    salts: tuple[bytes, ...]


@dataclass(frozen=True)
class Disclosure:
    index: int
    item: bytes
    salt: bytes
    path: tuple[bytes, ...]


def commit(
    declarant: Ed25519PrivateKey, declaration_id: bytes, items: list[bytes], agent_public: bytes
) -> tuple[Commitment, Opening, SealedPayload]:
    if not items:
        raise ValueError("empty declaration")
    salts = tuple(os.urandom(32) for _ in items)
    root = _levels([_leaf(i, s, it) for i, (s, it) in enumerate(zip(salts, items, strict=True))])[-1][0]
    opening = Opening(tuple(items), salts)
    plaintext = json.dumps({"items": [i.hex() for i in items], "salts": [s.hex() for s in salts]}).encode()
    sealed = seal(plaintext, declaration_id + root, {AGENT_ID: agent_public})
    digest = hashlib.sha256(sealed.to_bytes()).digest()
    unsigned = Commitment(declaration_id, len(items), root, digest, b"")
    return (
        Commitment(declaration_id, len(items), root, digest, sign(declarant, CTX_ESCROW, unsigned.body())),
        opening,
        sealed,
    )


def disclose(opening: Opening, index: int) -> Disclosure:
    leaves = [_leaf(i, s, it) for i, (s, it) in enumerate(zip(opening.salts, opening.items, strict=True))]
    levels = _levels(leaves)
    path = []
    pos = index
    for level in levels[:-1]:
        path.append(level[pos ^ 1])
        pos //= 2
    return Disclosure(index, opening.items[index], opening.salts[index], tuple(path))


def verify_disclosure(commitment: Commitment, declarant_public: bytes, d: Disclosure) -> bool:
    if not verify(declarant_public, CTX_ESCROW, commitment.body(), commitment.signature):
        return False
    if not 0 <= d.index < commitment.count:
        return False
    node, pos = _leaf(d.index, d.salt, d.item), d.index
    for sibling in d.path:
        node = _node(node, sibling) if pos % 2 == 0 else _node(sibling, node)
        pos //= 2
    return node == commitment.root


def agent_open(commitment: Commitment, sealed: SealedPayload, agent_key: X25519PrivateKey) -> list[bytes]:
    """Dispute resolution: the agent opens the sealed story and checks it against the public commitment."""
    if hashlib.sha256(sealed.to_bytes()).digest() != commitment.escrow_digest:
        raise ValueError("sealed story does not match the committed escrow digest")
    doc = json.loads(open_sealed(sealed, commitment.declaration_id + commitment.root, AGENT_ID, agent_key))
    items = [bytes.fromhex(x) for x in doc["items"]]
    salts = [bytes.fromhex(x) for x in doc["salts"]]
    root = _levels([_leaf(i, s, it) for i, (s, it) in enumerate(zip(salts, items, strict=True))])[-1][0]
    if root != commitment.root or len(items) != commitment.count:
        raise ValueError("sealed story is inconsistent with the public root")
    return items


def equivocation(a: Commitment, b: Commitment, declarant_public: bytes) -> bool:
    """True iff (a, b) prove the declarant signed two different stories under one declaration id."""
    return (
        a.declaration_id == b.declaration_id
        and a.root != b.root
        and verify(declarant_public, CTX_ESCROW, a.body(), a.signature)
        and verify(declarant_public, CTX_ESCROW, b.body(), b.signature)
    )
