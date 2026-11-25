"""RFC 6962 / RFC 9162 Merkle tree hash with inclusion proofs (SHA-256, 0x00 leaf / 0x01 node prefixes)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def _root(hashes: Sequence[bytes]) -> bytes:
    if len(hashes) == 1:
        return hashes[0]
    k = _split(len(hashes))
    return node_hash(_root(hashes[:k]), _root(hashes[k:]))


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """MTH(D[n]); the empty tree hashes to SHA-256 of the empty string."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    return _root([leaf_hash(leaf) for leaf in leaves])


def _path(index: int, hashes: Sequence[bytes]) -> list[bytes]:
    if len(hashes) == 1:
        return []
    k = _split(len(hashes))
    if index < k:
        return [*_path(index, hashes[:k]), _root(hashes[k:])]
    return [*_path(index - k, hashes[k:]), _root(hashes[:k])]


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    if not 0 <= index < len(leaves):
        raise IndexError("leaf index out of range")
    return _path(index, [leaf_hash(leaf) for leaf in leaves])


def _fold(index: int, size: int, digest: bytes, proof: Sequence[bytes]) -> bytes | None:
    if size == 1:
        return digest if not proof else None
    if not proof:
        return None
    k = _split(size)
    if index < k:
        sub = _fold(index, k, digest, proof[:-1])
        return None if sub is None else node_hash(sub, proof[-1])
    sub = _fold(index - k, size - k, digest, proof[:-1])
    return None if sub is None else node_hash(proof[-1], sub)


def verify_inclusion(root: bytes, leaf: bytes, index: int, size: int, proof: Sequence[bytes]) -> bool:
    if not 0 <= index < size:
        return False
    return _fold(index, size, leaf_hash(leaf), proof) == root
