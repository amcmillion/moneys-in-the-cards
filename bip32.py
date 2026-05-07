"""BIP32 hierarchical deterministic key derivation over secp256k1.

Only ``ecdsa`` is used — for the curve constants and scalar/point math.
Everything else (HMAC-SHA512, integer encoding) comes from the standard
library.
"""

from __future__ import annotations

import hmac
import hashlib
from dataclasses import dataclass

from ecdsa import SECP256k1
from ecdsa.ecdsa import Public_key
from ecdsa.ellipticcurve import Point
from ecdsa.util import number_to_string, string_to_number

# Group order n of secp256k1. The plan calls this out explicitly:
# use SECP256k1.order, NOT SECP256k1.curve.order() which doesn't exist.
CURVE_ORDER: int = SECP256k1.order
GENERATOR = SECP256k1.generator

HARDENED_OFFSET = 0x80000000


@dataclass(frozen=True)
class ExtendedKey:
    """A BIP32 extended private key (private scalar + 32-byte chain code)."""

    private_key: int
    chain_code: bytes

    def to_bytes(self) -> bytes:
        return number_to_string(self.private_key, CURVE_ORDER)


def _ser32(i: int) -> bytes:
    return i.to_bytes(4, "big")


def _ser256(k: int) -> bytes:
    return number_to_string(k, CURVE_ORDER)


def private_key_to_public_key(k: int, compressed: bool = True) -> bytes:
    """Convert a private scalar to its serialized secp256k1 public key.

    Returns 33 bytes for compressed (0x02/0x03 || X) or 65 bytes for
    uncompressed (0x04 || X || Y).
    """
    if not 1 <= k < CURVE_ORDER:
        raise ValueError("private key out of range for secp256k1")
    point: Point = k * GENERATOR
    # Validate via Public_key constructor (raises if invalid).
    Public_key(GENERATOR, point)
    x_bytes = number_to_string(point.x(), CURVE_ORDER)
    if compressed:
        prefix = b"\x02" if (point.y() % 2 == 0) else b"\x03"
        return prefix + x_bytes
    y_bytes = number_to_string(point.y(), CURVE_ORDER)
    return b"\x04" + x_bytes + y_bytes


def seed_to_master(seed: bytes) -> ExtendedKey:
    """Derive the BIP32 master extended key from a BIP39 seed."""
    if not 16 <= len(seed) <= 64:
        raise ValueError("seed must be 16..64 bytes")
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    IL, IR = I[:32], I[32:]
    k = string_to_number(IL)
    if k == 0 or k >= CURVE_ORDER:
        # Per BIP32 this is essentially never reached with a real seed.
        raise ValueError("invalid master key derived from seed")
    return ExtendedKey(private_key=k, chain_code=IR)


def derive_child(parent: ExtendedKey, index: int) -> ExtendedKey:
    """Derive a child extended private key at ``index`` (>= HARDENED_OFFSET = hardened)."""
    if not 0 <= index < 2**32:
        raise ValueError("index out of range")

    if index >= HARDENED_OFFSET:
        data = b"\x00" + _ser256(parent.private_key) + _ser32(index)
    else:
        data = private_key_to_public_key(parent.private_key, compressed=True) + _ser32(
            index
        )

    I = hmac.new(parent.chain_code, data, hashlib.sha512).digest()
    IL, IR = I[:32], I[32:]
    IL_int = string_to_number(IL)
    if IL_int >= CURVE_ORDER:
        raise ValueError("derived IL >= curve order; try the next index")
    child_k = (IL_int + parent.private_key) % CURVE_ORDER
    if child_k == 0:
        raise ValueError("derived child key is zero; try the next index")
    return ExtendedKey(private_key=child_k, chain_code=IR)


def _parse_path(path: str) -> list[int]:
    """Parse a BIP32 path string like ``m/44'/0'/0'/0/0`` into raw indices."""
    parts = path.strip().split("/")
    if not parts or parts[0] != "m":
        raise ValueError("path must start with 'm'")
    indices: list[int] = []
    for part in parts[1:]:
        if not part:
            raise ValueError(f"empty path component in {path!r}")
        hardened = part.endswith("'") or part.endswith("h") or part.endswith("H")
        num_str = part[:-1] if hardened else part
        try:
            num = int(num_str)
        except ValueError as exc:
            raise ValueError(f"invalid path component: {part!r}") from exc
        if num < 0 or num >= HARDENED_OFFSET:
            raise ValueError(f"path index out of range: {part!r}")
        indices.append(num + HARDENED_OFFSET if hardened else num)
    return indices


def derive_path(seed: bytes, path: str) -> ExtendedKey:
    """Derive an extended private key from ``seed`` along ``path``."""
    key = seed_to_master(seed)
    for idx in _parse_path(path):
        key = derive_child(key, idx)
    return key
