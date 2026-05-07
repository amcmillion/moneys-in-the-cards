"""Base58 and Base58Check encoding (Bitcoin alphabet).

Implemented with only the standard library so the project has no
hidden dependency on a Bitcoin client package.
"""

from __future__ import annotations

import hashlib

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
assert len(ALPHABET) == 58


def b58encode(data: bytes) -> str:
    """Encode raw bytes as Base58 (no checksum)."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")

    n = int.from_bytes(data, "big") if data else 0
    chars = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(ALPHABET[rem])

    # Each leading zero byte maps to a leading "1" character.
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break

    return "1" * leading_zeros + "".join(reversed(chars))


def b58decode(s: str) -> bytes:
    """Decode a Base58 string back to raw bytes (no checksum check)."""
    n = 0
    for ch in s:
        idx = ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"invalid Base58 character: {ch!r}")
        n = n * 58 + idx

    leading_ones = 0
    for ch in s:
        if ch == "1":
            leading_ones += 1
        else:
            break

    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * leading_ones + body


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58check_encode(version: int, payload: bytes) -> str:
    """Prepend a one-byte version, append a 4-byte double-SHA256 checksum,
    and Base58-encode the result.
    """
    if not 0 <= version <= 0xFF:
        raise ValueError("version must fit in one byte")
    body = bytes([version]) + payload
    checksum = _double_sha256(body)[:4]
    return b58encode(body + checksum)


def base58check_decode(s: str) -> tuple[int, bytes]:
    """Inverse of :func:`base58check_encode`. Raises on bad checksum."""
    raw = b58decode(s)
    if len(raw) < 5:
        raise ValueError("Base58Check input too short")
    body, checksum = raw[:-4], raw[-4:]
    if _double_sha256(body)[:4] != checksum:
        raise ValueError("Base58Check checksum mismatch")
    return body[0], body[1:]
