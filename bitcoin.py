"""Bitcoin address helpers (mainnet P2PKH only).

This module deliberately avoids any Bitcoin-specific third-party library.
"""

from __future__ import annotations

import hashlib

from base58 import base58check_encode

# Mainnet P2PKH version byte.
P2PKH_VERSION = 0x00


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data)) — the Bitcoin "HASH160"."""
    sha = hashlib.sha256(data).digest()
    return hashlib.new("ripemd160", sha).digest()


def pubkey_to_p2pkh_address(pubkey: bytes) -> str:
    """Convert a serialized secp256k1 public key into a mainnet P2PKH address.

    ``pubkey`` should be 33 bytes (compressed) or 65 bytes (uncompressed).
    """
    if len(pubkey) not in (33, 65):
        raise ValueError("public key must be 33 (compressed) or 65 (uncompressed) bytes")
    return base58check_encode(P2PKH_VERSION, hash160(pubkey))
