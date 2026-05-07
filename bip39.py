"""BIP39 mnemonic encoding and seed derivation.

Only the standard library is used here; the wordlist itself lives in
:mod:`wordlist` and is verified for integrity at import time.
"""

from __future__ import annotations

import hashlib

from wordlist import WORDLIST

_WORD_INDEX = {w: i for i, w in enumerate(WORDLIST)}


def _bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def _bits_to_bytes(bits: str) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("bit string length must be a multiple of 8")
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def entropy_to_mnemonic(entropy: bytes) -> str:
    """Convert raw entropy to a BIP39 mnemonic phrase.

    Only 128-bit entropy (12 words) is supported, which is what this
    project produces from coin flips or playing cards.
    """
    if len(entropy) != 16:
        raise ValueError("entropy must be exactly 16 bytes (128 bits)")

    entropy_bits = _bytes_to_bits(entropy)
    checksum_full = _bytes_to_bits(hashlib.sha256(entropy).digest())
    # ENT=128 -> CS = ENT/32 = 4 checksum bits.
    checksum_bits = checksum_full[:4]
    full_bits = entropy_bits + checksum_bits  # 132 bits = 12 * 11

    words = []
    for i in range(0, len(full_bits), 11):
        idx = int(full_bits[i : i + 11], 2)
        words.append(WORDLIST[idx])
    return " ".join(words)


def mnemonic_to_entropy(mnemonic: str) -> bytes:
    """Inverse of :func:`entropy_to_mnemonic`. Validates the checksum."""
    words = mnemonic.strip().split()
    if len(words) != 12:
        raise ValueError("only 12-word mnemonics are supported")

    bits = []
    for w in words:
        if w not in _WORD_INDEX:
            raise ValueError(f"word not in BIP39 wordlist: {w!r}")
        bits.append(f"{_WORD_INDEX[w]:011b}")
    full_bits = "".join(bits)

    entropy_bits, checksum_bits = full_bits[:128], full_bits[128:]
    entropy = _bits_to_bytes(entropy_bits)
    expected = _bytes_to_bits(hashlib.sha256(entropy).digest())[:4]
    if expected != checksum_bits:
        raise ValueError("BIP39 checksum mismatch")
    return entropy


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """BIP39 seed: PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+passphrase, 2048, 64)."""
    # NFKD is mandated by BIP39; ASCII inputs are unaffected.
    import unicodedata

    norm_mnemonic = unicodedata.normalize("NFKD", mnemonic)
    norm_passphrase = unicodedata.normalize("NFKD", passphrase)
    salt = ("mnemonic" + norm_passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac(
        "sha512", norm_mnemonic.encode("utf-8"), salt, 2048, dklen=64
    )
