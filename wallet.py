"""Encrypted wallet storage.

The wallet file is a small JSON envelope that wraps an AES-256-GCM
ciphertext of the BIP39 mnemonic. The encryption key is derived from a
user password with PBKDF2-HMAC-SHA256.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

WALLET_VERSION = 1
KDF_ITERATIONS = 100_000
KEY_LEN = 32  # AES-256
SALT_LEN = 16
NONCE_LEN = 12  # AES-GCM standard


class WalletError(Exception):
    """Base class for wallet errors."""


class InvalidPassword(WalletError):
    """Raised when the password fails to decrypt the wallet."""


class UnknownWalletVersion(WalletError):
    """Raised when the wallet file uses a version we don't understand."""


class CorruptWalletFile(WalletError):
    """Raised when the wallet file is malformed."""


@dataclass(frozen=True)
class WalletEnvelope:
    version: int
    salt: bytes
    nonce: bytes
    ciphertext: bytes

    def to_json(self) -> str:
        return json.dumps(
            {
                "version": self.version,
                "kdf": "pbkdf2-hmac-sha256",
                "kdf_iterations": KDF_ITERATIONS,
                "cipher": "aes-256-gcm",
                "salt": base64.b64encode(self.salt).decode("ascii"),
                "nonce": base64.b64encode(self.nonce).decode("ascii"),
                "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
            },
            indent=2,
        )

    @classmethod
    def from_json(cls, text: str) -> "WalletEnvelope":
        try:
            obj = json.loads(text)
            return cls(
                version=int(obj["version"]),
                salt=base64.b64decode(obj["salt"]),
                nonce=base64.b64decode(obj["nonce"]),
                ciphertext=base64.b64decode(obj["ciphertext"]),
            )
        except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
            raise CorruptWalletFile(f"wallet file is malformed: {exc}") from exc


def _derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, KDF_ITERATIONS, dklen=KEY_LEN
    )


def encrypt_and_save(mnemonic: str, password: str, path: str) -> None:
    """Encrypt the mnemonic with the password and save it as JSON to ``path``."""
    if not mnemonic.strip():
        raise ValueError("refusing to save empty mnemonic")
    if not password:
        raise ValueError("password must not be empty")

    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    key = _derive_key(password, salt)
    aes = AESGCM(key)
    ciphertext = aes.encrypt(nonce, mnemonic.encode("utf-8"), associated_data=None)

    envelope = WalletEnvelope(
        version=WALLET_VERSION, salt=salt, nonce=nonce, ciphertext=ciphertext
    )

    # Write atomically with restrictive permissions.
    tmp_path = path + ".tmp"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(envelope.to_json())
    except Exception:
        try:
            os.unlink(tmp_path)
        finally:
            raise
    os.replace(tmp_path, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_and_decrypt(password: str, path: str) -> str:
    """Load the wallet at ``path`` and return the decrypted mnemonic.

    Raises:
        InvalidPassword: if the password is wrong (GCM auth tag fails).
        UnknownWalletVersion: if the wallet's ``version`` is not supported.
        CorruptWalletFile: if the file is malformed.
        FileNotFoundError: if the file does not exist.
    """
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    envelope = WalletEnvelope.from_json(text)
    if envelope.version != WALLET_VERSION:
        raise UnknownWalletVersion(
            f"unsupported wallet version: {envelope.version} (expected {WALLET_VERSION})"
        )

    key = _derive_key(password, envelope.salt)
    aes = AESGCM(key)
    try:
        plaintext = aes.decrypt(envelope.nonce, envelope.ciphertext, associated_data=None)
    except InvalidTag as exc:
        raise InvalidPassword("wrong password or corrupted wallet") from exc

    return plaintext.decode("utf-8")
