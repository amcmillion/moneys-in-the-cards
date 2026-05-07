# Bitcoin Entropy Wallet

A small, offline-only Python CLI that turns user-supplied entropy
(128 coin flips **or** 22 playing cards drawn from a shuffled deck) into
a 12-word BIP39 mnemonic, encrypts it with a password, and can later
open the wallet to display the first BIP44 P2PKH receive address with a
terminal QR code.

> **For education / demonstration only.** The 12-word phrase is the
> *only* backup. If you forget the password and lose the phrase, the
> wallet is unrecoverable.

## What it actually does

- Collects 128 bits of entropy from one of:
  - **Coin flips** — accepts `H/T`, `0/1`, or `HEADS/TAILS`. Runs like
    `HTHT` are split into 4 flips.
  - **Playing cards** — 22 cards × 6 bits = 132 bits, the first 128 are
    used. Each card maps to `rank*4 + suit` (`A=0..K=12`, `C=0,D=1,H=2,S=3`).
- Builds the 12-word **BIP39** mnemonic (entropy + 4-bit SHA-256
  checksum, looked up in the official 2048-word English wordlist).
- Encrypts the mnemonic with **AES-256-GCM** under a key derived from
  your password via **PBKDF2-HMAC-SHA256** (100 000 iterations) and
  saves it to `~/.bitcoin-entropy-wallet.json`.
- On reopen, derives **BIP32 / BIP44 path `m/44'/0'/0'/0/0`** on
  secp256k1 and prints the mainnet P2PKH address plus a terminal QR
  code.

## No network, no Bitcoin client

The application performs **zero network requests** at runtime and uses
**no Bitcoin client / RPC libraries**. The only third-party packages
are general-purpose cryptography primitives:

| Package        | What it provides                                         |
|----------------|----------------------------------------------------------|
| `ecdsa`        | secp256k1 scalar/point math for BIP32 + public keys      |
| `cryptography` | AES-256-GCM and PBKDF2-HMAC-SHA256 for the wallet file   |
| `segno`        | Terminal QR rendering — optional, falls back to text     |

Everything else (HMAC-SHA512, SHA-256, RIPEMD-160 via `hashlib`,
PBKDF2-HMAC-SHA512 for the BIP39 seed, Base58Check, JSON, etc.) uses
only the Python standard library.

The BIP39 wordlist is bundled inside `wordlist.py` and verified at
import time against its canonical SHA-256 hash
(`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`),
so corruption or tampering is detected immediately and no download is
ever needed.

## Setup

Python 3.9+ is recommended.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python main.py
```

The first run (no wallet file) walks you through entropy collection,
shows you the 12-word phrase, and offers to encrypt-and-save it.
Subsequent runs (wallet file exists) prompt for the password and open
the wallet menu:

1. Export seed phrase
2. Show receive address (and QR code)
3. Clear wallet (delete and exit)
4. Quit

## Project layout

| File             | Responsibility                                                        |
|------------------|-----------------------------------------------------------------------|
| `main.py`        | CLI: entropy collection, wallet create/open/clear, in-wallet menu     |
| `wordlist.py`    | Bundled BIP39 English wordlist + SHA-256 integrity check              |
| `bip39.py`       | `entropy_to_mnemonic`, `mnemonic_to_entropy`, `mnemonic_to_seed`      |
| `base58.py`      | Base58 alphabet + `base58check_encode` / `base58check_decode`         |
| `bip32.py`       | `seed_to_master`, `derive_child`, `derive_path`, pubkey serialization |
| `bitcoin.py`     | `pubkey_to_p2pkh_address` (HASH160 + Base58Check version `0x00`)      |
| `wallet.py`      | AES-256-GCM encrypt/decrypt with PBKDF2-HMAC-SHA256 key derivation    |

## Sanity checks performed

- BIP39 trezor test vector #1: all-zero entropy →
  `abandon abandon ... about`; seed (passphrase `TREZOR`) matches
  the published vector.
- BIP32 official test vector #1: master, `m/0'`, `m/0'/1`, and
  `m/0'/1/2'/2/1000000000` all match.
- The classic abandon-mnemonic at `m/44'/0'/0'/0/0` resolves to the
  well-known address `1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA`.

## Threat model & limitations

- Designed to be run on an air-gapped or otherwise trusted machine.
  This is a learning tool — do **not** trust it with non-trivial funds.
- The wallet file is encrypted, but PBKDF2 with 100 000 SHA-256
  iterations is by today's standards a relatively soft KDF. Use a
  strong password.
- Only the first BIP44 P2PKH receive address (`m/44'/0'/0'/0/0`) is
  derived; there is no transaction signing, no multi-account support,
  no SegWit/Taproot, and no balance lookups.
