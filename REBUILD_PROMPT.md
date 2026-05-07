# Rebuild Prompt: Bitcoin Entropy Wallet

Use the following prompt with another agent to rebuild this project from scratch.

---

## Prompt (copy below)

Build a **Bitcoin entropy wallet** CLI app that demonstrates generating a 12-word BIP39 mnemonic from real-world entropy (coin flips or playing cards), then creating an encrypted wallet and deriving a Bitcoin receive address with QR code.

### Requirements

**1. Tech stack**
- **Language:** Python 3.
- **Dependencies:** Keep them minimal. Use only:
  - **ecdsa** — secp256k1 for BIP32 key derivation and public key from private key (use `CURVE_ORDER = SECP256k1.order` for serializing point coordinates in BIP32, not `SECP256k1.curve.order()` which does not exist).
  - **cryptography** — AES-256-GCM and PBKDF2-HMAC-SHA256 for encrypting the wallet file.
  - **segno** — QR code in the terminal (optional import; if missing, show address as text only).
  - The BIP32 word list from https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt
- Use the standard library for: hashlib, hmac, PBKDF2 (BIP39 seed), Base58Check, JSON, getpass. Implement Base58Check yourself (no extra package).

**2. User flow**

- **No wallet file yet:**
  - Ask for entropy source: **1) Coin flips** or **2) Playing cards**.
  - **Coin flips:** Collect **128 bits** from user input. Accept H/T or 0/1 (and optionally HEADS/TAILS). Each flip = 1 bit. Allow space-separated input so multiple flips per line work.
  - **Playing cards:** Collect **22 cards**. Each card = rank + suit. Format: e.g. `AS` (ace of spades), `10C` or `TC` (ten of clubs), `2H`, `KD`. Ranks: A, 2–9, 10 (or T), J, Q, K. Suits: C, D, H, S. Map each card to 0–51 (e.g. rank×4 + suit with A=0…K=12, C=0,D=1,H=2,S=3). Use **6 bits per card** (22×6 = 132 bits); take the first **128 bits** for entropy.
  - From the 128 bits of entropy, compute the **BIP39 checksum** (first 4 bits of SHA256(entropy)) and derive the **12-word mnemonic** using the official BIP39 English wordlist (2048 words). Display the phrase clearly.
  - Prompt: "Create encrypted wallet from this phrase? [y/N]". If yes, ask for password (and confirm), then encrypt the mnemonic and save to **`~/.bitcoin-entropy-wallet.json`**.
  - After saving, optionally ask "Open wallet now? [Y/n]" and if yes, go to the wallet menu (without asking password again; mnemonic is already in memory).

- **Wallet file exists:**
  - On startup, offer: **1) Open wallet** or **2) Clear wallet and create new one**. If 2, confirm then delete the wallet file and exit so the user can run again to create a new one.
  - For "Open wallet", prompt for password, decrypt the wallet, then show a loop menu:
    - **1) Export seed phrase** — Print the 12-word mnemonic.
    - **2) Show receive address (and QR code)** — Derive BIP44 path `m/44'/0'/0'/0/0` from the BIP39 seed, compute the first receive **P2PKH mainnet address**, print it and display a terminal QR code (e.g. with segno’s `qr.terminal(compact=True)`). If segno is not installed, print the address and a note to install segno for QR.
    - **3) Clear wallet (delete and exit)** — Confirm, then delete the wallet file and exit.
    - **4) Quit** — Exit the menu.

**3. Cryptography and standards**

- **BIP39:** 128 bits entropy → append first 4 bits of SHA256(entropy) → 132 bits split into 12×11-bit indices → map to BIP39 English wordlist. Seed from mnemonic: PBKDF2-HMAC-SHA512(mnemonic_utf8, "mnemonic" + passphrase, 2048 iterations, 64 bytes). Use the official BIP39 English wordlist (e.g. from https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
- **BIP32:** Master from seed: HMAC-SHA512("Bitcoin seed", seed) → first 32 bytes = master private key, next 32 = chain code. Child derivation: for hardened (index ≥ 0x80000000) use 0x00 || ser_256(k_par) || ser_32(i); for normal use ser_P(point(k_par)) || ser_32(i). HMAC-SHA512(chain_code, data) → left 32 bytes add to parent key (mod curve order), right 32 = new chain code. Use **secp256k1**; serialize public key in **compressed** form (0x02 or 0x03 || 32-byte x). When serializing EC point coordinates (x, y) for `number_to_string`, use the curve’s **group order** (e.g. `SECP256k1.order`), not the curve object’s `.order()` which may not exist.
- **Bitcoin address:** BIP39 seed → BIP32 master → derive `m/44'/0'/0'/0/0` → private key → compressed public key (33 bytes) → SHA256 → RIPEMD160 → Base58Check with version byte 0x00 (mainnet P2PKH).
- **Wallet file:** JSON with version, base64-encoded salt, nonce, and ciphertext. Derive key from password with PBKDF2-HMAC-SHA256 (e.g. 100k iterations, 32-byte key), encrypt mnemonic with AES-256-GCM (random 16-byte salt, 12-byte nonce).

**4. Project structure**

- **main.py** — CLI: entropy source choice, coin/card input loops, mnemonic display, wallet create/open/clear, menu (export seed, receive address+QR, clear, quit). Wallet path: `os.path.join(os.path.expanduser("~"), ".bitcoin-entropy-wallet.json")`.
- **wordlist.py** — BIP39 English wordlist as a list of 2048 strings (indices 0–2047).
- **bip39.py** — `entropy_to_mnemonic(entropy_bytes: bytes) -> str` (128 bits in, 12 words), `mnemonic_to_seed(mnemonic, passphrase="") -> bytes` (64 bytes).
- **base58.py** — Base58 alphabet and `base58check_encode(version: int, payload: bytes) -> str` (version byte + payload + 4-byte double-SHA256 checksum).
- **bip32.py** — `seed_to_master(seed)`, `derive_path(seed, path_string)` (e.g. `m/44'/0'/0'/0/0`), `private_key_to_public_key(k, compressed=True)` returning bytes. Use ecdsa’s SECP256k1 and `number_to_string(..., CURVE_ORDER)` for point serialization.
- **bitcoin.py** — `pubkey_to_p2pkh_address(pubkey: bytes) -> str` (SHA256 then RIPEMD160 then Base58Check with 0x00).
- **wallet.py** — `encrypt_and_save(mnemonic, password, path)`, `load_and_decrypt(password, path) -> mnemonic`; raise on wrong password or unknown version.
- **requirements.txt** — ecdsa, cryptography, segno (optional at runtime for QR).

**5. Edge cases**

- After creating a wallet, if the user chooses "Open wallet now", pass the mnemonic into the wallet menu so no password is asked until next run.
- "Clear wallet" available in two places: (a) on startup when a wallet exists (choice 2), and (b) inside the open-wallet menu (choice 3). Both require confirmation before deleting the file.
- Empty or invalid input in menus: re-prompt or show "Invalid choice" as appropriate.

**6. Deliverables**

- All of the above Python modules and a `requirements.txt`.
- A short README with setup (venv, pip install -r requirements.txt), run command (python main.py), and a note that this is for education/demonstration and the 12-word phrase is the only backup.

Implement the full flow so a user can: pick coin flips or cards, enter 128 bits of entropy (128 flips or 22 cards), see the 12-word phrase, create an encrypted wallet, then open it and either export the seed or view the first receive address with QR code, and optionally clear the wallet to start over.
