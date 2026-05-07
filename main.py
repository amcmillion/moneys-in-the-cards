"""Bitcoin Entropy Wallet — CLI entry point.

For education/demonstration only. The 12-word mnemonic phrase is the only
backup of the wallet — if you lose it, the funds are unrecoverable.
"""

from __future__ import annotations

import getpass
import os
import sys
from typing import Optional

from bip32 import derive_path, private_key_to_public_key
from bip39 import entropy_to_mnemonic, mnemonic_to_seed
from bitcoin import pubkey_to_p2pkh_address
from wallet import (
    InvalidPassword,
    UnknownWalletVersion,
    CorruptWalletFile,
    encrypt_and_save,
    load_and_decrypt,
)

WALLET_PATH = os.path.join(os.path.expanduser("~"), ".bitcoin-entropy-wallet.json")
RECEIVE_PATH = "m/44'/0'/0'/0/0"


# -----------------------------------------------------------------------------
# I/O helpers
# -----------------------------------------------------------------------------


def _input(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        print()
        sys.exit(0)


def _yes_no(prompt: str, default: bool) -> bool:
    suffix = " [Y/n] " if default else " [y/N] "
    while True:
        ans = _input(prompt + suffix).strip().lower()
        if not ans:
            return default
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        print("Please answer y or n.")


def _prompt_password(confirm: bool) -> str:
    while True:
        pw = getpass.getpass("Password: ")
        if not pw:
            print("Password must not be empty.")
            continue
        if confirm:
            pw2 = getpass.getpass("Confirm password: ")
            if pw != pw2:
                print("Passwords did not match. Try again.")
                continue
        return pw


# -----------------------------------------------------------------------------
# Entropy collection
# -----------------------------------------------------------------------------


_COIN_WORD_TOKENS = {
    "heads": 1, "tails": 0,
}
_COIN_CHAR_TOKENS = {
    "0": 0, "1": 1,
    "h": 1, "t": 0,
}


def _flips_from_token(tok: str) -> Optional[list[int]]:
    """Return the list of bits encoded by ``tok``, or ``None`` if invalid.

    Accepts: ``H``, ``T``, ``0``, ``1``, ``HEADS``, ``TAILS`` (case-insensitive),
    and runs of single-character flips like ``HTHT`` or ``0101``.
    """
    s = tok.lower()
    if s in _COIN_WORD_TOKENS:
        return [_COIN_WORD_TOKENS[s]]
    if all(ch in _COIN_CHAR_TOKENS for ch in s) and s:
        return [_COIN_CHAR_TOKENS[ch] for ch in s]
    return None


def collect_coin_flips(num_bits: int = 128) -> bytes:
    """Read coin flips from stdin until ``num_bits`` bits are collected."""
    bits: list[int] = []
    print(f"\nEnter {num_bits} coin flips. Accepts H/T, 0/1, or HEADS/TAILS.")
    print("Multiple per line are fine; runs like HTHT count as separate flips.")
    while len(bits) < num_bits:
        line = _input(f"  ({len(bits)}/{num_bits}) > ").strip()
        if not line:
            continue
        for tok in line.split():
            decoded = _flips_from_token(tok)
            if decoded is None:
                print(f"  ignored invalid token: {tok!r}")
                continue
            for b in decoded:
                bits.append(b)
                if len(bits) >= num_bits:
                    break
            if len(bits) >= num_bits:
                break

    return _pack_bits(bits[:num_bits])


_RANK_MAP = {
    "A": 0, "2": 1, "3": 2, "4": 3, "5": 4, "6": 5, "7": 6,
    "8": 7, "9": 8, "10": 9, "T": 9, "J": 10, "Q": 11, "K": 12,
}
_SUIT_MAP = {"C": 0, "D": 1, "H": 2, "S": 3}


def _parse_card(token: str) -> Optional[int]:
    """Return the 0..51 code for ``token`` or ``None`` if it isn't a valid card."""
    s = token.strip().upper()
    if len(s) < 2 or len(s) > 3:
        return None
    suit_ch = s[-1]
    rank_str = s[:-1]
    if suit_ch not in _SUIT_MAP:
        return None
    if rank_str not in _RANK_MAP:
        return None
    return _RANK_MAP[rank_str] * 4 + _SUIT_MAP[suit_ch]


def collect_cards(num_cards: int = 22) -> bytes:
    """Read playing cards and convert to 128 bits of entropy.

    Each card contributes 6 bits (its 0..51 code, MSB-first); we collect
    22 cards (132 bits) and take the first 128.
    """
    print(
        f"\nEnter {num_cards} playing cards drawn at random.\n"
        "Format: rank + suit. Examples: AS, 10C (or TC), 2H, KD.\n"
        "Multiple per line are fine, separated by spaces.\n"
        "Note: a real deck has no duplicates, so duplicates are rejected."
    )
    cards: list[int] = []
    seen: set[int] = set()
    while len(cards) < num_cards:
        line = _input(f"  ({len(cards)}/{num_cards}) > ").strip()
        if not line:
            continue
        for tok in line.split():
            if len(cards) >= num_cards:
                break
            code = _parse_card(tok)
            if code is None:
                print(f"  ignored invalid card: {tok!r}")
                continue
            if code in seen:
                print(f"  duplicate card rejected: {tok!r}")
                continue
            cards.append(code)
            seen.add(code)

    bits: list[int] = []
    for code in cards:
        for shift in range(5, -1, -1):
            bits.append((code >> shift) & 1)
    bits = bits[:128]
    return _pack_bits(bits)


def _pack_bits(bits: list[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("bit count must be a multiple of 8")
    out = bytearray(len(bits) // 8)
    for i, b in enumerate(bits):
        out[i // 8] |= (b & 1) << (7 - (i % 8))
    return bytes(out)


# -----------------------------------------------------------------------------
# Wallet operations
# -----------------------------------------------------------------------------


def _print_mnemonic(mnemonic: str) -> None:
    words = mnemonic.split()
    print("\n=== BIP39 mnemonic (12 words) ===")
    for i, w in enumerate(words, 1):
        print(f"  {i:>2}. {w}")
    print("=================================")
    print("Write this down. It is the ONLY backup of your wallet.\n")


def _show_receive_address(mnemonic: str) -> None:
    seed = mnemonic_to_seed(mnemonic, "")
    ek = derive_path(seed, RECEIVE_PATH)
    pub = private_key_to_public_key(ek.private_key, compressed=True)
    address = pubkey_to_p2pkh_address(pub)

    print(f"\nDerivation path: {RECEIVE_PATH}")
    print(f"Receive address: {address}\n")

    try:
        import segno  # imported lazily; optional dependency
    except ImportError:
        print("(install `segno` to display a QR code in the terminal)\n")
        return

    qr = segno.make(address)
    qr.terminal(compact=True)
    print()


def _confirm_clear() -> bool:
    print("This will permanently delete the wallet file at:")
    print(f"  {WALLET_PATH}")
    ans = _input('Type "yes" to confirm: ').strip().lower()
    return ans == "yes"


def _clear_wallet_and_exit() -> None:
    if not _confirm_clear():
        print("Cancelled.")
        return
    try:
        os.remove(WALLET_PATH)
        print("Wallet file deleted.")
    except FileNotFoundError:
        print("No wallet file to delete.")
    sys.exit(0)


def _wallet_menu(mnemonic: str) -> None:
    while True:
        print("\nWallet menu:")
        print("  1) Export seed phrase")
        print("  2) Show receive address (and QR code)")
        print("  3) Clear wallet (delete and exit)")
        print("  4) Quit")
        choice = _input("> ").strip()
        if choice == "1":
            _print_mnemonic(mnemonic)
        elif choice == "2":
            _show_receive_address(mnemonic)
        elif choice == "3":
            _clear_wallet_and_exit()
        elif choice == "4":
            print("Bye.")
            return
        else:
            print("Invalid choice.")


# -----------------------------------------------------------------------------
# Top-level flows
# -----------------------------------------------------------------------------


def _create_flow() -> None:
    print("No wallet file found. Let's create one from real-world entropy.")
    print("Choose entropy source:")
    print("  1) Coin flips (128 flips)")
    print("  2) Playing cards (22 cards)")
    while True:
        choice = _input("> ").strip()
        if choice == "1":
            entropy = collect_coin_flips(128)
            break
        if choice == "2":
            entropy = collect_cards(22)
            break
        print("Invalid choice.")

    mnemonic = entropy_to_mnemonic(entropy)
    _print_mnemonic(mnemonic)

    if not _yes_no("Create encrypted wallet from this phrase?", default=False):
        print("Not saving. Exiting.")
        return

    print("Choose a strong password to encrypt the wallet.")
    password = _prompt_password(confirm=True)
    encrypt_and_save(mnemonic, password, WALLET_PATH)
    print(f"Wallet saved to {WALLET_PATH}")

    if _yes_no("Open wallet now?", default=True):
        _wallet_menu(mnemonic)


def _open_flow() -> None:
    print(f"Wallet file found at {WALLET_PATH}.")
    print("  1) Open wallet")
    print("  2) Clear wallet and create new one")
    while True:
        choice = _input("> ").strip()
        if choice == "1":
            break
        if choice == "2":
            _clear_wallet_and_exit()
            return
        print("Invalid choice.")

    while True:
        password = _prompt_password(confirm=False)
        try:
            mnemonic = load_and_decrypt(password, WALLET_PATH)
            break
        except InvalidPassword:
            print("Wrong password. Try again (Ctrl+C to abort).")
        except UnknownWalletVersion as exc:
            print(f"Cannot open wallet: {exc}")
            sys.exit(1)
        except CorruptWalletFile as exc:
            print(f"Wallet file is corrupt: {exc}")
            sys.exit(1)

    _wallet_menu(mnemonic)


def main() -> None:
    print("Bitcoin Entropy Wallet (educational)")
    print("------------------------------------")
    try:
        if os.path.exists(WALLET_PATH):
            _open_flow()
        else:
            _create_flow()
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(130)


if __name__ == "__main__":
    main()
