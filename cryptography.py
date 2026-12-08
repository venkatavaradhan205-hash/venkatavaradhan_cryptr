#!/usr/bin/env python3
import argparse
import base64
import getpass
import hashlib
import hmac
import os
import shutil
import subprocess
import sys

import pyfiglet

RED = "\033[1;31m"
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
RESET = "\033[0m"


def show_banner() -> None:
    line = "=" * 100
    print(f"{RED}{line}")
    print(pyfiglet.figlet_format("VENKATAVARADHAN", font="standard", width=110).rstrip())
    print(pyfiglet.figlet_format("CRYPTR", font="standard", width=110).rstrip())
    print(f"{line}{RESET}")
    print("  [ TOOL: VENKATAVARADHAN CRYPTR  |  KALI LINUX ENCRYPTION & DECRYPTION UTILITY ]\n")


def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 480_000, dklen=64)
    return material[:32], material[32:]


def keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        msg = nonce + counter.to_bytes(8, "big")
        blocks.append(hmac.new(enc_key, msg, hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_message(plaintext: str, password: str) -> str:
    data = plaintext.encode("utf-8")
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = derive_keys(password, salt)

    ks = keystream(enc_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, ks))

    tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
    packed = salt + nonce + tag + ciphertext
    return base64.urlsafe_b64encode(packed).decode("utf-8")


def decrypt_message(payload: str, password: str) -> str:
    cleaned = "".join(payload.strip().split())
    try:
        packed = base64.urlsafe_b64decode(cleaned.encode("utf-8"))
        if len(packed) < 64:
            raise ValueError("Invalid ciphertext length.")
        salt = packed[:16]
        nonce = packed[16:32]
        tag = packed[32:64]
        ciphertext = packed[64:]

        enc_key, mac_key = derive_keys(password, salt)
        expected_tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Authentication failed.")

        ks = keystream(enc_key, nonce, len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, ks))
        return plaintext.decode("utf-8")
    except Exception as exc:
        raise ValueError("Decryption failed: wrong passphrase or invalid encrypted text.") from exc


def get_clipboard_text() -> str:
    commands = []
    if shutil.which("wl-paste"):
        commands.append(["wl-paste", "--no-newline"])
    if shutil.which("xclip"):
        commands.append(["xclip", "-selection", "clipboard", "-o"])
    if shutil.which("xsel"):
        commands.append(["xsel", "--clipboard", "--output"])

    for cmd in commands:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
            if proc.stdout:
                return proc.stdout
        except Exception:
            continue

    raise ValueError("Could not read clipboard. Paste the encrypted text directly instead.")


def get_passphrase(cli_password: str | None, require_confirm: bool) -> str:
    if cli_password is not None:
        password = cli_password
    elif require_confirm:
        p1 = getpass.getpass("Create passphrase (input hidden): ")
        p2 = getpass.getpass("Confirm passphrase (input hidden): ")
        if p1 != p2:
            raise ValueError("Passphrases do not match.")
        password = p1
    else:
        password = getpass.getpass("Enter passphrase used to encrypt (input hidden): ")

    if not password:
        raise ValueError("Passphrase cannot be empty.")
    return password


def do_encrypt(plaintext: str, cli_password: str | None) -> None:
    if not plaintext.strip():
        raise ValueError("Message to encrypt cannot be empty.")
    password = get_passphrase(cli_password, require_confirm=True)
    cipher = encrypt_message(plaintext, password)
    print(f"\n{GREEN}[+] Encrypted Message:{RESET}\n{cipher}\n")


def do_decrypt(ciphertext: str, cli_password: str | None) -> None:
    if not ciphertext.strip():
        raise ValueError("Encrypted message to decrypt cannot be empty.")
    password = get_passphrase(cli_password, require_confirm=False)
    plain = decrypt_message(ciphertext, password)
    print(f"\n{GREEN}[+] Decrypted Message:{RESET}\n{plain}\n")


def run_menu(cli_password: str | None) -> None:
    print(f"{YELLOW}Select an option:{RESET}")
    print("  [1] Encrypt a plain message")
    print("  [2] Decrypt an encrypted message")
    print("  [3] Decrypt from system clipboard")
    choice = input("\nChoice [1/2/3]: ").strip()

    if choice == "1":
        msg = input(f"{CYAN}Enter plain message to encrypt:{RESET} ").strip()
        do_encrypt(msg, cli_password)
    elif choice == "2":
        cipher = input(f"{CYAN}Paste encrypted message to decrypt:{RESET} ").strip()
        do_decrypt(cipher, cli_password)
    elif choice == "3":
        clip_text = get_clipboard_text()
        do_decrypt(clip_text, cli_password)
    else:
        raise ValueError("Invalid choice. Select 1, 2, or 3.")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="venkatavaradhan-cryptr",
        description="VENKATAVARADHAN CRYPTR - Encrypt and decrypt messages on Kali Linux.",
    )
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("-e", "--encrypt", metavar="MESSAGE", help="Encrypt a plain message")
    group.add_argument("-d", "--decrypt", metavar="CIPHERTEXT", help="Decrypt an encrypted message")
    group.add_argument(
        "-c",
        "--decrypt-clipboard",
        action="store_true",
        help="Decrypt encrypted message directly from clipboard",
    )
    group.add_argument(
        "-m",
        "--menu",
        action="store_true",
        help="Open interactive Encrypt / Decrypt menu",
    )
    parser.add_argument("-p", "--password", help="Passphrase (prompted securely if omitted)")
    parser.add_argument("--no-banner", action="store_true", help="Suppress the ASCII banner")

    args = parser.parse_args()

    if not args.no_banner:
        show_banner()

    no_mode_selected = (
        args.encrypt is None
        and args.decrypt is None
        and not args.decrypt_clipboard
        and not args.menu
    )

    try:
        if args.menu or no_mode_selected:
            run_menu(args.password)
        elif args.encrypt is not None:
            do_encrypt(args.encrypt, args.password)
        elif args.decrypt is not None:
            do_decrypt(args.decrypt, args.password)
        elif args.decrypt_clipboard:
            do_decrypt(get_clipboard_text(), args.password)
    except ValueError as err:
        print(f"{RED}[!] {err}{RESET}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
