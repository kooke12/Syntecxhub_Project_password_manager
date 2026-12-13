#!/usr/bin/env python3
"""
Syntecxhub Password Manager - terminal interface.

Run:  python3 password_manager.py [--vault PATH]
"""

import argparse
import getpass
import sys
import time

from vault import (
    DuplicateEntryError, EntryNotFoundError, InvalidMasterPasswordError,
    Vault, VaultCorruptedError, VaultError, WeakPasswordError,
    generate_password, validate_master_password,
)

MAX_ATTEMPTS = 3
MAX_FIELD_LEN = 256
LINE = "=" * 56


# ------------------------------------------------------------ UI helpers
def clear_screen():
    if sys.stdout.isatty():
        print("\033[2J\033[H", end="")


def ok(msg):    print(f"  [OK]    {msg}")
def err(msg):   print(f"  [ERROR] {msg}")
def info(msg):  print(f"  [INFO]  {msg}")


def ask(label: str, required: bool = True, max_len: int = MAX_FIELD_LEN) -> str:
    """Prompt for plain text with validation."""
    while True:
        value = input(f"  {label}: ").strip()
        if not value:
            if required:
                err("This field is required.")
                continue
            return ""
        if len(value) > max_len:
            err(f"Maximum {max_len} characters.")
            continue
        if any(ord(c) < 32 for c in value):
            err("Control characters are not allowed.")
            continue
        return value


def ask_yes_no(label: str) -> bool:
    return input(f"  {label} (y/N): ").strip().lower() in ("y", "yes")


def ask_secret(label: str) -> str:
    return getpass.getpass(f"  {label}: ")


def print_table(rows: list[dict]):
    if not rows:
        info("No entries found.")
        return
    w1 = max(7, max(len(r["service"]) for r in rows))
    w2 = max(8, max(len(r["username"]) for r in rows))
    print(f"  {'#':<3} {'Service':<{w1}}  {'Username':<{w2}}  Updated (UTC)")
    print("  " + "-" * (3 + 1 + w1 + 2 + w2 + 2 + 20))
    for i, r in enumerate(rows, 1):
        print(f"  {i:<3} {r['service']:<{w1}}  {r['username']:<{w2}}  {r['updated']}")


def print_menu():
    print("\n" + LINE)
    print("   SYNTECXHUB PASSWORD MANAGER".center(56))
    print(LINE)
    print("   1) Add new credential")
    print("   2) Retrieve credential")
    print("   3) Search credentials")
    print("   4) List all accounts")
    print("   5) Delete credential")
    print("   6) Generate strong password")
    print("   7) Change master password")
    print("   0) Lock and exit")
    print(LINE)


# --------------------------------------------------------- authentication
def create_vault(vault: Vault) -> bool:
    info(f"No vault found at: {vault.path}")
    if not ask_yes_no("Create a new vault?"):
        return False
    info("Choose a strong master password (12+ chars, 3 of: a-z, A-Z, 0-9, symbols).")
    info("There is NO recovery if you forget it.")
    while True:
        pw = ask_secret("New master password")
        try:
            validate_master_password(pw)
        except WeakPasswordError as exc:
            err(str(exc))
            continue
        if pw != ask_secret("Confirm master password"):
            err("Passwords do not match.")
            continue
        break
    try:
        vault.create(pw)
    except VaultError as exc:
        err(str(exc))
        return False
    ok("Vault created and encrypted.")
    return True


def authenticate(vault: Vault) -> bool:
    if not vault.exists():
        return create_vault(vault)
    for attempt in range(1, MAX_ATTEMPTS + 1):
        pw = ask_secret("Master password")
        try:
            vault.unlock(pw)
            ok("Vault unlocked.")
            return True
        except InvalidMasterPasswordError:
            left = MAX_ATTEMPTS - attempt
            err(f"Incorrect master password. Attempts left: {left}")
            time.sleep(1)                                   # slow down guessing
    err("Too many failed attempts.")
    return False


# ------------------------------------------------------------- operations
def select_entry(vault: Vault, service: str):
    matches = vault.find(service)
    if not matches:
        err(f"No entry for '{service}'. Try 'Search' (option 3).")
        return None
    if len(matches) == 1:
        return matches[0]
    print_table([{"service": m["service"], "username": m["username"],
                  "updated": m["updated"]} for m in matches])
    while True:
        choice = input("  Choose entry number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(matches):
            return matches[int(choice) - 1]
        err("Invalid choice.")


def op_add(vault: Vault):
    service = ask("Service / website")
    username = ask("Username / email")
    use_gen = input("  Generate a strong password? (y/N): ").strip().lower() in ("y", "yes")
    if use_gen:
        password = generate_password()
        info("A strong random password was generated (you can reveal it later).")
    else:
        while True:
            password = ask_secret("Password")
            if not password:
                err("Password cannot be empty.")
            elif password == ask_secret("Confirm password"):
                break
            else:
                err("Passwords do not match.")
    notes = ask("Notes (optional)", required=False)
    try:
        vault.add_entry(service, username, password, notes)
    except DuplicateEntryError:
        if not ask_yes_no("Entry already exists. Overwrite its password?"):
            info("Cancelled. Nothing changed.")
            return
        vault.add_entry(service, username, password, notes, overwrite=True)
        ok("Credential updated.")
        return
    ok("Credential saved (encrypted).")


def op_retrieve(vault: Vault):
    entry = select_entry(vault, ask("Service / website"))
    if not entry:
        return
    print(f"\n  Service  : {entry['service']}")
    print(f"  Username : {entry['username']}")
    print(f"  Password : {'*' * 12} (hidden)")
    print(f"  Notes    : {entry['notes'] or '-'}")
    print(f"  Created  : {entry['created']}")
    print(f"  Updated  : {entry['updated']}")
    if ask_yes_no("Reveal password on screen?"):
        print(f"  Password : {entry['password']}")
        input("  Press Enter to hide the password...")
        clear_screen()
        ok("Password hidden.")


def op_search(vault: Vault):
    query = ask("Search term (service, username or notes)")
    print_table(vault.search(query))


def op_list(vault: Vault):
    rows = vault.list_entries()
    info(f"{len(rows)} saved account(s).")
    print_table(rows)


def op_delete(vault: Vault):
    entry = select_entry(vault, ask("Service / website to delete"))
    if not entry:
        return
    print(f"  About to delete: {entry['service']} / {entry['username']}")
    if input("  Type DELETE to confirm: ").strip() != "DELETE":
        info("Cancelled. Nothing was deleted.")
        return
    try:
        vault.delete_entry(entry["service"], entry["username"])
        ok("Credential deleted. (Previous version kept in the .bak file.)")
    except EntryNotFoundError as exc:
        err(str(exc))


def op_generate(_vault: Vault):
    raw = input("  Length (8-128) [20]: ").strip() or "20"
    if not raw.isdigit() or not 8 <= int(raw) <= 128:
        err("Length must be a number between 8 and 128.")
        return
    print(f"  Generated: {generate_password(int(raw))}")
    info("Not saved. Use option 1 to store a password.")


def op_change_master(vault: Vault):
    new = ask_secret("New master password")
    if new != ask_secret("Confirm new master password"):
        err("Passwords do not match.")
        return
    try:
        vault.change_master_password(new)
        ok("Master password changed; vault re-encrypted with a new salt and key.")
    except WeakPasswordError as exc:
        err(str(exc))


ACTIONS = {"1": op_add, "2": op_retrieve, "3": op_search, "4": op_list,
           "5": op_delete, "6": op_generate, "7": op_change_master}


# ------------------------------------------------------------------- main
def main() -> int:
    parser = argparse.ArgumentParser(description="Secure local password manager.")
    parser.add_argument("--vault", default="vault.json", help="Path to the encrypted vault file")
    args = parser.parse_args()
    vault = Vault(args.vault)

    try:
        if not authenticate(vault):
            return 1
        while True:
            print_menu()
            choice = input("  Select an option: ").strip()
            if choice == "0":
                vault.lock()
                clear_screen()
                ok("Vault locked. Goodbye.")
                return 0
            action = ACTIONS.get(choice)
            if action is None:
                err("Invalid option. Choose 0-7.")
                continue
            try:
                action(vault)
            except VaultError as exc:
                err(str(exc))
            except ValueError as exc:
                err(str(exc))
    except VaultCorruptedError as exc:
        err(str(exc))
        info("Your vault file was NOT modified.")
        info(f"If you have a backup, restore it from: {vault.path}.bak")
        return 2
    except VaultError as exc:
        err(str(exc))
        return 1
    except (KeyboardInterrupt, EOFError):
        vault.lock()
        print("\n  [INFO]  Interrupted. Vault locked.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
