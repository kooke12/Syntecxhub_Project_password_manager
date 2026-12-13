"""
vault.py - Encrypted vault core for Syntecxhub Password Manager.

Security design
---------------
* Master password -> key:  scrypt (memory-hard KDF), random 16-byte salt.
* Encryption:              AES-256-GCM (authenticated encryption, AEAD).
* A fresh random 12-byte nonce is generated on EVERY save.
* The file header (version, cipher, kdf, kdf params, salt) is bound to the
  ciphertext as Associated Data (AAD), so tampering is detected.
* The master password and the derived key are NEVER written to disk.
  A wrong password is detected because AES-GCM authentication fails.
* Saves are atomic (temp file + os.replace) and a .bak copy of the previous
  vault is kept, to prevent accidental data loss.
"""

import base64
import binascii
import json
import os
import secrets
import shutil
import string
import tempfile
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

VERSION = 1
CIPHER_NAME = "AES-256-GCM"
KDF_NAME = "scrypt"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
DEFAULT_KDF_PARAMS = {"n": 2 ** 15, "r": 8, "p": 1}
MIN_MASTER_LEN = 12


# ----------------------------------------------------------------- errors
class VaultError(Exception):
    """Base class for all vault errors."""


class VaultNotFoundError(VaultError):
    pass


class VaultCorruptedError(VaultError):
    pass


class InvalidMasterPasswordError(VaultError):
    pass


class WeakPasswordError(VaultError):
    pass


class DuplicateEntryError(VaultError):
    pass


class EntryNotFoundError(VaultError):
    pass


# ---------------------------------------------------------------- helpers
def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not a string")
    return base64.b64decode(text.encode("ascii"), validate=True)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def validate_master_password(password: str) -> None:
    """Raise WeakPasswordError if the master password is too weak."""
    if len(password) < MIN_MASTER_LEN:
        raise WeakPasswordError(
            f"Master password must be at least {MIN_MASTER_LEN} characters long.")
    classes = [
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ]
    if sum(classes) < 3:
        raise WeakPasswordError(
            "Use at least 3 of: lowercase, UPPERCASE, digits, symbols.")


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Cryptographically secure random password (uses `secrets`)."""
    if not 8 <= length <= 128:
        raise ValueError("Length must be between 8 and 128.")
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?")
    alphabet = "".join(pools)
    chars = [secrets.choice(p) for p in pools]           # guarantee each class
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def derive_key(password: str, salt: bytes, params: dict) -> bytes:
    kdf = Scrypt(salt=salt, length=KEY_LEN,
                 n=params["n"], r=params["r"], p=params["p"])
    return kdf.derive(password.encode("utf-8"))


def _check_kdf_params(params) -> dict:
    """Reject hostile / malformed KDF parameters read from a file."""
    if not isinstance(params, dict):
        raise VaultCorruptedError("Invalid KDF parameters.")
    try:
        n, r, p = params["n"], params["r"], params["p"]
    except KeyError:
        raise VaultCorruptedError("Missing KDF parameters.")
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (n, r, p)):
        raise VaultCorruptedError("KDF parameters must be integers.")
    if n < 2 ** 10 or n > 2 ** 20 or n & (n - 1):
        raise VaultCorruptedError("KDF parameter 'n' is out of the allowed range.")
    if not 1 <= r <= 16 or not 1 <= p <= 4:
        raise VaultCorruptedError("KDF parameters 'r'/'p' are out of range.")
    return {"n": n, "r": r, "p": p}


def _norm(text: str) -> str:
    return text.strip().casefold()


# ------------------------------------------------------------------ Vault
class Vault:
    def __init__(self, path: str, kdf_params: dict | None = None):
        self.path = os.path.abspath(path)
        self._kdf_params = dict(kdf_params or DEFAULT_KDF_PARAMS)
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._entries: list[dict] = []

    # ---- state
    def exists(self) -> bool:
        return os.path.isfile(self.path)

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def _require_unlocked(self):
        if not self.is_unlocked:
            raise VaultError("Vault is locked.")

    def lock(self) -> None:
        """Forget key and entries (best effort; Python cannot wipe memory)."""
        self._key = None
        self._salt = None
        self._entries = []

    # ---- header / AAD
    def _header(self) -> dict:
        return {
            "version": VERSION,
            "cipher": CIPHER_NAME,
            "kdf": KDF_NAME,
            "kdf_params": self._kdf_params,
            "salt": _b64e(self._salt),
        }

    @staticmethod
    def _aad(header: dict) -> bytes:
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()

    # ---- create / unlock
    def create(self, master_password: str) -> None:
        if self.exists():
            raise VaultError("A vault already exists at this path; refusing to overwrite it.")
        validate_master_password(master_password)
        self._kdf_params = _check_kdf_params(self._kdf_params)
        self._salt = os.urandom(SALT_LEN)
        self._key = derive_key(master_password, self._salt, self._kdf_params)
        self._entries = []
        self.save()

    def unlock(self, master_password: str) -> None:
        doc = self._read_file()
        try:
            if doc["version"] != VERSION:
                raise VaultCorruptedError(f"Unsupported vault version: {doc['version']!r}")
            if doc["cipher"] != CIPHER_NAME or doc["kdf"] != KDF_NAME:
                raise VaultCorruptedError("Unsupported cipher or KDF.")
            params = _check_kdf_params(doc["kdf_params"])
            salt = _b64d(doc["salt"])
            nonce = _b64d(doc["nonce"])
            ciphertext = _b64d(doc["ciphertext"])
        except (KeyError, ValueError, binascii.Error, UnicodeEncodeError):
            raise VaultCorruptedError("Vault file is damaged (missing or malformed fields).")
        if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN or len(ciphertext) < 16:
            raise VaultCorruptedError("Vault file is damaged (bad field lengths).")

        header = {"version": doc["version"], "cipher": doc["cipher"],
                  "kdf": doc["kdf"], "kdf_params": params, "salt": doc["salt"]}
        key = derive_key(master_password, salt, params)
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, self._aad(header))
        except InvalidTag:
            raise InvalidMasterPasswordError(
                "Incorrect master password (or the vault file was modified).")

        try:
            data = json.loads(plaintext.decode("utf-8"))
            entries = data["entries"]
            if not isinstance(entries, list):
                raise TypeError
            for e in entries:
                if not all(isinstance(e.get(k), str) for k in
                           ("service", "username", "password", "notes", "created", "updated")):
                    raise TypeError
        except (ValueError, KeyError, TypeError, AttributeError):
            raise VaultCorruptedError("Decrypted data has an invalid structure.")

        self._kdf_params, self._salt, self._key, self._entries = params, salt, key, entries

    def _read_file(self) -> dict:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                doc = json.load(f)
        except FileNotFoundError:
            raise VaultNotFoundError(f"No vault found at {self.path}")
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise VaultCorruptedError("Vault file is not valid JSON (corrupted).")
        except OSError as exc:
            raise VaultError(f"Cannot read vault file: {exc.strerror or exc}")
        if not isinstance(doc, dict):
            raise VaultCorruptedError("Vault file has an unexpected structure.")
        return doc

    # ---- save (atomic + backup)
    def save(self) -> None:
        self._require_unlocked()
        nonce = os.urandom(NONCE_LEN)                     # new nonce every save
        header = self._header()
        plaintext = json.dumps({"entries": self._entries}).encode("utf-8")
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, self._aad(header))
        doc = dict(header, nonce=_b64e(nonce), ciphertext=_b64e(ciphertext))
        self._atomic_write(json.dumps(doc, indent=2))

    def _atomic_write(self, text: str) -> None:
        directory = os.path.dirname(self.path)
        os.makedirs(directory, exist_ok=True)
        if os.path.isfile(self.path):
            shutil.copy2(self.path, self.path + ".bak")   # keep previous version
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".vault-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)                # owner read/write only
            except OSError:
                pass
        except OSError as exc:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise VaultError(f"Could not save vault: {exc.strerror or exc}")

    # ---- entry operations
    def add_entry(self, service: str, username: str, password: str,
                  notes: str = "", overwrite: bool = False) -> None:
        self._require_unlocked()
        service, username = service.strip(), username.strip()
        if not service or not username or not password:
            raise ValueError("Service, username and password are required.")
        existing = self._find_exact(service, username)
        if existing and not overwrite:
            raise DuplicateEntryError(f"An entry for {service} / {username} already exists.")
        now = _now()
        if existing:
            existing.update(password=password, notes=notes.strip(), updated=now)
        else:
            self._entries.append({"service": service, "username": username,
                                  "password": password, "notes": notes.strip(),
                                  "created": now, "updated": now})
        self.save()

    def _find_exact(self, service: str, username: str):
        for e in self._entries:
            if _norm(e["service"]) == _norm(service) and _norm(e["username"]) == _norm(username):
                return e
        return None

    def find(self, service: str) -> list[dict]:
        """Entries whose service name matches exactly (case-insensitive)."""
        self._require_unlocked()
        return [dict(e) for e in self._entries if _norm(e["service"]) == _norm(service)]

    def search(self, query: str) -> list[dict]:
        """Substring search over service, username and notes (no passwords returned)."""
        self._require_unlocked()
        q = _norm(query)
        if not q:
            return []
        hits = [e for e in self._entries
                if q in _norm(e["service"]) or q in _norm(e["username"]) or q in _norm(e["notes"])]
        return self._public(hits)

    def list_entries(self) -> list[dict]:
        self._require_unlocked()
        return self._public(self._entries)

    @staticmethod
    def _public(entries) -> list[dict]:
        return sorted(({"service": e["service"], "username": e["username"],
                        "updated": e["updated"]} for e in entries),
                      key=lambda e: (_norm(e["service"]), _norm(e["username"])))

    def delete_entry(self, service: str, username: str) -> None:
        self._require_unlocked()
        entry = self._find_exact(service, username)
        if entry is None:
            raise EntryNotFoundError(f"No entry for {service} / {username}.")
        self._entries.remove(entry)
        self.save()

    def change_master_password(self, new_password: str) -> None:
        self._require_unlocked()
        validate_master_password(new_password)
        self._salt = os.urandom(SALT_LEN)                 # fresh salt for new key
        self._key = derive_key(new_password, self._salt, self._kdf_params)
        self.save()
