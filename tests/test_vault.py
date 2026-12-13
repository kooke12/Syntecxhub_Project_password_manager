"""Unit tests for vault.py  (run: python3 -m unittest discover -s tests -v)"""
import base64
import json
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vault as v  # noqa: E402

FAST = {"n": 2 ** 10, "r": 8, "p": 1}      # fast KDF for tests only
MASTER = "Correct-Horse-9!"


def jload(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def jdump(doc, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f)


def rd(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def wr(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)



class VaultTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "vault.json")
        self.vault = v.Vault(self.path, FAST)

    def tearDown(self):
        self.dir.cleanup()

    def new(self):
        self.vault.create(MASTER)
        return self.vault

    def reopen(self, pw=MASTER):
        vv = v.Vault(self.path, FAST)
        vv.unlock(pw)
        return vv

    # --- crypto / storage
    def test_roundtrip(self):
        vt = self.new()
        vt.add_entry("GitHub", "alice", "S3cret!pass", "work")
        again = self.reopen()
        self.assertEqual(again.find("github")[0]["password"], "S3cret!pass")

    def test_no_plaintext_on_disk(self):
        vt = self.new()
        vt.add_entry("GitHub", "alice", "S3cret!pass", "my-note")
        raw = rd(self.path)
        for secret in ("GitHub", "alice", "S3cret!pass", "my-note", MASTER):
            self.assertNotIn(secret, raw)

    def test_file_is_json_with_expected_fields(self):
        self.new()
        doc = jload(self.path)
        for k in ("version", "cipher", "kdf", "kdf_params", "salt", "nonce", "ciphertext"):
            self.assertIn(k, doc)
        self.assertEqual(doc["cipher"], "AES-256-GCM")

    def test_wrong_password(self):
        self.new()
        with self.assertRaises(v.InvalidMasterPasswordError):
            self.reopen("Wrong-Password-1!")

    def test_ciphertext_tamper_detected(self):
        self.new()
        doc = jload(self.path)
        ct = bytearray(base64.b64decode(doc["ciphertext"]))
        ct[0] ^= 0x01
        doc["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        jdump(doc, self.path)
        with self.assertRaises(v.InvalidMasterPasswordError):
            self.reopen()

    def test_nonce_changes_every_save(self):
        vt = self.new()
        n1 = jload(self.path)["nonce"]
        vt.add_entry("A", "b", "c")
        n2 = jload(self.path)["nonce"]
        self.assertNotEqual(n1, n2)

    def test_same_password_different_salt(self):
        self.new()
        s1 = jload(self.path)["salt"]
        other = os.path.join(self.dir.name, "other.json")
        v.Vault(other, FAST).create(MASTER)
        self.assertNotEqual(s1, jload(other)["salt"])

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_file_permissions_600(self):
        self.new()
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)

    def test_backup_created_on_save(self):
        vt = self.new()
        vt.add_entry("A", "b", "c")
        self.assertTrue(os.path.isfile(self.path + ".bak"))

    def test_refuses_to_overwrite_existing_vault(self):
        self.new()
        with self.assertRaises(v.VaultError):
            v.Vault(self.path, FAST).create(MASTER)

    # --- missing / corrupted
    def test_missing_file(self):
        with self.assertRaises(v.VaultNotFoundError):
            self.vault.unlock(MASTER)

    def test_corrupted_json(self):
        wr(self.path, "{not json")
        with self.assertRaises(v.VaultCorruptedError):
            self.vault.unlock(MASTER)

    def test_missing_fields(self):
        jdump({"version": 1}, self.path)
        with self.assertRaises(v.VaultCorruptedError):
            self.vault.unlock(MASTER)

    def test_bad_base64(self):
        self.new()
        doc = jload(self.path)
        doc["salt"] = "!!!not-base64!!!"
        jdump(doc, self.path)
        with self.assertRaises(v.VaultCorruptedError):
            self.reopen()

    def test_hostile_kdf_params_rejected(self):
        self.new()
        doc = jload(self.path)
        doc["kdf_params"]["n"] = 2 ** 30          # would exhaust memory
        jdump(doc, self.path)
        with self.assertRaises(v.VaultCorruptedError):
            self.reopen()

    def test_corrupted_file_not_overwritten(self):
        wr(self.path, "garbage")
        try:
            self.vault.unlock(MASTER)
        except v.VaultCorruptedError:
            pass
        self.assertEqual(rd(self.path), "garbage")

    # --- password management
    def test_add_duplicate_and_overwrite(self):
        vt = self.new()
        vt.add_entry("Site", "bob", "one")
        with self.assertRaises(v.DuplicateEntryError):
            vt.add_entry("site", "BOB", "two")
        vt.add_entry("site", "BOB", "two", overwrite=True)
        self.assertEqual(vt.find("Site")[0]["password"], "two")
        self.assertEqual(len(vt.list_entries()), 1)

    def test_required_fields(self):
        vt = self.new()
        with self.assertRaises(ValueError):
            vt.add_entry("", "u", "p")

    def test_search_never_returns_passwords(self):
        vt = self.new()
        vt.add_entry("GitHub", "alice", "pw1", "dev account")
        vt.add_entry("Gmail", "alice@x.com", "pw2")
        hits = vt.search("git")
        self.assertEqual([h["service"] for h in hits], ["GitHub"])
        self.assertEqual(len(vt.search("alice")), 2)
        self.assertEqual(len(vt.search("DEV")), 1)          # notes, case-insens.
        self.assertEqual(vt.search("zzz"), [])
        for row in vt.search("alice") + vt.list_entries():
            self.assertNotIn("password", row)

    def test_delete(self):
        vt = self.new()
        vt.add_entry("A", "u1", "p")
        vt.add_entry("B", "u2", "p")
        vt.delete_entry("a", "U1")
        self.assertEqual([e["service"] for e in self.reopen().list_entries()], ["B"])
        with self.assertRaises(v.EntryNotFoundError):
            vt.delete_entry("A", "u1")

    def test_change_master_password(self):
        vt = self.new()
        vt.add_entry("A", "u", "p")
        salt_before = jload(self.path)["salt"]
        vt.change_master_password("New-Master-Pass-7#")
        self.assertNotEqual(salt_before, jload(self.path)["salt"])
        with self.assertRaises(v.InvalidMasterPasswordError):
            self.reopen(MASTER)
        self.assertEqual(self.reopen("New-Master-Pass-7#").find("A")[0]["password"], "p")

    def test_locked_vault_blocks_operations(self):
        vt = self.new()
        vt.lock()
        with self.assertRaises(v.VaultError):
            vt.list_entries()

    # --- master password policy / generator
    def test_weak_master_rejected(self):
        for bad in ("short1!A", "alllowercaseletters", "12345678901234"):
            with self.assertRaises(v.WeakPasswordError):
                v.validate_master_password(bad)
        v.validate_master_password(MASTER)

    def test_generator(self):
        for _ in range(50):
            pw = v.generate_password(16)
            self.assertEqual(len(pw), 16)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(not c.isalnum() for c in pw))
        self.assertNotEqual(v.generate_password(), v.generate_password())
        with self.assertRaises(ValueError):
            v.generate_password(3)


if __name__ == "__main__":
    unittest.main()
