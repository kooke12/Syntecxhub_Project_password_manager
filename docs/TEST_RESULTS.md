# Test Results

Environment: Python 3.12.3, cryptography 50.0.2, Linux. All results below were produced by actually running the code.

## 1. Unit tests — `python3 -m unittest discover -s tests -v`
**24 tests, 24 passed** (`OK`). Covered:

| Area | Tests |
|---|---|
| Encryption | round-trip, **no plaintext on disk** (service, username, password, notes, master password all absent), JSON fields, GCM tamper detection, new nonce per save, new salt per vault |
| Authentication | wrong master password rejected; weak master passwords rejected |
| Storage safety | missing file, corrupted JSON, missing fields, bad base64, hostile KDF params, corrupted file never overwritten, refuses to overwrite existing vault, `.bak` created, file mode `0600` |
| Password management | add, duplicate + overwrite, required fields, case-insensitive search (service / username / notes), search & list never return passwords, delete, change master password, locked vault blocks access |
| Generator | length, all character classes, uniqueness, invalid length |

## 2. End-to-end terminal session (real pseudo-terminal, `pexpect`)
Full transcript: `docs/sample_session_transcript.txt`.

| Scenario | Result |
|---|---|
| Create vault with weak master password | Rejected ✅ |
| Create vault, confirmation mismatch | Rejected ✅ |
| Create vault with valid password | Created ✅ |
| Add credential (typed + confirmed) | Saved ✅ |
| Add credential with generated password | Saved ✅ |
| Add duplicate, answer "n" to overwrite | Nothing changed ✅ |
| List / Search (`git`) | Shows service + username only, no passwords ✅ |
| Retrieve → hidden by default → reveal → hide | Works ✅ |
| Retrieve unknown service | Clear error ✅ |
| Invalid menu option `9` | Clear error ✅ |
| Delete with wrong confirmation | Nothing deleted ✅ |
| Delete with `DELETE` | Deleted; 2 accounts remain ✅ |
| Generate password (16) | Works ✅ |
| 3 wrong master passwords | Locked out, exit code 1 ✅ |
| Re-open with correct password | Data persisted ✅ |
| Corrupted JSON vault | Error message, exit code 2, file untouched ✅ |
| Ciphertext byte flipped | Rejected as incorrect password / modified file ✅ |

## 3. Leak check
- `samples/sample_vault.json` contains none of: `GitHub`, `alice`, `Gmail`, `Gh-Demo-Pass-001!` (0 matches).
- In the transcript, a typed password appears **only** when the user explicitly chose "Reveal"; the deleted entry's password (`Temp-Pass-123!`) appears 0 times.
- Default key derivation (scrypt n=2^15, r=8, p=1) takes ≈0.08 s on the test machine.

## 4. Not tested / honest notes
- Screenshots must be taken by you on your own machine (see `screenshots/`).
- Windows was not tested (code uses portable APIs; the `0600` permission test is skipped on Windows).
