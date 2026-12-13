# Security Design

## 1. Goals
1. Credentials must never be stored in plaintext.
2. The master password must never be stored (plaintext or hash).
3. A stolen vault file should be useless without the master password.
4. Any modification of the file must be detected.
5. Secrets must not appear in logs or listings.

## 2. Flow
```
master password ──scrypt(salt, n=2^15, r=8, p=1)──► 256-bit key
entries (JSON) ──AES-256-GCM(key, random 96-bit nonce, AAD=header)──► ciphertext + tag
file = header(version, cipher, kdf, params, salt) + nonce + ciphertext
```

## 3. Design decisions
| Decision | Reason |
|---|---|
| **scrypt** KDF | Deliberately slow and memory-hard → expensive for GPU/ASIC brute force. |
| Random **salt** (16 B) per vault | Same password → different key; blocks rainbow tables. |
| **AES-256-GCM** (AEAD) | Provides confidentiality *and* integrity. Any bit flip → decryption fails. |
| New **nonce** on every save | Reusing a nonce with the same key breaks GCM security. |
| Header as **AAD** | Tampering with version/cipher/kdf/salt invalidates the tag. |
| No stored password hash | A wrong password is detected because GCM authentication fails. Nothing to crack offline except the ciphertext itself. |
| KDF param **validation** on load | A malicious file cannot request huge memory (DoS). |
| **Atomic write** + `.bak` | A crash mid-save cannot destroy the vault; previous version is kept. |
| File mode `0600` | Other OS users cannot read the vault (POSIX). |
| `secrets` module | Cryptographically secure randomness for passwords. |
| `getpass` | Master/credential passwords are not echoed to the terminal. |
| Corrupt file → error only | The program never overwrites a file it could not decrypt. |
| Failed login delay + 3 attempts | Slows interactive guessing (offline guessing is limited by scrypt cost). |

## 4. Threats and limits
| Threat | Status |
|---|---|
| Attacker steals `vault.json` | Protected if the master password is strong. |
| File tampering | Detected (GCM tag). |
| Weak master password | Policy enforces 12+ chars / 3 classes, but length and randomness matter most — use a passphrase. |
| Malware / keylogger on your PC | **Not protected** — a local app cannot defend against a compromised OS. |
| Secrets in RAM | Python strings are immutable; `lock()` drops references but cannot guarantee wiping. |
| Shoulder surfing | Passwords are hidden by default; reveal needs confirmation and the screen is cleared after. |
| `.bak` file | Holds the previous *encrypted* version. If you change the master password because the old one leaked, delete the `.bak`. |
| Forgotten master password | **Unrecoverable by design.** |

## 5. Possible improvements
Clipboard copy with auto-clear, auto-lock after inactivity, TOTP storage, export/import, GUI, hardware-key support.
