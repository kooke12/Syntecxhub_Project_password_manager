# Syntecxhub Password Manager

A secure, local, terminal-based password manager written in Python 3.
Built for the **Syntecxhub Cyber Security Internship – Week 1, Project 2**.

Credentials are stored **only in encrypted form** in a JSON file, protected by a master password.

## Features
- Master password (hidden input via `getpass`), never stored — not even as a hash
- Password-based key derivation with **scrypt** (memory-hard, random salt)
- **AES-256-GCM** authenticated encryption (confidentiality + tamper detection)
- Add / Retrieve / Search / List / Delete credentials
- Overwrite protection, typed `DELETE` confirmation, automatic `.bak` backup, atomic writes
- Secure random password generator (`secrets`)
- Change master password (re-encrypts with a new salt + key)
- Handles missing, corrupted, or tampered vault files without overwriting them
- Passwords are hidden by default and never logged or printed in lists/search
- Input validation and clear success/error messages

## Installation
```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage
```bash
python3 password_manager.py                   # uses ./vault.json
python3 password_manager.py --vault my.json   # custom vault path
```
First run: you will be asked to create a master password (12+ characters, at least 3 of
lowercase / UPPERCASE / digits / symbols). **There is no recovery if you forget it.**

Try the included sample vault (demo master password: `Demo-Master-Pass-2026!`):
```bash
python3 password_manager.py --vault samples/sample_vault.json
```

## Menu
```
1) Add new credential        5) Delete credential
2) Retrieve credential       6) Generate strong password
3) Search credentials        7) Change master password
4) List all accounts         0) Lock and exit
```

## Storage format (`vault.json`)
```json
{
  "version": 1,
  "cipher": "AES-256-GCM",
  "kdf": "scrypt",
  "kdf_params": { "n": 32768, "r": 8, "p": 1 },
  "salt": "<base64 16 random bytes>",
  "nonce": "<base64 12 random bytes, new on every save>",
  "ciphertext": "<base64 encrypted JSON of all entries + 16-byte GCM tag>"
}
```
Only the header values above are readable. Service names, usernames, passwords and notes are
all inside the ciphertext.

## Running tests
```bash
python3 -m unittest discover -s tests -v
```

## Project structure
```
Syntecxhub_Password_Manager/
├── password_manager.py      # terminal interface (menu, prompts)
├── vault.py                 # crypto + storage core
├── requirements.txt
├── README.md
├── .gitignore               # keeps real vaults out of Git
├── tests/test_vault.py      # 24 unit tests
├── samples/sample_vault.json
├── docs/
│   ├── SECURITY_DESIGN.md
│   ├── TEST_RESULTS.md
│   └── sample_session_transcript.txt
└── screenshots/
```

## Limitations (honest notes)
See `docs/SECURITY_DESIGN.md`. In short: Python cannot reliably wipe secrets from RAM, malware/keyloggers on
your computer can defeat any local password manager, and a forgotten master password cannot be recovered.

## License
Educational project (MIT-style). Use responsibly.
