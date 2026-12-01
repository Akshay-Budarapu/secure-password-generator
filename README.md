# Secure Password Generator — KeyVault Private Password Studio

An offline, privacy-first desktop password and passphrase generator built with Python 3.11+ and Tkinter, powered exclusively by Python's OS-backed `secrets` CSPRNG.

## Security & Privacy Model

- **Cryptographic Randomness**: Uses `secrets.choice()` and an unbiased Fisher-Yates shuffle via `secrets.randbelow()`. Never uses `random`.
- **Zero Storage & Zero Network**: Never writes passwords to disk, databases, logs, or telemetry, and makes no network requests.
- **Safe Clipboard Lifecycle**: Copies only on explicit click, never echoes secrets in status text, and **Clear Clipboard** wipes the clipboard only if it still holds the secret copied by this app.
- **Masked by Default**: Output stays masked (`••••`) until you explicitly click **Reveal Output**, auto-clears after 60 seconds of inactivity (configurable), and clears on exit.
- **Honest Caveats**: Python immutable strings cannot be guaranteed zeroized in RAM, and OS clipboard history managers (such as Windows Clipboard History) may retain copied text outside this app's control. Strength bits are a rough theoretical estimate—never a guaranteed cracking time.

## Key Features

- **Random Password Mode**: Length `4–128` (`4–64` on slider), Uppercase/Lowercase/Digits/Symbols toggles (every selected category guaranteed at least once), Exclude Ambiguous (`Il1O0`), Custom Exclude Characters, and Batch generation (`1–20`) with one-at-a-time selection and copy.
- **Separate Passphrase Mode**: Uses a self-authored 256-word local list (`8.0` bits/word, MIT licensed), configurable `3–12` words, separator, capitalization, and optional 2-digit suffix.
- **Transparent Strength Estimator**: Separate from generation; accounts for pool diversity, Unicode characters, repetition, and sequential runs, accompanied by an explicit uncertainty note.

## What This App Deliberately Does Not Do
- Does not store passwords or act as a password vault (use a dedicated password manager to store generated credentials).
- Does not send passwords to online breach-check APIs or cloud sync services.
- Does not export secrets to QR codes, files, or OS notifications.

## Installation

### Prerequisites
- **Python 3.11+** (standard library only at runtime)
- **Tkinter**: Bundled with Windows/macOS Python installers. On Ubuntu/Debian Linux:
  ```bash
  sudo apt update && sudo apt install -y python3-tk
  ```

### Setup from Source Archive

**Windows (PowerShell):**
```powershell
Expand-Archive secure-password-generator.zip -DestinationPath .
cd secure-password-generator
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python scripts/setup.py
```

**Linux / macOS:**
```bash
unzip secure-password-generator.zip
cd secure-password-generator
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/setup.py
```

## Running the Application & Tests

```bash
# Launch desktop workstation
python main.py

# Run deterministic test suite
python scripts/test.py
# or with pytest:
pytest -v

# Lint with Ruff (when installed)
ruff check .

# Build clean reproducible archive
python scripts/package.py
```

## Screenshots

Screenshots are **not yet captured** (the packaging environment is headless without Tkinter). See [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md) for the local capture checklist — never capture or publish real usable passwords in screenshots.

## License

MIT License — see [LICENSE](LICENSE).

## Author

**Akshay Budarapu**
- GitHub: [https://github.com/Akshay-Budarapu](https://github.com/Akshay-Budarapu)
- Copyright (c) 2026 Akshay Budarapu
