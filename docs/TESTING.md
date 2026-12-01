# Testing Guide

Run all 8 deterministic test groups:
```bash
python scripts/test.py
# or with pytest:
pytest -v
```

## Manual GUI Verification Checklist
1. Launch `python main.py` with Tkinter installed.
2. Confirm output starts empty/masked, generate a password, toggle **Reveal Output**, and test **Copy Selected** + **Clear Clipboard** (confirming unrelated clipboard text is never wiped).
3. Switch to **Passphrase Mode**, generate a 5-word passphrase, and inspect the Privacy Model dialog.
4. Close the window and confirm clipboard is conditionally cleared on exit.
