# Architecture

- `core/generator.py`: Pure CSPRNG password & passphrase generation (`secrets`), option validation, and transparent strength estimation (`StrengthReport`).
- `core/wordlist.py`: Self-authored 256-word local passphrase list (MIT License; 8.0 bits/word).
- `core/clipboard.py`: `SafeClipboardManager` implementing explicit copy and conditional clear without echoing secrets.
- `core/validators.py`: Bounded integer parser rejecting booleans and floats.
- `ui/app.py`, `ui/components.py`, `ui/theme.py`: Masked-by-default Tkinter workstation with Random/Passphrase modes, Privacy Model dialog, inactivity auto-clear, and clear-on-close.
