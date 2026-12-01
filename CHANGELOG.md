# Changelog

All notable changes to **Secure Password Generator (KeyVault — Private Password Studio)** are documented here.

## [1.1.0] - 2026-12-01

### Added
- **Safe Clipboard Manager (`core/clipboard.py`)**: Explicit copy with zero secret echo in status messages and conditional **Clear Clipboard** that clears only if clipboard content still matches the copied secret.
- **Separate Opt-In Passphrase Mode (`core/generator.py`, `core/wordlist.py`)**: Self-authored MIT-licensed 256-word local list (`8.0` bits/word) with configurable word count (`3–12`), separator, capitalization, and optional 2-digit suffix.
- **Custom Character Exclusions (`PasswordOptions.excluded_chars`)**: Validates that exclusions never empty a selected category without leaking secrets in exceptions.
- **Transparent Strength Estimator**: Handles Unicode, repetition, and ascending/descending sequential runs, and exposes an explicit `uncertainty_note`.
- **Privacy-First Workstation UI (`ui/app.py`, `ui/components.py`)**: Masked-by-default output, one-at-a-time batch selection/copy, 60-second inactivity auto-clear toggle, clear-on-close, in-app **Privacy Model** dialog, visible focus outlines, and About dialog.
- **Expanded Deterministic Tests & CI**: Grew from 5 to 8 test groups across 2 files (including `secrets` spy verification, 15-combination category sweep, passphrase entropy, estimator edge cases, and mocked clipboard tests) plus `.github/workflows/ci.yml`.

### Fixed
- Hardened `parse_positive_int()` to reject booleans and floats explicitly.
- Corrected all repository copyright, metadata, and documentation attribution to **Akshay Budarapu** (`Akshay-Budarapu`).

## [1.0.0] - 2026-11-30
- Initial standalone Secure Password Generator using Python's `secrets` module with category guarantees, ambiguous exclusion, batch mode, and strength indicator.
