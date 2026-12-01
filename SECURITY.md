# Security Policy & Threat Model

## Cryptographic Design & Privacy Guarantees
- **OS-Backed CSPRNG**: All password and passphrase sampling uses Python's `secrets` module (`secrets.choice`, `secrets.randbelow`), never `random`, timestamps, or UUIDs.
- **Zero Persistence & Zero Network**: Generated secrets are never written to disk, databases, logs, crash reports, or transmitted over any network.
- **Safe Clipboard Handling**: Copying occurs only on explicit user click; status messages never echo secrets; **Clear Clipboard** removes the clipboard value only if it still matches what this app copied (never overwrites unrelated user clipboard data).
- **Masked-by-Default & Clear-on-Close**: Output is masked until explicitly revealed, clears automatically on window close, and supports an opt-in 60-second inactivity auto-clear.

## Honest Platform Limitations
- **Python Memory**: Python `str` objects are immutable and garbage-collected; this application does **not** claim secure RAM zeroization.
- **OS Clipboard Managers**: Features such as Windows Clipboard History (`Win+V`) or third-party clipboard managers may retain copied text outside this application's control.
- **Strength Estimation**: Entropy estimates are rough theoretical upper bounds assuming uniform random selection—not guaranteed cracking-time proofs.

## Reporting a Vulnerability
1. Do **not** submit real passwords, credentials, or sensitive secrets in any issue or security report.
2. Report security issues privately to the maintainer (**Akshay Budarapu**, GitHub: `Akshay-Budarapu`, https://github.com/Akshay-Budarapu).
