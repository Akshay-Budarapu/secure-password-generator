"""Environment verification script for Secure Password Generator."""

from __future__ import annotations

import importlib.util
import platform


def main() -> int:
    print("Product        : Secure Password Generator (KeyVault — Private Password Studio)")
    print(f"Python version : {platform.python_version()} (requires >= 3.11)")
    print(f"Platform       : {platform.system()} {platform.release()}")

    checks = [
        ("tkinter", "Required GUI module (Linux: sudo apt install python3-tk)"),
        ("secrets", "Required stdlib CSPRNG module"),
        ("pytest", "Optional dev test runner (pip install -r requirements-dev.txt)"),
        ("ruff", "Optional linter (pip install -r requirements-dev.txt)"),
    ]
    for mod, desc in checks:
        found = importlib.util.find_spec(mod) is not None
        status = "OK" if found else f"MISSING ({desc})"
        print(f"  - {mod:<10}: {status}")

    print("\nLaunch with: python main.py")
    print("Run tests  : python scripts/test.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
