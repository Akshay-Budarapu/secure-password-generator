# Installation Guide

1. Install **Python 3.11+**.
2. On Ubuntu/Debian Linux, install Tkinter: `sudo apt install -y python3-tk`.
3. Extract `secure-password-generator.zip` and enter `secure-password-generator`.
4. Create and activate a virtual environment:
   - Windows PowerShell: `python -m venv .venv && .\.venv\Scripts\Activate.ps1`
   - Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate`
5. Optional dev tools: `pip install -r requirements-dev.txt`.
6. Verify with `python scripts/setup.py` and launch `python main.py`.
