# Contributing

1. Never replace `secrets` with `random`, timestamps, or non-cryptographic generators.
2. Never log, persist, or echo generated secrets in UI banners, tests, fixtures, or screenshots.
3. Run `python scripts/test.py` (or `pytest -v`) and `ruff check .` before opening a pull request.
