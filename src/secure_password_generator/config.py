"""Application configuration, ownership metadata, and security constants."""

from __future__ import annotations

from pathlib import Path

APP_TITLE = "Secure Password Generator"
APP_SUBTITLE = "KeyVault — Private Password Studio"
APP_VERSION = "1.1.0"
AUTHOR = "Akshay Budarapu"
GITHUB_USERNAME = "Akshay-Budarapu"
GITHUB_PROFILE_URL = "https://github.com/Akshay-Budarapu"
COPYRIGHT_LINE = "Copyright (c) 2026 Akshay Budarapu"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
ICON_PATH = REPO_ROOT / "assets" / "icons" / "password_generator.png"

DEFAULT_AUTO_CLEAR_SECONDS = 60
