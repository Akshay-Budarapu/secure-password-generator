"""Safe clipboard lifecycle manager preventing accidental secret echo or unrelated overwrites."""

from __future__ import annotations

from typing import Protocol


class ClipboardBackend(Protocol):
    """Minimal subset of Tkinter clipboard operations."""

    def clipboard_clear(self) -> None: ...

    def clipboard_append(self, text: str) -> None: ...

    def clipboard_get(self) -> str: ...


class SafeClipboardManager:
    """Manages explicit secret copying and conditional clearing without echoing secrets."""

    def __init__(self, backend: ClipboardBackend) -> None:
        self._backend = backend
        self._last_copied: str | None = None

    @property
    def has_tracked_secret(self) -> bool:
        return self._last_copied is not None

    def copy(self, secret: str) -> tuple[bool, str]:
        """Copy secret to clipboard on explicit user action. Never echoes secret in status."""
        if not secret:
            return False, "Nothing to copy. Generate a password first."
        try:
            self._backend.clipboard_clear()
            self._backend.clipboard_append(secret)
            self._last_copied = secret
            return (
                True,
                "Copied to clipboard. Note: OS clipboard history managers may retain copied text.",
            )
        except Exception:
            return False, "Clipboard is unavailable in this session."

    def clear_if_unchanged(self) -> tuple[bool, str]:
        """Clear clipboard ONLY if it still matches the secret copied by this app."""
        if self._last_copied is None:
            return False, "No active clipboard secret tracked by this app."
        try:
            current = self._backend.clipboard_get()
        except Exception:
            self._last_copied = None
            return False, "Clipboard is already empty or unreadable."

        if current == self._last_copied:
            try:
                self._backend.clipboard_clear()
                self._last_copied = None
                return True, "Cleared copied secret from clipboard."
            except Exception:
                return False, "Could not clear clipboard."

        self._last_copied = None
        return False, "Clipboard content changed externally; left untouched."
