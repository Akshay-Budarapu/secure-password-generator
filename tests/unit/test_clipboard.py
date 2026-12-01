"""Deterministic unit tests for SafeClipboardManager using a mocked clipboard backend."""

from __future__ import annotations

from secure_password_generator.core.clipboard import SafeClipboardManager


class FakeClipboardBackend:
    """In-memory stand-in for Tk clipboard methods."""

    def __init__(self) -> None:
        self.content: str = ""

    def clipboard_clear(self) -> None:
        self.content = ""

    def clipboard_append(self, text: str) -> None:
        self.content += text

    def clipboard_get(self) -> str:
        return self.content


def test_copy_never_echoes_secret_and_conditional_clear_works() -> None:
    backend = FakeClipboardBackend()
    mgr = SafeClipboardManager(backend)
    synthetic_secret = "SYNTHETIC-TEST-VALUE-0001"

    ok, msg = mgr.copy(synthetic_secret)
    assert ok is True
    assert synthetic_secret not in msg
    assert backend.content == synthetic_secret

    cleared, clear_msg = mgr.clear_if_unchanged()
    assert cleared is True
    assert synthetic_secret not in clear_msg
    assert backend.content == ""


def test_conditional_clear_preserves_externally_modified_clipboard() -> None:
    backend = FakeClipboardBackend()
    mgr = SafeClipboardManager(backend)

    mgr.copy("SYNTHETIC-TEST-VALUE-0002")
    backend.content = "unrelated user text"

    cleared, msg = mgr.clear_if_unchanged()
    assert cleared is False
    assert "untouched" in msg.lower()
    assert backend.content == "unrelated user text"
