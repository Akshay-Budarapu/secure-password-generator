"""Deterministic security, constraint, passphrase, and estimator tests for Secure Password Generator."""

from __future__ import annotations

import inspect
import string
from unittest import mock

from secure_password_generator.config import ICON_PATH
from secure_password_generator.core import generator as gen
from secure_password_generator.core.generator import (
    AMBIGUOUS_CHARS,
    MAX_BATCH,
    MAX_LENGTH,
    MIN_BATCH,
    MIN_LENGTH,
    PassphraseOptions,
    PasswordOptions,
    estimate_passphrase_entropy_bits,
    estimate_strength,
    generate_batch,
    generate_hex_token,
    generate_passphrase,
    generate_password,
    generate_pin,
    generate_urlsafe_token,
)
from secure_password_generator.core.validators import parse_positive_int
from secure_password_generator.core.wordlist import PASSPHRASE_WORDS


def test_secrets_csprng_is_invoked_and_insecure_random_not_imported() -> None:
    source = inspect.getsource(gen)
    assert "import secrets" in source
    assert "import random" not in source

    choice_calls = [0]
    randbelow_calls = [0]
    orig_choice = gen.secrets.choice
    orig_randbelow = gen.secrets.randbelow

    def spy_choice(seq):
        choice_calls[0] += 1
        return orig_choice(seq)

    def spy_randbelow(n):
        randbelow_calls[0] += 1
        return orig_randbelow(n)

    with mock.patch.object(gen.secrets, "choice", side_effect=spy_choice), mock.patch.object(
        gen.secrets, "randbelow", side_effect=spy_randbelow
    ):
        pw = generate_password(PasswordOptions(length=12))
    assert len(pw) == 12
    assert choice_calls[0] == 12
    assert randbelow_calls[0] == 11  # Fisher-Yates for length 12


def test_length_boundaries_and_invalid_options() -> None:
    assert len(generate_password(PasswordOptions(length=MIN_LENGTH))) == MIN_LENGTH
    assert len(generate_password(PasswordOptions(length=MAX_LENGTH))) == MAX_LENGTH

    invalid_cases = [
        PasswordOptions(length=MIN_LENGTH - 1),
        PasswordOptions(length=MAX_LENGTH + 1),
        PasswordOptions(length=True),  # type: ignore[arg-type]
        PasswordOptions(length="16"),  # type: ignore[arg-type]
        PasswordOptions(length=10, use_uppercase=False, use_lowercase=False, use_digits=False, use_symbols=False),
        PasswordOptions(length=8, use_uppercase=False, use_lowercase=False, use_digits=True, use_symbols=False, excluded_chars=string.digits),
    ]
    for opts in invalid_cases:
        raised = False
        try:
            generate_password(opts)
        except ValueError:
            raised = True
        assert raised

    # Validators reject bool/float/empty/out-of-range
    assert parse_positive_int("16", "Length", 4, 128) == 16
    for bad in (True, False, 12.5, "", "abc", "3", "129"):
        raised = False
        try:
            parse_positive_int(bad, "Length", 4, 128)  # type: ignore[arg-type]
        except ValueError:
            raised = True
        assert raised


def test_all_category_combinations_and_exclusions() -> None:
    # Property sweep across all 15 non-empty category combinations
    for mask in range(1, 16):
        u = bool(mask & 1)
        lo = bool(mask & 2)
        d = bool(mask & 4)
        s = bool(mask & 8)
        opts = PasswordOptions(
            length=12,
            use_uppercase=u,
            use_lowercase=lo,
            use_digits=d,
            use_symbols=s,
            exclude_ambiguous=True,
            excluded_chars="zZ9@",
        )
        pw = generate_password(opts)
        assert len(pw) == 12
        assert not any(ch in AMBIGUOUS_CHARS for ch in pw)
        assert not any(ch in "zZ9@" for ch in pw)
        if u:
            assert any(ch.isupper() for ch in pw)
        if lo:
            assert any(ch.islower() for ch in pw)
        if d:
            assert any(ch.isdigit() for ch in pw)
        if s:
            assert any(ch in gen.SYMBOLS for ch in pw)


def test_batch_boundaries() -> None:
    opts = PasswordOptions(length=16)
    assert len(generate_batch(opts, MIN_BATCH)) == MIN_BATCH
    assert len(generate_batch(opts, MAX_BATCH)) == MAX_BATCH
    for bad_count in (0, MAX_BATCH + 1, True, "5"):
        raised = False
        try:
            generate_batch(opts, bad_count)  # type: ignore[arg-type]
        except ValueError:
            raised = True
        assert raised


def test_passphrase_mode_wordlist_and_entropy() -> None:
    assert len(PASSPHRASE_WORDS) == 256
    assert len(set(PASSPHRASE_WORDS)) == 256

    opts = PassphraseOptions(word_count=5, separator="-", capitalize_words=True, append_number=True)
    phrase = generate_passphrase(opts)
    parts = phrase.split("-")
    assert len(parts) == 6
    assert parts[-1].isdigit() and len(parts[-1]) == 2
    assert all(p[0].isupper() for p in parts[:-1])

    assert estimate_passphrase_entropy_bits(PassphraseOptions(word_count=5)) == 40.0
    assert estimate_passphrase_entropy_bits(opts) > 46.0

    for bad in (PassphraseOptions(word_count=2), PassphraseOptions(word_count=13), PassphraseOptions(separator="*")):
        raised = False
        try:
            generate_passphrase(bad)
        except ValueError:
            raised = True
        assert raised


def test_strength_estimator_edge_cases() -> None:
    empty = estimate_strength("")
    assert empty.label == "Empty" and empty.entropy_bits == 0.0

    repeated = estimate_strength("aaaaaaaaaaaaaaaa")
    varied = estimate_strength("aB3!eF7@iJ2#mN8$")
    assert varied.entropy_bits > repeated.entropy_bits
    assert "theoretical" in varied.uncertainty_note.lower()


def test_pin_and_token_generators() -> None:
    pin = generate_pin(6)
    assert len(pin) == 6 and pin.isdigit()
    hex_tok = generate_hex_token(32)
    assert len(hex_tok) == 64 and all(c in "0123456789abcdef" for c in hex_tok)
    url_tok = generate_urlsafe_token(24)
    assert len(url_tok) >= 32 and "=" not in url_tok
    for fn, bad in ((generate_pin, 3), (generate_hex_token, 4), (generate_urlsafe_token, 99)):
        raised = False
        try:
            fn(bad)
        except ValueError:
            raised = True
        assert raised

    seq = estimate_strength("abcd1234efgh5678")
    non_seq = estimate_strength("axbk1928ezfm5074")
    assert non_seq.entropy_bits > seq.entropy_bits

    unicode_rep = estimate_strength("αβγδεζηθ1234!A")
    assert unicode_rep.entropy_bits > 0

    long_rep = estimate_strength("aB3!eF7@" * 16)
    assert long_rep.score <= 100
    assert ICON_PATH.is_file()
