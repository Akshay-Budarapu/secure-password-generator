"""Cryptographically secure password & passphrase generation and transparent strength estimation.

Security Architecture:
- All random sampling uses Python's `secrets` module (OS CSPRNG), never `random`.
- Password generation (unpredictable sampling) is strictly separate from strength
  estimation (rough theoretical entropy estimate assuming uniform random selection).
- Validation exceptions never include generated secret values.
- Generated secrets are never written to disk, logged, or sent over a network.
"""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass

from secure_password_generator.core.wordlist import PASSPHRASE_WORDS

AMBIGUOUS_CHARS = frozenset("Il1O0|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"
MIN_LENGTH = 4
MAX_LENGTH = 128
MIN_BATCH = 1
MAX_BATCH = 20
MIN_PASSPHRASE_WORDS = 3
MAX_PASSPHRASE_WORDS = 12
ALLOWED_SEPARATORS = ("-", "_", ".", " ", "/")


@dataclass(frozen=True)
class PasswordOptions:
    """User-selected constraints for random-character password generation."""

    length: int = 16
    use_uppercase: bool = True
    use_lowercase: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False
    excluded_chars: str = ""


@dataclass(frozen=True)
class PassphraseOptions:
    """User-selected constraints for separate opt-in Passphrase Mode."""

    word_count: int = 5
    separator: str = "-"
    capitalize_words: bool = False
    append_number: bool = False


@dataclass(frozen=True)
class StrengthReport:
    """Rough theoretical strength estimate — not a guaranteed cracking-time proof."""

    entropy_bits: float
    score: int  # 0..100 visual scale only
    label: str
    recommendations: list[str]
    uncertainty_note: str = (
        "Rough theoretical estimate assuming independent random selection; "
        "actual resistance depends on attacker hardware, hashing algorithm, and leak exposure."
    )


def _build_category_pools(options: PasswordOptions) -> list[str]:
    excluded = set(options.excluded_chars or "")
    if options.exclude_ambiguous:
        excluded |= AMBIGUOUS_CHARS

    selected_named: list[tuple[str, str]] = []
    if options.use_uppercase:
        selected_named.append(("Uppercase", string.ascii_uppercase))
    if options.use_lowercase:
        selected_named.append(("Lowercase", string.ascii_lowercase))
    if options.use_digits:
        selected_named.append(("Digits", string.digits))
    if options.use_symbols:
        selected_named.append(("Symbols", SYMBOLS))

    if not selected_named:
        raise ValueError("Select at least one character category.")

    pools: list[str] = []
    for name, raw_pool in selected_named:
        filtered = "".join(ch for ch in raw_pool if ch not in excluded)
        if not filtered:
            raise ValueError(
                f"Character exclusions removed all available characters from '{name}'."
            )
        pools.append(filtered)
    return pools


def validate_options(options: PasswordOptions) -> list[str]:
    """Validate password generation options and return non-empty character pools."""
    if not isinstance(options.length, int) or isinstance(options.length, bool):
        raise ValueError("Password length must be an integer.")
    if options.length < MIN_LENGTH or options.length > MAX_LENGTH:
        raise ValueError(f"Password length must be between {MIN_LENGTH} and {MAX_LENGTH}.")
    if not isinstance(options.excluded_chars, str):
        raise ValueError("Excluded characters must be a string.")

    pools = _build_category_pools(options)
    if options.length < len(pools):
        raise ValueError(
            f"Password length ({options.length}) must be at least the number of selected categories ({len(pools)})."
        )
    return pools


def _secure_shuffle(items: list[str]) -> None:
    """Unbiased in-place Fisher-Yates shuffle using secrets.randbelow."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(options: PasswordOptions) -> str:
    """Generate one cryptographically secure password satisfying every selected category."""
    pools = validate_options(options)
    combined_pool = "".join(pools)

    # Guarantee at least one character from each selected category
    chars = [secrets.choice(pool) for pool in pools]
    remaining = options.length - len(chars)
    chars.extend(secrets.choice(combined_pool) for _ in range(remaining))
    _secure_shuffle(chars)
    return "".join(chars)


def generate_batch(options: PasswordOptions, count: int) -> list[str]:
    """Generate multiple independent cryptographically secure passwords (1..20)."""
    if not isinstance(count, int) or isinstance(count, bool) or not (MIN_BATCH <= count <= MAX_BATCH):
        raise ValueError(f"Batch count must be between {MIN_BATCH} and {MAX_BATCH}.")
    validate_options(options)
    return [generate_password(options) for _ in range(count)]


def validate_passphrase_options(options: PassphraseOptions) -> None:
    """Validate PassphraseOptions before sampling."""
    if isinstance(options.word_count, bool) or not isinstance(options.word_count, int):
        raise ValueError("Word count must be an integer.")
    if not (MIN_PASSPHRASE_WORDS <= options.word_count <= MAX_PASSPHRASE_WORDS):
        raise ValueError(
            f"Word count must be between {MIN_PASSPHRASE_WORDS} and {MAX_PASSPHRASE_WORDS}."
        )
    if options.separator not in ALLOWED_SEPARATORS:
        raise ValueError("Unsupported passphrase separator.")


def generate_passphrase(options: PassphraseOptions) -> str:
    """Generate a random passphrase from the bundled 256-word local list using `secrets`."""
    validate_passphrase_options(options)
    words = [secrets.choice(PASSPHRASE_WORDS) for _ in range(options.word_count)]
    if options.capitalize_words:
        words = [w.capitalize() for w in words]
    phrase = options.separator.join(words)
    if options.append_number:
        phrase = f"{phrase}{options.separator}{secrets.randbelow(100):02d}"
    return phrase


def generate_pin(digits: int = 6) -> str:
    """Generate a cryptographically random numeric PIN (4..12 digits) using `secrets`."""
    if isinstance(digits, bool) or not isinstance(digits, int) or not (4 <= digits <= 12):
        raise ValueError("PIN length must be an integer between 4 and 12.")
    return "".join(secrets.choice(string.digits) for _ in range(digits))


def generate_hex_token(num_bytes: int = 32) -> str:
    """Generate a cryptographically random hexadecimal API/secret token (8..64 bytes)."""
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int) or not (8 <= num_bytes <= 64):
        raise ValueError("Token byte length must be an integer between 8 and 64.")
    return secrets.token_hex(num_bytes)


def generate_urlsafe_token(num_bytes: int = 24) -> str:
    """Generate a cryptographically random URL-safe base64 token (8..64 bytes)."""
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int) or not (8 <= num_bytes <= 64):
        raise ValueError("Token byte length must be an integer between 8 and 64.")
    return secrets.token_urlsafe(num_bytes)


def estimate_passphrase_entropy_bits(options: PassphraseOptions) -> float:
    """Exact theoretical entropy bits for uniform CSPRNG selection from PASSPHRASE_WORDS."""
    validate_passphrase_options(options)
    bits = options.word_count * math.log2(len(PASSPHRASE_WORDS))
    if options.append_number:
        bits += math.log2(100)
    return round(bits, 1)


def _has_sequential_run(text: str, run_length: int = 4) -> bool:
    """Detect simple ascending or descending ASCII runs like 'abcd' or '4321'."""
    if len(text) < run_length:
        return False
    lowered = text.lower()
    asc = 1
    desc = 1
    for i in range(1, len(lowered)):
        diff = ord(lowered[i]) - ord(lowered[i - 1])
        asc = asc + 1 if diff == 1 else 1
        desc = desc + 1 if diff == -1 else 1
        if asc >= run_length or desc >= run_length:
            return True
    return False


def estimate_strength(password: str) -> StrengthReport:
    """Compute a transparent, rough theoretical strength estimate for a password."""
    if not password:
        return StrengthReport(
            entropy_bits=0.0,
            score=0,
            label="Empty",
            recommendations=["Generate a password to view strength guidance."],
        )

    has_lower = any("a" <= ch <= "z" for ch in password)
    has_upper = any("A" <= ch <= "Z" for ch in password)
    has_digit = any("0" <= ch <= "9" for ch in password)
    has_symbol = any(ch in SYMBOLS or (ch.isascii() and not ch.isalnum()) for ch in password)
    has_non_ascii = any(not ch.isascii() for ch in password)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += len(SYMBOLS)
    if has_non_ascii:
        pool_size += 64  # conservative Unicode class contribution

    entropy = len(password) * math.log2(max(pool_size, 2))
    unique_ratio = len(set(password)) / len(password)
    if unique_ratio < 0.5:
        entropy *= 0.70
    elif unique_ratio < 0.7:
        entropy *= 0.88

    if _has_sequential_run(password):
        entropy *= 0.80

    recommendations: list[str] = []
    if len(password) < 12:
        recommendations.append("Use at least 12–16 characters for stronger offline resistance.")
    if not has_upper:
        recommendations.append("Add uppercase letters to expand the character pool.")
    if not has_lower:
        recommendations.append("Add lowercase letters to expand the character pool.")
    if not has_digit:
        recommendations.append("Include numeric digits.")
    if not has_symbol:
        recommendations.append("Include special symbols for higher theoretical entropy.")
    if unique_ratio < 0.5:
        recommendations.append("High character repetition detected; prefer longer random output.")
    if not recommendations:
        recommendations.append("Strong configuration. Save in a trusted password manager (this app never saves secrets).")

    score = min(100, int((entropy / 100.0) * 100))
    if entropy < 40:
        label = "Weak"
    elif entropy < 60:
        label = "Fair"
    elif entropy < 80:
        label = "Strong"
    else:
        label = "Very Strong"

    return StrengthReport(
        entropy_bits=round(entropy, 1),
        score=score,
        label=label,
        recommendations=recommendations,
    )
