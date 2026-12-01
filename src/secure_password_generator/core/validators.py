"""Input validation utilities for Secure Password Generator."""

from __future__ import annotations


def parse_positive_int(
    raw_value: str | int,
    field_name: str,
    min_value: int = 1,
    max_value: int | None = None,
) -> int:
    """Parse and validate an integer within an inclusive range, rejecting booleans and floats."""
    if isinstance(raw_value, bool):
        raise ValueError(f"{field_name} must be a whole number, not a boolean.")
    if isinstance(raw_value, float):
        raise ValueError(f"{field_name} must be a whole number.")
    text = str(raw_value).strip()
    if not text:
        raise ValueError(f"{field_name} cannot be empty.")
    try:
        value = int(text)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a whole number.") from exc

    if value < min_value:
        raise ValueError(f"{field_name} must be at least {min_value}.")
    if max_value is not None and value > max_value:
        raise ValueError(f"{field_name} must be at most {max_value}.")
    return value
