from __future__ import annotations

import hashlib
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_hasher = PasswordHasher()
_PIN_PATTERN = re.compile(r"^[0-9]{6}$")


def validate_pin(pin: str) -> None:
    if not _PIN_PATTERN.fullmatch(pin):
        raise ValueError("El PIN debe contener exactamente 6 dígitos numéricos.")


def hash_pin(pin: str) -> str:
    validate_pin(pin)
    return _hasher.hash(pin)


def verify_pin(pin_hash: str, pin: str) -> bool:
    try:
        validate_pin(pin)
        return _hasher.verify(pin_hash, pin)
    except (ValueError, VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def issue_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
