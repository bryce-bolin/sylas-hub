"""Authenticated encryption for provider credentials.

``APP_ENCRYPTION_KEY`` is a URL-safe base64 encoding of exactly 32 random
bytes, the same representation produced by :func:`generate_encryption_key`.
Encrypted values use an application envelope (``v1.``) so a future key or
cipher migration can be introduced without guessing how an existing value was
created.
"""

from __future__ import annotations

import base64
import binascii
import os
from typing import Mapping, Optional

from cryptography.fernet import Fernet, InvalidToken


APP_ENCRYPTION_KEY = "APP_ENCRYPTION_KEY"
ENVELOPE_VERSION = "v1"
_ENVELOPE_PREFIX = f"{ENVELOPE_VERSION}."
_KEY_BYTES = 32
_ENCODED_KEY_BYTES = 44
_MAX_ENVELOPE_CHARACTERS = 128 * 1024


class EncryptionConfigurationError(ValueError):
    """The application encryption key is missing or invalid."""


class TokenDecryptionError(ValueError):
    """A stored credential could not be authenticated or decoded safely."""


# Familiar alias for callers that describe the failure in terms of its input.
InvalidEncryptedTokenError = TokenDecryptionError


def generate_encryption_key() -> str:
    """Generate a key suitable for ``APP_ENCRYPTION_KEY``.

    The caller is responsible for placing the returned value in a secret
    manager.  Application code must never print or log it.
    """

    return Fernet.generate_key().decode("ascii")


def parse_encryption_key(value: str) -> bytes:
    """Validate and return a canonical Fernet key without accepting ambiguity."""

    if not isinstance(value, str) or not value:
        raise EncryptionConfigurationError(
            f"{APP_ENCRYPTION_KEY} must be a URL-safe base64-encoded 32-byte key."
        )
    if value != value.strip() or len(value.encode("utf-8")) != _ENCODED_KEY_BYTES:
        raise EncryptionConfigurationError(
            f"{APP_ENCRYPTION_KEY} must be a URL-safe base64-encoded 32-byte key."
        )
    try:
        encoded = value.encode("ascii")
        decoded = base64.b64decode(encoded, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as error:
        raise EncryptionConfigurationError(
            f"{APP_ENCRYPTION_KEY} must be a URL-safe base64-encoded 32-byte key."
        ) from error
    if len(decoded) != _KEY_BYTES or base64.urlsafe_b64encode(decoded) != encoded:
        raise EncryptionConfigurationError(
            f"{APP_ENCRYPTION_KEY} must be a URL-safe base64-encoded 32-byte key."
        )
    return encoded


def encryption_key_from_environment(
    environ: Optional[Mapping[str, str]] = None,
) -> bytes:
    source = os.environ if environ is None else environ
    value = source.get(APP_ENCRYPTION_KEY)
    if value is None:
        raise EncryptionConfigurationError(
            f"{APP_ENCRYPTION_KEY} is required for connected-app credentials."
        )
    return parse_encryption_key(value)


class TokenCipher:
    """Encrypt and authenticate OAuth credentials without exposing key material."""

    __slots__ = ("_fernet",)

    def __init__(self, encoded_key: bytes) -> None:
        # Re-parse here so direct construction is as strict as env construction.
        try:
            text_key = encoded_key.decode("ascii")
        except (AttributeError, UnicodeDecodeError) as error:
            raise EncryptionConfigurationError(
                f"{APP_ENCRYPTION_KEY} must be supplied as ASCII bytes."
            ) from error
        self._fernet = Fernet(parse_encryption_key(text_key))

    @classmethod
    def from_environment(
        cls,
        environ: Optional[Mapping[str, str]] = None,
    ) -> "TokenCipher":
        return cls(encryption_key_from_environment(environ))

    def __repr__(self) -> str:
        return f"TokenCipher(envelope_version={ENVELOPE_VERSION!r}, key=<redacted>)"

    def encrypt(self, plaintext: str) -> str:
        if not isinstance(plaintext, str) or not plaintext:
            raise ValueError("OAuth token plaintext must be a non-empty string")
        payload = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{_ENVELOPE_PREFIX}{payload}"

    def decrypt(self, envelope: str) -> str:
        if (
            not isinstance(envelope, str)
            or not envelope
            or len(envelope) > _MAX_ENVELOPE_CHARACTERS
        ):
            raise TokenDecryptionError("Encrypted token is invalid or could not be authenticated.")
        version, separator, payload = envelope.partition(".")
        if separator != "." or version != ENVELOPE_VERSION or not payload:
            raise TokenDecryptionError("Encrypted token is invalid or could not be authenticated.")
        try:
            plaintext = self._fernet.decrypt(payload.encode("ascii"))
            return plaintext.decode("utf-8")
        except (InvalidToken, UnicodeEncodeError, UnicodeDecodeError, ValueError):
            # Do not chain cryptography/parser errors: their representations are
            # unnecessary at the trust boundary and can encourage unsafe logging.
            raise TokenDecryptionError(
                "Encrypted token is invalid or could not be authenticated."
            ) from None

    encrypt_token = encrypt
    decrypt_token = decrypt
