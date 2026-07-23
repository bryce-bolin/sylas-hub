"""Single-owner account enrollment and credential verification.

The HTTP layer is intentionally kept out of this module.  Routes can map the
defined validation/conflict/authorization failures to either JSON or HTML while
all password hashing and normalization rules remain identical.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from typing import Optional, Protocol

from .database import InvalidRecordError, OwnerAccount, RecordConflictError
from .integrations.auth import SessionManager


UTC = timezone.utc
USERNAME_PATTERN = re.compile(r"^[a-z0-9_.-]{5,15}$")
EMAIL_LOCAL_PATTERN = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
EMAIL_DOMAIN_LABEL_PATTERN = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128
MAX_LOGIN_PASSWORD_LENGTH = 1024


def _utc_now() -> datetime:
    return datetime.now(UTC)


class OwnerAccountRepository(Protocol):
    def has_owner_account(self) -> bool: ...

    def create_owner_account(
        self,
        *,
        email: str,
        username: str,
        password_hash: str,
        now: datetime,
    ) -> OwnerAccount: ...

    def get_owner_account_by_email(self, email: str) -> Optional[OwnerAccount]: ...

    def get_owner_account(self) -> Optional[OwnerAccount]: ...


class OwnerAccountError(RuntimeError):
    """Base class for safe account-service failures."""


class OwnerAccountValidationError(OwnerAccountError, ValueError):
    def __init__(self, field: str, message: str) -> None:
        self.field = field
        self.message = message
        super().__init__(message)


class OwnerAccountConflictError(OwnerAccountError):
    """The single-owner account has already been enrolled."""


class EnrollmentAuthorizationError(OwnerAccountError, PermissionError):
    """The configured bootstrap password did not authorize enrollment."""


# Concise aliases for route code that is not owner-account-specific.
AccountValidationError = OwnerAccountValidationError
AccountConflictError = OwnerAccountConflictError


def normalize_email(value: str) -> str:
    if not isinstance(value, str):
        raise OwnerAccountValidationError("email", "Enter a valid email address.")
    candidate = unicodedata.normalize("NFKC", value).strip().casefold()
    if (
        not candidate
        or len(candidate) > 254
        or candidate.count("@") != 1
        or any(character.isspace() or ord(character) < 0x20 for character in candidate)
    ):
        raise OwnerAccountValidationError("email", "Enter a valid email address.")
    local, raw_domain = candidate.rsplit("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not EMAIL_LOCAL_PATTERN.fullmatch(local)
    ):
        raise OwnerAccountValidationError("email", "Enter a valid email address.")
    try:
        domain = raw_domain.rstrip(".").encode("idna").decode("ascii").casefold()
    except UnicodeError as error:
        raise OwnerAccountValidationError("email", "Enter a valid email address.") from error
    labels = domain.split(".")
    if (
        not domain
        or len(domain) > 253
        or len(labels) < 2
        or any(not EMAIL_DOMAIN_LABEL_PATTERN.fullmatch(label) for label in labels)
    ):
        raise OwnerAccountValidationError("email", "Enter a valid email address.")
    normalized = f"{local}@{domain}"
    if len(normalized) > 254:
        raise OwnerAccountValidationError("email", "Enter a valid email address.")
    return normalized


def normalize_username(value: str) -> str:
    if not isinstance(value, str):
        raise OwnerAccountValidationError(
            "username",
            "Username must be 5–15 letters, numbers, periods, underscores, or hyphens.",
        )
    candidate = unicodedata.normalize("NFKC", value).strip().casefold()
    if not USERNAME_PATTERN.fullmatch(candidate):
        raise OwnerAccountValidationError(
            "username",
            "Username must be 5–15 letters, numbers, periods, underscores, or hyphens.",
        )
    return candidate


def validate_new_password(value: str) -> str:
    if not isinstance(value, str):
        raise OwnerAccountValidationError("password", "Enter a valid password.")
    if not MIN_PASSWORD_LENGTH <= len(value) <= MAX_PASSWORD_LENGTH:
        raise OwnerAccountValidationError(
            "password",
            "Password must contain 12–128 characters.",
        )
    if not any(character.islower() for character in value):
        raise OwnerAccountValidationError(
            "password",
            "Password must include an uppercase letter, a lowercase letter, and a number.",
        )
    if not any(character.isupper() for character in value):
        raise OwnerAccountValidationError(
            "password",
            "Password must include an uppercase letter, a lowercase letter, and a number.",
        )
    if not any(character.isdigit() for character in value):
        raise OwnerAccountValidationError(
            "password",
            "Password must include an uppercase letter, a lowercase letter, and a number.",
        )
    return value


class OwnerAccountService:
    """Enroll and authenticate the one account that owns this workspace."""

    def __init__(
        self,
        repository: OwnerAccountRepository,
        session_manager: SessionManager,
        *,
        clock=_utc_now,
        password_iterations: int = 600_000,
    ) -> None:
        if not 200_000 <= password_iterations <= 5_000_000:
            raise ValueError("password_iterations must be between 200000 and 5000000")
        self.repository = repository
        self.session_manager = session_manager
        self.clock = clock
        self.password_iterations = password_iterations
        # Unknown-email authentication performs the same PBKDF2 primitive as a
        # real record.  The random salt is process-local and never persisted.
        self._dummy_password_hash = SessionManager.hash_password(
            "Sylas-dummy-password-1",
            iterations=password_iterations,
        )

    def has_owner_account(self) -> bool:
        return self.repository.has_owner_account()

    def register(self, email: str, username: str, password: str) -> "OwnerAccount":
        normalized_email = normalize_email(email)
        normalized_username = normalize_username(username)

        # Once enrollment is complete, fail identically before checking the
        # bootstrap secret so signup cannot become a password oracle.
        if self.repository.has_owner_account():
            raise OwnerAccountConflictError("The owner account has already been created.")

        # A pre-existing environment password is the bootstrap secret.  Using
        # the same submitted value avoids adding a second secret to the signup
        # form while preventing an unauthenticated visitor from claiming a
        # previously protected local workspace.  Legacy configured passwords
        # were historically allowed to omit the newer complexity rules, so a
        # matching bootstrap value remains enrollable instead of stranding an
        # existing production installation.
        if self.session_manager.has_configured_password:
            if (
                not isinstance(password, str)
                or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_LOGIN_PASSWORD_LENGTH
                or not self.session_manager.verify_password(password)
            ):
                raise EnrollmentAuthorizationError(
                    "The supplied credentials cannot enroll this workspace."
                )
            validated_password = password
        else:
            validated_password = validate_new_password(password)

        password_hash = SessionManager.hash_password(
            validated_password,
            iterations=self.password_iterations,
        )
        now = self.clock()
        if now.tzinfo is None or now.utcoffset() is None:
            raise RuntimeError("Account service clock must return an aware datetime.")
        try:
            return self.repository.create_owner_account(
                email=normalized_email,
                username=normalized_username,
                password_hash=password_hash,
                now=now.astimezone(UTC),
            )
        except RecordConflictError as error:
            raise OwnerAccountConflictError(
                "The owner account has already been created."
            ) from error
        except InvalidRecordError as error:
            # Inputs were validated above; keep repository implementation
            # details out of user-facing responses.
            raise OwnerAccountValidationError(
                "account",
                "The owner account could not be created from those values.",
            ) from error

    def authenticate(
        self,
        password: str,
        email: Optional[str] = None,
    ) -> Optional["OwnerAccount"]:
        """Authenticate a stored owner, with email optional for legacy clients."""

        if not self._valid_login_password(password):
            self._dummy_verify(password if isinstance(password, str) else "")
            return None
        if email is None:
            account = self.repository.get_owner_account()
        else:
            normalized_email = normalize_email(email)
            account = self.repository.get_owner_account_by_email(normalized_email)
        if account is None:
            self._dummy_verify(password)
            return None
        if not SessionManager.verify_password_hash(password, account.password_hash):
            return None
        return account

    def authenticate_user_id(
        self,
        password: str,
        email: Optional[str] = None,
    ) -> Optional[int]:
        """Return uid=1 for stored or pre-enrollment legacy authentication.

        Email-based page login deliberately requires an enrolled account.  The
        email-less legacy API remains usable before enrollment with either its
        configured environment password or development auto-login behavior.
        """

        account = self.authenticate(password, email=email)
        if account is not None:
            return account.user_id
        if email is not None or self.repository.has_owner_account():
            return None
        if not self._valid_login_password(password):
            return None
        if self.session_manager.development_auto_login:
            return 1
        if self.session_manager.verify_password(password):
            return 1
        return None

    def verify_credentials(self, password: str, email: Optional[str] = None) -> bool:
        return self.authenticate_user_id(password, email=email) is not None

    @staticmethod
    def _valid_login_password(password: object) -> bool:
        return isinstance(password, str) and 1 <= len(password) <= MAX_LOGIN_PASSWORD_LENGTH

    def _dummy_verify(self, password: str) -> None:
        SessionManager.verify_password_hash(password, self._dummy_password_hash)
