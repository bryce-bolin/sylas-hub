"""Small signed-session boundary for sensitive integration routes.

Sylas Hub is currently a local, single-user application.  Integration routes
still use an explicit principal so every repository operation is tenant scoped.
Development may bootstrap that principal on loopback; production requires a
configured password hash and session secret.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Mapping, Optional, Tuple

from fastapi import HTTPException, Request, Response, status


UTC = timezone.utc
SESSION_COOKIE = "sylas_session"
CSRF_COOKIE = "sylas_csrf"
CSRF_HEADER = "X-CSRF-Token"
_MIN_PASSWORD_HASH_ITERATIONS = 200_000
_MAX_PASSWORD_HASH_ITERATIONS = 5_000_000
_INVALID_HASH_SALT = hashlib.sha256(b"sylas-invalid-password-hash").digest()[:16]


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(f"{value}{padding}".encode("ascii"))


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class AuthenticatedUser:
    id: int
    authenticated_at: datetime
    csrf_token: str
    development_auto_login: bool = False


class SessionConfigurationError(RuntimeError):
    """Raised when production authentication settings are unsafe or incomplete."""


class SessionManager:
    """Issue and verify HMAC-authenticated, short-lived local sessions."""

    def __init__(
        self,
        *,
        environment: str,
        secret: bytes,
        password_hash: Optional[str],
        clock: Callable[[], datetime] = _utc_now,
        lifetime: timedelta = timedelta(hours=8),
        recent_auth_window: timedelta = timedelta(minutes=20),
    ) -> None:
        self.environment = environment
        self._secret = secret
        self._password_hash = password_hash
        self._clock = clock
        self._lifetime = lifetime
        self._recent_auth_window = recent_auth_window

    @classmethod
    def from_environment(
        cls,
        *,
        clock: Callable[[], datetime] = _utc_now,
        environ: Optional[Mapping[str, str]] = None,
    ) -> "SessionManager":
        source = os.environ if environ is None else environ
        environment = source.get("SYLAS_ENVIRONMENT", "development").strip().lower()
        if environment not in {"development", "test", "production"}:
            raise SessionConfigurationError(
                "SYLAS_ENVIRONMENT must be development, test, or production."
            )

        raw_secret = source.get("SYLAS_SESSION_SECRET", "").strip()
        password_hash = source.get("SYLAS_AUTH_PASSWORD_HASH", "").strip() or None
        if raw_secret:
            secret = raw_secret.encode("utf-8")
            if len(secret) < 32:
                raise SessionConfigurationError(
                    "SYLAS_SESSION_SECRET must contain at least 32 characters."
                )
        elif environment == "production":
            raise SessionConfigurationError("SYLAS_SESSION_SECRET is required in production.")
        else:
            # Ephemeral by design: development sessions end when the process exits.
            secret = secrets.token_bytes(32)

        if environment == "production" and password_hash is None:
            raise SessionConfigurationError(
                "SYLAS_AUTH_PASSWORD_HASH is required in production."
            )
        if password_hash is not None:
            cls._parse_password_hash(password_hash)
        return cls(
            environment=environment,
            secret=secret,
            password_hash=password_hash,
            clock=clock,
        )

    @property
    def development_auto_login(self) -> bool:
        return self.environment != "production" and self._password_hash is None

    def development_auto_login_allowed(self, request: Request) -> bool:
        """Allow passwordless development access only from a loopback client."""

        if not self.development_auto_login:
            return False
        if self.environment == "test":
            return True
        if request.client is None:
            return False
        try:
            return ipaddress.ip_address(request.client.host).is_loopback
        except ValueError:
            return False

    def unconfigured_enrollment_allowed(self, request: Request) -> bool:
        """Require loopback for enrollment unless a bootstrap password protects it."""

        return self.has_configured_password or self.development_auto_login_allowed(request)

    @property
    def has_configured_password(self) -> bool:
        """Whether a legacy environment password protects this installation."""

        return self._password_hash is not None

    @staticmethod
    def hash_password(password: str, *, iterations: int = 600_000) -> str:
        if not 12 <= len(password) <= 1024:
            raise ValueError("password must contain between 12 and 1024 characters")
        if not _MIN_PASSWORD_HASH_ITERATIONS <= iterations <= _MAX_PASSWORD_HASH_ITERATIONS:
            raise ValueError("password hash iterations are outside the supported range")
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations, dklen=32
        )
        return f"pbkdf2_sha256${iterations}${_b64encode(salt)}${_b64encode(digest)}"

    @staticmethod
    def _parse_password_hash(value: str) -> Tuple[int, bytes, bytes]:
        try:
            algorithm, raw_iterations, raw_salt, raw_digest = value.split("$", 3)
            iterations = int(raw_iterations)
            salt = _b64decode(raw_salt)
            digest = _b64decode(raw_digest)
        except (ValueError, TypeError) as error:
            raise SessionConfigurationError(
                "SYLAS_AUTH_PASSWORD_HASH is not a valid pbkdf2_sha256 value."
            ) from error
        if (
            algorithm != "pbkdf2_sha256"
            or not _MIN_PASSWORD_HASH_ITERATIONS
            <= iterations
            <= _MAX_PASSWORD_HASH_ITERATIONS
            or len(salt) < 16
            or len(digest) != 32
        ):
            raise SessionConfigurationError(
                "SYLAS_AUTH_PASSWORD_HASH does not meet the minimum security parameters."
            )
        return iterations, salt, digest

    @classmethod
    def verify_password_hash(cls, password: str, password_hash: str) -> bool:
        """Verify an arbitrary stored PBKDF2 hash and fail closed if malformed.

        A bounded dummy derivation on malformed values avoids turning corrupt
        storage into an obvious fast-path during credential checks.
        """

        if not isinstance(password, str) or not isinstance(password_hash, str):
            password = password if isinstance(password, str) else ""
            hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                _INVALID_HASH_SALT,
                _MIN_PASSWORD_HASH_ITERATIONS,
                dklen=32,
            )
            return False
        try:
            iterations, salt, expected = cls._parse_password_hash(password_hash)
        except SessionConfigurationError:
            hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                _INVALID_HASH_SALT,
                _MIN_PASSWORD_HASH_ITERATIONS,
                dklen=32,
            )
            return False
        supplied = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations, dklen=32
        )
        return hmac.compare_digest(supplied, expected)

    def verify_password(self, password: str) -> bool:
        if self._password_hash is None:
            return False
        return self.verify_password_hash(password, self._password_hash)

    def issue(
        self,
        user_id: int = 1,
        *,
        development_auto_login: bool = False,
    ) -> Tuple[str, AuthenticatedUser]:
        if user_id <= 0:
            raise ValueError("user_id must be positive")
        now = self._clock().astimezone(UTC)
        csrf_token = secrets.token_urlsafe(32)
        payload = {
            "v": 2,
            "uid": user_id,
            "iat": int(now.timestamp()),
            "exp": int((now + self._lifetime).timestamp()),
            "csrf": csrf_token,
            "nonce": secrets.token_urlsafe(12),
            "am": "development_auto_login" if development_auto_login else "password",
        }
        encoded = _b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signature = _b64encode(
            hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest()
        )
        return (
            f"{encoded}.{signature}",
            AuthenticatedUser(
                id=user_id,
                authenticated_at=now,
                csrf_token=csrf_token,
                development_auto_login=development_auto_login,
            ),
        )

    def verify(self, token: str) -> AuthenticatedUser:
        try:
            encoded, raw_signature = token.split(".", 1)
            supplied_signature = _b64decode(raw_signature)
            expected_signature = hmac.new(
                self._secret, encoded.encode("ascii"), hashlib.sha256
            ).digest()
            if not hmac.compare_digest(supplied_signature, expected_signature):
                raise ValueError("signature mismatch")
            payload = json.loads(_b64decode(encoded))
            user_id = int(payload["uid"])
            issued_at = datetime.fromtimestamp(int(payload["iat"]), tz=UTC)
            expires_at = datetime.fromtimestamp(int(payload["exp"]), tz=UTC)
            csrf_token = payload["csrf"]
            authentication_method = payload["am"]
            if (
                payload.get("v") != 2
                or user_id <= 0
                or not isinstance(csrf_token, str)
                or authentication_method not in {"password", "development_auto_login"}
            ):
                raise ValueError("invalid payload")
            if expires_at <= self._clock().astimezone(UTC):
                raise ValueError("expired")
        except (ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeError) as error:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication is required.",
            ) from error
        return AuthenticatedUser(
            id=user_id,
            authenticated_at=issued_at,
            csrf_token=csrf_token,
            development_auto_login=authentication_method == "development_auto_login",
        )

    def set_cookies(self, response: Response, token: str, user: AuthenticatedUser) -> None:
        secure = self.environment == "production"
        max_age = max(1, int(self._lifetime.total_seconds()))
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=max_age,
            httponly=True,
            secure=secure,
            samesite="lax",
            path="/api",
        )
        response.set_cookie(
            CSRF_COOKIE,
            user.csrf_token,
            max_age=max_age,
            httponly=False,
            secure=secure,
            samesite="lax",
            path="/",
        )

    def clear_cookies(self, response: Response) -> None:
        response.delete_cookie(SESSION_COOKIE, path="/api")
        response.delete_cookie(CSRF_COOKIE, path="/")

    def authenticate(
        self,
        request: Request,
        response: Optional[Response] = None,
    ) -> AuthenticatedUser:
        raw_token = request.cookies.get(SESSION_COOKIE)
        if raw_token:
            return self.verify(raw_token)
        if self.development_auto_login_allowed(request):
            token, user = self.issue(1, development_auto_login=True)
            if response is not None:
                self.set_cookies(response, token, user)
            return user
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is required.",
        )

    def require_csrf(self, request: Request, user: AuthenticatedUser) -> None:
        header = request.headers.get(CSRF_HEADER, "")
        cookie = request.cookies.get(CSRF_COOKIE, "")
        if not (
            header
            and cookie
            and hmac.compare_digest(header, cookie)
            and hmac.compare_digest(header, user.csrf_token)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="The CSRF token is missing or invalid.",
            )

    def require_recent_auth(self, user: AuthenticatedUser) -> None:
        age = self._clock().astimezone(UTC) - user.authenticated_at
        if age > self._recent_auth_window:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Recent authentication is required for this action.",
            )
