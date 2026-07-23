from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

import pytest

from backend.account_service import (
    EnrollmentAuthorizationError,
    OwnerAccountConflictError,
    OwnerAccountService,
    OwnerAccountValidationError,
    normalize_email,
    normalize_username,
    validate_new_password,
)
from backend.database import RecordConflictError
from backend.integrations.auth import SessionManager


UTC = timezone.utc
NOW = datetime(2026, 7, 22, 18, 30, tzinfo=UTC)
VALID_PASSWORD = "Correct-Horse-7"


@dataclass(frozen=True)
class StubOwnerAccount:
    user_id: int
    email: str
    username: str
    password_hash: str
    created_at: datetime
    updated_at: datetime


class StubOwnerRepository:
    def __init__(self) -> None:
        self.account: Optional[StubOwnerAccount] = None
        self.create_calls: list[dict[str, object]] = []
        self.conflict_on_create = False

    def has_owner_account(self) -> bool:
        return self.account is not None

    def create_owner_account(
        self,
        *,
        email: str,
        username: str,
        password_hash: str,
        now: datetime,
    ) -> StubOwnerAccount:
        self.create_calls.append(
            {
                "email": email,
                "username": username,
                "password_hash": password_hash,
                "now": now,
            }
        )
        if self.conflict_on_create or self.account is not None:
            raise RecordConflictError("owner exists")
        self.account = StubOwnerAccount(
            user_id=1,
            email=email,
            username=username,
            password_hash=password_hash,
            created_at=now,
            updated_at=now,
        )
        return self.account

    def get_owner_account_by_email(self, email: str) -> Optional[StubOwnerAccount]:
        if self.account is not None and self.account.email == email:
            return self.account
        return None

    def get_owner_account(self) -> Optional[StubOwnerAccount]:
        return self.account


def session_manager(password: Optional[str] = None) -> SessionManager:
    password_hash = (
        SessionManager.hash_password(password, iterations=200_000)
        if password is not None
        else None
    )
    return SessionManager(
        environment="test",
        secret=b"account-service-test-secret-32bytes",
        password_hash=password_hash,
        clock=lambda: NOW,
    )


def service(
    repository: StubOwnerRepository,
    *,
    configured_password: Optional[str] = None,
) -> OwnerAccountService:
    return OwnerAccountService(
        repository,
        session_manager(configured_password),
        clock=lambda: NOW,
        password_iterations=200_000,
    )


def test_email_and_username_are_validated_and_canonicalized() -> None:
    assert normalize_email("  Owner@BÜCHER.Example  ") == "owner@xn--bcher-kva.example"
    assert normalize_username("  Sylas.Owner_1  ") == "sylas.owner_1"

    for invalid in (
        "missing-at.example.com",
        "two@@example.com",
        ".owner@example.com",
        "owner..name@example.com",
        "owner@localhost",
        "owner@-example.com",
    ):
        with pytest.raises(OwnerAccountValidationError) as caught:
            normalize_email(invalid)
        assert caught.value.field == "email"

    for invalid in ("tiny", "has space", "contains@", "a" * 16):
        with pytest.raises(OwnerAccountValidationError) as caught:
            normalize_username(invalid)
        assert caught.value.field == "username"


@pytest.mark.parametrize(
    "password",
    [
        "Short-A1",
        "all-lowercase-123",
        "ALL-UPPERCASE-123",
        "No-Numbers-Here",
        "Aa1" + "x" * 126,
    ],
)
def test_new_password_policy_rejects_weak_or_oversized_values(password: str) -> None:
    with pytest.raises(OwnerAccountValidationError) as caught:
        validate_new_password(password)
    assert caught.value.field == "password"


def test_register_normalizes_identity_and_persists_only_pbkdf2_hash() -> None:
    repository = StubOwnerRepository()
    accounts = service(repository)

    account = accounts.register(
        " Owner@Example.COM ",
        " Owner.Name ",
        VALID_PASSWORD,
    )

    assert account.email == "owner@example.com"
    assert account.username == "owner.name"
    assert account.password_hash.startswith("pbkdf2_sha256$200000$")
    assert VALID_PASSWORD not in account.password_hash
    assert SessionManager.verify_password_hash(VALID_PASSWORD, account.password_hash)
    assert repository.create_calls[0]["now"] == NOW


def test_register_requires_configured_legacy_password_before_enrollment() -> None:
    repository = StubOwnerRepository()
    accounts = service(repository, configured_password=VALID_PASSWORD)
    assert accounts.session_manager.has_configured_password is True

    with pytest.raises(EnrollmentAuthorizationError):
        accounts.register("owner@example.com", "owner.name", "Different-Password-8")
    assert repository.create_calls == []

    account = accounts.register("owner@example.com", "owner.name", VALID_PASSWORD)
    assert account.user_id == 1

    # Once an owner exists, signup must not reveal whether a submitted value
    # matches the bootstrap password.
    with pytest.raises(OwnerAccountConflictError):
        accounts.register(
            "other@example.com",
            "other.owner",
            "Different-Password-8",
        )


def test_legacy_bootstrap_password_can_enroll_without_new_complexity_rules() -> None:
    repository = StubOwnerRepository()
    legacy_password = "abcdefghijkl"
    accounts = service(repository, configured_password=legacy_password)

    account = accounts.register(
        "owner@example.com",
        "owner.name",
        legacy_password,
    )

    assert account.user_id == 1
    assert accounts.authenticate(legacy_password, "owner@example.com") == account


def test_register_reports_existing_and_concurrent_owner_conflicts() -> None:
    repository = StubOwnerRepository()
    accounts = service(repository)
    accounts.register("owner@example.com", "owner.name", VALID_PASSWORD)

    with pytest.raises(OwnerAccountConflictError):
        accounts.register("other@example.com", "other.name", "Another-Good-8")

    racing_repository = StubOwnerRepository()
    racing_repository.conflict_on_create = True
    racing_accounts = service(racing_repository)
    with pytest.raises(OwnerAccountConflictError):
        racing_accounts.register("owner@example.com", "owner.name", VALID_PASSWORD)


def test_authenticate_supports_email_and_legacy_password_only_login() -> None:
    repository = StubOwnerRepository()
    accounts = service(repository)
    enrolled = accounts.register("owner@example.com", "owner.name", VALID_PASSWORD)

    assert accounts.authenticate(VALID_PASSWORD, " OWNER@EXAMPLE.COM ") == enrolled
    assert accounts.authenticate(VALID_PASSWORD) == enrolled
    assert accounts.authenticate_user_id(VALID_PASSWORD) == 1
    assert accounts.authenticate("wrong-password", "owner@example.com") is None
    assert accounts.authenticate(VALID_PASSWORD, "unknown@example.com") is None
    assert accounts.authenticate_user_id(VALID_PASSWORD, "unknown@example.com") is None


def test_pre_enrollment_legacy_login_uses_env_password_but_email_login_does_not() -> None:
    repository = StubOwnerRepository()
    protected = service(repository, configured_password=VALID_PASSWORD)

    assert protected.authenticate_user_id(VALID_PASSWORD) == 1
    assert protected.verify_credentials(VALID_PASSWORD) is True
    assert protected.authenticate_user_id("wrong-password") is None
    assert protected.authenticate_user_id(VALID_PASSWORD, "owner@example.com") is None

    development = service(StubOwnerRepository())
    assert development.authenticate_user_id("any-non-empty-password") == 1
    assert development.authenticate_user_id("") is None


def test_stored_malformed_hash_fails_closed_without_raising() -> None:
    repository = StubOwnerRepository()
    repository.account = StubOwnerAccount(
        user_id=1,
        email="owner@example.com",
        username="owner.name",
        password_hash="not-a-valid-hash",
        created_at=NOW,
        updated_at=NOW,
    )
    accounts = service(repository)

    assert accounts.authenticate(VALID_PASSWORD, "owner@example.com") is None
    assert SessionManager.verify_password_hash(VALID_PASSWORD, "malformed") is False


def test_password_hash_generator_rejects_unusable_password_lengths() -> None:
    with pytest.raises(ValueError):
        SessionManager.hash_password("short")
    with pytest.raises(ValueError):
        SessionManager.hash_password("A" * 1025)
    with pytest.raises(ValueError):
        SessionManager.hash_password(VALID_PASSWORD, iterations=1)
