from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from backend.database import Database
from backend.integrations.auth import SessionConfigurationError, SessionManager
from backend.integrations.config import (
    IntegrationConfigurationError,
    IntegrationSettings,
)
from backend.integrations.encryption import (
    TokenCipher,
    TokenDecryptionError,
    generate_encryption_key,
)
from backend.integrations.registry import DEFAULT_INTEGRATION_REGISTRY
from backend.integrations.service import IntegrationService, IntegrationServiceError
from backend.main import create_app


NOW = datetime(2026, 7, 22, 16, 0, tzinfo=timezone.utc)


def fixed_clock() -> datetime:
    return NOW


def initialized_database(path: Path, *, timezone_name: str = "UTC") -> Database:
    database = Database(path)
    database.initialize(NOW, default_timezone=timezone_name)
    return database


def test_registry_matches_implemented_least_privilege_capabilities() -> None:
    canvas = DEFAULT_INTEGRATION_REGISTRY.get("canvas")
    slack = DEFAULT_INTEGRATION_REGISTRY.get("slack")

    assert "CANVAS_ALLOWED_ORIGINS" in canvas.required_environment_variables
    assert "url:GET|/api/v1/users/self/upcoming_events" in (
        canvas.requested_oauth_permissions
    )
    assert canvas.can_modify_content is False

    assert slack.requested_oauth_permissions == ("users:read",)
    assert slack.supported_capabilities == ("read_workspace_identity",)
    assert slack.can_read_content is False
    assert slack.can_modify_content is False
    assert slack.supports_background_sync is False


def test_missing_provider_configuration_is_reported_without_values() -> None:
    marker = "secret-value-that-must-not-appear"
    gmail = DEFAULT_INTEGRATION_REGISTRY.get("gmail")
    canvas = DEFAULT_INTEGRATION_REGISTRY.get("canvas")

    gmail_status = gmail.configuration_status({"SYLAS_ENVIRONMENT": "test"})
    assert gmail_status.configured is False
    assert set(gmail_status.missing_environment_variables) == {
        "GOOGLE_OAUTH_CLIENT_ID",
        "GOOGLE_OAUTH_CLIENT_SECRET",
        "GOOGLE_OAUTH_REDIRECT_URI",
        "APP_ENCRYPTION_KEY",
    }
    assert marker not in repr(gmail_status)

    canvas_environment = {
        "SYLAS_ENVIRONMENT": "test",
        "CANVAS_OAUTH_CLIENT_ID": "canvas-client",
        "CANVAS_OAUTH_CLIENT_SECRET": marker,
        "CANVAS_OAUTH_REDIRECT_URI": (
            "https://hub.example.test/api/integrations/canvas/callback"
        ),
        "APP_ENCRYPTION_KEY": generate_encryption_key(),
    }
    canvas_status = canvas.configuration_status(canvas_environment)
    assert canvas_status.configured is False
    assert canvas_status.missing_environment_variables == ("CANVAS_ALLOWED_ORIGINS",)
    assert marker not in repr(canvas_status)


def test_production_rejects_mock_mode_and_incomplete_authentication(
    tmp_path: Path,
) -> None:
    with pytest.raises(IntegrationConfigurationError):
        IntegrationSettings.from_environment(
            {
                "SYLAS_ENVIRONMENT": "production",
                "SYLAS_INTEGRATION_MOCK_MODE": "true",
            }
        )

    with pytest.raises(IntegrationConfigurationError):
        create_app(
            database_path=tmp_path / "forbidden-production-mock.sqlite3",
            default_timezone="UTC",
            allowed_hosts=["testserver"],
            integration_environ={
                "SYLAS_ENVIRONMENT": "production",
                "SYLAS_INTEGRATION_MOCK_MODE": "true",
            },
        )

    with pytest.raises(SessionConfigurationError):
        SessionManager.from_environment(
            environ={"SYLAS_ENVIRONMENT": "production"},
            clock=fixed_clock,
        )


def test_token_cipher_round_trip_rejects_tampering_and_wrong_keys() -> None:
    plaintext = "provider-token-that-must-remain-secret"
    first = TokenCipher.from_environment(
        {"APP_ENCRYPTION_KEY": generate_encryption_key()}
    )
    second = TokenCipher.from_environment(
        {"APP_ENCRYPTION_KEY": generate_encryption_key()}
    )

    envelope = first.encrypt(plaintext)
    assert envelope.startswith("v1.")
    assert plaintext not in envelope
    assert first.decrypt(envelope) == plaintext

    replacement = "A" if envelope[12] != "A" else "B"
    tampered = f"{envelope[:12]}{replacement}{envelope[13:]}"
    with pytest.raises(TokenDecryptionError):
        first.decrypt(tampered)
    with pytest.raises(TokenDecryptionError):
        second.decrypt(envelope)


def test_scope_changes_require_reauthorization_before_provider_io(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(500)

    key = generate_encryption_key()
    environment = {
        "SYLAS_ENVIRONMENT": "test",
        "APP_ENCRYPTION_KEY": key,
        "GOOGLE_OAUTH_CLIENT_ID": "google-client",
        "GOOGLE_OAUTH_CLIENT_SECRET": "google-secret",
        "GOOGLE_OAUTH_REDIRECT_URI": (
            "https://hub.example.test/api/integrations/google/callback"
        ),
    }
    database = initialized_database(tmp_path / "scope-change.sqlite3")
    with httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=environment,
            sleeper=lambda _: None,
        )
        assert service.cipher is not None
        account = service.storage.create_account(
            user_id=1,
            integration_type="gmail",
            provider="google",
            external_account_id="google-account",
            encrypted_access_token=service.cipher.encrypt("access-token"),
            granted_scopes=("openid", "email"),
            now=NOW,
        )
        sync, created = service.enqueue_sync(user_id=1, account_id=account.id)
        finished = service.run_sync(user_id=1, sync_id=sync.id)
        updated = service.storage.get_account(1, account.id)

    assert created is True
    assert requests == []
    assert finished.status == "failed"
    assert finished.safe_error_code == "permissions_changed"
    assert updated.connection_status == "action_required"


def test_refresh_with_reduced_scopes_stops_before_content_sync(tmp_path: Path) -> None:
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        assert request.url.path == "/token"
        return httpx.Response(
            200,
            json={
                "access_token": "refreshed-access-token",
                "expires_in": 3600,
                "scope": "openid email",
            },
        )

    key = generate_encryption_key()
    environment = {
        "SYLAS_ENVIRONMENT": "test",
        "APP_ENCRYPTION_KEY": key,
        "GOOGLE_OAUTH_CLIENT_ID": "google-client",
        "GOOGLE_OAUTH_CLIENT_SECRET": "google-secret",
        "GOOGLE_OAUTH_REDIRECT_URI": (
            "https://hub.example.test/api/integrations/google/callback"
        ),
    }
    database = initialized_database(tmp_path / "refresh-scope-change.sqlite3")
    with httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=environment,
            sleeper=lambda _: None,
        )
        assert service.cipher is not None
        account = service.storage.create_account(
            user_id=1,
            integration_type="gmail",
            provider="google",
            external_account_id="google-account",
            encrypted_access_token=service.cipher.encrypt("old-access-token"),
            encrypted_refresh_token=service.cipher.encrypt("refresh-token"),
            token_expires_at=NOW + timedelta(seconds=30),
            granted_scopes=(
                "openid",
                "email",
                "https://www.googleapis.com/auth/gmail.readonly",
            ),
            now=NOW,
        )
        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        finished = service.run_sync(user_id=1, sync_id=sync.id)
        updated = service.storage.get_account(1, account.id)

    assert requested_paths == ["/token"]
    assert finished.status == "failed"
    assert finished.safe_error_code == "permissions_changed"
    assert updated.connection_status == "action_required"


def test_slack_identity_beta_refuses_activity_sync(tmp_path: Path) -> None:
    database = initialized_database(tmp_path / "slack-beta.sqlite3")
    service = IntegrationService(
        database,
        clock=fixed_clock,
        environ={
            "SYLAS_ENVIRONMENT": "test",
            "SYLAS_INTEGRATION_MOCK_MODE": "true",
        },
    )
    account = service.storage.create_account(
        user_id=1,
        integration_type="slack",
        provider="slack",
        external_account_id="workspace:user",
        granted_scopes=("users:read",),
        is_mock=True,
        now=NOW,
    )

    with pytest.raises(IntegrationServiceError) as captured:
        service.enqueue_sync(user_id=1, account_id=account.id)

    service.close()
    assert captured.value.code == "sync_not_available"


def test_integration_today_uses_the_profile_local_calendar_day(tmp_path: Path) -> None:
    database = initialized_database(
        tmp_path / "local-day.sqlite3",
        timezone_name="America/Chicago",
    )
    service = IntegrationService(
        database,
        clock=fixed_clock,
        environ={
            "SYLAS_ENVIRONMENT": "test",
            "SYLAS_INTEGRATION_MOCK_MODE": "true",
        },
    )
    account = service.storage.create_account(
        user_id=1,
        integration_type="google_calendar",
        provider="google",
        external_account_id="calendar-account",
        granted_scopes=(
            "openid",
            "email",
            "https://www.googleapis.com/auth/calendar.readonly",
        ),
        is_mock=True,
        now=NOW,
    )
    for external_id, occurred_at in (
        ("before-local-day", datetime(2026, 7, 22, 4, 59, tzinfo=timezone.utc)),
        ("earlier-local-today", datetime(2026, 7, 22, 6, 0, tzinfo=timezone.utc)),
        ("next-local-day", datetime(2026, 7, 23, 5, 0, tzinfo=timezone.utc)),
    ):
        service.storage.upsert_activity(
            user_id=1,
            connected_account_id=account.id,
            provider="google_calendar",
            external_activity_id=external_id,
            activity_type="calendar_event",
            title=external_id,
            source_name="Google Calendar",
            occurred_at=occurred_at,
            status="scheduled",
            metadata={"start_at": occurred_at.isoformat()},
            now=NOW,
        )

    today_ids = {
        item.external_activity_id for item in service.dashboard(1).today.events
    }

    service.close()
    assert today_ids == {"earlier-local-today"}
