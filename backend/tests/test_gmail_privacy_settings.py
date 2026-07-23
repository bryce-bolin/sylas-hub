from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from backend.database import Database
from backend.integrations.auth import CSRF_COOKIE, SESSION_COOKIE, SessionManager
from backend.integrations.service import IntegrationService
from backend.main import create_app


NOW = datetime(2026, 7, 22, 16, 0, tzinfo=timezone.utc)
MOCK_ENVIRONMENT = {
    "SYLAS_ENVIRONMENT": "test",
    "SYLAS_INTEGRATION_MOCK_MODE": "true",
}


def fixed_clock() -> datetime:
    return NOW


def mock_app(path: Path, *, sessions: SessionManager | None = None):
    return create_app(
        database_path=path,
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_environ=MOCK_ENVIRONMENT,
        integration_session_manager=sessions,
    )


def csrf_headers(client: TestClient) -> dict[str, str]:
    token = client.cookies.get(CSRF_COOKIE)
    assert token
    return {"X-CSRF-Token": token}


def connect_mock_gmail(client: TestClient) -> int:
    assert client.get("/api/integrations").status_code == 200
    response = client.post(
        "/api/integrations/gmail/connect",
        json={},
        headers=csrf_headers(client),
    )
    assert response.status_code == 200
    callback = client.get(response.json()["authorizationUrl"], follow_redirects=False)
    assert callback.status_code == 303
    return client.get("/api/integrations/connections").json()["connections"][0]["id"]


def create_mock_account(service: IntegrationService, external_id: str):
    return service.storage.create_account(
        user_id=1,
        integration_type="gmail",
        provider="google",
        external_account_id=external_id,
        external_account_email=f"{external_id}@example.test",
        granted_scopes=("gmail.readonly",),
        is_mock=True,
        now=NOW,
    )


def sync_account(service: IntegrationService, account_id: int) -> None:
    sync, created = service.enqueue_sync(user_id=1, account_id=account_id)
    assert created is True
    assert service.run_sync(user_id=1, sync_id=sync.id).status == "succeeded"


def test_gmail_settings_api_defaults_updates_and_audits_without_secret_values(
    tmp_path: Path,
) -> None:
    application = mock_app(tmp_path / "privacy-api.sqlite3")
    with TestClient(application) as client:
        account_id = connect_mock_gmail(client)
        initial = client.get("/api/integrations/gmail/settings")
        assert initial.status_code == 200
        assert initial.json() == {
            "contentAccessMode": "ask_before_reading",
            "accountGrants": [
                {
                    "connectedAccountId": account_id,
                    "allowedSenders": [],
                    "allowedCategories": [],
                }
            ],
            "availableCategories": [
                "CATEGORY_PERSONAL",
                "CATEGORY_UPDATES",
                "CATEGORY_PROMOTIONS",
                "CATEGORY_SOCIAL",
                "CATEGORY_FORUMS",
                "IMPORTANT",
                "STARRED",
            ],
            "updatedAt": NOW.isoformat().replace("+00:00", "Z"),
        }

        rejected = client.patch(
            "/api/integrations/gmail/settings",
            json={"contentAccessMode": "metadata_only"},
        )
        assert rejected.status_code == 403
        assert rejected.json()["error"]["code"] == "csrf_failed"

        broad_category = client.patch(
            "/api/integrations/gmail/settings",
            json={
                "connectedAccountId": account_id,
                "allowedCategories": ["INBOX"],
            },
            headers=csrf_headers(client),
        )
        assert broad_category.status_code == 422
        assert broad_category.json()["error"]["code"] == "invalid_request"

        updated = client.patch(
            "/api/integrations/gmail/settings",
            json={
                "contentAccessMode": "automatically_read_permitted_categories",
                "connectedAccountId": account_id,
                "allowedSenders": ["Advisor@Example.Test"],
                "allowedCategories": ["IMPORTANT"],
            },
            headers=csrf_headers(client),
        )
        assert updated.status_code == 200
        assert updated.json()["contentAccessMode"] == (
            "automatically_read_permitted_categories"
        )
        assert updated.json()["accountGrants"] == [
            {
                "connectedAccountId": account_id,
                "allowedSenders": ["advisor@example.test"],
                "allowedCategories": ["IMPORTANT"],
            }
        ]

        token, other_user = application.state.integration_session_manager.issue(2)
        client.cookies.clear()
        client.cookies.set(SESSION_COOKIE, token, path="/api")
        client.cookies.set(CSRF_COOKIE, other_user.csrf_token, path="/")
        assert client.get("/api/integrations/gmail/settings").json()["accountGrants"] == []
        cross_tenant = client.patch(
            "/api/integrations/gmail/settings",
            json={
                "connectedAccountId": account_id,
                "allowedSenders": ["intruder@example.test"],
            },
            headers={"X-CSRF-Token": other_user.csrf_token},
        )
        assert cross_tenant.status_code == 404

    audit = application.state.integration_service.storage.list_audit_events(1)
    privacy_event = next(
        event for event in audit if event.action == "integration.gmail_privacy_updated"
    )
    assert privacy_event.safe_details["allowed_sender_count"] == 1
    assert "advisor@example.test" not in repr(privacy_event.safe_details)


def test_metadata_only_expires_prompts_and_never_creates_new_ones(tmp_path: Path) -> None:
    application = mock_app(tmp_path / "metadata-only.sqlite3")
    with TestClient(application) as client:
        account_id = connect_mock_gmail(client)
        headers = csrf_headers(client)
        assert client.post(
            f"/api/integrations/connections/{account_id}/sync",
            headers=headers,
        ).status_code == 202
        assert len(client.get("/api/integrations/permissions").json()["permissions"]) == 1

        updated = client.patch(
            "/api/integrations/gmail/settings",
            json={"contentAccessMode": "metadata_only"},
            headers=headers,
        )
        assert updated.status_code == 200
        assert client.get("/api/integrations/permissions").json()["permissions"] == []

        assert client.post(
            f"/api/integrations/connections/{account_id}/sync",
            headers=headers,
        ).status_code == 202
        assert client.get("/api/integrations/permissions").json()["permissions"] == []


def test_automatic_grants_are_scoped_to_one_connected_gmail_account(
    tmp_path: Path,
) -> None:
    database = Database(tmp_path / "account-scope.sqlite3")
    database.initialize(NOW, default_timezone="UTC")
    service = IntegrationService(database, clock=fixed_clock, environ=MOCK_ENVIRONMENT)
    first = create_mock_account(service, "account-one")
    second = create_mock_account(service, "account-two")
    try:
        service.update_gmail_privacy_settings(
            user_id=1,
            content_access_mode="automatically_read_permitted_categories",
            connected_account_id=first.id,
            allowed_categories=["IMPORTANT"],
        )
        sync_account(service, first.id)
        sync_account(service, second.id)

        first_permissions = service.storage.list_permissions(
            1,
            connected_account_id=first.id,
            status=None,
        )
        second_permissions = service.storage.list_permissions(
            1,
            connected_account_id=second.id,
            status=None,
        )
        assert [item.permission_status for item in first_permissions] == ["allowed_once"]
        assert [item.permission_status for item in second_permissions] == ["pending"]

        first_activity = service.storage.list_activities(
            1,
            connected_account_id=first.id,
        )[0]
        assert first_activity.content_access_state == "processed_ephemerally"
        assert first_activity.metadata["body_stored"] is False

        service.disconnect(user_id=1, account_id=first.id)
        stored_settings = service.storage.get_settings(1, "gmail")
        assert stored_settings is not None
        grants = stored_settings.settings.get("account_grants", {})
        assert isinstance(grants, dict)
        assert str(first.id) not in grants
    finally:
        service.close()


def test_sender_grants_apply_in_ask_mode_but_category_grants_require_auto_mode(
    tmp_path: Path,
) -> None:
    database = Database(tmp_path / "grant-modes.sqlite3")
    database.initialize(NOW, default_timezone="UTC")
    service = IntegrationService(database, clock=fixed_clock, environ=MOCK_ENVIRONMENT)
    sender_account = create_mock_account(service, "sender-grant")
    category_account = create_mock_account(service, "category-grant")
    try:
        service.update_gmail_privacy_settings(
            user_id=1,
            content_access_mode="ask_before_reading",
            connected_account_id=sender_account.id,
            allowed_senders=["advisor@example.invalid"],
        )
        service.update_gmail_privacy_settings(
            user_id=1,
            connected_account_id=category_account.id,
            allowed_categories=["IMPORTANT"],
        )
        sync_account(service, sender_account.id)
        sync_account(service, category_account.id)

        assert service.storage.list_permissions(
            1,
            connected_account_id=sender_account.id,
            status=None,
        )[0].permission_status == "allowed_once"
        assert service.storage.list_permissions(
            1,
            connected_account_id=category_account.id,
            status=None,
        )[0].permission_status == "pending"

        service.update_gmail_privacy_settings(
            user_id=1,
            content_access_mode="automatically_read_permitted_categories",
        )
        sync_account(service, category_account.id)
        assert service.storage.list_permissions(
            1,
            connected_account_id=category_account.id,
            status=None,
        )[0].permission_status == "allowed_once"
    finally:
        service.close()


def test_gmail_settings_change_requires_recent_authentication(tmp_path: Path) -> None:
    clock_value = [NOW]
    sessions = SessionManager(
        environment="production",
        secret=b"sylas-test-session-secret-material!",
        password_hash=SessionManager.hash_password(
            "correct horse battery staple",
            iterations=200_000,
        ),
        clock=lambda: clock_value[0],
    )
    application = mock_app(tmp_path / "recent-auth.sqlite3", sessions=sessions)
    token, user = sessions.issue(1)
    clock_value[0] = NOW + timedelta(minutes=21)
    with TestClient(application) as client:
        client.cookies.set(SESSION_COOKIE, token, path="/api")
        client.cookies.set(CSRF_COOKIE, user.csrf_token, path="/")
        response = client.patch(
            "/api/integrations/gmail/settings",
            json={"contentAccessMode": "metadata_only"},
            headers={"X-CSRF-Token": user.csrf_token},
        )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "recent_auth_required"
