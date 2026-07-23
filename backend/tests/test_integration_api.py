from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

import app as app_entrypoint
from backend.integrations.auth import CSRF_COOKIE, SESSION_COOKIE, SessionManager
from backend.main import create_app


NOW = datetime(2026, 7, 22, 16, 0, tzinfo=timezone.utc)
MOCK_ENVIRONMENT = {
    "SYLAS_ENVIRONMENT": "test",
    "SYLAS_INTEGRATION_MOCK_MODE": "true",
}


def fixed_clock() -> datetime:
    return NOW


def mock_app(database_path: Path):
    return create_app(
        database_path=database_path,
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_environ=MOCK_ENVIRONMENT,
    )


def csrf_header(client: TestClient) -> dict[str, str]:
    token = client.cookies.get(CSRF_COOKIE)
    assert token
    return {"X-CSRF-Token": token}


def callback_target(authorization_url: str) -> str:
    parsed = urlsplit(authorization_url)
    return parsed.path + (f"?{parsed.query}" if parsed.query else "")


def connect_mock(client: TestClient, integration_id: str = "gmail") -> int:
    registry = client.get("/api/integrations")
    assert registry.status_code == 200
    started = client.post(
        f"/api/integrations/{integration_id}/connect",
        json={},
        headers=csrf_header(client),
    )
    assert started.status_code == 200
    callback = client.get(
        callback_target(started.json()["authorizationUrl"]),
        follow_redirects=False,
    )
    assert callback.status_code == 303
    connections = client.get("/api/integrations/connections").json()["connections"]
    return connections[-1]["id"]


def test_registry_bootstraps_scoped_session_and_csrf_cookies(tmp_path: Path) -> None:
    with TestClient(mock_app(tmp_path / "cookies.sqlite3")) as client:
        response = client.get("/api/integrations")

        assert response.status_code == 200
        assert response.json()["mockMode"] is True
        assert len(response.json()["integrations"]) == 5
        cookies = {(cookie.name, cookie.path) for cookie in client.cookies.jar}
        assert (SESSION_COOKIE, "/api") in cookies
        assert (CSRF_COOKIE, "/") in cookies
        assert response.headers["cache-control"] == "no-store"


def test_oauth_starts_use_distinct_high_entropy_server_bound_states(
    tmp_path: Path,
) -> None:
    with TestClient(mock_app(tmp_path / "oauth-states.sqlite3")) as client:
        assert client.get("/api/integrations").status_code == 200
        headers = csrf_header(client)
        starts = [
            client.post(
                "/api/integrations/gmail/connect",
                json={},
                headers=headers,
            )
            for _ in range(2)
        ]

    assert all(response.status_code == 200 for response in starts)
    states = [
        parse_qs(urlsplit(response.json()["authorizationUrl"]).query)["state"][0]
        for response in starts
    ]
    assert states[0] != states[1]
    assert all(len(state) >= 64 for state in states)


def test_central_api_auth_keeps_probes_public_and_protects_legacy_dashboard(
    tmp_path: Path,
) -> None:
    password_hash = SessionManager.hash_password(
        "correct horse battery staple",
        iterations=200_000,
    )
    sessions = SessionManager(
        environment="production",
        secret=b"sylas-test-session-secret-material!",
        password_hash=password_hash,
        clock=fixed_clock,
    )
    application = create_app(
        database_path=tmp_path / "central-auth.sqlite3",
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_session_manager=sessions,
        integration_environ=MOCK_ENVIRONMENT,
    )

    with TestClient(application) as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/ready").status_code == 200

        response = client.get("/api/dashboard")
        callback = client.get(
            "/api/integrations/gmail/callback",
            params={
                "state": "state-value-that-must-not-remain-in-the-browser",
                "code": "code-that-must-not-remain-in-the-browser",
            },
            follow_redirects=False,
        )

    assert response.status_code == 401
    assert response.json() == {
        "error": {
            "code": "authentication_required",
            "message": "Authentication is required.",
        }
    }
    assert response.headers["cache-control"] == "no-store"
    assert callback.status_code == 303
    assert callback.headers["location"] == (
        "/?status=error&reason=authorization_failed#connections"
    )
    assert "state-value" not in callback.headers["location"]
    assert "code-that" not in callback.headers["location"]


def test_invalid_session_is_not_replaced_by_development_auto_login(
    tmp_path: Path,
) -> None:
    with TestClient(mock_app(tmp_path / "invalid-session.sqlite3")) as client:
        client.cookies.set(SESSION_COOKIE, "invalid-session", path="/api")
        response = client.get("/api/dashboard")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "authentication_required"


def test_cookie_less_and_mismatched_csrf_mutations_are_rejected(tmp_path: Path) -> None:
    application = mock_app(tmp_path / "csrf.sqlite3")
    with TestClient(application) as client:
        # Auto-login may issue cookies on this response, but it must not make a
        # cookie-less unsafe request valid.
        cookie_less = client.post("/api/integrations/connections/1/disconnect")
        assert cookie_less.status_code == 403
        assert cookie_less.json() == {
            "error": {
                "code": "csrf_failed",
                "message": "The CSRF token is missing or invalid.",
            }
        }

    with TestClient(application) as client:
        assert client.get("/api/integrations").status_code == 200
        mismatch = client.post(
            "/api/integrations/connections/1/disconnect",
            headers={"X-CSRF-Token": "not-the-cookie-token"},
        )
        assert mismatch.status_code == 403
        assert mismatch.json()["error"]["code"] == "csrf_failed"


def test_legacy_api_mutations_are_also_csrf_protected(tmp_path: Path) -> None:
    with TestClient(mock_app(tmp_path / "legacy-csrf.sqlite3")) as client:
        assert client.get("/api/dashboard").status_code == 200
        rejected = client.post(
            "/api/tasks",
            json={"title": "Must not be accepted without CSRF"},
        )

    assert rejected.status_code == 403
    assert rejected.json() == {
        "error": {
            "code": "csrf_failed",
            "message": "The CSRF token is missing or invalid.",
        }
    }


def test_mock_oauth_sync_permission_and_disconnect_flow(tmp_path: Path) -> None:
    with TestClient(mock_app(tmp_path / "flow.sqlite3")) as client:
        assert client.get("/api/integrations").status_code == 200
        headers = csrf_header(client)
        missing_csrf = client.post("/api/integrations/gmail/connect", json={})
        assert missing_csrf.status_code == 403

        started = client.post(
            "/api/integrations/gmail/connect",
            json={},
            headers=headers,
        )
        authorization_url = started.json()["authorizationUrl"]
        callback_path = callback_target(authorization_url)
        callback = client.get(callback_path, follow_redirects=False)
        assert callback.status_code == 303
        assert callback.headers["location"] == (
            "/?integration=gmail&status=connected#connections"
        )
        assert "state=" not in callback.headers["location"]
        assert "code=" not in callback.headers["location"]

        replay = client.get(callback_path, follow_redirects=False)
        assert replay.status_code == 303
        assert replay.headers["location"] == (
            "/?status=error&reason=authorization_failed#connections"
        )
        assert "state=" not in replay.headers["location"]
        assert "code=" not in replay.headers["location"]

        account = client.get("/api/integrations/connections").json()["connections"][0]
        assert account["isMock"] is True
        sync = client.post(
            f"/api/integrations/connections/{account['id']}/sync",
            headers=headers,
        )
        assert sync.status_code == 202
        sync_id = sync.json()["sync"]["id"]
        assert client.get(f"/api/integrations/syncs/{sync_id}").json()["status"] == (
            "succeeded"
        )
        assert client.get("/api/integrations/activity").json()["total"] == 1
        assert client.get("/api/integrations/activity/summary").json() == {
            "unread": 1,
            "requiresAttention": 1,
            "pendingPermissions": 1,
            "byProvider": {"gmail": 1},
        }

        permission = client.get(
            "/api/integrations/permissions", params={"status": "pending"}
        ).json()["permissions"][0]
        denied = client.post(
            f"/api/integrations/permissions/{permission['id']}/deny",
            headers=headers,
        )
        assert denied.status_code == 200
        assert denied.json()["permissionStatus"] == "denied"

        disconnected = client.post(
            f"/api/integrations/connections/{account['id']}/disconnect",
            headers=headers,
        )
        assert disconnected.status_code == 200
        assert disconnected.json()["connectionStatus"] == "disconnected"
        assert client.get("/api/integrations/activity").json()["total"] == 0

        removed = client.delete(
            f"/api/integrations/connections/{account['id']}",
            headers=headers,
        )
        assert removed.status_code == 204
        assert client.get("/api/integrations/connections").json() == {
            "connections": []
        }


def test_disconnect_invalidates_older_pending_reauthorization(tmp_path: Path) -> None:
    with TestClient(mock_app(tmp_path / "disconnect-oauth-race.sqlite3")) as client:
        account_id = connect_mock(client)
        headers = csrf_header(client)
        pending = client.post(
            "/api/integrations/gmail/connect",
            json={},
            headers=headers,
        )
        assert pending.status_code == 200
        old_callback = callback_target(pending.json()["authorizationUrl"])

        disconnected = client.post(
            f"/api/integrations/connections/{account_id}/disconnect",
            headers=headers,
        )
        assert disconnected.status_code == 200
        callback = client.get(old_callback, follow_redirects=False)

        assert callback.status_code == 303
        assert callback.headers["location"] == (
            "/?status=error&reason=authorization_failed#connections"
        )
        account = client.get("/api/integrations/connections").json()["connections"][0]
        assert account["connectionStatus"] == "disconnected"

        fresh = client.post(
            "/api/integrations/gmail/connect",
            json={},
            headers=headers,
        )
        assert fresh.status_code == 200
        fresh_callback = client.get(
            callback_target(fresh.json()["authorizationUrl"]),
            follow_redirects=False,
        )
        assert fresh_callback.headers["location"] == (
            "/?integration=gmail&status=connected#connections"
        )
        reconnected = client.get(
            "/api/integrations/connections"
        ).json()["connections"][0]
        assert reconnected["id"] == account_id
        assert reconnected["connectionStatus"] == "connected"


def test_integration_records_cannot_be_mutated_by_another_session(tmp_path: Path) -> None:
    application = mock_app(tmp_path / "ownership.sqlite3")
    with TestClient(application) as client:
        account_id = connect_mock(client)
        assert client.post(
            f"/api/integrations/connections/{account_id}/sync",
            headers=csrf_header(client),
        ).status_code == 202
        assert any(
            activity["app"] == "Gmail"
            for activity in client.get("/api/dashboard").json()["appActivities"]
        )
        sessions = application.state.integration_session_manager
        token, other_user = sessions.issue(2)
        client.cookies.clear()
        client.cookies.set(SESSION_COOKIE, token, path="/api")
        client.cookies.set(CSRF_COOKIE, other_user.csrf_token, path="/")

        assert client.get("/api/integrations/connections").json() == {"connections": []}
        other_dashboard = client.get("/api/dashboard").json()
        assert all(
            activity["app"] != "Gmail"
            for activity in other_dashboard["appActivities"]
        )
        denied = client.post(
            f"/api/integrations/connections/{account_id}/disconnect",
            headers={"X-CSRF-Token": other_user.csrf_token},
        )
        assert denied.status_code == 404
        assert denied.json()["error"] == {
            "code": "not_found",
            "message": "The requested integration record was not found.",
        }


def test_callback_validation_never_echoes_oauth_values(tmp_path: Path) -> None:
    with TestClient(mock_app(tmp_path / "callback-errors.sqlite3")) as client:
        assert client.get("/api/integrations").status_code == 200
        response = client.get(
            "/api/integrations/gmail/callback",
            params={"code": "authorization-code-must-not-appear"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert response.headers["location"] == (
            "/?status=error&reason=authorization_failed#connections"
        )
        assert "authorization-code-must-not-appear" not in response.headers["location"]


def test_sensitive_actions_require_recent_authentication(tmp_path: Path) -> None:
    current = [NOW]

    def advancing_clock() -> datetime:
        return current[0]

    application = create_app(
        database_path=tmp_path / "recent-auth.sqlite3",
        default_timezone="UTC",
        clock=advancing_clock,
        allowed_hosts=["testserver"],
        integration_environ=MOCK_ENVIRONMENT,
    )
    with TestClient(application) as client:
        assert client.get("/api/integrations").status_code == 200
        headers = csrf_header(client)
        current[0] += timedelta(minutes=21)
        response = client.post(
            "/api/integrations/gmail/connect",
            json={},
            headers=headers,
        )

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "recent_auth_required"


class SharedGoogleCallbackService:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def recover_stale_syncs(self, user_id: int = 1):
        return []

    def close(self) -> None:
        return None

    def resolve_oauth_integration(self, **kwargs: object) -> str:
        self.calls.append(("resolve", kwargs))
        return "google_calendar"

    def complete_callback(self, **kwargs: object) -> object:
        self.calls.append(("complete", kwargs))
        return object()


def test_shared_google_callback_resolves_intended_integration_server_side(
    tmp_path: Path,
) -> None:
    service = SharedGoogleCallbackService()
    application = create_app(
        database_path=tmp_path / "google-callback.sqlite3",
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_service=service,  # type: ignore[arg-type]
        integration_environ=MOCK_ENVIRONMENT,
    )
    state = "server-bound-state-value"
    code = "provider-code-must-not-be-redirected"
    with TestClient(application) as client:
        response = client.get(
            "/api/integrations/google/callback",
            params={"state": state, "code": code},
            follow_redirects=False,
        )

    assert response.status_code == 303
    assert response.headers["location"] == (
        "/?integration=google_calendar&status=connected#connections"
    )
    assert state not in response.headers["location"]
    assert code not in response.headers["location"]
    assert service.calls[0] == (
        "resolve",
        {"user_id": 1, "state": state, "provider": "google"},
    )
    assert service.calls[1][0] == "complete"
    assert service.calls[1][1]["integration_id"] == "google_calendar"


def test_rate_limit_returns_retry_after_with_safe_error(tmp_path: Path) -> None:
    with TestClient(mock_app(tmp_path / "rate.sqlite3")) as client:
        assert client.get("/api/integrations").status_code == 200
        headers = csrf_header(client)
        responses = [
            client.post(
                "/api/integrations/connections/999/sync",
                headers=headers,
            )
            for _ in range(7)
        ]

    assert all(response.status_code == 404 for response in responses[:6])
    assert responses[-1].status_code == 429
    assert responses[-1].json()["error"]["code"] == "rate_limited"
    assert int(responses[-1].headers["retry-after"]) >= 1


def test_app_entrypoint_disables_query_string_access_logging(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}
    monkeypatch.setattr(app_entrypoint, "prepare_frontend", lambda: None)
    monkeypatch.setattr(app_entrypoint, "create_app", lambda **kwargs: object())
    monkeypatch.setattr(app_entrypoint, "runtime_host", lambda: "127.0.0.1")
    monkeypatch.setattr(app_entrypoint, "runtime_port", lambda: 8000)
    monkeypatch.setattr(
        app_entrypoint.uvicorn,
        "run",
        lambda application, **kwargs: captured.update({"app": application, **kwargs}),
    )

    app_entrypoint.main()

    assert captured["access_log"] is False
