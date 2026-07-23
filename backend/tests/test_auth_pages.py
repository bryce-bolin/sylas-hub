from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from backend.auth_pages import AUTH_FORM_CSRF_COOKIE
from backend.integrations.auth import CSRF_COOKIE, SESSION_COOKIE, SessionManager
from backend.main import create_app


NOW = datetime(2026, 7, 22, 20, 0, tzinfo=timezone.utc)
VALID_PASSWORD = "Correct-Horse-7"
TEST_ENVIRONMENT = {
    "SYLAS_ENVIRONMENT": "test",
    "SYLAS_INTEGRATION_MOCK_MODE": "true",
}


def fixed_clock() -> datetime:
    return NOW


def auth_app(database_path: Path):
    return create_app(
        database_path=database_path,
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_environ=TEST_ENVIRONMENT,
    )


def development_app(database_path: Path):
    return create_app(
        database_path=database_path,
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_environ={"SYLAS_ENVIRONMENT": "development"},
    )


def form_csrf(client: TestClient) -> str:
    token = client.cookies.get(AUTH_FORM_CSRF_COOKIE)
    assert token
    return token


def session_cookie(client: TestClient) -> str:
    token = client.cookies.get(SESSION_COOKIE)
    assert token
    return token


def test_login_and_signup_pages_render_with_csrf_and_security_headers(
    tmp_path: Path,
) -> None:
    with TestClient(auth_app(tmp_path / "render.sqlite3")) as client:
        for path, expected_title in (
            ("/login", "Welcome back"),
            ("/signup", "Create workspace owner"),
        ):
            response = client.get(path)

            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert response.headers["pragma"] == "no-cache"
            assert response.headers["vary"] == "Cookie"
            assert expected_title in response.text

            csp = response.headers["content-security-policy"]
            style_nonce = re.search(r"style-src 'nonce-([^']+)'", csp)
            script_nonce = re.search(r"script-src 'nonce-([^']+)'", csp)
            assert style_nonce is not None
            assert script_nonce is not None
            assert style_nonce.group(1) == script_nonce.group(1)
            nonce = style_nonce.group(1)
            assert f'<style nonce="{nonce}">' in response.text
            assert f'<script nonce="{nonce}">' in response.text
            assert "form-action 'self'" in csp
            assert "frame-ancestors 'none'" in csp

            csrf_token = form_csrf(client)
            assert f'name="csrf_token" value="{csrf_token}"' in response.text
            set_cookie = response.headers["set-cookie"].lower()
            assert f"{AUTH_FORM_CSRF_COOKIE}=" in set_cookie
            assert "httponly" in set_cookie
            assert "samesite=strict" in set_cookie


def test_first_owner_signup_persists_identity_sets_session_and_blocks_duplicate(
    tmp_path: Path,
) -> None:
    application = auth_app(tmp_path / "signup.sqlite3")
    with TestClient(application) as client:
        assert client.get("/signup").status_code == 200
        response = client.post(
            "/signup",
            data={
                "csrf_token": form_csrf(client),
                "email": "  Owner@Example.COM  ",
                "username": "  Owner.Name  ",
                "password": VALID_PASSWORD,
                "next": "/connections?tab=apps",
            },
            follow_redirects=False,
        )

        assert response.status_code == 303
        assert response.headers["location"] == "/connections?tab=apps"
        assert response.headers["cache-control"] == "no-store"
        account = application.state.owner_account_service.repository.get_owner_account()
        assert account is not None
        assert account.user_id == 1
        assert account.email == "owner@example.com"
        assert account.username == "owner.name"
        assert account.password_hash.startswith("pbkdf2_sha256$")
        assert VALID_PASSWORD not in account.password_hash

        token = session_cookie(client)
        principal = application.state.integration_session_manager.verify(token)
        assert principal.id == 1
        session_headers = "\n".join(response.headers.get_list("set-cookie")).lower()
        assert f"{SESSION_COOKIE}=" in session_headers
        assert "httponly" in session_headers
        assert f"{CSRF_COOKIE}=" in session_headers

        duplicate_page = client.get("/signup")
        assert duplicate_page.status_code == 409
        assert "already has an owner" in duplicate_page.text
        duplicate = client.post(
            "/signup",
            data={
                "csrf_token": form_csrf(client),
                "email": "other@example.com",
                "username": "other.owner",
                "password": "Another-Good-8",
            },
            follow_redirects=False,
        )

        assert duplicate.status_code == 409
        assert "already has an owner" in duplicate.text
        assert application.state.owner_account_service.repository.get_owner_account() == account


def test_login_rejects_bad_credentials_and_accepts_normalized_email(
    tmp_path: Path,
) -> None:
    application = auth_app(tmp_path / "login.sqlite3")
    with TestClient(application) as client:
        application.state.owner_account_service.register(
            email="owner@example.com",
            username="owner.name",
            password=VALID_PASSWORD,
        )
        assert client.get("/login").status_code == 200

        rejected = client.post(
            "/login",
            data={
                "csrf_token": form_csrf(client),
                "email": "owner@example.com",
                "password": "Wrong-Password-9",
            },
            follow_redirects=False,
        )
        assert rejected.status_code == 401
        assert "supplied credentials are invalid" in rejected.text
        assert client.cookies.get(SESSION_COOKIE) is None

        accepted = client.post(
            "/login",
            data={
                "csrf_token": form_csrf(client),
                "email": " OWNER@EXAMPLE.COM ",
                "password": VALID_PASSWORD,
                "next": "/connections",
            },
            follow_redirects=False,
        )

        assert accepted.status_code == 303
        assert accepted.headers["location"] == "/connections"
        assert application.state.integration_session_manager.verify(
            session_cookie(client)
        ).id == 1


def test_logout_requires_csrf_clears_cookies_and_ends_browser_session(
    tmp_path: Path,
) -> None:
    with TestClient(auth_app(tmp_path / "logout.sqlite3")) as client:
        signup = client.post(
            "/api/auth/signup",
            json={
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
            },
        )
        assert signup.status_code == 201
        assert session_cookie(client)
        csrf_token = client.cookies.get(CSRF_COOKIE)
        assert csrf_token

        missing_csrf = client.post("/api/auth/logout")
        assert missing_csrf.status_code == 403
        assert session_cookie(client)

        logout = client.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )
        assert logout.status_code == 204
        assert client.cookies.get(SESSION_COOKIE) is None
        assert client.cookies.get(CSRF_COOKIE) is None

        session = client.get("/api/auth/session")
        assert session.status_code == 401


def test_forged_form_csrf_is_rejected_without_creating_an_owner(tmp_path: Path) -> None:
    application = auth_app(tmp_path / "csrf.sqlite3")
    with TestClient(application) as client:
        assert client.get("/signup").status_code == 200
        legitimate_token = form_csrf(client)
        forged_token = "A" * len(legitimate_token)
        assert forged_token != legitimate_token

        response = client.post(
            "/signup",
            data={
                "csrf_token": forged_token,
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
            },
        )

        assert response.status_code == 403
        assert "form expired" in response.text
        assert application.state.owner_account_service.has_owner_account() is False
        assert client.cookies.get(SESSION_COOKIE) is None


def test_malformed_csrf_and_oversized_forms_fail_closed(tmp_path: Path) -> None:
    application = auth_app(tmp_path / "malformed-form.sqlite3")
    with TestClient(application) as client:
        assert client.get("/signup").status_code == 200
        non_ascii_csrf = client.post(
            "/signup",
            data={
                "csrf_token": "é" * 43,
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
            },
        )
        assert non_ascii_csrf.status_code == 403

        oversized = client.post(
            "/signup",
            data={
                "csrf_token": form_csrf(client),
                "email": "owner@example.com",
                "username": "owner.name",
                "password": "A1a" + "x" * 20_000,
            },
        )
        assert oversized.status_code == 400
        assert "too large" in oversized.text
        assert application.state.owner_account_service.has_owner_account() is False


def test_external_next_target_cannot_open_redirect(tmp_path: Path) -> None:
    with TestClient(auth_app(tmp_path / "safe-next.sqlite3")) as client:
        page = client.get(
            "/signup",
            params={"next": "https://attacker.example/collect"},
        )
        assert page.status_code == 200
        assert 'name="next" value="/"' in page.text

        response = client.post(
            "/signup",
            data={
                "csrf_token": form_csrf(client),
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
                "next": "//attacker.example/collect",
            },
            follow_redirects=False,
        )

        assert response.status_code == 303
        assert response.headers["location"] == "/"
        assert "attacker.example" not in response.headers["location"]


def test_configured_ui_origin_is_an_allowed_auth_return_target(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setenv("SYLAS_ALLOWED_ORIGINS", "https://ui.example.test")
    with TestClient(auth_app(tmp_path / "split-origin.sqlite3")) as client:
        return_target = "https://ui.example.test/#connections"
        page = client.get("/signup", params={"next": return_target})
        assert page.status_code == 200
        assert return_target in page.text
        assert "next=https%3A%2F%2Fui.example.test%2F%23connections" in page.text

        response = client.post(
            "/signup",
            data={
                "csrf_token": form_csrf(client),
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
                "next": return_target,
            },
            follow_redirects=False,
        )

        assert response.status_code == 303
        assert response.headers["location"] == return_target


def test_unconfigured_development_access_is_loopback_only(tmp_path: Path) -> None:
    remote_application = development_app(tmp_path / "remote-development.sqlite3")
    with TestClient(remote_application) as remote:
        assert remote.get("/api/auth/session").status_code == 401
        signup_page = remote.get("/signup")
        assert signup_page.status_code == 403
        assert "only from the local machine" in signup_page.text
        signup_api = remote.post(
            "/api/auth/signup",
            json={
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
            },
        )
        assert signup_api.status_code == 403

    local_application = development_app(tmp_path / "local-development.sqlite3")
    with TestClient(local_application, client=("127.0.0.1", 50_000)) as local:
        assert local.get("/api/auth/session").status_code == 200
        local.cookies.clear()
        assert local.get("/signup").status_code == 200
        signup = local.post(
            "/api/auth/signup",
            json={
                "email": "owner@example.com",
                "username": "owner.name",
                "password": VALID_PASSWORD,
            },
        )
        assert signup.status_code == 201


def test_configured_legacy_bootstrap_password_can_enroll_in_production(
    tmp_path: Path,
) -> None:
    legacy_password = "abcdefghijkl"
    environment = {
        "SYLAS_ENVIRONMENT": "production",
        "SYLAS_SESSION_SECRET": "production-session-secret-with-32-characters",
        "SYLAS_AUTH_PASSWORD_HASH": SessionManager.hash_password(
            legacy_password,
            iterations=200_000,
        ),
    }
    application = create_app(
        database_path=tmp_path / "production-enrollment.sqlite3",
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
        integration_environ=environment,
    )

    with TestClient(application, base_url="https://testserver") as client:
        page = client.get("/signup")
        assert page.status_code == 200
        assert "configured Sylas password" in page.text
        assert 'maxlength="1024"' in page.text

        signup = client.post(
            "/signup",
            data={
                "csrf_token": form_csrf(client),
                "email": "owner@example.com",
                "username": "owner.name",
                "password": legacy_password,
            },
            follow_redirects=False,
        )

        assert signup.status_code == 303
        assert signup.headers["location"] == "/"
        assert session_cookie(client)


def test_json_signup_and_email_login_disable_development_auto_login(
    tmp_path: Path,
) -> None:
    application = auth_app(tmp_path / "json-auth.sqlite3")
    json_password = f"  {VALID_PASSWORD}  "
    with TestClient(application) as client:
        pre_enrollment = client.get("/api/auth/session")
        assert pre_enrollment.status_code == 200
        assert pre_enrollment.json()["authenticated"] is True
        pre_enrollment_session = session_cookie(client)
        client.cookies.clear()

        legacy_login = client.post(
            "/api/auth/login",
            json={"password": "development-auto-login"},
        )
        assert legacy_login.status_code == 200
        pre_enrollment_login_session = session_cookie(client)
        client.cookies.clear()

        signup = client.post(
            "/api/auth/signup",
            json={
                "email": " Owner@Example.COM ",
                "username": " Owner.Name ",
                "password": json_password,
            },
        )
        assert signup.status_code == 201
        assert signup.json()["userId"] == 1
        assert len(signup.json()["csrfToken"]) >= 32
        assert session_cookie(client)

        client.cookies.clear()
        for stale_session in (pre_enrollment_session, pre_enrollment_login_session):
            client.cookies.set(
                SESSION_COOKIE,
                stale_session,
                path="/api",
            )
            stale_auto_login = client.get("/api/auth/session")
            assert stale_auto_login.status_code == 401
            client.cookies.clear()

        after_enrollment = client.get("/api/auth/session")
        assert after_enrollment.status_code == 401
        assert after_enrollment.json()["error"]["code"] == "authentication_required"
        assert client.cookies.get(SESSION_COOKIE) is None

        login = client.post(
            "/api/auth/login",
            json={
                "email": "OWNER@example.com",
                "password": json_password,
            },
        )
        assert login.status_code == 200
        assert login.json()["authenticated"] is True
        assert login.json()["userId"] == 1
        assert application.state.integration_session_manager.verify(
            session_cookie(client)
        ).id == 1
