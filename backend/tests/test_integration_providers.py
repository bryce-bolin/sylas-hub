from __future__ import annotations

import base64
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest

from backend.database import Database, RecordConflictError
from backend.integrations.base import (
    AuthorizationRequest,
    IntegrationIdentity,
    TokenBundle,
)
from backend.integrations.encryption import TokenCipher, generate_encryption_key
from backend.integrations.content import ContentProcessingResult
from backend.integrations.provider_http import ProviderRequestError
from backend.integrations.providers import canvas as canvas_module
from backend.integrations.providers import google_calendar as calendar_module
from backend.integrations.providers.canvas import CanvasProvider
from backend.integrations.providers.gmail import GmailProvider, RetrievedEmailContent
from backend.integrations.providers.google_calendar import GoogleCalendarProvider
from backend.integrations.registry import DEFAULT_INTEGRATION_REGISTRY
from backend.integrations.security import (
    CanvasOriginError,
    CanvasResolutionError,
    validate_canvas_origin,
)
from backend.integrations.service import IntegrationService, IntegrationServiceError


NOW = datetime(2026, 7, 22, 16, 0, tzinfo=timezone.utc)
GOOGLE_REDIRECT_URI = "https://hub.example.test/api/integrations/google/callback"
CANVAS_REDIRECT_URI = "https://hub.example.test/api/integrations/canvas/callback"
ACCESS_TOKEN = "access-token-that-must-not-leak"
REFRESH_TOKEN = "refresh-token-that-must-not-leak"
CLIENT_SECRET = "client-secret-that-must-not-leak"
MESSAGE_BODY = "Private body: submit the scholarship application by tomorrow."


def fixed_clock() -> datetime:
    return NOW


def http_client(handler) -> httpx.Client:
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
    )


def gmail_provider(client: httpx.Client) -> GmailProvider:
    return GmailProvider(
        integration_id="gmail",
        client_id="google-client-id",
        client_secret=CLIENT_SECRET,
        redirect_uri=GOOGLE_REDIRECT_URI,
        scopes=(
            "openid",
            "email",
            "https://www.googleapis.com/auth/gmail.readonly",
        ),
        http_client=client,
        clock=fixed_clock,
        timeout_seconds=2.0,
    )


def calendar_provider(client: httpx.Client) -> GoogleCalendarProvider:
    return GoogleCalendarProvider(
        integration_id="google_calendar",
        client_id="google-client-id",
        client_secret=CLIENT_SECRET,
        redirect_uri=GOOGLE_REDIRECT_URI,
        scopes=(
            "openid",
            "email",
            "https://www.googleapis.com/auth/calendar.readonly",
        ),
        http_client=client,
        clock=fixed_clock,
        timeout_seconds=2.0,
    )


def canvas_provider(
    client: httpx.Client,
    *,
    resolver=None,
    resolve_origins: bool = False,
) -> CanvasProvider:
    return CanvasProvider(
        client_id="canvas-client-id",
        client_secret=CLIENT_SECRET,
        redirect_uri=CANVAS_REDIRECT_URI,
        scopes=("url:GET|/api/v1/courses",),
        http_client=client,
        clock=fixed_clock,
        timeout_seconds=2.0,
        resolver=resolver,
        resolve_origins=resolve_origins,
    )


def google_test_environment(key: str) -> dict[str, str]:
    return {
        "SYLAS_ENVIRONMENT": "test",
        "APP_ENCRYPTION_KEY": key,
        "GOOGLE_OAUTH_CLIENT_ID": "google-client-id",
        "GOOGLE_OAUTH_CLIENT_SECRET": CLIENT_SECRET,
        "GOOGLE_OAUTH_REDIRECT_URI": GOOGLE_REDIRECT_URI,
    }


def initialized_database(path: Path) -> Database:
    database = Database(path)
    database.initialize(NOW, default_timezone="UTC")
    return database


def gmail_message(
    message_id: str,
    *,
    sender: str = "Advisor <advisor@example.test>",
    subject: str = "Application deadline",
) -> dict[str, object]:
    return {
        "id": message_id,
        "threadId": f"thread-{message_id}",
        "internalDate": "1784732400000",
        "labelIds": ["INBOX", "UNREAD", "IMPORTANT"],
        # These fields simulate an over-broad/malicious metadata response. The
        # normalizer must ignore them rather than persisting body-like values.
        "snippet": MESSAGE_BODY,
        "payload": {
            "headers": [
                {"name": "From", "value": sender},
                {"name": "Subject", "value": subject},
                {"name": "Date", "value": "Wed, 22 Jul 2026 10:00:00 -0500"},
            ],
            "body": {
                "data": base64.urlsafe_b64encode(MESSAGE_BODY.encode()).decode()
            },
        },
    }


def full_gmail_message(message_id: str) -> dict[str, object]:
    encoded_body = base64.urlsafe_b64encode(MESSAGE_BODY.encode()).decode().rstrip("=")
    encoded_attachment = base64.urlsafe_b64encode(
        b"attachment contents must never be fetched or parsed"
    ).decode().rstrip("=")
    return {
        "id": message_id,
        "threadId": f"thread-{message_id}",
        "payload": {
            "mimeType": "multipart/mixed",
            "headers": [
                {"name": "From", "value": "Advisor <advisor@example.test>"},
                {"name": "Subject", "value": "Application deadline"},
            ],
            "parts": [
                {
                    "mimeType": "text/plain",
                    "filename": "",
                    "body": {"data": encoded_body},
                },
                {
                    "mimeType": "text/plain",
                    "filename": "private.txt",
                    "body": {
                        "attachmentId": "attachment-1",
                        "data": encoded_attachment,
                    },
                },
            ],
        },
    }


def create_real_gmail_account(
    service: IntegrationService,
    *,
    expires_at: datetime | None = None,
):
    cipher = service.cipher
    assert cipher is not None
    scopes = DEFAULT_INTEGRATION_REGISTRY.get("gmail").requested_oauth_permissions
    return service.storage.create_account(
        user_id=1,
        integration_type="gmail",
        provider="google",
        external_account_id="google-user-1",
        external_account_email="student@example.test",
        encrypted_access_token=cipher.encrypt(ACCESS_TOKEN),
        encrypted_refresh_token=cipher.encrypt(REFRESH_TOKEN),
        token_expires_at=expires_at or NOW + timedelta(hours=1),
        granted_scopes=scopes,
        connection_status="connected",
        now=NOW,
    )


def create_real_calendar_account(service: IntegrationService):
    cipher = service.cipher
    assert cipher is not None
    scopes = DEFAULT_INTEGRATION_REGISTRY.get(
        "google_calendar"
    ).requested_oauth_permissions
    return service.storage.create_account(
        user_id=1,
        integration_type="google_calendar",
        provider="google",
        external_account_id="google-calendar-user-1",
        external_account_email="student@example.test",
        encrypted_access_token=cipher.encrypt(ACCESS_TOKEN),
        encrypted_refresh_token=cipher.encrypt(REFRESH_TOKEN),
        token_expires_at=NOW + timedelta(hours=1),
        granted_scopes=scopes,
        connection_status="connected",
        now=NOW,
    )


def test_google_refresh_posts_backend_credentials_and_preserves_refresh_token() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        form = parse_qs(request.content.decode("ascii"))
        assert request.url == httpx.URL("https://oauth2.googleapis.com/token")
        assert form == {
            "client_id": ["google-client-id"],
            "client_secret": [CLIENT_SECRET],
            "refresh_token": [REFRESH_TOKEN],
            "grant_type": ["refresh_token"],
        }
        return httpx.Response(
            200,
            json={
                "access_token": "rotated-access-token",
                "expires_in": 3600,
                "token_type": "Bearer",
            },
        )

    with http_client(handler) as client:
        refreshed = gmail_provider(client).refresh_access_token(REFRESH_TOKEN)

    assert len(requests) == 1
    assert refreshed.access_token == "rotated-access-token"
    assert refreshed.refresh_token == REFRESH_TOKEN
    assert refreshed.expires_at == NOW + timedelta(hours=1)
    assert ACCESS_TOKEN not in repr(refreshed)
    assert REFRESH_TOKEN not in repr(refreshed)
    assert "rotated-access-token" not in repr(refreshed)


def test_gmail_sync_paginates_and_persists_only_allowlisted_metadata() -> None:
    list_pages: list[str | None] = []
    message_formats: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == f"Bearer {ACCESS_TOKEN}"
        if request.url.path.endswith("/messages"):
            page = request.url.params.get("pageToken")
            list_pages.append(page)
            if page is None:
                return httpx.Response(
                    200,
                    json={
                        "messages": [{"id": "message-1"}],
                        "nextPageToken": "page-2",
                    },
                )
            assert page == "page-2"
            return httpx.Response(
                200,
                json={
                    "messages": [
                        {"id": "message-1"},
                        {"id": "message-2"},
                    ]
                },
            )
        message_formats.append(request.url.params.get("format"))
        message_id = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=gmail_message(message_id))

    with http_client(handler) as client:
        result = gmail_provider(client).sync_metadata(
            TokenBundle(access_token=ACCESS_TOKEN),
            IntegrationIdentity(external_account_id="google-user-1"),
        )

    assert list_pages == [None, "page-2"]
    assert message_formats == ["metadata", "metadata"]
    assert result.items_examined == 2
    assert [item.external_activity_id for item in result.activities] == [
        "message-1",
        "message-2",
    ]
    for activity in result.activities:
        assert activity.contains_sensitive_content is False
        assert activity.content_access_state == "metadata_only"
        assert activity.metadata["body_stored"] is False
        assert MESSAGE_BODY not in repr(activity.metadata)
        assert set(activity.metadata) == {
            "message_id",
            "thread_id",
            "sender_name",
            "sender_address",
            "subject",
            "labels",
            "unread",
            "flagged_reason",
            "open_url",
            "body_stored",
        }


def test_calendar_sync_paginates_normalizes_all_day_and_uses_sync_tokens() -> None:
    query_pages: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        query = dict(request.url.params)
        query_pages.append(query)
        if query.get("syncToken") == "old-sync-token":
            assert "timeMin" not in query
            assert "timeMax" not in query
            assert "orderBy" not in query
            return httpx.Response(
                200,
                json={"items": [], "nextSyncToken": "newer-sync-token"},
            )
        if "pageToken" not in query:
            assert query["singleEvents"] == "true"
            assert query["showDeleted"] == "true"
            assert query["orderBy"] == "startTime"
            return httpx.Response(
                200,
                json={
                    "timeZone": "America/Chicago",
                    "items": [
                        {
                            "id": "all-day-event",
                            "summary": "All day study session",
                            "status": "confirmed",
                            "start": {
                                "date": "2026-07-23",
                            },
                            "end": {
                                "date": "2026-07-24",
                            },
                            "updated": "2026-07-22T15:00:00Z",
                        }
                    ],
                    "nextPageToken": "calendar-page-2",
                },
            )
        assert query["pageToken"] == "calendar-page-2"
        return httpx.Response(
            200,
            json={
                "items": [{"id": "deleted-event", "status": "cancelled"}],
                "nextSyncToken": "next-sync-token",
            },
        )

    with http_client(handler) as client:
        provider = calendar_provider(client)
        initial = provider.sync_activity(
            TokenBundle(access_token=ACCESS_TOKEN),
            IntegrationIdentity(external_account_id="google-user-1"),
        )
        incremental = provider.sync_activity(
            TokenBundle(access_token=ACCESS_TOKEN),
            IntegrationIdentity(external_account_id="google-user-1"),
            cursor="old-sync-token",
        )

    assert len(query_pages) == 3
    assert initial.next_cursor == "next-sync-token"
    assert len(initial.activities) == 2
    all_day, deleted = initial.activities
    assert all_day.metadata["all_day"] is True
    assert all_day.metadata["calendar_timezone"] == "America/Chicago"
    assert all_day.occurred_at == datetime(2026, 7, 23, 5, 0, tzinfo=timezone.utc)
    assert deleted.status == "cancelled"
    assert deleted.metadata["cancelled"] is True
    assert incremental.next_cursor == "newer-sync-token"


def test_calendar_fails_safely_before_reporting_a_partial_bounded_sync(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "event-at-cap",
                        "summary": "Bounded event",
                        "status": "confirmed",
                        "start": {"dateTime": "2026-07-23T10:00:00Z"},
                        "end": {"dateTime": "2026-07-23T11:00:00Z"},
                    }
                ],
                "nextPageToken": "unread-page",
            },
        )

    monkeypatch.setattr(calendar_module, "MAX_EVENTS_PER_SYNC", 1)
    with http_client(handler) as client:
        with pytest.raises(ProviderRequestError) as captured:
            calendar_provider(client).sync_activity(
                TokenBundle(access_token=ACCESS_TOKEN),
                IntegrationIdentity(external_account_id="google-user-1"),
            )

    assert calls == 1
    assert captured.value.code == "provider_page_limit_exceeded"
    assert "unread-page" not in str(captured.value)


@pytest.mark.parametrize(
    ("failure", "expected_code", "expected_retry"),
    [
        ("timeout", "provider_timeout", None),
        ("rate_limit", "provider_rate_limited", 17),
        ("github_403_rate_limit", "provider_rate_limited", None),
        ("malformed_json", "malformed_provider_response", None),
        ("malformed_shape", "malformed_provider_response", None),
    ],
)
def test_provider_transport_failures_are_safe_and_typed(
    failure: str,
    expected_code: str,
    expected_retry: int | None,
) -> None:
    raw_secret = "raw-provider-secret-that-must-not-leak"

    def handler(request: httpx.Request) -> httpx.Response:
        if failure == "timeout":
            raise httpx.ReadTimeout(raw_secret, request=request)
        if failure == "rate_limit":
            return httpx.Response(
                429,
                headers={"Retry-After": "17"},
                json={"error": raw_secret},
            )
        if failure == "github_403_rate_limit":
            return httpx.Response(
                403,
                headers={
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": "1784746800",
                },
                json={"message": raw_secret},
            )
        if failure == "malformed_json":
            return httpx.Response(200, content=("{" + raw_secret).encode())
        return httpx.Response(200, json={"messages": {"secret": raw_secret}})

    with http_client(handler) as client:
        with pytest.raises(ProviderRequestError) as captured:
            gmail_provider(client).sync_metadata(
                TokenBundle(access_token=ACCESS_TOKEN),
                IntegrationIdentity(external_account_id="google-user-1"),
            )

    assert captured.value.code == expected_code
    assert captured.value.retry_after_seconds == expected_retry
    assert raw_secret not in str(captured.value)
    assert raw_secret not in repr(captured.value)
    assert ACCESS_TOKEN not in str(captured.value)
    assert ACCESS_TOKEN not in repr(captured.value)
    if failure in {"timeout", "malformed_json"}:
        assert captured.value.__cause__ is None
        assert captured.value.__suppress_context__ is True


def test_service_refreshes_expiring_token_and_retries_rate_limit(tmp_path: Path) -> None:
    token_forms: list[dict[str, list[str]]] = []
    sync_attempts = 0
    sleep_delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal sync_attempts
        if request.url == httpx.URL("https://oauth2.googleapis.com/token"):
            token_forms.append(parse_qs(request.content.decode("ascii")))
            return httpx.Response(
                200,
                json={
                    "access_token": "rotated-service-access-token",
                    "expires_in": 3600,
                },
            )
        assert request.url.path.endswith("/messages")
        assert request.headers["authorization"] == "Bearer rotated-service-access-token"
        sync_attempts += 1
        if sync_attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "4"}, json={})
        return httpx.Response(200, json={"messages": []})

    key = generate_encryption_key()
    database = initialized_database(tmp_path / "refresh.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(key),
            sleeper=sleep_delays.append,
        )
        account = create_real_gmail_account(
            service,
            expires_at=NOW + timedelta(seconds=30),
        )
        sync, created = service.enqueue_sync(user_id=1, account_id=account.id)
        finished = service.run_sync(user_id=1, sync_id=sync.id)
        refreshed = service.storage.get_account(1, account.id)

        assert service.cipher is not None
        assert service.cipher.decrypt(refreshed.encrypted_access_token or "") == (
            "rotated-service-access-token"
        )
        assert service.cipher.decrypt(refreshed.encrypted_refresh_token or "") == REFRESH_TOKEN
        public_json = service.list_connections(1).model_dump_json(by_alias=True)

    assert created is True
    assert finished.status == "succeeded"
    assert finished.retry_count == 1
    assert sync_attempts == 2
    assert sleep_delays == [4.0]
    assert token_forms[0]["refresh_token"] == [REFRESH_TOKEN]
    assert ACCESS_TOKEN not in public_json
    assert REFRESH_TOKEN not in public_json
    assert "rotated-service-access-token" not in public_json
    assert CLIENT_SECRET not in public_json


def test_calendar_expired_sync_state_clears_stale_cache_and_rebuilds(
    tmp_path: Path,
) -> None:
    observed_cursors: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        cursor = request.url.params.get("syncToken")
        observed_cursors.append(cursor)
        if cursor == "expired-calendar-cursor":
            return httpx.Response(410, json={"error": "stale provider detail"})
        assert cursor is None
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "current-event",
                        "summary": "Current event",
                        "status": "confirmed",
                        "start": {"dateTime": "2026-07-23T10:00:00Z"},
                        "end": {"dateTime": "2026-07-23T11:00:00Z"},
                    }
                ],
                "nextSyncToken": "replacement-calendar-cursor",
            },
        )

    database = initialized_database(tmp_path / "calendar-rebuild.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_calendar_account(service)
        service.storage.upsert_activity(
            user_id=1,
            connected_account_id=account.id,
            provider="google_calendar",
            external_activity_id="stale-event",
            activity_type="calendar_event",
            title="Stale event",
            source_name="Google Calendar",
            occurred_at=NOW,
            metadata={"event_id": "stale-event"},
            now=NOW,
        )
        service.storage.update_settings(
            user_id=1,
            integration_type="google_calendar",
            settings={
                "sync_cursors": {str(account.id): "expired-calendar-cursor"}
            },
            now=NOW,
        )

        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        finished = service.run_sync(user_id=1, sync_id=sync.id)
        activities = service.storage.list_activities(
            1, connected_account_id=account.id
        )
        settings = service.storage.get_settings(1, "google_calendar")
        audit_actions = [
            event.action for event in service.storage.list_audit_events(1)
        ]

    assert observed_cursors == ["expired-calendar-cursor", None]
    assert finished.status == "succeeded"
    assert finished.retry_count == 1
    assert [item.external_activity_id for item in activities] == ["current-event"]
    assert settings is not None
    assert settings.settings["sync_cursors"] == {
        str(account.id): "replacement-calendar-cursor"
    }
    assert "integration.sync_state_rebuilt" in audit_actions


def test_calendar_failed_full_rebuild_preserves_last_known_cache(
    tmp_path: Path,
) -> None:
    observed_cursors: list[str | None] = []
    provider_recovered = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal provider_recovered
        cursor = request.url.params.get("syncToken")
        observed_cursors.append(cursor)
        if cursor == "expired-calendar-cursor":
            return httpx.Response(410, json={"error": "expired"})
        if provider_recovered:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "replacement-event",
                            "summary": "Replacement event",
                            "status": "confirmed",
                            "start": {"dateTime": "2026-07-24T10:00:00Z"},
                            "end": {"dateTime": "2026-07-24T11:00:00Z"},
                        }
                    ],
                    "nextSyncToken": "recovered-cursor",
                },
            )
        return httpx.Response(503, json={"error": "temporarily unavailable"})

    database = initialized_database(tmp_path / "calendar-failed-rebuild.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_calendar_account(service)
        service.storage.upsert_activity(
            user_id=1,
            connected_account_id=account.id,
            provider="google_calendar",
            external_activity_id="last-known-event",
            activity_type="calendar_event",
            title="Last known event",
            source_name="Google Calendar",
            occurred_at=NOW,
            metadata={"event_id": "last-known-event"},
            now=NOW,
        )
        service.storage.update_settings(
            user_id=1,
            integration_type="google_calendar",
            settings={"sync_cursors": {str(account.id): "expired-calendar-cursor"}},
            now=NOW,
        )

        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        finished = service.run_sync(user_id=1, sync_id=sync.id)
        activities = service.storage.list_activities(
            1, connected_account_id=account.id
        )
        settings = service.storage.get_settings(1, "google_calendar")
        audit_actions = [
            event.action for event in service.storage.list_audit_events(1)
        ]

        provider_recovered = True
        retry, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        recovered = service.run_sync(user_id=1, sync_id=retry.id)
        recovered_activities = service.storage.list_activities(
            1, connected_account_id=account.id
        )
        recovered_settings = service.storage.get_settings(1, "google_calendar")
        recovered_audit_actions = [
            event.action for event in service.storage.list_audit_events(1)
        ]

    assert observed_cursors == ["expired-calendar-cursor", None, None, None]
    assert finished.status == "failed"
    assert finished.safe_error_code == "provider_unavailable"
    assert [item.external_activity_id for item in activities] == ["last-known-event"]
    assert settings is not None
    assert settings.settings["sync_cursors"] == {}
    assert "integration.sync_state_rebuilt" not in audit_actions
    assert recovered.status == "succeeded"
    assert [item.external_activity_id for item in recovered_activities] == [
        "replacement-event"
    ]
    assert recovered_settings is not None
    assert recovered_settings.settings["sync_cursors"] == {
        str(account.id): "recovered-cursor"
    }
    assert "integration.sync_state_rebuilt" in recovered_audit_actions


def test_revoked_gmail_authorization_marks_connection_action_required(
    tmp_path: Path,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"error": "provider detail must not be persisted"},
        )

    key = generate_encryption_key()
    database = initialized_database(tmp_path / "revoked.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(key),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        finished = service.run_sync(user_id=1, sync_id=sync.id)
        updated = service.storage.get_account(1, account.id)

    assert finished.status == "failed"
    assert finished.safe_error_code == "authorization_revoked"
    assert "provider detail" not in (finished.safe_error_message or "")
    assert updated.connection_status == "action_required"
    assert updated.last_error_code == "authorization_revoked"


def test_shared_google_identity_revokes_only_after_last_disconnect_without_refresh(
    tmp_path: Path,
) -> None:
    requests: list[tuple[str, dict[str, list[str]]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(
            (request.url.path, parse_qs(request.content.decode("ascii")))
        )
        if request.url.path == "/revoke":
            return httpx.Response(200)
        if request.url.path == "/token":
            return httpx.Response(
                200,
                json={
                    "access_token": "unexpected-refreshed-token",
                    "expires_in": 3600,
                },
            )
        raise AssertionError(f"unexpected provider request: {request.url}")

    database = initialized_database(tmp_path / "shared-google-revoke.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        gmail = create_real_gmail_account(
            service,
            expires_at=NOW - timedelta(minutes=1),
        )
        assert service.cipher is not None
        calendar = service.storage.create_account(
            user_id=1,
            integration_type="google_calendar",
            provider="google",
            external_account_id=gmail.external_account_id,
            external_account_email=gmail.external_account_email,
            encrypted_access_token=service.cipher.encrypt("calendar-access-token"),
            encrypted_refresh_token=service.cipher.encrypt("calendar-refresh-token"),
            token_expires_at=NOW - timedelta(minutes=1),
            granted_scopes=DEFAULT_INTEGRATION_REGISTRY.get(
                "google_calendar"
            ).requested_oauth_permissions,
            connection_status="connected",
            now=NOW,
        )

        first = service.disconnect(user_id=1, account_id=gmail.id)
        assert requests == []
        second = service.disconnect(user_id=1, account_id=calendar.id)
        audits = {
            event.connected_account_id: event
            for event in service.storage.list_audit_events(1)
            if event.action == "integration.disconnected"
        }

    assert first.connection_status == "disconnected"
    assert second.connection_status == "disconnected"
    assert requests == [
        ("/revoke", {"token": ["calendar-refresh-token"]})
    ]
    assert audits[gmail.id].safe_details == {
        "provider_revocation_attempted": False,
        "provider_revocation_confirmed": False,
        "provider_revocation_deferred_shared_identity": True,
        "removed_activity_records": 0,
        "removed_permission_records": 0,
        "removed_account_settings": False,
    }
    assert audits[calendar.id].safe_details == {
        "provider_revocation_attempted": True,
        "provider_revocation_confirmed": True,
        "provider_revocation_deferred_shared_identity": False,
        "removed_activity_records": 0,
        "removed_permission_records": 0,
        "removed_account_settings": False,
    }


def test_refresh_completion_cannot_overwrite_reconnected_account_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    refresh_started = threading.Event()
    release_refresh = threading.Event()

    class BlockingRefreshProvider:
        def refresh_access_token(
            self,
            refresh_token: str,
            *,
            instance_origin: str | None = None,
        ) -> TokenBundle:
            assert refresh_token == REFRESH_TOKEN
            assert instance_origin is None
            refresh_started.set()
            assert release_refresh.wait(timeout=5)
            return TokenBundle(
                access_token="stale-refreshed-access-token",
                refresh_token="stale-rotated-refresh-token",
                expires_at=NOW + timedelta(hours=1),
                granted_scopes=DEFAULT_INTEGRATION_REGISTRY.get(
                    "gmail"
                ).requested_oauth_permissions,
            )

    database = initialized_database(tmp_path / "refresh-reconnect-race.sqlite3")
    with http_client(lambda request: httpx.Response(500)) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(
            service,
            expires_at=NOW + timedelta(seconds=1),
        )
        provider = BlockingRefreshProvider()
        monkeypatch.setattr(
            service.provider_factory,
            "create",
            lambda integration_id: provider,
        )

        with ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(service._tokens_for_account, account)
            assert refresh_started.wait(timeout=2)
            service.storage.disconnect_account(
                1,
                account.id,
                now=NOW + timedelta(seconds=10),
            )
            reconnected_at = NOW + timedelta(minutes=1)
            assert service.cipher is not None
            service.storage.update_account(
                1,
                account.id,
                connection_status="connected",
                encrypted_access_token=service.cipher.encrypt(
                    "reconnected-access-token"
                ),
                encrypted_refresh_token=service.cipher.encrypt(
                    "reconnected-refresh-token"
                ),
                token_expires_at=NOW + timedelta(hours=2),
                connected_at=reconnected_at,
                disconnected_at=None,
                last_error_code=None,
                last_error_message_safe=None,
                now=reconnected_at,
            )
            release_refresh.set()
            with pytest.raises(IntegrationServiceError) as failed:
                future.result(timeout=5)

        current = service.storage.get_account(1, account.id)
        audit_actions = [
            event.action for event in service.storage.list_audit_events(1)
        ]

    assert failed.value.code == "connection_disconnected"
    assert current.connection_status == "connected"
    assert current.connected_at == reconnected_at
    assert service.cipher is not None
    assert service.cipher.decrypt(current.encrypted_access_token or "") == (
        "reconnected-access-token"
    )
    assert service.cipher.decrypt(current.encrypted_refresh_token or "") == (
        "reconnected-refresh-token"
    )
    assert "integration.token_refreshed" not in audit_actions


def test_gmail_permission_fetches_one_body_ephemerally_and_never_persists_it(
    tmp_path: Path,
) -> None:
    formats: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "message-1"}]})
        requested_format = request.url.params.get("format")
        formats.append(requested_format)
        if requested_format == "metadata":
            return httpx.Response(200, json=gmail_message("message-1"))
        assert requested_format == "full"
        return httpx.Response(200, json=full_gmail_message("message-1"))

    key = generate_encryption_key()
    database = initialized_database(tmp_path / "permission.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(key),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        assert service.run_sync(user_id=1, sync_id=sync.id).status == "succeeded"

        pending = service.storage.list_permissions(1, status="pending")
        assert len(pending) == 1
        assert pending[0].external_content_id == "message-1"
        assert formats == ["metadata"]

        decided = service.decide_permission(
            user_id=1,
            permission_id=pending[0].id,
            decision="allowed_once",
        )
        activity = service.storage.list_activities(
            1, connected_account_id=account.id
        )[0]
        with database.connect() as connection:
            database_dump = "\n".join(connection.iterdump())

    assert decided.permission_status == "allowed_once"
    assert formats == ["metadata", "full"]
    assert activity.status == "reviewed"
    assert activity.content_access_state == "processed_ephemerally"
    assert activity.metadata["body_stored"] is False
    assert activity.metadata["model_used"] is False
    assert MESSAGE_BODY not in activity.summary
    assert MESSAGE_BODY not in repr(activity.metadata)
    assert MESSAGE_BODY not in database_dump
    assert "attachment contents must never be fetched or parsed" not in database_dump
    assert ACCESS_TOKEN not in database_dump
    assert REFRESH_TOKEN not in database_dump
    assert CLIENT_SECRET not in database_dump


def test_gmail_permission_denial_never_retrieves_full_message(tmp_path: Path) -> None:
    full_fetches = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal full_fetches
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "message-1"}]})
        if request.url.params.get("format") == "full":
            full_fetches += 1
        return httpx.Response(200, json=gmail_message("message-1"))

    database = initialized_database(tmp_path / "deny.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        service.run_sync(user_id=1, sync_id=sync.id)
        permission = service.storage.list_permissions(1, status="pending")[0]
        denied = service.decide_permission(
            user_id=1,
            permission_id=permission.id,
            decision="denied",
        )

    assert denied.permission_status == "denied"
    assert full_fetches == 0


def test_expired_permission_cannot_create_an_always_allow_sender_grant(
    tmp_path: Path,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"expired permission unexpectedly called {request.url}")

    database = initialized_database(tmp_path / "expired-permission.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        permission = service.storage.create_permission(
            user_id=1,
            connected_account_id=account.id,
            provider="gmail",
            external_content_id="expired-message",
            content_type="email",
            sender_name="Advisor",
            sender_address="advisor@example.test",
            subject_or_title="Expired",
            received_at=NOW,
            sensitivity_reason="Expired prompt",
            expires_at=NOW,
            now=NOW - timedelta(minutes=1),
        )

        with pytest.raises(RecordConflictError, match="expired"):
            service.decide_permission(
                user_id=1,
                permission_id=permission.id,
                decision="always_allowed",
            )

        assert service.storage.get_permission(1, permission.id).permission_status == "expired"
        assert service.storage.get_settings(1, "gmail") is None


def test_lost_permission_decision_race_cannot_create_a_sender_grant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database = initialized_database(tmp_path / "permission-race.sqlite3")
    with http_client(lambda request: httpx.Response(500)) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        permission = service.storage.create_permission(
            user_id=1,
            connected_account_id=account.id,
            provider="gmail",
            external_content_id="raced-message",
            content_type="email",
            sender_name="Advisor",
            sender_address="advisor@example.test",
            subject_or_title="Raced",
            received_at=NOW,
            sensitivity_reason="Competing decision",
            expires_at=NOW + timedelta(hours=1),
            now=NOW,
        )
        decide = service.storage.decide_permission

        def lose_race(user_id: int, permission_id: int, **kwargs):
            decide(
                user_id,
                permission_id,
                decision="denied",
                now=NOW,
            )
            return decide(user_id, permission_id, **kwargs)

        monkeypatch.setattr(service.storage, "decide_permission", lose_race)

        with pytest.raises(RecordConflictError, match="already decided"):
            service.decide_permission(
                user_id=1,
                permission_id=permission.id,
                decision="always_allowed",
            )

        assert service.storage.get_permission(1, permission.id).permission_status == "denied"
        assert service.storage.get_settings(1, "gmail") is None


def test_gmail_provider_failure_reopens_permission_for_explicit_retry(
    tmp_path: Path,
) -> None:
    full_fetches = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal full_fetches
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "message-1"}]})
        if request.url.params.get("format") == "metadata":
            return httpx.Response(200, json=gmail_message("message-1"))
        full_fetches += 1
        if full_fetches == 1:
            return httpx.Response(503, json={"error": "private provider detail"})
        return httpx.Response(200, json=full_gmail_message("message-1"))

    database = initialized_database(tmp_path / "permission-provider-retry.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        service.run_sync(user_id=1, sync_id=sync.id)
        permission = service.storage.list_permissions(1, status="pending")[0]

        with pytest.raises(IntegrationServiceError) as failed:
            service.decide_permission(
                user_id=1,
                permission_id=permission.id,
                decision="allowed_once",
            )
        assert failed.value.code == "provider_unavailable"
        reopened = service.storage.get_permission(1, permission.id)
        failure_activity = service.storage.list_activities(
            1, connected_account_id=account.id
        )[0]
        assert reopened.permission_status == "pending"
        assert reopened.decided_at is None
        assert failure_activity.status == "processing_failed"
        assert failure_activity.metadata == {
            "body_stored": False,
            "permission_id": permission.id,
            "retry_requires_permission": True,
            "safe_error_code": "provider_unavailable",
        }

        retried = service.decide_permission(
            user_id=1,
            permission_id=permission.id,
            decision="allowed_once",
        )
        reviewed = service.storage.list_activities(
            1, connected_account_id=account.id
        )[0]
        with database.connect() as connection:
            database_dump = "\n".join(connection.iterdump())

    assert retried.permission_status == "allowed_once"
    assert reviewed.status == "reviewed"
    assert reviewed.content_access_state == "processed_ephemerally"
    assert full_fetches == 2
    assert MESSAGE_BODY not in database_dump
    assert "private provider detail" not in database_dump


def test_gmail_processor_failure_is_sanitized_and_retryable(
    tmp_path: Path,
) -> None:
    class FailsOnceProcessor:
        def __init__(self) -> None:
            self.calls = 0

        def process_email(self, content: RetrievedEmailContent) -> ContentProcessingResult:
            self.calls += 1
            if self.calls == 1:
                raise IntegrationServiceError(
                    f"processor leaked: {content.text}",
                    f"processor leaked: {content.text}",
                    500,
                )
            return ContentProcessingResult(
                summary="Processed without retaining body text.",
                action_candidate=None,
                metadata={"body_stored": False, "model_used": False},
            )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/messages"):
            return httpx.Response(200, json={"messages": [{"id": "message-1"}]})
        if request.url.params.get("format") == "metadata":
            return httpx.Response(200, json=gmail_message("message-1"))
        return httpx.Response(200, json=full_gmail_message("message-1"))

    processor = FailsOnceProcessor()
    database = initialized_database(tmp_path / "permission-processor-retry.sqlite3")
    with http_client(handler) as client:
        service = IntegrationService(
            database,
            clock=fixed_clock,
            http_client=client,
            environ=google_test_environment(generate_encryption_key()),
            content_processor=processor,
            sleeper=lambda _: None,
        )
        account = create_real_gmail_account(service)
        sync, _ = service.enqueue_sync(user_id=1, account_id=account.id)
        service.run_sync(user_id=1, sync_id=sync.id)
        permission = service.storage.list_permissions(1, status="pending")[0]

        with pytest.raises(IntegrationServiceError) as failed:
            service.decide_permission(
                user_id=1,
                permission_id=permission.id,
                decision="allowed_once",
            )
        assert failed.value.code == "content_processing_failed"
        assert service.storage.get_permission(1, permission.id).permission_status == "pending"

        retried = service.decide_permission(
            user_id=1,
            permission_id=permission.id,
            decision="allowed_once",
        )
        with database.connect() as connection:
            database_dump = "\n".join(connection.iterdump())

    assert retried.permission_status == "allowed_once"
    assert processor.calls == 2
    assert MESSAGE_BODY not in database_dump
    assert "processor leaked" not in database_dump


def test_canvas_sync_includes_overdue_assignments_and_upcoming_events() -> None:
    assignment_buckets: list[str | None] = []
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        assert request.headers["authorization"] == f"Bearer {ACCESS_TOKEN}"
        if request.url.path == "/api/v1/courses":
            return httpx.Response(200, json=[{"id": 42, "name": "Biology"}])
        if request.url.path == "/api/v1/courses/42/assignments":
            bucket = request.url.params.get("bucket")
            assignment_buckets.append(bucket)
            assert request.url.params.get("include[]") == "submission"
            assert request.url.params.get("order_by") == "due_at"
            if bucket == "upcoming":
                return httpx.Response(
                    200,
                    json=[
                        {
                            "id": 11,
                            "name": "Lab report",
                            "due_at": "2026-07-23T16:00:00Z",
                            "created_at": "2026-07-20T16:00:00Z",
                            "html_url": (
                                "https://canvas.example.edu/courses/42/assignments/11"
                            ),
                            "submission": {"workflow_state": "unsubmitted"},
                        }
                    ],
                )
            assert bucket == "overdue"
            return httpx.Response(
                200,
                json=[
                    # Duplicate IDs across unexpected provider buckets must
                    # still normalize to one idempotent item.
                    {
                        "id": 11,
                        "name": "Lab report",
                        "due_at": "2026-07-23T16:00:00Z",
                    },
                    {
                        "id": 12,
                        "name": "Reading response",
                        "due_at": "2026-07-21T16:00:00Z",
                        "created_at": "2026-07-18T16:00:00Z",
                        "submission": {"workflow_state": "unsubmitted"},
                    },
                ],
            )
        if request.url.path == "/api/v1/announcements":
            assert request.url.params.get_list("context_codes[]") == ["course_42"]
            assert request.url.params.get("active_only") == "true"
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 21,
                        "title": "Lab moved",
                        "posted_at": "2026-07-22T15:00:00Z",
                        "context_code": "course_42",
                        "message": "Announcement body that must not be stored",
                    }
                ],
            )
        assert request.url.path == "/api/v1/users/self/upcoming_events"
        return httpx.Response(
            200,
            json=[
                {
                    "id": 31,
                    "title": "Review session",
                    "start_at": "2026-07-22T20:00:00Z",
                    "end_at": "2026-07-22T21:00:00Z",
                    "all_day": False,
                    "context_code": "course_42",
                    "location_name": "Science Hall",
                    "description": "Event description that must not be stored",
                    "html_url": "https://canvas.example.edu/calendar?event_id=31",
                    "workflow_state": "active",
                }
            ],
        )

    with http_client(handler) as client:
        result = canvas_provider(client).sync_activity(
            TokenBundle(access_token=ACCESS_TOKEN),
            IntegrationIdentity(
                external_account_id="canvas-user-1",
                workspace_or_instance_url="https://canvas.example.edu",
            ),
        )

    assert assignment_buckets == ["upcoming", "overdue"]
    assert "/api/v1/announcements" in requested_paths
    assert "/api/v1/users/self/upcoming_events" in requested_paths
    assert [item.external_activity_id for item in result.activities] == [
        "assignment:11",
        "assignment:12",
        "announcement:21",
        "event:31",
    ]
    by_id = {item.external_activity_id: item for item in result.activities}
    assert by_id["assignment:11"].status == "due_soon"
    assert by_id["assignment:12"].status == "overdue"
    assert by_id["assignment:12"].requires_attention is True
    assert by_id["announcement:21"].source_name == "Biology"
    assert by_id["announcement:21"].metadata["message_stored"] is False
    assert by_id["event:31"].activity_type == "calendar_event"
    assert by_id["event:31"].source_name == "Biology"
    assert by_id["event:31"].metadata["description_stored"] is False
    assert "Event description that must not be stored" not in repr(result.metadata_items)
    assert "Announcement body that must not be stored" not in repr(result.metadata_items)


@pytest.mark.parametrize(
    "origin",
    [
        "http://canvas.example.edu",
        "https://user:password@canvas.example.edu",
        "https://canvas.example.edu/path",
        "https://canvas.example.edu?next=https://evil.test",
        "https://127.0.0.1",
        "https://10.0.0.7",
        "https://[::1]",
        "https://localhost",
    ],
)
def test_canvas_rejects_malformed_and_private_origins(origin: str) -> None:
    with pytest.raises(CanvasOriginError):
        validate_canvas_origin(origin, resolve=False)


def test_canvas_dns_validation_fails_closed_on_mixed_or_rebound_answers() -> None:
    with pytest.raises(CanvasResolutionError):
        validate_canvas_origin(
            "https://canvas.example.edu",
            resolve=True,
            resolver=lambda _host, _port: ["93.184.216.34", "127.0.0.1"],
        )

    answers = iter((["93.184.216.34"], ["127.0.0.1"]))
    requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal requests
        requests += 1
        return httpx.Response(200, json={"id": 1})

    with http_client(handler) as client:
        provider = canvas_provider(
            client,
            resolver=lambda _host, _port: next(answers),
            resolve_origins=True,
        )
        with pytest.raises(CanvasResolutionError):
            provider.get_identity(
                TokenBundle(access_token=ACCESS_TOKEN),
                instance_origin="https://canvas.example.edu",
            )

    assert requests == 0


def test_canvas_requests_are_dns_pinned_and_preserve_tls_host() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.url.host == "93.184.216.34"
        assert request.headers["host"] == "canvas.example.edu"
        assert request.headers["authorization"] == f"Bearer {ACCESS_TOKEN}"
        assert request.extensions["sni_hostname"] == "canvas.example.edu"
        return httpx.Response(200, json={"id": 17, "name": "Student"})

    with http_client(handler) as client:
        provider = canvas_provider(
            client,
            resolver=lambda _host, _port: ["93.184.216.34"],
            resolve_origins=True,
        )
        identity = provider.get_identity(
            TokenBundle(access_token=ACCESS_TOKEN),
            instance_origin="https://canvas.example.edu",
        )

    assert len(requests) == 1
    assert identity.external_account_id == "17"
    assert identity.workspace_or_instance_url == "https://canvas.example.edu"


def test_canvas_pagination_accepts_only_same_origin_links() -> None:
    requested_pages: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_pages.append(str(request.url))
        if request.url.params.get("page") == "2":
            return httpx.Response(200, json=[{"id": 2}])
        return httpx.Response(
            200,
            headers={
                "Link": (
                    '<https://canvas.example.edu/api/v1/courses?page=2>; rel="next"'
                )
            },
            json=[{"id": 1}],
        )

    with http_client(handler) as client:
        provider = canvas_provider(client)
        pages = provider._pages(
            "https://canvas.example.edu",
            "/api/v1/courses",
            TokenBundle(access_token=ACCESS_TOKEN),
            params={"per_page": 1},
            item_limit=10,
        )

    assert [item["id"] for item in pages] == [1, 2]
    assert len(requested_pages) == 2

    attempted_hosts: list[str] = []

    def malicious_link(request: httpx.Request) -> httpx.Response:
        attempted_hosts.append(request.url.host)
        return httpx.Response(
            200,
            headers={
                "Link": '<https://attacker.example/api/v1/courses?page=2>; rel="next"'
            },
            json=[{"id": 1}],
        )

    with http_client(malicious_link) as client:
        provider = canvas_provider(client)
        with pytest.raises(CanvasOriginError):
            provider._pages(
                "https://canvas.example.edu",
                "/api/v1/courses",
                TokenBundle(access_token=ACCESS_TOKEN),
                item_limit=10,
            )

    assert attempted_hosts == ["canvas.example.edu"]


def test_canvas_page_cap_fails_instead_of_reporting_partial_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Link": (
                    '<https://canvas.example.edu/api/v1/courses?page=2>; rel="next"'
                )
            },
            json=[{"id": 1}],
        )

    monkeypatch.setattr(canvas_module, "MAX_CANVAS_PAGES", 1)
    with http_client(handler) as client:
        provider = canvas_provider(client)
        with pytest.raises(ProviderRequestError) as captured:
            provider._pages(
                "https://canvas.example.edu",
                "/api/v1/courses",
                TokenBundle(access_token=ACCESS_TOKEN),
                item_limit=10,
            )

    assert captured.value.code == "provider_page_limit_exceeded"


def test_canvas_never_follows_provider_redirects_with_credentials() -> None:
    attempted_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempted_hosts.append(request.url.host)
        return httpx.Response(
            302,
            headers={"Location": "https://attacker.example/collect"},
        )

    with http_client(handler) as client:
        provider = canvas_provider(client)
        with pytest.raises(ProviderRequestError) as captured:
            provider.get_identity(
                TokenBundle(access_token=ACCESS_TOKEN),
                instance_origin="https://canvas.example.edu",
            )

    assert captured.value.code == "unexpected_redirect"
    assert attempted_hosts == ["canvas.example.edu"]


def test_secret_bearing_value_objects_have_redacted_representations() -> None:
    state = "oauth-state-that-must-not-appear-in-logs"
    verifier = "pkce-verifier-that-must-not-appear-in-logs"
    authorization = AuthorizationRequest(
        url=(
            "https://accounts.example.test/authorize"
            f"?state={state}&code_challenge=challenge-value"
        ),
        state=state,
        code_verifier=verifier,
    )
    tokens = TokenBundle(
        access_token=ACCESS_TOKEN,
        refresh_token=REFRESH_TOKEN,
    )
    retrieved = RetrievedEmailContent(
        message_id="message-1",
        sender="private-sender@example.test",
        subject="private subject",
        text=MESSAGE_BODY,
    )
    cipher = TokenCipher.from_environment(
        {"APP_ENCRYPTION_KEY": generate_encryption_key()}
    )

    representations = "\n".join(
        (repr(authorization), repr(tokens), repr(retrieved), repr(cipher))
    )
    for secret in (
        state,
        verifier,
        ACCESS_TOKEN,
        REFRESH_TOKEN,
        "private-sender@example.test",
        "private subject",
        MESSAGE_BODY,
    ):
        assert secret not in representations
