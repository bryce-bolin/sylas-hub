from __future__ import annotations

import os
import socket
import sqlite3
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, cast

import httpx
import pytest
from fastapi.testclient import TestClient as FastAPITestClient

from backend.connectors import ConnectorError, ConnectorSettings, parse_icalendar_events
from backend.database import Database, REQUIRED_TABLES
from backend.integrations.auth import CSRF_COOKIE
from backend.main import create_app


NOW = datetime(2026, 7, 20, 16, 0, tzinfo=timezone.utc)


class TestClient(FastAPITestClient):
    """Exercise legacy mutations as an authenticated browser would in development."""

    def request(
        self,
        method: str,
        url: str | httpx.URL,
        **kwargs: Any,
    ) -> httpx.Response:
        request_path = httpx.URL(url).path
        if method.upper() not in {"GET", "HEAD", "OPTIONS"} and request_path.startswith(
            "/api/"
        ):
            csrf_token = self.cookies.get(CSRF_COOKIE)
            if not csrf_token:
                # A safe authenticated request lets development auto-login issue
                # the same session and CSRF cookies a browser receives on load.
                super().request("GET", "/api/auth/session")
                csrf_token = self.cookies.get(CSRF_COOKIE)
            if csrf_token:
                headers = httpx.Headers(kwargs.get("headers"))
                if "X-CSRF-Token" not in headers:
                    headers["X-CSRF-Token"] = csrf_token
                kwargs["headers"] = headers
        return super().request(method, url, **kwargs)


def fixed_clock() -> datetime:
    return NOW


def make_app(
    database_path: Path,
    *,
    http_client: Optional[httpx.Client] = None,
    clock: Callable[[], datetime] = fixed_clock,
):
    return create_app(
        database_path=database_path,
        default_timezone="America/New_York",
        clock=clock,
        http_client=http_client,
        allowed_hosts=["testserver", "localhost"],
        integration_environ={"SYLAS_ENVIRONMENT": "test"},
    )


@pytest.fixture
def database_path(tmp_path: Path) -> Path:
    return tmp_path / "workspace.sqlite3"


def test_empty_dashboard_is_truthful_and_readiness_is_separate(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        health = client.get("/api/health")
        ready = client.get("/api/ready")
        response = client.get("/api/dashboard")

    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready", "database": "ok"}
    assert response.headers["cache-control"] == "no-store"
    assert response.status_code == 200
    dashboard = response.json()
    assert set(dashboard) == {
        "user",
        "dateLabel",
        "greeting",
        "nextEvent",
        "briefing",
        "recommendation",
        "appActivities",
        "scheduleEvents",
        "scheduleEventTotal",
        "scheduleEventsTruncated",
        "tasks",
        "weeklyProgress",
        "connections",
    }
    assert dashboard["user"] == {
        "name": "Local User",
        "workspaceName": "My Workspace",
        "timezone": "America/New_York",
    }
    assert dashboard["dateLabel"] == "Monday, July 20"
    assert dashboard["greeting"] == "Good afternoon"
    assert dashboard["nextEvent"] == "No upcoming events"
    assert dashboard["briefing"] == {
        "summary": "You have 0 events today and 0 open tasks.",
        "note": "Your local workspace has no pending items.",
    }
    assert dashboard["recommendation"] is None
    for field in ("appActivities", "scheduleEvents", "tasks", "connections"):
        assert dashboard[field] == []
    assert dashboard["scheduleEventTotal"] == 0
    assert dashboard["scheduleEventsTruncated"] is False
    assert len(dashboard["weeklyProgress"]) == 7
    assert all(point["count"] == 0 and point["value"] == 0 for point in dashboard["weeklyProgress"])
    if os.name == "posix":
        for candidate in database_path.parent.glob(f"{database_path.name}*"):
            assert stat.S_IMODE(candidate.stat().st_mode) == 0o600


def test_next_event_remains_addressable_beyond_calendar_import_horizon(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        created = client.post(
            "/api/events",
            json={
                "title": "Long-range plan",
                "startAt": "2028-07-20T16:00:00Z",
                "endAt": "2028-07-20T17:00:00Z",
            },
        ).json()
        dashboard = client.get("/api/dashboard").json()

    assert dashboard["nextEvent"].startswith("Long-range plan on")
    assert [event["id"] for event in dashboard["scheduleEvents"]] == [created["id"]]
    assert dashboard["recommendation"]["suggestedAction"]["targetId"] == created["id"]


def test_schedule_pagination_keeps_more_than_500_events_reachable(database_path: Path) -> None:
    application = make_app(database_path)
    with TestClient(application) as client:
        database = application.state.dashboard_service.database
        rows = [
            (
                f"Event {index}",
                "",
                "2026-07-20T17:00:00Z",
                "2026-07-20T17:30:00Z",
                "local",
                "2026-07-20T16:00:00Z",
                "2026-07-20T16:00:00Z",
            )
            for index in range(501)
        ]
        with database.connect() as connection, connection:
            connection.executemany(
                """
                INSERT INTO events(
                    connection_id, external_id, title, detail, start_at, end_at,
                    source, external_url, created_at, updated_at
                ) VALUES(NULL, NULL, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                rows,
            )
        dashboard = client.get("/api/dashboard").json()
        second_page = client.get("/api/events", params={"offset": 500, "limit": 500}).json()

    assert dashboard["briefing"]["summary"].startswith("You have 501 events today")
    assert len(dashboard["scheduleEvents"]) == 500
    assert dashboard["scheduleEventTotal"] == 501
    assert dashboard["scheduleEventsTruncated"] is True
    assert second_page["total"] == 501
    assert second_page["hasMore"] is False
    assert [event["title"] for event in second_page["events"]] == ["Event 500"]


def test_profile_and_tasks_persist_across_app_recreation(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        profile = client.patch(
            "/api/profile",
            json={"name": "  Ada  ", "workspaceName": "Research", "timezone": "Europe/London"},
        )
        task = client.post(
            "/api/tasks",
            json={
                "title": "  Ship persistent task  ",
                "description": "Stored in SQLite",
                "status": "in_progress",
                "priority": "high",
                "dueAt": "2026-07-21T09:00:00+01:00",
            },
        )
    assert profile.status_code == 200
    assert profile.json()["name"] == "Ada"
    assert task.status_code == 201
    assert task.json()["title"] == "Ship persistent task"
    assert task.json()["completed"] is False

    with TestClient(make_app(database_path)) as restarted:
        dashboard = restarted.get("/api/dashboard").json()

    assert dashboard["user"] == {
        "name": "Ada",
        "workspaceName": "Research",
        "timezone": "Europe/London",
    }
    assert [item["title"] for item in dashboard["tasks"]] == ["Ship persistent task"]


def test_task_crud_completion_history_and_nullable_due_date(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        created = client.post(
            "/api/tasks",
            json={
                "title": "Finish audit",
                "description": "Verify all routes",
                "source": "local",
                "status": "todo",
                "priority": "normal",
                "dueAt": "2026-07-20T20:00:00Z",
            },
        )
        task_id = created.json()["id"]
        completed = client.patch(
            f"/api/tasks/{task_id}",
            json={"completed": True, "status": "in_progress", "dueAt": None},
        )
        dashboard = client.get("/api/dashboard").json()
        reopened = client.patch(f"/api/tasks/{task_id}", json={"completed": False})
        deleted = client.delete(f"/api/tasks/{task_id}")
        missing = client.patch(f"/api/tasks/{task_id}", json={"completed": True})

    assert created.status_code == 201
    assert completed.status_code == 200
    assert completed.json()["completed"] is True
    assert completed.json()["completedAt"] == "2026-07-20T16:00:00Z"
    assert completed.json()["dueAt"] is None
    assert dashboard["weeklyProgress"][-1]["count"] == 1
    assert dashboard["weeklyProgress"][-1]["value"] == 100
    assert reopened.json()["completed"] is False
    assert reopened.json()["completedAt"] is None
    assert deleted.status_code == 204
    assert missing.status_code == 404


@pytest.mark.parametrize(
    ("path", "payload"),
    [
        ("/api/tasks", {"title": "Task", "completed": "false"}),
        ("/api/tasks", {"title": "Task", "unknown": True}),
        ("/api/tasks", {"title": "   "}),
        ("/api/tasks", {"title": "Task", "dueAt": "2026-07-20T12:00:00"}),
        ("/api/profile", {}),
        ("/api/profile", {"timezone": "Not/AZone"}),
        ("/api/assistant/ask", {"prompt": "   "}),
        ("/api/assistant/ask", {"prompt": "hello", "unexpected": "ignored?"}),
    ],
)
def test_strict_request_validation(path: str, payload: object, database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        response = client.post(path, json=payload) if path != "/api/profile" else client.patch(path, json=payload)
    assert response.status_code == 422


def test_normal_json_enums_and_datetimes_are_accepted(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        task = client.post(
            "/api/tasks",
            json={"title": "Real task", "status": "todo", "priority": "normal"},
        )
        event = client.post(
            "/api/events",
            json={
                "title": "Tomorrow",
                "startAt": "2026-07-21T12:00:00Z",
                "endAt": "2026-07-21T13:00:00Z",
            },
        )
        connection = client.post(
            "/api/connections",
            json={"provider": "github", "config": {"username": "octocat"}},
        )
    assert task.status_code == 201
    assert event.status_code == 201
    assert connection.status_code == 201


def test_event_crud_future_horizon_and_interval_validation(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        created = client.post(
            "/api/events",
            json={
                "title": "Tomorrow planning",
                "detail": "Video room",
                "startAt": "2026-07-21T14:00:00Z",
                "endAt": "2026-07-21T15:00:00Z",
                "externalUrl": "https://meet.example.test/room",
            },
        )
        event_id = created.json()["id"]
        dashboard = client.get("/api/dashboard").json()
        invalid = client.patch(
            f"/api/events/{event_id}",
            json={"endAt": "2026-07-21T13:00:00Z"},
        )
        updated = client.patch(f"/api/events/{event_id}", json={"title": "Updated planning"})
        assistant = client.post("/api/assistant/ask", json={"prompt": "What is on my schedule?"})
        deleted = client.delete(f"/api/events/{event_id}")

    assert created.status_code == 201
    assert [event["id"] for event in dashboard["scheduleEvents"]] == [event_id]
    assert dashboard["briefing"]["summary"].startswith("You have 0 events today")
    assert invalid.status_code == 422
    assert updated.json()["title"] == "Updated planning"
    assert assistant.json()["sources"] == [
        {"kind": "event", "id": event_id, "label": "Updated planning"}
    ]
    assert assistant.json()["suggestedAction"] == {
        "kind": "open_event",
        "label": "Open next event",
        "targetId": event_id,
    }
    assert deleted.status_code == 204


def test_grounded_assistant_changes_with_persisted_task_state(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        future_high = client.post(
            "/api/tasks",
            json={
                "title": "Future high priority",
                "priority": "high",
                "dueAt": "2026-07-22T16:00:00Z",
            },
        ).json()
        overdue_normal = client.post(
            "/api/tasks",
            json={
                "title": "Overdue normal task",
                "priority": "normal",
                "dueAt": "2026-07-19T16:00:00Z",
            },
        ).json()
        answer = client.post("/api/assistant/ask", json={"prompt": "Which task is urgent?"}).json()
        client.patch(f"/api/tasks/{future_high['id']}", json={"completed": True})
        client.patch(f"/api/tasks/{overdue_normal['id']}", json={"completed": True})
        empty = client.post("/api/assistant/ask", json={"prompt": "Which task is urgent?"}).json()

    assert answer["answer"].startswith("Your next task is Overdue normal task.")
    assert answer["sources"][0]["id"] == overdue_normal["id"]
    assert answer["suggestedAction"]["kind"] == "open_task"
    assert empty == {"answer": "There are no open tasks in this workspace.", "sources": []}


def test_connection_creation_is_honest_redacted_and_validated(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        created = client.post(
            "/api/connections",
            json={
                "provider": "icalendar",
                "config": {"url": "https://calendar.example.test/private/token-123?secret=yes"},
            },
        )
        duplicate = client.post(
            "/api/connections",
            json={
                "provider": "icalendar",
                "config": {"url": "https://CALENDAR.EXAMPLE.TEST:443/private/token-123?secret=yes"},
            },
        )
        local = client.post(
            "/api/connections",
            json={"provider": "icalendar", "config": {"url": "https://127.0.0.1/feed.ics"}},
        )
        mismatched = client.post(
            "/api/connections",
            json={"provider": "github", "config": {"url": "https://example.test/feed.ics"}},
        )
        dashboard = client.get("/api/dashboard").json()

    assert created.status_code == 201
    assert created.json()["state"] == "never_synced"
    assert created.json()["lastSyncedAt"] is None
    assert created.json()["config"] == {"url": "https://calendar.example.test/…"}
    assert "token-123" not in created.text and "secret=yes" not in created.text
    assert dashboard["connections"][0]["state"] == "never_synced"
    assert duplicate.status_code == 409
    assert local.status_code == 422
    assert mismatched.status_code == 422


def test_connection_normalizes_github_identity_and_bounds_derived_label(database_path: Path) -> None:
    long_hostname = ".".join(["a" * 60] * 4) + ".example"
    with TestClient(make_app(database_path)) as client:
        github = client.post(
            "/api/connections",
            json={"provider": "github", "config": {"username": "OctoCat"}},
        )
        duplicate = client.post(
            "/api/connections",
            json={"provider": "github", "config": {"username": "octocat"}},
        )
        calendar = client.post(
            "/api/connections",
            json={"provider": "icalendar", "config": {"url": f"https://{long_hostname}/feed.ics"}},
        )
        dashboard = client.get("/api/dashboard")

    assert github.status_code == 201
    assert github.json()["config"] == {"username": "octocat"}
    assert duplicate.status_code == 409
    assert calendar.status_code == 201
    assert len(calendar.json()["accountLabel"]) == 200
    assert dashboard.status_code == 200
    assert len(dashboard.json()["connections"]) == 2


def test_extreme_ids_and_datetimes_are_rejected_instead_of_raising_500(database_path: Path) -> None:
    with TestClient(make_app(database_path)) as client:
        huge_id = client.patch(
            "/api/tasks/9223372036854775808",
            json={"completed": True},
        )
        extreme_due = client.post(
            "/api/tasks",
            json={"title": "Unsafe date", "dueAt": "9999-12-31T23:59:59-12:00"},
        )
        unsupported_event = client.post(
            "/api/events",
            json={
                "title": "Too far away",
                "startAt": "3000-01-01T10:00:00Z",
                "endAt": "3000-01-01T11:00:00Z",
            },
        )

    assert huge_id.status_code == 422
    assert extreme_due.status_code == 422
    assert unsupported_event.status_code == 422


def test_github_manual_sync_imports_public_activity_and_uses_etag(database_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        assert request.headers["accept"] == "application/vnd.github+json"
        assert request.headers["x-github-api-version"] == "2026-03-10"
        if len(requests) == 2:
            assert request.headers["if-none-match"] == '"events-v1"'
            return httpx.Response(304, headers={"etag": '"events-v1"'})
        return httpx.Response(
            200,
            headers={"etag": '"events-v1"'},
            json=[
                {
                    "id": "1001",
                    "type": "PushEvent",
                    "created_at": "2026-07-20T15:30:00Z",
                    "repo": {"name": "octocat/hello-world"},
                    "payload": {"size": 2, "ref": "refs/heads/main"},
                }
            ],
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as upstream:
        with TestClient(make_app(database_path, http_client=upstream)) as client:
            connection = client.post(
                "/api/connections",
                json={"provider": "github", "config": {"username": "octocat"}},
            ).json()
            synced = client.post(f"/api/connections/{connection['id']}/sync")
            unchanged = client.post(f"/api/connections/{connection['id']}/sync")
            dashboard = client.get("/api/dashboard").json()

    assert synced.status_code == 200
    assert synced.json()["connection"]["state"] == "connected"
    assert synced.json()["importedActivities"] == 1
    assert unchanged.json()["importedActivities"] == 0
    assert len(dashboard["appActivities"]) == 1
    assert dashboard["appActivities"][0]["title"] == "Pushed to octocat/hello-world"
    assert len(requests) == 2


def test_connector_request_error_is_persisted_without_a_500(database_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("TLS connection failed", request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as upstream:
        with TestClient(make_app(database_path, http_client=upstream)) as client:
            connection = client.post(
                "/api/connections",
                json={"provider": "github", "config": {"username": "octocat"}},
            ).json()
            failed = client.post(f"/api/connections/{connection['id']}/sync")
            dashboard = client.get("/api/dashboard").json()

    assert failed.status_code == 502
    assert "deadline" in failed.json()["detail"]
    assert dashboard["connections"][0]["state"] == "error"
    assert dashboard["connections"][0]["lastSyncedAt"] is None
    assert "TLS" not in dashboard["connections"][0]["error"]


def test_connection_sync_and_delete_are_serialized_per_connection(database_path: Path) -> None:
    started = threading.Event()
    release = threading.Event()

    def handler(request: httpx.Request) -> httpx.Response:
        started.set()
        assert release.wait(timeout=2)
        return httpx.Response(200, json=[])

    errors: list[BaseException] = []
    with httpx.Client(transport=httpx.MockTransport(handler)) as upstream:
        application = make_app(database_path, http_client=upstream)
        with TestClient(application) as client:
            connection = client.post(
                "/api/connections",
                json={"provider": "github", "config": {"username": "octocat"}},
            ).json()

            def first_sync() -> None:
                try:
                    application.state.dashboard_service.sync_connection(connection["id"])
                except BaseException as error:
                    errors.append(error)

            worker = threading.Thread(target=first_sync)
            worker.start()
            assert started.wait(timeout=1)
            duplicate_sync = client.post(f"/api/connections/{connection['id']}/sync")
            concurrent_delete = client.delete(f"/api/connections/{connection['id']}")
            release.set()
            worker.join(timeout=2)

    assert not worker.is_alive()
    assert errors == []
    assert duplicate_sync.status_code == 409
    assert concurrent_delete.status_code == 409


ICALENDAR_WITH_RECURRENCE = b"""BEGIN:VCALENDAR\r
VERSION:2.0\r
PRODID:-//Sylas Test//EN\r
BEGIN:VEVENT\r
UID:daily-standup\r
DTSTART:20260720T170000Z\r
DTEND:20260720T173000Z\r
RRULE:FREQ=DAILY;COUNT=4\r
EXDATE:20260721T170000Z\r
SUMMARY:Daily standup\r
LOCATION:Video room\r
END:VEVENT\r
END:VCALENDAR\r
"""


def test_icalendar_sync_expands_recurrence_and_cascades_on_delete(
    database_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "backend.connectors.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("2001:4860:4860::8888", 443, 0, 0),
            ),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ],
    )

    attempted_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempted_urls.append(str(request.url))
        assert request.headers["host"] == "calendar.example.test"
        assert request.extensions["sni_hostname"] == "calendar.example.test"
        if request.url.host == "2001:4860:4860::8888":
            raise httpx.ConnectError("First calendar address is unavailable", request=request)
        assert str(request.url) == "https://93.184.216.34/feed.ics?token=private"
        return httpx.Response(200, headers={"content-type": "text/calendar"}, content=ICALENDAR_WITH_RECURRENCE)

    with httpx.Client(transport=httpx.MockTransport(handler)) as upstream:
        with TestClient(make_app(database_path, http_client=upstream)) as client:
            connection = client.post(
                "/api/connections",
                json={
                    "provider": "icalendar",
                    "accountLabel": "Team calendar",
                    "config": {"url": "https://calendar.example.test/feed.ics?token=private"},
                },
            ).json()
            synced = client.post(f"/api/connections/{connection['id']}/sync")
            dashboard = client.get("/api/dashboard").json()
            event_id = dashboard["scheduleEvents"][0]["id"]
            edit_synced = client.patch(f"/api/events/{event_id}", json={"title": "Local edit"})
            delete_synced = client.delete(f"/api/events/{event_id}")
            deleted = client.delete(f"/api/connections/{connection['id']}")
            after_delete = client.get("/api/dashboard").json()

    assert synced.status_code == 200
    assert synced.json()["importedEvents"] == 3
    assert [event["title"] for event in dashboard["scheduleEvents"]] == [
        "Daily standup",
        "Daily standup",
        "Daily standup",
    ]
    assert edit_synced.status_code == 409
    assert delete_synced.status_code == 409
    assert deleted.status_code == 204
    assert after_delete["scheduleEvents"] == []
    assert after_delete["connections"] == []
    assert attempted_urls == [
        "https://[2001:4860:4860::8888]/feed.ics?token=private",
        "https://93.184.216.34/feed.ics?token=private",
    ]


def test_long_calendar_recurrence_stops_at_configured_cap() -> None:
    dense = b"""BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:dense\r
DTSTART:20260720T160000Z\r
DTEND:20260720T160001Z\r
RRULE:FREQ=DAILY;COUNT=1000\r
SUMMARY:Dense event\r
END:VEVENT\r
END:VCALENDAR\r
"""
    events = parse_icalendar_events(dense, "UTC", NOW, limit=5)
    assert len(events) == 5
    assert events[0]["start_at"] < events[-1]["start_at"]


def test_calendar_parser_bounds_invalid_recurrence_work() -> None:
    hostile = b"""BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:hostile\r
DTSTART:20260720T160000Z\r
DTEND:20260720T160000Z\r
RRULE:FREQ=SECONDLY\r
SUMMARY:Zero duration\r
END:VEVENT\r
END:VCALENDAR\r
"""
    with pytest.raises(ConnectorError, match="too expensive"):
        parse_icalendar_events(hostile, "UTC", NOW, limit=5)


def test_invalid_optional_calendar_url_does_not_drop_the_event() -> None:
    content = b"""BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:valid-event\r
DTSTART:20260720T170000Z\r
DTEND:20260720T180000Z\r
SUMMARY:Meeting with a broken link\r
URL:http://[bad\r
END:VEVENT\r
END:VCALENDAR\r
"""
    events = parse_icalendar_events(content, "UTC", NOW, limit=10)
    assert len(events) == 1
    assert events[0]["title"] == "Meeting with a broken link"
    assert events[0]["external_url"] is None


def test_timed_calendar_event_without_end_remains_a_point_event() -> None:
    content = b"""BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:point-event\r
DTSTART:20260720T170000Z\r
SUMMARY:Deadline\r
END:VEVENT\r
END:VCALENDAR\r
"""
    events = parse_icalendar_events(content, "UTC", NOW, limit=10)
    assert len(events) == 1
    assert events[0]["end_at"] == events[0]["start_at"]


def test_calendar_parser_ignores_cancelled_events() -> None:
    content = b"""BEGIN:VCALENDAR\r
VERSION:2.0\r
BEGIN:VEVENT\r
UID:cancelled\r
DTSTART:20260720T170000Z\r
DTEND:20260720T180000Z\r
STATUS:CANCELLED\r
SUMMARY:Cancelled meeting\r
END:VEVENT\r
BEGIN:VEVENT\r
UID:active\r
DTSTART:20260720T190000Z\r
DTEND:20260720T200000Z\r
SUMMARY:Active meeting\r
END:VEVENT\r
END:VCALENDAR\r
"""
    events = parse_icalendar_events(content, "UTC", NOW, limit=10)
    assert [event["title"] for event in events] == ["Active meeting"]


def test_default_host_policy_rejects_dns_rebinding_host(
    database_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SYLAS_ALLOWED_HOSTS", raising=False)
    application = create_app(
        database_path=database_path,
        default_timezone="UTC",
        clock=fixed_clock,
        integration_environ={"SYLAS_ENVIRONMENT": "test"},
    )
    with TestClient(application, base_url="http://localhost") as client:
        accepted = client.get("/api/health")
        rejected = client.get("/api/dashboard", headers={"Host": "attacker.example"})

    assert accepted.status_code == 200
    assert rejected.status_code == 400


def test_connector_response_size_limit_becomes_connection_error(database_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"[" + b" " * 2048 + b"]")

    settings = ConnectorSettings(max_response_bytes=1024)
    with httpx.Client(transport=httpx.MockTransport(handler)) as upstream:
        application = create_app(
            database_path=database_path,
            default_timezone="UTC",
            clock=fixed_clock,
            http_client=upstream,
            connector_settings=settings,
            allowed_hosts=["testserver"],
            integration_environ={"SYLAS_ENVIRONMENT": "test"},
        )
        with TestClient(application) as client:
            connection = client.post(
                "/api/connections",
                json={"provider": "github", "config": {"username": "octocat"}},
            ).json()
            response = client.post(f"/api/connections/{connection['id']}/sync")
            state = client.get("/api/dashboard").json()["connections"][0]
    assert response.status_code == 502
    assert "size limit" in response.json()["detail"]
    assert state["state"] == "error"


def test_readiness_reports_dependency_failure(database_path: Path) -> None:
    application = make_app(database_path)
    with TestClient(application) as client:
        application.state.dashboard_service.database.ready = lambda: False
        response = client.get("/api/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready", "database": "error"}


def test_readiness_detects_a_partial_schema(database_path: Path) -> None:
    application = make_app(database_path)
    with TestClient(application) as client:
        with sqlite3.connect(database_path) as connection:
            connection.execute("DROP TABLE events")
        response = client.get("/api/ready")
    assert response.status_code == 503


def test_initial_schema_creation_rolls_back_as_one_transaction(database_path: Path) -> None:
    database = Database(database_path)
    with pytest.raises(sqlite3.Error):
        database.initialize(NOW, default_timezone=cast(str, object()))

    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        version = connection.execute("PRAGMA user_version").fetchone()[0]
    assert tables.isdisjoint(REQUIRED_TABLES)
    assert version == 0


def test_fastapi_can_serve_the_frontend_build(tmp_path: Path) -> None:
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text(
        "<!doctype html><title>Sylas Hub</title>",
        encoding="utf-8",
    )

    application = create_app(
        static_directory=static,
        database_path=tmp_path / "static-test.sqlite3",
        default_timezone="UTC",
        clock=fixed_clock,
        allowed_hosts=["testserver"],
    )
    with TestClient(application) as client:
        response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Sylas Hub" in response.text
