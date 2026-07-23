from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from backend.database import Database, RecordConflictError, RecordNotFoundError
from backend.integrations.service import IntegrationService
from backend.integrations.storage import IntegrationStorage
from backend.migrations import V2_TABLES, downgrade_v2_to_v1, upgrade_v1_to_v2


NOW = datetime(2026, 7, 22, 16, 0, tzinfo=timezone.utc)


@pytest.fixture
def storage(tmp_path: Path) -> IntegrationStorage:
    database = Database(tmp_path / "integrations.sqlite3")
    database.initialize(NOW, default_timezone="UTC")
    return IntegrationStorage(database)


def create_account(storage: IntegrationStorage):
    return storage.create_account(
        user_id=1,
        integration_type="gmail",
        provider="google",
        external_account_id="account-1",
        external_account_email="student@example.test",
        encrypted_access_token="v1.encrypted-access",
        encrypted_refresh_token="v1.encrypted-refresh",
        granted_scopes=("openid", "gmail.metadata"),
        is_mock=True,
        now=NOW,
    )


def test_v1_upgrade_and_v2_downgrade_are_explicit_and_preserve_v1(tmp_path: Path) -> None:
    database = Database(tmp_path / "migration.sqlite3")
    database.path.parent.mkdir(parents=True, exist_ok=True)
    with database.connect() as connection:
        database._create_schema(connection, NOW, "UTC")
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1

        upgrade_v1_to_v2(connection)
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert V2_TABLES.issubset(tables)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2

        downgrade_v2_to_v1(connection)
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert tables.isdisjoint(V2_TABLES)
        assert {"profile", "connections", "events", "activities"}.issubset(tables)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        assert connection.execute(
            "SELECT name FROM profile WHERE id = 1"
        ).fetchone()[0] == "Local User"

        upgrade_v1_to_v2(connection)
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert V2_TABLES.issubset(tables)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert connection.execute(
            "SELECT name FROM profile WHERE id = 1"
        ).fetchone()[0] == "Local User"


def test_accounts_are_user_scoped_and_disconnect_erases_credentials(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    assert "v1.encrypted-access" not in repr(account)
    assert "v1.encrypted-refresh" not in repr(account)

    with pytest.raises(RecordConflictError):
        create_account(storage)

    with pytest.raises(RecordNotFoundError):
        storage.get_account(2, account.id)
    with pytest.raises(RecordNotFoundError):
        storage.disconnect_account(2, account.id, now=NOW)

    queued, _ = storage.enqueue_sync(
        user_id=1,
        connected_account_id=account.id,
        now=NOW,
    )
    disconnected = storage.disconnect_account(1, account.id, now=NOW)
    assert disconnected.connection_status == "disconnected"
    assert disconnected.encrypted_access_token is None
    assert disconnected.encrypted_refresh_token is None
    assert disconnected.is_mock is True
    assert disconnected.disconnected_at == NOW
    assert storage.get_sync(1, queued.id).status == "cancelled"
    with pytest.raises(RecordConflictError):
        storage.enqueue_sync(user_id=1, connected_account_id=account.id, now=NOW)
    replacement = create_account(storage)
    assert replacement.id != account.id


def test_normalized_activity_upsert_and_account_delete_cascade(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    first = storage.upsert_activity(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_activity_id="message-1",
        activity_type="email_received",
        title="Original subject",
        source_name="Gmail",
        occurred_at=NOW,
        metadata={"thread_id": "thread-1"},
        now=NOW,
    )
    updated = storage.upsert_activity(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_activity_id="message-1",
        activity_type="email_received",
        title="Updated subject",
        source_name="Gmail",
        occurred_at=NOW,
        metadata={"thread_id": "thread-1", "unread": True},
        now=NOW + timedelta(minutes=1),
    )
    permission = storage.create_permission(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_content_id="message-1",
        content_type="email",
        subject_or_title="Updated subject",
        received_at=NOW,
        sensitivity_reason="Unread mail from a known contact",
        now=NOW,
    )
    sync, _ = storage.enqueue_sync(
        user_id=1,
        connected_account_id=account.id,
        idempotency_key="manual-1",
        now=NOW,
    )
    audit = storage.append_audit_event(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        action="connection.created",
        safe_details={"integration_type": "gmail"},
        occurred_at=NOW,
    )

    assert updated.id == first.id
    assert updated.title == "Updated subject"
    assert updated.metadata == {"thread_id": "thread-1", "unread": True}
    assert storage.count_activities(1) == 1
    assert permission.id > 0 and sync.id > 0 and audit.id > 0
    assert storage.count_permissions(1) == 1

    storage.delete_account(1, account.id)
    assert storage.list_activities(1) == []
    assert storage.list_syncs(1) == []
    assert storage.list_permissions(1, status=None) == []
    assert storage.list_audit_events(1) == []


def test_guarded_sync_writes_reject_stale_generation_and_cancelled_job_after_reconnect(
    storage: IntegrationStorage,
) -> None:
    account = storage.create_account(
        user_id=1,
        integration_type="google_calendar",
        provider="google",
        external_account_id="calendar-generation",
        encrypted_access_token="v1.old-access",
        encrypted_refresh_token="v1.old-refresh",
        granted_scopes=("openid", "calendar.readonly"),
        now=NOW,
    )
    old_sync, _ = storage.enqueue_sync(
        user_id=1,
        connected_account_id=account.id,
        now=NOW,
    )
    storage.claim_sync(1, old_sync.id, now=NOW)
    storage.disconnect_account(
        1,
        account.id,
        now=NOW + timedelta(minutes=1),
    )

    reconnected_at = NOW + timedelta(minutes=2)
    storage.update_account(
        1,
        account.id,
        connection_status="connected",
        encrypted_access_token="v1.new-access",
        encrypted_refresh_token="v1.new-refresh",
        connected_at=reconnected_at,
        disconnected_at=None,
        now=reconnected_at,
    )
    new_sync, _ = storage.enqueue_sync(
        user_id=1,
        connected_account_id=account.id,
        now=NOW + timedelta(minutes=3),
    )
    storage.claim_sync(1, new_sync.id, now=NOW + timedelta(minutes=3))

    def assert_guarded_writes_rejected(
        *, expected_connected_at: datetime, sync_id: int, suffix: str
    ) -> None:
        with pytest.raises(RecordConflictError):
            storage.upsert_activity(
                user_id=1,
                connected_account_id=account.id,
                provider="google",
                external_activity_id=f"event-{suffix}",
                activity_type="calendar_event",
                title="Stale event",
                source_name="Google Calendar",
                occurred_at=NOW,
                expected_connected_at=expected_connected_at,
                required_running_sync_id=sync_id,
                now=NOW + timedelta(minutes=4),
            )
        with pytest.raises(RecordConflictError):
            storage.create_permission(
                user_id=1,
                connected_account_id=account.id,
                provider="google",
                external_content_id=f"event-{suffix}",
                content_type="calendar_event",
                subject_or_title="Stale event",
                received_at=NOW,
                sensitivity_reason="Requires an explicit content decision",
                expected_connected_at=expected_connected_at,
                required_running_sync_id=sync_id,
                now=NOW + timedelta(minutes=4),
            )
        with pytest.raises(RecordConflictError):
            storage.update_calendar_sync_cursor(
                user_id=1,
                connected_account_id=account.id,
                sync_id=sync_id,
                expected_connected_at=expected_connected_at,
                sync_cursor=f"cursor-{suffix}",
                now=NOW + timedelta(minutes=4),
            )

    # The replacement job is running, but the worker's pre-disconnect account
    # snapshot no longer grants authority to write into this connection row.
    assert_guarded_writes_rejected(
        expected_connected_at=account.connected_at,
        sync_id=new_sync.id,
        suffix="stale-generation",
    )
    # The row is active again, but reconnecting cannot revive the old job that
    # disconnect atomically cancelled.
    assert_guarded_writes_rejected(
        expected_connected_at=reconnected_at,
        sync_id=old_sync.id,
        suffix="cancelled-job",
    )

    assert storage.list_activities(1, connected_account_id=account.id) == []
    assert storage.list_permissions(
        1, connected_account_id=account.id, status=None
    ) == []
    assert storage.get_settings(1, "google_calendar") is None


def test_sync_enqueue_is_deduplicated_and_stale_work_can_be_recovered(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    queued, created = storage.enqueue_sync(
        user_id=1,
        connected_account_id=account.id,
        sync_type="activity",
        idempotency_key="click-1",
        now=NOW,
    )
    duplicate, duplicate_created = storage.enqueue_sync(
        user_id=1,
        connected_account_id=account.id,
        sync_type="activity",
        idempotency_key="click-2",
        now=NOW,
    )
    assert created is True
    assert duplicate_created is False
    assert duplicate.id == queued.id

    running = storage.claim_sync(1, queued.id, now=NOW)
    assert running.status == "running"
    recovered = storage.recover_stale_syncs(
        1,
        stale_before=NOW + timedelta(minutes=1),
        now=NOW + timedelta(minutes=2),
    )
    assert [item.id for item in recovered] == [queued.id]
    assert recovered[0].status == "queued"
    assert recovered[0].retry_count == 1

    storage.claim_sync(1, queued.id, now=NOW + timedelta(minutes=3))
    finished = storage.finish_sync(
        1,
        queued.id,
        status="succeeded",
        items_examined=3,
        items_created=2,
        items_updated=1,
        now=NOW + timedelta(minutes=4),
    )
    assert finished.status == "succeeded"
    assert storage.get_account(1, account.id).last_successful_sync_at == (
        NOW + timedelta(minutes=4)
    )


def test_oauth_state_is_exact_expiring_and_one_use(storage: IntegrationStorage) -> None:
    storage.insert_oauth_state(
        state_hash="sha256:state-1",
        user_id=1,
        provider="google",
        integration_type="gmail",
        redirect_uri="https://hub.example.test/api/integrations/gmail/callback",
        encrypted_code_verifier="v1.encrypted-pkce-verifier",
        expires_at=NOW + timedelta(minutes=10),
        metadata={"return_to": "/connected-apps"},
        now=NOW,
    )

    assert (
        storage.consume_oauth_state(
            state_hash="sha256:state-1",
            user_id=1,
            provider="google",
            integration_type="gmail",
            redirect_uri="https://wrong.example.test/callback",
            now=NOW,
        )
        is None
    )
    assert (
        storage.consume_oauth_state(
            state_hash="sha256:state-1",
            user_id=2,
            provider="google",
            integration_type="gmail",
            redirect_uri="https://hub.example.test/api/integrations/gmail/callback",
            now=NOW,
        )
        is None
    )
    consumed = storage.consume_oauth_state(
        state_hash="sha256:state-1",
        user_id=1,
        provider="google",
        integration_type="gmail",
        redirect_uri="https://hub.example.test/api/integrations/gmail/callback",
        now=NOW,
    )
    assert consumed is not None
    assert consumed.encrypted_code_verifier == "v1.encrypted-pkce-verifier"
    assert "v1.encrypted-pkce-verifier" not in repr(consumed)
    assert consumed.consumed_at == NOW
    assert (
        storage.consume_oauth_state(
            state_hash="sha256:state-1",
            user_id=1,
            provider="google",
            integration_type="gmail",
            redirect_uri="https://hub.example.test/api/integrations/gmail/callback",
            now=NOW,
        )
        is None
    )

    storage.insert_oauth_state(
        state_hash="sha256:expired",
        user_id=1,
        provider="canvas",
        integration_type="canvas",
        redirect_uri="https://hub.example.test/api/integrations/canvas/callback",
        expires_at=NOW - timedelta(seconds=1),
        now=NOW - timedelta(minutes=10),
    )
    assert (
        storage.consume_oauth_state(
            state_hash="sha256:expired",
            user_id=1,
            provider="canvas",
            integration_type="canvas",
            redirect_uri="https://hub.example.test/api/integrations/canvas/callback",
            now=NOW,
        )
        is None
    )


def test_oauth_states_are_purged_before_insert_and_during_recovery(
    storage: IntegrationStorage,
) -> None:
    callback = "https://hub.example.test/api/integrations/gmail/callback"
    storage.insert_oauth_state(
        state_hash="sha256:consumed-cleanup",
        user_id=1,
        provider="google",
        integration_type="gmail",
        redirect_uri=callback,
        expires_at=NOW + timedelta(minutes=10),
        now=NOW - timedelta(minutes=20),
    )
    assert storage.consume_oauth_state(
        state_hash="sha256:consumed-cleanup",
        user_id=1,
        provider="google",
        integration_type="gmail",
        redirect_uri=callback,
        now=NOW,
    ) is not None

    storage.insert_oauth_state(
        state_hash="sha256:live-cleanup",
        user_id=1,
        provider="google",
        integration_type="gmail",
        redirect_uri=callback,
        expires_at=NOW + timedelta(minutes=10),
        now=NOW,
    )
    with storage.database.connect() as connection:
        hashes = {
            row["state_hash"]
            for row in connection.execute("SELECT state_hash FROM oauth_states")
        }
    assert hashes == {"sha256:live-cleanup"}

    # Seed an already-expired row using its historical creation time. Startup
    # recovery must clean it even if no new authorization flow begins.
    storage.insert_oauth_state(
        state_hash="sha256:expired-cleanup",
        user_id=1,
        provider="google",
        integration_type="gmail",
        redirect_uri=callback,
        expires_at=NOW - timedelta(minutes=5),
        now=NOW - timedelta(minutes=10),
    )
    service = IntegrationService(
        storage.database,
        clock=lambda: NOW,
        environ={
            "SYLAS_ENVIRONMENT": "test",
            "SYLAS_INTEGRATION_MOCK_MODE": "true",
        },
    )
    try:
        service.recover_stale_syncs(1)
    finally:
        service.close()

    with storage.database.connect() as connection:
        hashes = {
            row["state_hash"]
            for row in connection.execute("SELECT state_hash FROM oauth_states")
        }
    assert hashes == {"sha256:live-cleanup"}


def test_permission_decision_and_default_privacy_settings(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    permission = storage.create_permission(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_content_id="message-2",
        content_type="email",
        sender_name="Advisor",
        sender_address="advisor@example.test",
        subject_or_title="Schedule update",
        received_at=NOW,
        sensitivity_reason="May affect the calendar",
        now=NOW,
    )
    decision = storage.decide_permission(
        1,
        permission.id,
        decision="always_allowed",
        permission_scope="this_sender",
        now=NOW + timedelta(minutes=1),
    )
    assert decision.permission_status == "always_allowed"
    assert decision.permission_scope == "this_sender"
    with pytest.raises(RecordConflictError):
        storage.decide_permission(
            1,
            permission.id,
            decision="denied",
            now=NOW + timedelta(minutes=2),
        )

    settings = storage.update_settings(
        user_id=1,
        integration_type="gmail",
        settings={"allowed_categories": []},
        now=NOW,
    )
    assert settings.content_access_mode == "ask_before_reading"
    assert storage.get_settings(1, "gmail") == settings


def test_sender_grant_and_permission_decision_reject_a_stale_connection_generation(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    permission = storage.create_permission(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_content_id="message-stale-grant",
        content_type="email",
        sender_address="advisor@example.test",
        subject_or_title="Stale grant",
        received_at=NOW,
        sensitivity_reason="Generation changed",
        now=NOW,
    )
    storage.update_account(
        1,
        account.id,
        connected_at=NOW + timedelta(minutes=1),
        now=NOW + timedelta(minutes=1),
    )

    with pytest.raises(RecordConflictError):
        storage.decide_permission(
            1,
            permission.id,
            decision="always_allowed",
            permission_scope="this_sender",
            connected_account_id=account.id,
            expected_connected_at=account.connected_at,
            gmail_sender_grant="advisor@example.test",
            now=NOW + timedelta(minutes=2),
        )

    assert storage.get_permission(1, permission.id).permission_status == "pending"
    assert storage.get_settings(1, "gmail") is None


def test_permission_decision_serializes_concurrent_callers(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    permission = storage.create_permission(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_content_id="message-concurrent",
        content_type="email",
        sender_address="advisor@example.test",
        subject_or_title="Concurrent decision",
        received_at=NOW,
        sensitivity_reason="Needs a single decision",
        expires_at=NOW + timedelta(hours=1),
        now=NOW,
    )
    ready = threading.Barrier(2)

    def decide(decision: str) -> str:
        ready.wait(timeout=2)
        try:
            return storage.decide_permission(
                1,
                permission.id,
                decision=decision,
                now=NOW + timedelta(minutes=1),
            ).permission_status
        except RecordConflictError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(decide, ("allowed_once", "denied")))

    assert results.count("conflict") == 1
    assert len({*results} & {"allowed_once", "denied"}) == 1
    assert storage.get_permission(1, permission.id).permission_status in {
        "allowed_once",
        "denied",
    }


def test_only_an_allowed_permission_can_be_reopened_for_retry(
    storage: IntegrationStorage,
) -> None:
    account = create_account(storage)
    permission = storage.create_permission(
        user_id=1,
        connected_account_id=account.id,
        provider="google",
        external_content_id="message-retry",
        content_type="email",
        subject_or_title="Retry decision",
        received_at=NOW,
        sensitivity_reason="Processing failed",
        now=NOW,
    )

    with pytest.raises(RecordConflictError):
        storage.reopen_permission_after_processing_failure(1, permission.id)

    storage.decide_permission(
        1,
        permission.id,
        decision="allowed_once",
        now=NOW + timedelta(minutes=1),
    )
    reopened = storage.reopen_permission_after_processing_failure(1, permission.id)
    assert reopened.permission_status == "pending"
    assert reopened.permission_scope == "this_item"
    assert reopened.decided_at is None


def test_partial_unique_index_allows_only_one_active_sync(storage: IntegrationStorage) -> None:
    account = create_account(storage)
    with storage.database.connect() as connection, connection:
        connection.execute(
            """
            INSERT INTO integration_syncs(
                user_id, connected_account_id, provider, sync_type, status,
                created_at, updated_at
            ) VALUES(1, ?, 'google', 'full', 'queued', ?, ?)
            """,
            (account.id, NOW.isoformat(), NOW.isoformat()),
        )
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO integration_syncs(
                    user_id, connected_account_id, provider, sync_type, status,
                    created_at, updated_at
                ) VALUES(1, ?, 'google', 'full', 'running', ?, ?)
                """,
                (account.id, NOW.isoformat(), NOW.isoformat()),
            )
