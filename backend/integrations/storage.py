"""Tenant-scoped persistence helpers for connected-app services.

This module contains no provider HTTP or OAuth protocol logic.  It is the only
place integration services need to know the v2 SQLite table layout, and every
record lookup is explicitly scoped to a Sylas ``user_id``.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from ..database import (
    Database,
    RecordConflictError,
    RecordNotFoundError,
    decode_datetime,
    encode_datetime,
)


UTC = timezone.utc

CONNECTION_STATUSES = frozenset(
    {
        "connected",
        "sync_pending",
        "syncing",
        "action_required",
        "expired",
        "error",
        "disconnected",
    }
)
SYNC_STATUSES = frozenset({"queued", "running", "succeeded", "failed", "cancelled"})
FINAL_SYNC_STATUSES = frozenset({"succeeded", "failed", "cancelled"})
PERMISSION_STATUSES = frozenset(
    {"pending", "allowed_once", "always_allowed", "denied", "expired"}
)
PERMISSION_DECISIONS = frozenset({"allowed_once", "always_allowed", "denied"})
PERMISSION_SCOPES = frozenset(
    {
        "this_item",
        "this_thread",
        "this_sender",
        "this_domain",
        "this_category",
        "this_connected_account",
    }
)
CONTENT_ACCESS_MODES = frozenset(
    {
        "metadata_only",
        "ask_before_reading",
        "automatically_read_permitted_categories",
    }
)


def _now(value: Optional[datetime]) -> datetime:
    return value or datetime.now(UTC)


def _required_datetime(value: Optional[str], field: str) -> datetime:
    parsed = decode_datetime(value)
    if parsed is None:
        raise RuntimeError(f"Persisted integration record is missing {field}.")
    return parsed


def _dump_json(value: object) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as error:
        raise ValueError("integration metadata must be JSON serializable") from error


def _load_object(value: str) -> Dict[str, object]:
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("Persisted integration metadata is invalid JSON.") from error
    if not isinstance(parsed, dict):
        raise RuntimeError("Persisted integration metadata must be a JSON object.")
    return parsed


def _load_scopes(value: str) -> Tuple[str, ...]:
    try:
        parsed = json.loads(value)
    except (TypeError, json.JSONDecodeError) as error:
        raise RuntimeError("Persisted integration scopes are invalid JSON.") from error
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise RuntimeError("Persisted integration scopes must be a JSON string list.")
    return tuple(parsed)


def _scopes_json(scopes: Sequence[str]) -> str:
    if isinstance(scopes, str):
        raise ValueError("OAuth scopes must be provided as a sequence, not one string")
    normalized: List[str] = []
    for scope in scopes:
        if not isinstance(scope, str) or not scope.strip():
            raise ValueError("OAuth scopes must be non-empty strings")
        value = scope.strip()
        if value not in normalized:
            normalized.append(value)
    return _dump_json(normalized)


def _page(limit: int, offset: int) -> None:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if offset < 0:
        raise ValueError("offset must not be negative")


def _choice(value: str, choices: frozenset[str], field: str) -> str:
    if value not in choices:
        raise ValueError(f"{field} has an unsupported value: {value!r}")
    return value


@dataclass(frozen=True)
class ConnectedAccountRecord:
    id: int
    user_id: int
    integration_type: str
    provider: str
    external_account_id: Optional[str]
    external_account_email: Optional[str]
    external_account_name: Optional[str]
    workspace_or_instance_name: Optional[str]
    workspace_or_instance_url: Optional[str]
    encrypted_access_token: Optional[str] = field(repr=False)
    encrypted_refresh_token: Optional[str] = field(repr=False)
    token_expires_at: Optional[datetime]
    granted_scopes: Tuple[str, ...]
    connection_status: str
    last_successful_sync_at: Optional[datetime]
    last_attempted_sync_at: Optional[datetime]
    last_error_code: Optional[str]
    last_error_message_safe: Optional[str]
    is_mock: bool
    connected_at: datetime
    disconnected_at: Optional[datetime]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class IntegrationActivityRecord:
    id: int
    user_id: int
    connected_account_id: int
    provider: str
    external_activity_id: str
    activity_type: str
    title: str
    summary: str
    source_name: str
    source_url: Optional[str]
    occurred_at: datetime
    importance: str
    status: Optional[str]
    requires_attention: bool
    contains_sensitive_content: bool
    content_access_state: str
    metadata: Dict[str, object]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class IntegrationSyncRecord:
    id: int
    user_id: int
    connected_account_id: int
    provider: str
    sync_type: str
    status: str
    idempotency_key: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    items_examined: int
    items_created: int
    items_updated: int
    safe_error_code: Optional[str]
    safe_error_message: Optional[str]
    retry_count: int
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class ContentPermissionRecord:
    id: int
    user_id: int
    connected_account_id: int
    provider: str
    external_content_id: str
    content_type: str
    sender_name: Optional[str]
    sender_address: Optional[str]
    subject_or_title: str
    received_at: datetime
    sensitivity_reason: str
    permission_status: str
    permission_scope: str
    expires_at: Optional[datetime]
    decided_at: Optional[datetime]
    created_at: datetime


@dataclass(frozen=True)
class OAuthStateRecord:
    state_hash: str
    user_id: int
    provider: str
    integration_type: str
    redirect_uri: str
    encrypted_code_verifier: Optional[str] = field(repr=False)
    metadata: Dict[str, object]
    expires_at: datetime
    consumed_at: Optional[datetime]
    created_at: datetime


@dataclass(frozen=True)
class IntegrationSettingRecord:
    user_id: int
    integration_type: str
    content_access_mode: str
    settings: Dict[str, object]
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class IntegrationAuditEventRecord:
    id: int
    user_id: int
    connected_account_id: Optional[int]
    provider: Optional[str]
    action: str
    outcome: str
    safe_details: Dict[str, object]
    occurred_at: datetime


class IntegrationStorage:
    """Transactional integration repository with mandatory tenant scoping."""

    def __init__(self, database: Database) -> None:
        self.database = database

    @staticmethod
    def _require_active_generation(
        connection: sqlite3.Connection,
        *,
        user_id: int,
        connected_account_id: int,
        expected_connected_at: Optional[datetime] = None,
        required_running_sync_id: Optional[int] = None,
    ) -> sqlite3.Row:
        """Authorize a write against one connection generation inside its transaction."""

        account = connection.execute(
            """
            SELECT connection_status, connected_at FROM connected_accounts
            WHERE id = ? AND user_id = ?
            """,
            (connected_account_id, user_id),
        ).fetchone()
        if account is None:
            raise RecordNotFoundError(
                f"Connected account {connected_account_id} was not found"
            )
        if account["connection_status"] == "disconnected":
            raise RecordConflictError("Connected account was disconnected")
        if (
            expected_connected_at is not None
            and account["connected_at"] != encode_datetime(expected_connected_at)
        ):
            raise RecordConflictError("Connected account generation changed")
        if required_running_sync_id is not None:
            running = connection.execute(
                """
                SELECT 1 FROM integration_syncs
                WHERE id = ? AND user_id = ? AND connected_account_id = ?
                    AND status = 'running'
                """,
                (required_running_sync_id, user_id, connected_account_id),
            ).fetchone()
            if running is None:
                raise RecordConflictError("Integration sync is no longer running")
        return account

    @staticmethod
    def _account(row: sqlite3.Row) -> ConnectedAccountRecord:
        return ConnectedAccountRecord(
            id=row["id"],
            user_id=row["user_id"],
            integration_type=row["integration_type"],
            provider=row["provider"],
            external_account_id=row["external_account_id"],
            external_account_email=row["external_account_email"],
            external_account_name=row["external_account_name"],
            workspace_or_instance_name=row["workspace_or_instance_name"],
            workspace_or_instance_url=row["workspace_or_instance_url"],
            encrypted_access_token=row["encrypted_access_token"],
            encrypted_refresh_token=row["encrypted_refresh_token"],
            token_expires_at=decode_datetime(row["token_expires_at"]),
            granted_scopes=_load_scopes(row["granted_scopes_json"]),
            connection_status=row["connection_status"],
            last_successful_sync_at=decode_datetime(row["last_successful_sync_at"]),
            last_attempted_sync_at=decode_datetime(row["last_attempted_sync_at"]),
            last_error_code=row["last_error_code"],
            last_error_message_safe=row["last_error_message_safe"],
            is_mock=bool(row["is_mock"]),
            connected_at=_required_datetime(row["connected_at"], "connected_at"),
            disconnected_at=decode_datetime(row["disconnected_at"]),
            created_at=_required_datetime(row["created_at"], "created_at"),
            updated_at=_required_datetime(row["updated_at"], "updated_at"),
        )

    def create_account(
        self,
        *,
        user_id: int,
        integration_type: str,
        provider: str,
        now: Optional[datetime] = None,
        external_account_id: Optional[str] = None,
        external_account_email: Optional[str] = None,
        external_account_name: Optional[str] = None,
        workspace_or_instance_name: Optional[str] = None,
        workspace_or_instance_url: Optional[str] = None,
        encrypted_access_token: Optional[str] = None,
        encrypted_refresh_token: Optional[str] = None,
        token_expires_at: Optional[datetime] = None,
        granted_scopes: Sequence[str] = (),
        connection_status: str = "connected",
        is_mock: bool = False,
        connected_at: Optional[datetime] = None,
    ) -> ConnectedAccountRecord:
        _choice(connection_status, CONNECTION_STATUSES, "connection_status")
        if not isinstance(is_mock, bool):
            raise ValueError("is_mock must be a boolean")
        timestamp = _now(now)
        connected = connected_at or timestamp
        try:
            with self.database.connect() as connection, connection:
                cursor = connection.execute(
                    """
                    INSERT INTO connected_accounts(
                        user_id, integration_type, provider, external_account_id,
                        external_account_email, external_account_name,
                        workspace_or_instance_name, workspace_or_instance_url,
                        encrypted_access_token, encrypted_refresh_token, token_expires_at,
                        granted_scopes_json, connection_status, is_mock, connected_at,
                        created_at, updated_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        integration_type,
                        provider,
                        external_account_id,
                        external_account_email,
                        external_account_name,
                        workspace_or_instance_name,
                        workspace_or_instance_url,
                        encrypted_access_token,
                        encrypted_refresh_token,
                        encode_datetime(token_expires_at) if token_expires_at else None,
                        _scopes_json(granted_scopes),
                        connection_status,
                        int(is_mock),
                        encode_datetime(connected),
                        encode_datetime(timestamp),
                        encode_datetime(timestamp),
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM connected_accounts WHERE id = ? AND user_id = ?",
                    (cursor.lastrowid, user_id),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("Connected account could not be created") from error
        assert row is not None
        return self._account(row)

    def get_account(self, user_id: int, account_id: int) -> ConnectedAccountRecord:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM connected_accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            ).fetchone()
        if row is None:
            raise RecordNotFoundError(f"Connected account {account_id} was not found")
        return self._account(row)

    def list_accounts(
        self,
        user_id: int,
        *,
        integration_type: Optional[str] = None,
        include_disconnected: bool = True,
    ) -> List[ConnectedAccountRecord]:
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if integration_type is not None:
            clauses.append("integration_type = ?")
            parameters.append(integration_type)
        if not include_disconnected:
            clauses.append("connection_status != 'disconnected'")
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM connected_accounts WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at ASC, id ASC",
                parameters,
            ).fetchall()
        return [self._account(row) for row in rows]

    def update_account(
        self,
        user_id: int,
        account_id: int,
        *,
        now: Optional[datetime] = None,
        unless_disconnected: bool = False,
        expected_connected_at: Optional[datetime] = None,
        **changes: object,
    ) -> ConnectedAccountRecord:
        allowed = {
            "external_account_id",
            "external_account_email",
            "external_account_name",
            "workspace_or_instance_name",
            "workspace_or_instance_url",
            "encrypted_access_token",
            "encrypted_refresh_token",
            "token_expires_at",
            "granted_scopes",
            "connection_status",
            "last_successful_sync_at",
            "last_attempted_sync_at",
            "last_error_code",
            "last_error_message_safe",
            "is_mock",
            "connected_at",
            "disconnected_at",
        }
        unknown = set(changes) - allowed
        if unknown:
            raise ValueError(f"Unsupported connected-account fields: {sorted(unknown)!r}")
        if not changes:
            raise ValueError("At least one connected-account field must be updated")
        if "connection_status" in changes:
            status = changes["connection_status"]
            if not isinstance(status, str):
                raise ValueError("connection_status must be a string")
            _choice(status, CONNECTION_STATUSES, "connection_status")
        if "is_mock" in changes and not isinstance(changes["is_mock"], bool):
            raise ValueError("is_mock must be a boolean")

        values = dict(changes)
        if "is_mock" in values:
            values["is_mock"] = int(values["is_mock"])
        if "granted_scopes" in values:
            scopes = values.pop("granted_scopes")
            if not isinstance(scopes, (list, tuple)):
                raise ValueError("granted_scopes must be a sequence of strings")
            values["granted_scopes_json"] = _scopes_json(scopes)
        for field in (
            "token_expires_at",
            "last_successful_sync_at",
            "last_attempted_sync_at",
            "connected_at",
            "disconnected_at",
        ):
            if field in values and values[field] is not None:
                if not isinstance(values[field], datetime):
                    raise ValueError(f"{field} must be a datetime or null")
                values[field] = encode_datetime(values[field])
        values["updated_at"] = encode_datetime(_now(now))
        assignments = ", ".join(f"{field} = ?" for field in values)
        active_clause = (
            " AND connection_status != 'disconnected'" if unless_disconnected else ""
        )
        generation_clause = " AND connected_at = ?" if expected_connected_at else ""
        parameters = [*values.values(), account_id, user_id]
        if expected_connected_at is not None:
            parameters.append(encode_datetime(expected_connected_at))
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                f"UPDATE connected_accounts SET {assignments} "
                f"WHERE id = ? AND user_id = ?{active_clause}{generation_clause}",
                parameters,
            )
            if cursor.rowcount == 0:
                existing = connection.execute(
                    "SELECT connection_status, connected_at FROM connected_accounts "
                    "WHERE id = ? AND user_id = ?",
                    (account_id, user_id),
                ).fetchone()
                if existing is None:
                    raise RecordNotFoundError(
                        f"Connected account {account_id} was not found"
                    )
                if unless_disconnected and existing["connection_status"] == "disconnected":
                    raise RecordConflictError("Connected account was disconnected")
                if (
                    expected_connected_at is not None
                    and existing["connected_at"] != encode_datetime(expected_connected_at)
                ):
                    raise RecordConflictError("Connected account generation changed")
                raise RecordConflictError("Connected account could not be updated")
            row = connection.execute(
                "SELECT * FROM connected_accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            ).fetchone()
        assert row is not None
        return self._account(row)

    def clear_account_credentials(
        self,
        user_id: int,
        account_id: int,
        *,
        now: Optional[datetime] = None,
    ) -> ConnectedAccountRecord:
        return self.update_account(
            user_id,
            account_id,
            now=now,
            encrypted_access_token=None,
            encrypted_refresh_token=None,
            token_expires_at=None,
        )

    def disconnect_account(
        self,
        user_id: int,
        account_id: int,
        *,
        now: Optional[datetime] = None,
    ) -> ConnectedAccountRecord:
        timestamp = _now(now)
        encoded = encode_datetime(timestamp)
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE connected_accounts
                SET connection_status = 'disconnected', encrypted_access_token = NULL,
                    encrypted_refresh_token = NULL, token_expires_at = NULL,
                    disconnected_at = ?, last_error_code = NULL,
                    last_error_message_safe = NULL, updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (encoded, encoded, account_id, user_id),
            )
            if cursor.rowcount == 0:
                raise RecordNotFoundError(f"Connected account {account_id} was not found")
            # A queued/running job must not retain authority after credentials
            # are removed. Workers finishing later will observe a terminal job.
            connection.execute(
                """
                UPDATE integration_syncs
                SET status = 'cancelled', completed_at = ?,
                    safe_error_code = 'account_disconnected',
                    safe_error_message = 'Synchronization was cancelled when the account disconnected.',
                    updated_at = ?
                WHERE user_id = ? AND connected_account_id = ?
                    AND status IN ('queued', 'running')
                """,
                (encoded, encoded, user_id, account_id),
            )
            connection.execute(
                """
                DELETE FROM oauth_states
                WHERE user_id = ? AND consumed_at IS NULL
                    AND integration_type = (
                        SELECT integration_type FROM connected_accounts
                        WHERE id = ? AND user_id = ?
                    )
                """,
                (user_id, account_id, user_id),
            )
            row = connection.execute(
                "SELECT * FROM connected_accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            ).fetchone()
        assert row is not None
        return self._account(row)

    def disconnect_account_with_active_sibling_count(
        self,
        user_id: int,
        account_id: int,
        *,
        now: Optional[datetime] = None,
    ) -> Tuple[
        ConnectedAccountRecord,
        ConnectedAccountRecord,
        int,
        int,
        int,
        bool,
    ]:
        """Disconnect atomically and count active accounts sharing its provider identity.

        The pre-disconnect record is returned only to the service so it can make
        a best-effort provider revocation after local authority has been removed.
        """

        timestamp = _now(now)
        encoded = encode_datetime(timestamp)
        with self.database.connect() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                before_row = connection.execute(
                    "SELECT * FROM connected_accounts WHERE id = ? AND user_id = ?",
                    (account_id, user_id),
                ).fetchone()
                if before_row is None:
                    raise RecordNotFoundError(
                        f"Connected account {account_id} was not found"
                    )
                connection.execute(
                    """
                    UPDATE connected_accounts
                    SET connection_status = 'disconnected', encrypted_access_token = NULL,
                        encrypted_refresh_token = NULL, token_expires_at = NULL,
                        disconnected_at = ?, last_error_code = NULL,
                        last_error_message_safe = NULL, updated_at = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (encoded, encoded, account_id, user_id),
                )
                connection.execute(
                    """
                    UPDATE integration_syncs
                    SET status = 'cancelled', completed_at = ?,
                        safe_error_code = 'account_disconnected',
                        safe_error_message = 'Synchronization was cancelled when the account disconnected.',
                        updated_at = ?
                    WHERE user_id = ? AND connected_account_id = ?
                        AND status IN ('queued', 'running')
                    """,
                    (encoded, encoded, user_id, account_id),
                )
                # A connection attempt that began before this disconnect must
                # not be able to complete later and silently reconnect it.
                connection.execute(
                    """
                    DELETE FROM oauth_states
                    WHERE user_id = ? AND integration_type = ?
                        AND consumed_at IS NULL
                    """,
                    (user_id, before_row["integration_type"]),
                )
                external_account_id = before_row["external_account_id"]
                if external_account_id:
                    sibling_row = connection.execute(
                        """
                        SELECT COUNT(*) AS count FROM connected_accounts
                        WHERE user_id = ? AND id != ? AND provider = ?
                            AND external_account_id = ?
                            AND connection_status != 'disconnected'
                        """,
                        (
                            user_id,
                            account_id,
                            before_row["provider"],
                            external_account_id,
                        ),
                    ).fetchone()
                    active_siblings = int(sibling_row["count"])
                else:
                    active_siblings = 0
                removed_activities = connection.execute(
                    "DELETE FROM integration_activities "
                    "WHERE user_id = ? AND connected_account_id = ?",
                    (user_id, account_id),
                ).rowcount
                removed_permissions = connection.execute(
                    "DELETE FROM content_permissions "
                    "WHERE user_id = ? AND connected_account_id = ?",
                    (user_id, account_id),
                ).rowcount
                removed_account_settings = False
                integration_type = before_row["integration_type"]
                if integration_type in {"gmail", "google_calendar"}:
                    settings_row = connection.execute(
                        """
                        SELECT settings_json FROM integration_settings
                        WHERE user_id = ? AND integration_type = ?
                        """,
                        (user_id, integration_type),
                    ).fetchone()
                    if settings_row is not None:
                        try:
                            settings = _load_object(settings_row["settings_json"])
                        except RuntimeError:
                            settings = {}
                            removed_account_settings = True
                        if integration_type == "gmail":
                            removed_account_settings = (
                                settings.pop("allowed_senders", None) is not None
                                or removed_account_settings
                            )
                            removed_account_settings = (
                                settings.pop("allowed_categories", None) is not None
                                or removed_account_settings
                            )
                            raw_values = settings.get("account_grants")
                            values = dict(raw_values) if isinstance(raw_values, dict) else {}
                            if values.pop(str(account_id), None) is not None:
                                settings["account_grants"] = values
                                removed_account_settings = True
                        else:
                            raw_values = settings.get("sync_cursors")
                            values = dict(raw_values) if isinstance(raw_values, dict) else {}
                            if values.pop(str(account_id), None) is not None:
                                settings["sync_cursors"] = values
                                removed_account_settings = True
                        if removed_account_settings:
                            connection.execute(
                                """
                                UPDATE integration_settings
                                SET settings_json = ?, updated_at = ?
                                WHERE user_id = ? AND integration_type = ?
                                """,
                                (
                                    _dump_json(settings),
                                    encoded,
                                    user_id,
                                    integration_type,
                                ),
                            )
                after_row = connection.execute(
                    "SELECT * FROM connected_accounts WHERE id = ? AND user_id = ?",
                    (account_id, user_id),
                ).fetchone()
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        assert after_row is not None
        return (
            self._account(before_row),
            self._account(after_row),
            active_siblings,
            removed_activities,
            removed_permissions,
            removed_account_settings,
        )

    def delete_account(self, user_id: int, account_id: int) -> None:
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                "DELETE FROM connected_accounts WHERE id = ? AND user_id = ?",
                (account_id, user_id),
            )
        if cursor.rowcount == 0:
            raise RecordNotFoundError(f"Connected account {account_id} was not found")

    @staticmethod
    def _activity(row: sqlite3.Row) -> IntegrationActivityRecord:
        return IntegrationActivityRecord(
            id=row["id"],
            user_id=row["user_id"],
            connected_account_id=row["connected_account_id"],
            provider=row["provider"],
            external_activity_id=row["external_activity_id"],
            activity_type=row["activity_type"],
            title=row["title"],
            summary=row["summary"],
            source_name=row["source_name"],
            source_url=row["source_url"],
            occurred_at=_required_datetime(row["occurred_at"], "occurred_at"),
            importance=row["importance"],
            status=row["status"],
            requires_attention=bool(row["requires_attention"]),
            contains_sensitive_content=bool(row["contains_sensitive_content"]),
            content_access_state=row["content_access_state"],
            metadata=_load_object(row["metadata_json"]),
            created_at=_required_datetime(row["created_at"], "created_at"),
            updated_at=_required_datetime(row["updated_at"], "updated_at"),
        )

    def upsert_activity(
        self,
        *,
        user_id: int,
        connected_account_id: int,
        provider: str,
        external_activity_id: str,
        activity_type: str,
        title: str,
        source_name: str,
        occurred_at: datetime,
        now: Optional[datetime] = None,
        summary: str = "",
        source_url: Optional[str] = None,
        importance: str = "normal",
        status: Optional[str] = None,
        requires_attention: bool = False,
        contains_sensitive_content: bool = False,
        content_access_state: str = "metadata_only",
        metadata: Optional[Mapping[str, object]] = None,
        expected_connected_at: Optional[datetime] = None,
        required_running_sync_id: Optional[int] = None,
    ) -> IntegrationActivityRecord:
        timestamp = _now(now)
        try:
            with self.database.connect() as connection, connection:
                # Serialize the generation/status check with disconnect and
                # reconnect so an old worker can never repopulate erased data.
                connection.execute("BEGIN IMMEDIATE")
                self._require_active_generation(
                    connection,
                    user_id=user_id,
                    connected_account_id=connected_account_id,
                    expected_connected_at=expected_connected_at,
                    required_running_sync_id=required_running_sync_id,
                )
                connection.execute(
                    """
                    INSERT INTO integration_activities(
                        user_id, connected_account_id, provider, external_activity_id,
                        activity_type, title, summary, source_name, source_url, occurred_at,
                        importance, status, requires_attention, contains_sensitive_content,
                        content_access_state, metadata_json, created_at, updated_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(connected_account_id, external_activity_id) DO UPDATE SET
                        provider = excluded.provider,
                        activity_type = excluded.activity_type,
                        title = excluded.title,
                        summary = excluded.summary,
                        source_name = excluded.source_name,
                        source_url = excluded.source_url,
                        occurred_at = excluded.occurred_at,
                        importance = excluded.importance,
                        status = excluded.status,
                        requires_attention = excluded.requires_attention,
                        contains_sensitive_content = excluded.contains_sensitive_content,
                        content_access_state = excluded.content_access_state,
                        metadata_json = excluded.metadata_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        user_id,
                        connected_account_id,
                        provider,
                        external_activity_id,
                        activity_type,
                        title,
                        summary,
                        source_name,
                        source_url,
                        encode_datetime(occurred_at),
                        importance,
                        status,
                        int(requires_attention),
                        int(contains_sensitive_content),
                        content_access_state,
                        _dump_json(dict(metadata or {})),
                        encode_datetime(timestamp),
                        encode_datetime(timestamp),
                    ),
                )
                row = connection.execute(
                    """
                    SELECT * FROM integration_activities
                    WHERE user_id = ? AND connected_account_id = ? AND external_activity_id = ?
                    """,
                    (user_id, connected_account_id, external_activity_id),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("Integration activity could not be stored") from error
        assert row is not None
        return self._activity(row)

    def list_activities(
        self,
        user_id: int,
        *,
        connected_account_id: Optional[int] = None,
        requires_attention: Optional[bool] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[IntegrationActivityRecord]:
        _page(limit, offset)
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if connected_account_id is not None:
            clauses.append("connected_account_id = ?")
            parameters.append(connected_account_id)
        if requires_attention is not None:
            clauses.append("requires_attention = ?")
            parameters.append(int(requires_attention))
        parameters.extend((limit, offset))
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM integration_activities WHERE {' AND '.join(clauses)} "
                "ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [self._activity(row) for row in rows]

    def count_activities(
        self,
        user_id: int,
        *,
        connected_account_id: Optional[int] = None,
        requires_attention: Optional[bool] = None,
    ) -> int:
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if connected_account_id is not None:
            clauses.append("connected_account_id = ?")
            parameters.append(connected_account_id)
        if requires_attention is not None:
            clauses.append("requires_attention = ?")
            parameters.append(int(requires_attention))
        with self.database.connect() as connection:
            row = connection.execute(
                f"SELECT COUNT(*) AS count FROM integration_activities "
                f"WHERE {' AND '.join(clauses)}",
                parameters,
            ).fetchone()
        assert row is not None
        return int(row["count"])

    def delete_activities(self, user_id: int, connected_account_id: int) -> int:
        self.get_account(user_id, connected_account_id)
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                "DELETE FROM integration_activities WHERE user_id = ? AND connected_account_id = ?",
                (user_id, connected_account_id),
            )
        return cursor.rowcount

    def delete_activities_for_running_sync(
        self,
        *,
        user_id: int,
        connected_account_id: int,
        sync_id: int,
        expected_connected_at: datetime,
    ) -> int:
        """Replace a cache only while the originating sync still has authority."""

        with self.database.connect() as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            self._require_active_generation(
                connection,
                user_id=user_id,
                connected_account_id=connected_account_id,
                expected_connected_at=expected_connected_at,
                required_running_sync_id=sync_id,
            )
            cursor = connection.execute(
                "DELETE FROM integration_activities "
                "WHERE user_id = ? AND connected_account_id = ?",
                (user_id, connected_account_id),
            )
        return cursor.rowcount

    @staticmethod
    def _sync(row: sqlite3.Row) -> IntegrationSyncRecord:
        return IntegrationSyncRecord(
            id=row["id"],
            user_id=row["user_id"],
            connected_account_id=row["connected_account_id"],
            provider=row["provider"],
            sync_type=row["sync_type"],
            status=row["status"],
            idempotency_key=row["idempotency_key"],
            started_at=decode_datetime(row["started_at"]),
            completed_at=decode_datetime(row["completed_at"]),
            items_examined=row["items_examined"],
            items_created=row["items_created"],
            items_updated=row["items_updated"],
            safe_error_code=row["safe_error_code"],
            safe_error_message=row["safe_error_message"],
            retry_count=row["retry_count"],
            created_at=_required_datetime(row["created_at"], "created_at"),
            updated_at=_required_datetime(row["updated_at"], "updated_at"),
        )

    def enqueue_sync(
        self,
        *,
        user_id: int,
        connected_account_id: int,
        sync_type: str = "full",
        idempotency_key: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[IntegrationSyncRecord, bool]:
        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection:
            try:
                # Serialize the account-state check with disconnect. Without an
                # immediate transaction, another connection could erase the
                # credentials after this check but before the queued row exists.
                connection.execute("BEGIN IMMEDIATE")
                account = connection.execute(
                    """
                    SELECT provider, connection_status FROM connected_accounts
                    WHERE id = ? AND user_id = ?
                    """,
                    (connected_account_id, user_id),
                ).fetchone()
                if account is None:
                    raise RecordNotFoundError(
                        f"Connected account {connected_account_id} was not found"
                    )
                if account["connection_status"] == "disconnected":
                    raise RecordConflictError(
                        "Disconnected accounts cannot be synchronized"
                    )
                try:
                    cursor = connection.execute(
                        """
                        INSERT INTO integration_syncs(
                            user_id, connected_account_id, provider, sync_type, status,
                            idempotency_key, created_at, updated_at
                        ) VALUES(?, ?, ?, ?, 'queued', ?, ?, ?)
                        """,
                        (
                            user_id,
                            connected_account_id,
                            account["provider"],
                            sync_type,
                            idempotency_key,
                            timestamp,
                            timestamp,
                        ),
                    )
                    row = connection.execute(
                        "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                        (cursor.lastrowid, user_id),
                    ).fetchone()
                    created = True
                    connection.execute(
                        """
                        UPDATE connected_accounts
                        SET connection_status = 'sync_pending', updated_at = ?
                        WHERE id = ? AND user_id = ?
                        """,
                        (timestamp, connected_account_id, user_id),
                    )
                except sqlite3.IntegrityError:
                    clauses = [
                        "user_id = ?",
                        "connected_account_id = ?",
                        "sync_type = ?",
                    ]
                    parameters: List[object] = [user_id, connected_account_id, sync_type]
                    if idempotency_key is not None:
                        clauses.append(
                            "(idempotency_key = ? OR status IN ('queued', 'running'))"
                        )
                        parameters.append(idempotency_key)
                    else:
                        clauses.append("status IN ('queued', 'running')")
                    row = connection.execute(
                        f"SELECT * FROM integration_syncs WHERE {' AND '.join(clauses)} "
                        "ORDER BY CASE WHEN idempotency_key = ? THEN 0 ELSE 1 END, id DESC LIMIT 1"
                        if idempotency_key is not None
                        else f"SELECT * FROM integration_syncs WHERE {' AND '.join(clauses)} "
                        "ORDER BY id DESC LIMIT 1",
                        [*parameters, idempotency_key]
                        if idempotency_key is not None
                        else parameters,
                    ).fetchone()
                    if row is None:
                        raise RecordConflictError(
                            "A synchronization request already exists"
                        )
                    created = False
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        assert row is not None
        return self._sync(row), created

    def get_sync(self, user_id: int, sync_id: int) -> IntegrationSyncRecord:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                (sync_id, user_id),
            ).fetchone()
        if row is None:
            raise RecordNotFoundError(f"Integration sync {sync_id} was not found")
        return self._sync(row)

    def list_syncs(
        self,
        user_id: int,
        *,
        connected_account_id: Optional[int] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[IntegrationSyncRecord]:
        _page(limit, offset)
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if connected_account_id is not None:
            clauses.append("connected_account_id = ?")
            parameters.append(connected_account_id)
        if status is not None:
            _choice(status, SYNC_STATUSES, "status")
            clauses.append("status = ?")
            parameters.append(status)
        parameters.extend((limit, offset))
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM integration_syncs WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [self._sync(row) for row in rows]

    def claim_sync(
        self,
        user_id: int,
        sync_id: int,
        *,
        now: Optional[datetime] = None,
    ) -> IntegrationSyncRecord:
        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE integration_syncs
                SET status = 'running', started_at = ?, completed_at = NULL,
                    safe_error_code = NULL, safe_error_message = NULL, updated_at = ?
                WHERE id = ? AND user_id = ? AND status = 'queued'
                """,
                (timestamp, timestamp, sync_id, user_id),
            )
            if cursor.rowcount == 0:
                existing = connection.execute(
                    "SELECT status FROM integration_syncs WHERE id = ? AND user_id = ?",
                    (sync_id, user_id),
                ).fetchone()
                if existing is None:
                    raise RecordNotFoundError(f"Integration sync {sync_id} was not found")
                raise RecordConflictError(f"Integration sync {sync_id} is not queued")
            row = connection.execute(
                "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                (sync_id, user_id),
            ).fetchone()
            assert row is not None
            connection.execute(
                """
                UPDATE connected_accounts
                SET connection_status = CASE
                        WHEN connection_status = 'disconnected' THEN connection_status
                        ELSE 'syncing'
                    END,
                    last_attempted_sync_at = ?, updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (timestamp, timestamp, row["connected_account_id"], user_id),
            )
        return self._sync(row)

    def claim_next_sync(
        self,
        user_id: int,
        *,
        now: Optional[datetime] = None,
        provider: Optional[str] = None,
    ) -> Optional[IntegrationSyncRecord]:
        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                if provider is None:
                    row = connection.execute(
                        """
                        SELECT * FROM integration_syncs
                        WHERE user_id = ? AND status = 'queued'
                        ORDER BY created_at ASC, id ASC LIMIT 1
                        """,
                        (user_id,),
                    ).fetchone()
                else:
                    row = connection.execute(
                        """
                        SELECT * FROM integration_syncs
                        WHERE user_id = ? AND status = 'queued' AND provider = ?
                        ORDER BY created_at ASC, id ASC LIMIT 1
                        """,
                        (user_id, provider),
                    ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                connection.execute(
                    """
                    UPDATE integration_syncs
                    SET status = 'running', started_at = ?, completed_at = NULL,
                        safe_error_code = NULL, safe_error_message = NULL, updated_at = ?
                    WHERE id = ? AND user_id = ? AND status = 'queued'
                    """,
                    (timestamp, timestamp, row["id"], user_id),
                )
                connection.execute(
                    """
                    UPDATE connected_accounts
                    SET connection_status = CASE
                            WHEN connection_status = 'disconnected' THEN connection_status
                            ELSE 'syncing'
                        END,
                        last_attempted_sync_at = ?, updated_at = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (timestamp, timestamp, row["connected_account_id"], user_id),
                )
                claimed = connection.execute(
                    "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                    (row["id"], user_id),
                ).fetchone()
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        assert claimed is not None
        return self._sync(claimed)

    def increment_sync_retry(
        self,
        user_id: int,
        sync_id: int,
        *,
        now: Optional[datetime] = None,
    ) -> IntegrationSyncRecord:
        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE integration_syncs
                SET retry_count = retry_count + 1, updated_at = ?
                WHERE id = ? AND user_id = ? AND status = 'running'
                """,
                (timestamp, sync_id, user_id),
            )
            if cursor.rowcount == 0:
                raise RecordConflictError(f"Integration sync {sync_id} is not running")
            row = connection.execute(
                "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                (sync_id, user_id),
            ).fetchone()
        assert row is not None
        return self._sync(row)

    def finish_sync(
        self,
        user_id: int,
        sync_id: int,
        *,
        status: str,
        now: Optional[datetime] = None,
        items_examined: int = 0,
        items_created: int = 0,
        items_updated: int = 0,
        safe_error_code: Optional[str] = None,
        safe_error_message: Optional[str] = None,
    ) -> IntegrationSyncRecord:
        _choice(status, FINAL_SYNC_STATUSES, "status")
        if min(items_examined, items_created, items_updated) < 0:
            raise ValueError("Synchronization item counts must not be negative")
        timestamp = encode_datetime(_now(now))
        safe_message = safe_error_message[:500] if safe_error_message else None
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE integration_syncs
                SET status = ?, completed_at = ?, items_examined = ?, items_created = ?,
                    items_updated = ?, safe_error_code = ?, safe_error_message = ?, updated_at = ?
                WHERE id = ? AND user_id = ? AND status IN ('queued', 'running')
                """,
                (
                    status,
                    timestamp,
                    items_examined,
                    items_created,
                    items_updated,
                    safe_error_code,
                    safe_message,
                    timestamp,
                    sync_id,
                    user_id,
                ),
            )
            if cursor.rowcount == 0:
                existing = connection.execute(
                    "SELECT status FROM integration_syncs WHERE id = ? AND user_id = ?",
                    (sync_id, user_id),
                ).fetchone()
                if existing is None:
                    raise RecordNotFoundError(f"Integration sync {sync_id} was not found")
                raise RecordConflictError(f"Integration sync {sync_id} is already complete")
            row = connection.execute(
                "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                (sync_id, user_id),
            ).fetchone()
            assert row is not None
            if status == "succeeded":
                connection.execute(
                    """
                    UPDATE connected_accounts
                    SET connection_status = CASE
                            WHEN connection_status = 'disconnected' THEN connection_status
                            ELSE 'connected'
                        END,
                        last_successful_sync_at = ?, last_error_code = NULL,
                        last_error_message_safe = NULL, updated_at = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (timestamp, timestamp, row["connected_account_id"], user_id),
                )
            elif status == "failed":
                connection.execute(
                    """
                    UPDATE connected_accounts
                    SET connection_status = CASE
                            WHEN connection_status = 'disconnected' THEN connection_status
                            ELSE 'error'
                        END,
                        last_error_code = ?, last_error_message_safe = ?, updated_at = ?
                    WHERE id = ? AND user_id = ?
                    """,
                    (
                        safe_error_code,
                        safe_message,
                        timestamp,
                        row["connected_account_id"],
                        user_id,
                    ),
                )
        return self._sync(row)

    def recover_stale_syncs(
        self,
        user_id: int,
        *,
        stale_before: datetime,
        now: Optional[datetime] = None,
        max_retry_count: int = 3,
    ) -> List[IntegrationSyncRecord]:
        if max_retry_count < 0:
            raise ValueError("max_retry_count must not be negative")
        current = encode_datetime(_now(now))
        cutoff = encode_datetime(stale_before)
        recovered: List[sqlite3.Row] = []
        with self.database.connect() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                rows = connection.execute(
                    """
                    SELECT * FROM integration_syncs
                    WHERE user_id = ? AND status = 'running' AND updated_at < ?
                    ORDER BY updated_at ASC, id ASC
                    """,
                    (user_id, cutoff),
                ).fetchall()
                for row in rows:
                    exhausted = row["retry_count"] >= max_retry_count
                    next_status = "failed" if exhausted else "queued"
                    next_retry = row["retry_count"] if exhausted else row["retry_count"] + 1
                    error_code = "stale_job_failed" if exhausted else "stale_job_recovered"
                    error_message = (
                        "Synchronization stopped responding and exhausted its retry limit."
                        if exhausted
                        else "Synchronization stopped responding and was safely requeued."
                    )
                    connection.execute(
                        """
                        UPDATE integration_syncs
                        SET status = ?, started_at = NULL, completed_at = ?, retry_count = ?,
                            safe_error_code = ?, safe_error_message = ?, updated_at = ?
                        WHERE id = ? AND user_id = ? AND status = 'running'
                        """,
                        (
                            next_status,
                            current if exhausted else None,
                            next_retry,
                            error_code,
                            error_message,
                            current,
                            row["id"],
                            user_id,
                        ),
                    )
                    connection.execute(
                        """
                        UPDATE connected_accounts
                        SET connection_status = CASE
                                WHEN connection_status = 'disconnected' THEN connection_status
                                ELSE ?
                            END,
                            last_error_code = ?, last_error_message_safe = ?, updated_at = ?
                        WHERE id = ? AND user_id = ?
                        """,
                        (
                            "error" if exhausted else "sync_pending",
                            error_code if exhausted else None,
                            error_message if exhausted else None,
                            current,
                            row["connected_account_id"],
                            user_id,
                        ),
                    )
                    updated = connection.execute(
                        "SELECT * FROM integration_syncs WHERE id = ? AND user_id = ?",
                        (row["id"], user_id),
                    ).fetchone()
                    assert updated is not None
                    recovered.append(updated)
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        return [self._sync(row) for row in recovered]

    @staticmethod
    def _permission(row: sqlite3.Row) -> ContentPermissionRecord:
        return ContentPermissionRecord(
            id=row["id"],
            user_id=row["user_id"],
            connected_account_id=row["connected_account_id"],
            provider=row["provider"],
            external_content_id=row["external_content_id"],
            content_type=row["content_type"],
            sender_name=row["sender_name"],
            sender_address=row["sender_address"],
            subject_or_title=row["subject_or_title"],
            received_at=_required_datetime(row["received_at"], "received_at"),
            sensitivity_reason=row["sensitivity_reason"],
            permission_status=row["permission_status"],
            permission_scope=row["permission_scope"],
            expires_at=decode_datetime(row["expires_at"]),
            decided_at=decode_datetime(row["decided_at"]),
            created_at=_required_datetime(row["created_at"], "created_at"),
        )

    def create_permission(
        self,
        *,
        user_id: int,
        connected_account_id: int,
        provider: str,
        external_content_id: str,
        content_type: str,
        subject_or_title: str,
        received_at: datetime,
        sensitivity_reason: str,
        now: Optional[datetime] = None,
        sender_name: Optional[str] = None,
        sender_address: Optional[str] = None,
        permission_scope: str = "this_item",
        expires_at: Optional[datetime] = None,
        expected_connected_at: Optional[datetime] = None,
        required_running_sync_id: Optional[int] = None,
    ) -> ContentPermissionRecord:
        _choice(permission_scope, PERMISSION_SCOPES, "permission_scope")
        timestamp = encode_datetime(_now(now))
        try:
            with self.database.connect() as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                self._require_active_generation(
                    connection,
                    user_id=user_id,
                    connected_account_id=connected_account_id,
                    expected_connected_at=expected_connected_at,
                    required_running_sync_id=required_running_sync_id,
                )
                connection.execute(
                    """
                    INSERT INTO content_permissions(
                        user_id, connected_account_id, provider, external_content_id,
                        content_type, sender_name, sender_address, subject_or_title,
                        received_at, sensitivity_reason, permission_status,
                        permission_scope, expires_at, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
                    ON CONFLICT(connected_account_id, external_content_id, content_type)
                    DO UPDATE SET
                        sender_name = CASE WHEN permission_status = 'pending'
                            THEN excluded.sender_name ELSE sender_name END,
                        sender_address = CASE WHEN permission_status = 'pending'
                            THEN excluded.sender_address ELSE sender_address END,
                        subject_or_title = CASE WHEN permission_status = 'pending'
                            THEN excluded.subject_or_title ELSE subject_or_title END,
                        received_at = CASE WHEN permission_status = 'pending'
                            THEN excluded.received_at ELSE received_at END,
                        sensitivity_reason = CASE WHEN permission_status = 'pending'
                            THEN excluded.sensitivity_reason ELSE sensitivity_reason END,
                        expires_at = CASE WHEN permission_status = 'pending'
                            THEN excluded.expires_at ELSE expires_at END
                    """,
                    (
                        user_id,
                        connected_account_id,
                        provider,
                        external_content_id,
                        content_type,
                        sender_name,
                        sender_address,
                        subject_or_title,
                        encode_datetime(received_at),
                        sensitivity_reason,
                        permission_scope,
                        encode_datetime(expires_at) if expires_at else None,
                        timestamp,
                    ),
                )
                row = connection.execute(
                    """
                    SELECT * FROM content_permissions
                    WHERE user_id = ? AND connected_account_id = ?
                        AND external_content_id = ? AND content_type = ?
                    """,
                    (user_id, connected_account_id, external_content_id, content_type),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("Content permission could not be stored") from error
        assert row is not None
        return self._permission(row)

    def get_permission(self, user_id: int, permission_id: int) -> ContentPermissionRecord:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM content_permissions WHERE id = ? AND user_id = ?",
                (permission_id, user_id),
            ).fetchone()
        if row is None:
            raise RecordNotFoundError(f"Content permission {permission_id} was not found")
        return self._permission(row)

    def list_permissions(
        self,
        user_id: int,
        *,
        connected_account_id: Optional[int] = None,
        status: Optional[str] = "pending",
        limit: int = 50,
        offset: int = 0,
    ) -> List[ContentPermissionRecord]:
        _page(limit, offset)
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if connected_account_id is not None:
            clauses.append("connected_account_id = ?")
            parameters.append(connected_account_id)
        if status is not None:
            _choice(status, PERMISSION_STATUSES, "status")
            clauses.append("permission_status = ?")
            parameters.append(status)
        parameters.extend((limit, offset))
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM content_permissions WHERE {' AND '.join(clauses)} "
                "ORDER BY received_at DESC, id DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [self._permission(row) for row in rows]

    def count_permissions(
        self,
        user_id: int,
        *,
        connected_account_id: Optional[int] = None,
        status: Optional[str] = "pending",
    ) -> int:
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if connected_account_id is not None:
            clauses.append("connected_account_id = ?")
            parameters.append(connected_account_id)
        if status is not None:
            _choice(status, PERMISSION_STATUSES, "status")
            clauses.append("permission_status = ?")
            parameters.append(status)
        with self.database.connect() as connection:
            row = connection.execute(
                f"SELECT COUNT(*) AS count FROM content_permissions "
                f"WHERE {' AND '.join(clauses)}",
                parameters,
            ).fetchone()
        assert row is not None
        return int(row["count"])

    def delete_permissions(self, user_id: int, connected_account_id: int) -> int:
        """Remove cached permission metadata for one owned account."""

        self.get_account(user_id, connected_account_id)
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                "DELETE FROM content_permissions WHERE user_id = ? AND connected_account_id = ?",
                (user_id, connected_account_id),
            )
        return cursor.rowcount

    def expire_pending_permissions_for_integration(
        self,
        user_id: int,
        integration_type: str,
        *,
        now: Optional[datetime] = None,
    ) -> int:
        """Close outstanding prompts after content access is disabled.

        The connected-account join keeps the operation tenant scoped without
        accepting an untrusted list of account IDs from the caller.
        """

        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE content_permissions
                SET permission_status = 'expired', decided_at = ?
                WHERE user_id = ? AND permission_status = 'pending'
                  AND connected_account_id IN (
                    SELECT id FROM connected_accounts
                    WHERE user_id = ? AND integration_type = ?
                  )
                """,
                (timestamp, user_id, user_id, integration_type),
            )
        return cursor.rowcount

    def decide_permission(
        self,
        user_id: int,
        permission_id: int,
        *,
        decision: str,
        now: Optional[datetime] = None,
        permission_scope: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        connected_account_id: Optional[int] = None,
        expected_connected_at: Optional[datetime] = None,
        gmail_sender_grant: Optional[str] = None,
    ) -> ContentPermissionRecord:
        _choice(decision, PERMISSION_DECISIONS, "decision")
        if permission_scope is not None:
            _choice(permission_scope, PERMISSION_SCOPES, "permission_scope")
        timestamp_value = _now(now)
        timestamp = encode_datetime(timestamp_value)
        expired = False
        with self.database.connect() as connection:
            try:
                # Serialize the read/check/write sequence. Without an immediate
                # write reservation, two deferred SQLite transactions can both
                # observe ``pending`` before either conditional update commits.
                connection.execute("BEGIN IMMEDIATE")
                current = connection.execute(
                    "SELECT * FROM content_permissions WHERE id = ? AND user_id = ?",
                    (permission_id, user_id),
                ).fetchone()
                if current is None:
                    raise RecordNotFoundError(
                        f"Content permission {permission_id} was not found"
                    )
                current_expiry = decode_datetime(current["expires_at"])
                if current["permission_status"] != "pending":
                    raise RecordConflictError(
                        f"Content permission {permission_id} is already decided"
                    )
                if connected_account_id is not None:
                    if current["connected_account_id"] != connected_account_id:
                        raise RecordConflictError(
                            f"Content permission {permission_id} changed accounts"
                        )
                    self._require_active_generation(
                        connection,
                        user_id=user_id,
                        connected_account_id=connected_account_id,
                        expected_connected_at=expected_connected_at,
                    )
                if (
                    current_expiry is not None
                    and current_expiry <= timestamp_value.astimezone(UTC)
                ):
                    cursor = connection.execute(
                        """
                        UPDATE content_permissions
                        SET permission_status = 'expired', decided_at = ?
                        WHERE id = ? AND user_id = ? AND permission_status = 'pending'
                        """,
                        (timestamp, permission_id, user_id),
                    )
                    expired = True
                else:
                    scope = permission_scope or current["permission_scope"]
                    cursor = connection.execute(
                        """
                        UPDATE content_permissions
                        SET permission_status = ?, permission_scope = ?, expires_at = ?, decided_at = ?
                        WHERE id = ? AND user_id = ? AND permission_status = 'pending'
                        """,
                        (
                            decision,
                            scope,
                            encode_datetime(expires_at)
                            if expires_at
                            else current["expires_at"],
                            timestamp,
                            permission_id,
                            user_id,
                        ),
                    )
                if cursor.rowcount != 1:
                    raise RecordConflictError(
                        f"Content permission {permission_id} is already decided"
                    )
                if gmail_sender_grant is not None and not expired:
                    if decision != "always_allowed" or connected_account_id is None:
                        raise ValueError(
                            "A Gmail sender grant requires an always-allowed account decision"
                        )
                    sender = gmail_sender_grant.strip().casefold()[:320]
                    if not sender:
                        raise ValueError("A Gmail sender grant must not be empty")
                    setting_row = connection.execute(
                        """
                        SELECT * FROM integration_settings
                        WHERE user_id = ? AND integration_type = 'gmail'
                        """,
                        (user_id,),
                    ).fetchone()
                    settings = (
                        _load_object(setting_row["settings_json"])
                        if setting_row is not None
                        else {}
                    )
                    settings.pop("allowed_senders", None)
                    settings.pop("allowed_categories", None)
                    raw_grants = settings.get("account_grants")
                    account_grants = (
                        dict(raw_grants) if isinstance(raw_grants, dict) else {}
                    )
                    raw_grant = account_grants.get(str(connected_account_id))
                    account_grant = (
                        dict(raw_grant) if isinstance(raw_grant, dict) else {}
                    )
                    raw_senders = account_grant.get("allowed_senders")
                    allowed_senders = {
                        value.strip().casefold()
                        for value in raw_senders
                        if isinstance(value, str) and value.strip()
                    } if isinstance(raw_senders, list) else set()
                    allowed_senders.add(sender)
                    account_grant["allowed_senders"] = sorted(allowed_senders)[:500]
                    account_grants[str(connected_account_id)] = account_grant
                    settings["account_grants"] = account_grants
                    content_access_mode = (
                        setting_row["content_access_mode"]
                        if setting_row is not None
                        else "ask_before_reading"
                    )
                    created_at = (
                        setting_row["created_at"]
                        if setting_row is not None
                        else timestamp
                    )
                    connection.execute(
                        """
                        INSERT INTO integration_settings(
                            user_id, integration_type, content_access_mode,
                            settings_json, created_at, updated_at
                        ) VALUES(?, 'gmail', ?, ?, ?, ?)
                        ON CONFLICT(user_id, integration_type) DO UPDATE SET
                            settings_json = excluded.settings_json,
                            updated_at = excluded.updated_at
                        """,
                        (
                            user_id,
                            content_access_mode,
                            _dump_json(settings),
                            created_at,
                            timestamp,
                        ),
                    )
                row = connection.execute(
                    "SELECT * FROM content_permissions WHERE id = ? AND user_id = ?",
                    (permission_id, user_id),
                ).fetchone()
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
        assert row is not None
        if expired:
            raise RecordConflictError(f"Content permission {permission_id} has expired")
        return self._permission(row)

    def reopen_permission_after_processing_failure(
        self,
        user_id: int,
        permission_id: int,
    ) -> ContentPermissionRecord:
        """Make an authorized item explicitly retryable after ephemeral work fails.

        This transition is deliberately narrow: only a successfully allowed
        permission can return to ``pending``. A later provider fetch therefore
        requires a fresh conditional allow decision instead of silently reusing
        failed work, while denied or expired items can never be reopened here.
        """

        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE content_permissions
                SET permission_status = 'pending', permission_scope = 'this_item',
                    decided_at = NULL
                WHERE id = ? AND user_id = ?
                    AND permission_status IN ('allowed_once', 'always_allowed')
                """,
                (permission_id, user_id),
            )
            if cursor.rowcount != 1:
                current = connection.execute(
                    "SELECT permission_status FROM content_permissions WHERE id = ? AND user_id = ?",
                    (permission_id, user_id),
                ).fetchone()
                if current is None:
                    raise RecordNotFoundError(
                        f"Content permission {permission_id} was not found"
                    )
                raise RecordConflictError(
                    f"Content permission {permission_id} cannot be retried"
                )
            row = connection.execute(
                "SELECT * FROM content_permissions WHERE id = ? AND user_id = ?",
                (permission_id, user_id),
            ).fetchone()
        assert row is not None
        return self._permission(row)

    @staticmethod
    def _oauth_state(row: sqlite3.Row) -> OAuthStateRecord:
        return OAuthStateRecord(
            state_hash=row["state_hash"],
            user_id=row["user_id"],
            provider=row["provider"],
            integration_type=row["integration_type"],
            redirect_uri=row["redirect_uri"],
            encrypted_code_verifier=row["encrypted_code_verifier"],
            metadata=_load_object(row["metadata_json"]),
            expires_at=_required_datetime(row["expires_at"], "expires_at"),
            consumed_at=decode_datetime(row["consumed_at"]),
            created_at=_required_datetime(row["created_at"], "created_at"),
        )

    def insert_oauth_state(
        self,
        *,
        state_hash: str,
        user_id: int,
        provider: str,
        integration_type: str,
        redirect_uri: str,
        expires_at: datetime,
        encrypted_code_verifier: Optional[str] = None,
        metadata: Optional[Mapping[str, object]] = None,
        now: Optional[datetime] = None,
    ) -> OAuthStateRecord:
        """Store a state digest and an already-encrypted PKCE verifier envelope."""

        timestamp = encode_datetime(_now(now))
        try:
            with self.database.connect() as connection, connection:
                # OAuth state is deliberately short-lived. Bound table growth
                # opportunistically in the same transaction as every new flow.
                connection.execute(
                    """
                    DELETE FROM oauth_states
                    WHERE user_id = ? AND (consumed_at IS NOT NULL OR expires_at <= ?)
                    """,
                    (user_id, timestamp),
                )
                connection.execute(
                    """
                    INSERT INTO oauth_states(
                        state_hash, user_id, provider, integration_type, redirect_uri,
                        encrypted_code_verifier, metadata_json, expires_at, consumed_at, created_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        state_hash,
                        user_id,
                        provider,
                        integration_type,
                        redirect_uri,
                        encrypted_code_verifier,
                        _dump_json(dict(metadata or {})),
                        encode_datetime(expires_at),
                        timestamp,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM oauth_states WHERE state_hash = ? AND user_id = ?",
                    (state_hash, user_id),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("OAuth state could not be stored") from error
        assert row is not None
        return self._oauth_state(row)

    def purge_oauth_states(
        self,
        *,
        user_id: int,
        now: Optional[datetime] = None,
    ) -> int:
        """Delete only this user's consumed or expired OAuth state records."""

        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                DELETE FROM oauth_states
                WHERE user_id = ? AND (consumed_at IS NOT NULL OR expires_at <= ?)
                """,
                (user_id, timestamp),
            )
        return cursor.rowcount

    def get_pending_oauth_state(
        self,
        *,
        state_hash: str,
        user_id: int,
        provider: str,
        now: Optional[datetime] = None,
    ) -> Optional[OAuthStateRecord]:
        """Resolve only the intended integration for a still-valid state.

        Consumption remains a separate atomic compare-and-set operation. This
        lookup supports providers such as Google that share one exact callback
        URI across multiple Sylas integration products.
        """

        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM oauth_states
                WHERE state_hash = ? AND user_id = ? AND provider = ?
                    AND consumed_at IS NULL AND expires_at > ?
                """,
                (state_hash, user_id, provider, timestamp),
            ).fetchone()
        return self._oauth_state(row) if row is not None else None

    def consume_oauth_state(
        self,
        *,
        state_hash: str,
        user_id: int,
        provider: str,
        integration_type: str,
        redirect_uri: str,
        now: Optional[datetime] = None,
    ) -> Optional[OAuthStateRecord]:
        """Atomically consume an exact, unexpired state once.

        A missing, expired, replayed, cross-user, provider-mismatched, or
        redirect-mismatched state returns ``None`` without revealing which check
        failed.
        """

        timestamp = encode_datetime(_now(now))
        with self.database.connect() as connection, connection:
            cursor = connection.execute(
                """
                UPDATE oauth_states SET consumed_at = ?
                WHERE state_hash = ? AND user_id = ? AND provider = ?
                    AND integration_type = ? AND redirect_uri = ?
                    AND consumed_at IS NULL AND expires_at > ?
                """,
                (
                    timestamp,
                    state_hash,
                    user_id,
                    provider,
                    integration_type,
                    redirect_uri,
                    timestamp,
                ),
            )
            if cursor.rowcount == 0:
                return None
            row = connection.execute(
                "SELECT * FROM oauth_states WHERE state_hash = ? AND user_id = ?",
                (state_hash, user_id),
            ).fetchone()
        assert row is not None
        return self._oauth_state(row)

    @staticmethod
    def _setting(row: sqlite3.Row) -> IntegrationSettingRecord:
        return IntegrationSettingRecord(
            user_id=row["user_id"],
            integration_type=row["integration_type"],
            content_access_mode=row["content_access_mode"],
            settings=_load_object(row["settings_json"]),
            created_at=_required_datetime(row["created_at"], "created_at"),
            updated_at=_required_datetime(row["updated_at"], "updated_at"),
        )

    def get_settings(
        self,
        user_id: int,
        integration_type: str,
    ) -> Optional[IntegrationSettingRecord]:
        with self.database.connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM integration_settings
                WHERE user_id = ? AND integration_type = ?
                """,
                (user_id, integration_type),
            ).fetchone()
        return self._setting(row) if row is not None else None

    def update_settings(
        self,
        *,
        user_id: int,
        integration_type: str,
        content_access_mode: str = "ask_before_reading",
        settings: Optional[Mapping[str, object]] = None,
        now: Optional[datetime] = None,
    ) -> IntegrationSettingRecord:
        _choice(content_access_mode, CONTENT_ACCESS_MODES, "content_access_mode")
        timestamp = encode_datetime(_now(now))
        try:
            with self.database.connect() as connection, connection:
                connection.execute(
                    """
                    INSERT INTO integration_settings(
                        user_id, integration_type, content_access_mode,
                        settings_json, created_at, updated_at
                    ) VALUES(?, ?, ?, ?, ?, ?)
                    ON CONFLICT(user_id, integration_type) DO UPDATE SET
                        content_access_mode = excluded.content_access_mode,
                        settings_json = excluded.settings_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        user_id,
                        integration_type,
                        content_access_mode,
                        _dump_json(dict(settings or {})),
                        timestamp,
                        timestamp,
                    ),
                )
                row = connection.execute(
                    """
                    SELECT * FROM integration_settings
                    WHERE user_id = ? AND integration_type = ?
                    """,
                    (user_id, integration_type),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("Integration settings could not be stored") from error
        assert row is not None
        return self._setting(row)

    def update_calendar_sync_cursor(
        self,
        *,
        user_id: int,
        connected_account_id: int,
        sync_id: int,
        expected_connected_at: datetime,
        sync_cursor: Optional[str],
        now: Optional[datetime] = None,
    ) -> IntegrationSettingRecord:
        """Atomically merge one Calendar cursor for an authorized sync generation."""

        timestamp = encode_datetime(_now(now))
        try:
            with self.database.connect() as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                self._require_active_generation(
                    connection,
                    user_id=user_id,
                    connected_account_id=connected_account_id,
                    expected_connected_at=expected_connected_at,
                    required_running_sync_id=sync_id,
                )
                existing = connection.execute(
                    """
                    SELECT * FROM integration_settings
                    WHERE user_id = ? AND integration_type = 'google_calendar'
                    """,
                    (user_id,),
                ).fetchone()
                settings = _load_object(existing["settings_json"]) if existing else {}
                raw_cursors = settings.get("sync_cursors")
                cursors = dict(raw_cursors) if isinstance(raw_cursors, dict) else {}
                if sync_cursor:
                    cursors[str(connected_account_id)] = sync_cursor[:2000]
                else:
                    cursors.pop(str(connected_account_id), None)
                settings["sync_cursors"] = cursors
                content_access_mode = (
                    existing["content_access_mode"]
                    if existing is not None
                    else "ask_before_reading"
                )
                connection.execute(
                    """
                    INSERT INTO integration_settings(
                        user_id, integration_type, content_access_mode,
                        settings_json, created_at, updated_at
                    ) VALUES(?, 'google_calendar', ?, ?, ?, ?)
                    ON CONFLICT(user_id, integration_type) DO UPDATE SET
                        settings_json = excluded.settings_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        user_id,
                        content_access_mode,
                        _dump_json(settings),
                        timestamp,
                        timestamp,
                    ),
                )
                row = connection.execute(
                    """
                    SELECT * FROM integration_settings
                    WHERE user_id = ? AND integration_type = 'google_calendar'
                    """,
                    (user_id,),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("Calendar sync cursor could not be stored") from error
        assert row is not None
        return self._setting(row)

    @staticmethod
    def _audit_event(row: sqlite3.Row) -> IntegrationAuditEventRecord:
        return IntegrationAuditEventRecord(
            id=row["id"],
            user_id=row["user_id"],
            connected_account_id=row["connected_account_id"],
            provider=row["provider"],
            action=row["action"],
            outcome=row["outcome"],
            safe_details=_load_object(row["safe_details_json"]),
            occurred_at=_required_datetime(row["occurred_at"], "occurred_at"),
        )

    def append_audit_event(
        self,
        *,
        user_id: int,
        action: str,
        connected_account_id: Optional[int] = None,
        provider: Optional[str] = None,
        outcome: str = "success",
        safe_details: Optional[Mapping[str, object]] = None,
        occurred_at: Optional[datetime] = None,
    ) -> IntegrationAuditEventRecord:
        if connected_account_id is not None:
            self.get_account(user_id, connected_account_id)
        timestamp = encode_datetime(_now(occurred_at))
        try:
            with self.database.connect() as connection, connection:
                cursor = connection.execute(
                    """
                    INSERT INTO integration_audit_events(
                        user_id, connected_account_id, provider, action, outcome,
                        safe_details_json, occurred_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        connected_account_id,
                        provider,
                        action,
                        outcome,
                        _dump_json(dict(safe_details or {})),
                        timestamp,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM integration_audit_events WHERE id = ? AND user_id = ?",
                    (cursor.lastrowid, user_id),
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("Integration audit event could not be stored") from error
        assert row is not None
        return self._audit_event(row)

    def list_audit_events(
        self,
        user_id: int,
        *,
        connected_account_id: Optional[int] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[IntegrationAuditEventRecord]:
        _page(limit, offset)
        clauses = ["user_id = ?"]
        parameters: List[object] = [user_id]
        if connected_account_id is not None:
            clauses.append("connected_account_id = ?")
            parameters.append(connected_account_id)
        parameters.extend((limit, offset))
        with self.database.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM integration_audit_events WHERE {' AND '.join(clauses)} "
                "ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [self._audit_event(row) for row in rows]


__all__ = [
    "ConnectedAccountRecord",
    "ContentPermissionRecord",
    "IntegrationActivityRecord",
    "IntegrationAuditEventRecord",
    "IntegrationSettingRecord",
    "IntegrationStorage",
    "IntegrationSyncRecord",
    "OAuthStateRecord",
]
