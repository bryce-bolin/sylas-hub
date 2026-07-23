"""Versioned SQLite migrations for Sylas Hub.

The project intentionally uses small, explicit SQLite migrations instead of an
ORM migration framework.  Every migration owns its transaction and advances
``PRAGMA user_version`` only after all schema changes succeed.
"""

from __future__ import annotations

import sqlite3
from typing import FrozenSet


LATEST_SCHEMA_VERSION = 3

V2_TABLES: FrozenSet[str] = frozenset(
    {
        "connected_accounts",
        "integration_activities",
        "integration_syncs",
        "content_permissions",
        "oauth_states",
        "integration_settings",
        "integration_audit_events",
    }
)

V3_TABLES: FrozenSet[str] = frozenset({"owner_accounts"})


def schema_version(connection: sqlite3.Connection) -> int:
    """Return the schema version recorded by SQLite."""

    return int(connection.execute("PRAGMA user_version").fetchone()[0])


def _require_version(connection: sqlite3.Connection, expected: int) -> None:
    actual = schema_version(connection)
    if actual != expected:
        raise RuntimeError(
            f"Migration expected database schema {expected}, found schema {actual}."
        )


def upgrade_v1_to_v2(connection: sqlite3.Connection) -> None:
    """Add the provider-independent connected-app persistence foundation."""

    _require_version(connection, 1)
    try:
        connection.executescript(
            """BEGIN IMMEDIATE;
            CREATE TABLE connected_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES profile(id) ON DELETE CASCADE,
                integration_type TEXT NOT NULL,
                provider TEXT NOT NULL,
                external_account_id TEXT,
                external_account_email TEXT,
                external_account_name TEXT,
                workspace_or_instance_name TEXT,
                workspace_or_instance_url TEXT,
                encrypted_access_token TEXT,
                encrypted_refresh_token TEXT,
                token_expires_at TEXT,
                granted_scopes_json TEXT NOT NULL DEFAULT '[]',
                connection_status TEXT NOT NULL CHECK (
                    connection_status IN (
                        'connected', 'sync_pending', 'syncing', 'action_required',
                        'expired', 'error', 'disconnected'
                    )
                ),
                last_successful_sync_at TEXT,
                last_attempted_sync_at TEXT,
                last_error_code TEXT,
                last_error_message_safe TEXT,
                is_mock INTEGER NOT NULL DEFAULT 0 CHECK (is_mock IN (0, 1)),
                connected_at TEXT NOT NULL,
                disconnected_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(id, user_id)
            );

            CREATE INDEX connected_accounts_user_idx
                ON connected_accounts(user_id, integration_type, connection_status);
            CREATE INDEX connected_accounts_external_idx
                ON connected_accounts(user_id, integration_type, external_account_id);
            CREATE UNIQUE INDEX connected_accounts_active_identity_idx
                ON connected_accounts(
                    user_id,
                    integration_type,
                    provider,
                    external_account_id,
                    COALESCE(workspace_or_instance_url, workspace_or_instance_name, '')
                )
                WHERE external_account_id IS NOT NULL
                    AND connection_status != 'disconnected';

            CREATE TABLE integration_activities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                connected_account_id INTEGER NOT NULL,
                provider TEXT NOT NULL,
                external_activity_id TEXT NOT NULL,
                activity_type TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                source_name TEXT NOT NULL,
                source_url TEXT,
                occurred_at TEXT NOT NULL,
                importance TEXT NOT NULL DEFAULT 'normal',
                status TEXT,
                requires_attention INTEGER NOT NULL DEFAULT 0
                    CHECK (requires_attention IN (0, 1)),
                contains_sensitive_content INTEGER NOT NULL DEFAULT 0
                    CHECK (contains_sensitive_content IN (0, 1)),
                content_access_state TEXT NOT NULL DEFAULT 'metadata_only',
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(connected_account_id, user_id)
                    REFERENCES connected_accounts(id, user_id) ON DELETE CASCADE,
                UNIQUE(connected_account_id, external_activity_id)
            );

            CREATE INDEX integration_activities_feed_idx
                ON integration_activities(user_id, occurred_at DESC, id DESC);
            CREATE INDEX integration_activities_attention_idx
                ON integration_activities(user_id, requires_attention, occurred_at DESC);

            CREATE TABLE integration_syncs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                connected_account_id INTEGER NOT NULL,
                provider TEXT NOT NULL,
                sync_type TEXT NOT NULL,
                status TEXT NOT NULL CHECK (
                    status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')
                ),
                idempotency_key TEXT,
                started_at TEXT,
                completed_at TEXT,
                items_examined INTEGER NOT NULL DEFAULT 0 CHECK (items_examined >= 0),
                items_created INTEGER NOT NULL DEFAULT 0 CHECK (items_created >= 0),
                items_updated INTEGER NOT NULL DEFAULT 0 CHECK (items_updated >= 0),
                safe_error_code TEXT,
                safe_error_message TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(connected_account_id, user_id)
                    REFERENCES connected_accounts(id, user_id) ON DELETE CASCADE,
                UNIQUE(connected_account_id, idempotency_key)
            );

            CREATE INDEX integration_syncs_user_idx
                ON integration_syncs(user_id, created_at DESC, id DESC);
            CREATE INDEX integration_syncs_queue_idx
                ON integration_syncs(status, created_at, id);
            CREATE UNIQUE INDEX integration_syncs_one_active_idx
                ON integration_syncs(connected_account_id, sync_type)
                WHERE status IN ('queued', 'running');

            CREATE TABLE content_permissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                connected_account_id INTEGER NOT NULL,
                provider TEXT NOT NULL,
                external_content_id TEXT NOT NULL,
                content_type TEXT NOT NULL,
                sender_name TEXT,
                sender_address TEXT,
                subject_or_title TEXT NOT NULL,
                received_at TEXT NOT NULL,
                sensitivity_reason TEXT NOT NULL,
                permission_status TEXT NOT NULL CHECK (
                    permission_status IN (
                        'pending', 'allowed_once', 'always_allowed', 'denied', 'expired'
                    )
                ),
                permission_scope TEXT NOT NULL CHECK (
                    permission_scope IN (
                        'this_item', 'this_thread', 'this_sender', 'this_domain',
                        'this_category', 'this_connected_account'
                    )
                ),
                expires_at TEXT,
                decided_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(connected_account_id, user_id)
                    REFERENCES connected_accounts(id, user_id) ON DELETE CASCADE,
                UNIQUE(connected_account_id, external_content_id, content_type)
            );

            CREATE INDEX content_permissions_pending_idx
                ON content_permissions(user_id, permission_status, received_at DESC, id DESC);

            CREATE TABLE oauth_states (
                state_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES profile(id) ON DELETE CASCADE,
                provider TEXT NOT NULL,
                integration_type TEXT NOT NULL,
                redirect_uri TEXT NOT NULL,
                encrypted_code_verifier TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                expires_at TEXT NOT NULL,
                consumed_at TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX oauth_states_user_idx
                ON oauth_states(user_id, provider, expires_at);

            CREATE TABLE integration_settings (
                user_id INTEGER NOT NULL REFERENCES profile(id) ON DELETE CASCADE,
                integration_type TEXT NOT NULL,
                content_access_mode TEXT NOT NULL DEFAULT 'ask_before_reading' CHECK (
                    content_access_mode IN (
                        'metadata_only', 'ask_before_reading',
                        'automatically_read_permitted_categories'
                    )
                ),
                settings_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY(user_id, integration_type)
            );

            CREATE TABLE integration_audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES profile(id) ON DELETE CASCADE,
                connected_account_id INTEGER,
                provider TEXT,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL DEFAULT 'success',
                safe_details_json TEXT NOT NULL DEFAULT '{}',
                occurred_at TEXT NOT NULL,
                FOREIGN KEY(connected_account_id, user_id)
                    REFERENCES connected_accounts(id, user_id) ON DELETE CASCADE
            );

            CREATE INDEX integration_audit_events_user_idx
                ON integration_audit_events(user_id, occurred_at DESC, id DESC);

            PRAGMA user_version = 2;
            COMMIT;
            """
        )
    except BaseException:
        connection.rollback()
        raise


def downgrade_v2_to_v1(connection: sqlite3.Connection) -> None:
    """Remove only v2 connected-app tables, preserving the complete v1 schema."""

    _require_version(connection, 2)
    try:
        connection.executescript(
            """BEGIN IMMEDIATE;
            DROP TABLE integration_audit_events;
            DROP TABLE integration_settings;
            DROP TABLE oauth_states;
            DROP TABLE content_permissions;
            DROP TABLE integration_syncs;
            DROP TABLE integration_activities;
            DROP TABLE connected_accounts;
            PRAGMA user_version = 1;
            COMMIT;
            """
        )
    except BaseException:
        connection.rollback()
        raise


def upgrade_v2_to_v3(connection: sqlite3.Connection) -> None:
    """Add the singleton local owner account used by browser authentication."""

    try:
        # Recheck the version only after acquiring SQLite's writer lock.  A
        # second process may have completed this migration after our caller's
        # initial version read but before this transaction began.
        connection.execute("BEGIN IMMEDIATE")
        version = schema_version(connection)
        if version == 3:
            connection.commit()
            return
        if version != 2:
            raise RuntimeError(
                f"Migration expected database schema 2, found schema {version}."
            )
        connection.execute(
            """CREATE TABLE owner_accounts (
                user_id INTEGER PRIMARY KEY CHECK (user_id = 1)
                    REFERENCES profile(id) ON DELETE CASCADE,
                email TEXT NOT NULL UNIQUE CHECK (
                    length(email) > 0 AND email = trim(email)
                ),
                username TEXT NOT NULL CHECK (
                    length(username) > 0 AND username = trim(username)
                ),
                password_hash TEXT NOT NULL CHECK (length(password_hash) > 0),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute("PRAGMA user_version = 3")
        connection.commit()
    except BaseException:
        connection.rollback()
        raise


def downgrade_v3_to_v2(connection: sqlite3.Connection) -> None:
    """Remove only the local owner account table, preserving the v2 schema."""

    _require_version(connection, 3)
    try:
        connection.executescript(
            """BEGIN IMMEDIATE;
            DROP TABLE owner_accounts;
            PRAGMA user_version = 2;
            COMMIT;
            """
        )
    except BaseException:
        connection.rollback()
        raise


def upgrade_to_latest(connection: sqlite3.Connection) -> None:
    """Apply every available upgrade to an already-created v1+ database."""

    version = schema_version(connection)
    if version > LATEST_SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema {version} is newer than supported schema "
            f"{LATEST_SCHEMA_VERSION}."
        )
    while version < LATEST_SCHEMA_VERSION:
        if version == 1:
            upgrade_v1_to_v2(connection)
        elif version == 2:
            upgrade_v2_to_v3(connection)
        else:
            raise RuntimeError(f"No migration is available from database schema {version}.")
        version = schema_version(connection)
