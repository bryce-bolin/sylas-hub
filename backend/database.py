"""Small transactional SQLite repository for the local single-user app."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from .migrations import LATEST_SCHEMA_VERSION, V2_TABLES, V3_TABLES, upgrade_to_latest
from .models import (
    AppActivity,
    AppIconName,
    Connection,
    ConnectionCreate,
    ConnectionProvider,
    ConnectionState,
    DashboardTask,
    EventCreate,
    EventUpdate,
    Profile,
    ProfileUpdate,
    ScheduleEvent,
    TaskCreate,
    TaskPriority,
    TaskStatus,
    TaskUpdate,
)


UTC = timezone.utc
SCHEMA_VERSION = LATEST_SCHEMA_VERSION
REQUIRED_TABLES = {
    "profile",
    "tasks",
    "task_completion_log",
    "connections",
    "events",
    "activities",
} | set(V2_TABLES)
REQUIRED_TABLES.update(V3_TABLES)


class RecordNotFoundError(LookupError):
    pass


class RecordConflictError(RuntimeError):
    pass


class InvalidRecordError(ValueError):
    pass


def as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must include a timezone offset")
    return value.astimezone(UTC)


def encode_datetime(value: datetime) -> str:
    return as_utc(value).isoformat().replace("+00:00", "Z")


def decode_datetime(value: Optional[str]) -> Optional[datetime]:
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return as_utc(parsed)


@dataclass(frozen=True)
class OwnerAccount:
    """The local owner's credential record; email is always normalized."""

    user_id: int
    email: str
    username: str
    password_hash: str = field(repr=False)
    created_at: datetime
    updated_at: datetime


class StoredConnection:
    """Internal connection record containing its unredacted local config."""

    def __init__(
        self,
        public: Connection,
        config: Dict[str, str],
        sync_etag: Optional[str] = None,
    ) -> None:
        self.public = public
        self.config = config
        self.sync_etag = sync_etag


class Database:
    """Open short-lived SQLite connections and keep writes transactional."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path).expanduser().resolve()

    def _restrict_database_files(self) -> None:
        """Keep SQLite's database and sidecar files private on supported systems."""

        for candidate in (
            self.path,
            Path(f"{self.path}-wal"),
            Path(f"{self.path}-shm"),
            Path(f"{self.path}-journal"),
        ):
            try:
                if candidate.exists():
                    os.chmod(candidate, 0o600)
            except OSError:
                # Some filesystems do not expose POSIX permission bits.
                pass

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.path), timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        self._restrict_database_files()
        try:
            yield connection
        finally:
            connection.close()
            self._restrict_database_files()

    def initialize(self, now: datetime, default_timezone: str = "UTC") -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema {version} is newer than supported schema {SCHEMA_VERSION}."
                )
            if version == 0:
                self._create_schema(connection, now, default_timezone)
                version = 1
            if version < SCHEMA_VERSION:
                upgrade_to_latest(connection)
            connection.execute("PRAGMA foreign_keys = ON")
        self._restrict_database_files()

    def _create_schema(
        self,
        connection: sqlite3.Connection,
        now: datetime,
        default_timezone: str,
    ) -> None:
        timestamp = encode_datetime(now)
        try:
            # `executescript` commits an existing transaction first, so the
            # BEGIN must be part of the script. Leave it open until the
            # parameterized profile insert and schema version are complete.
            connection.executescript(
                """BEGIN IMMEDIATE;
                CREATE TABLE profile (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    name TEXT NOT NULL,
                    workspace_name TEXT NOT NULL,
                    timezone TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source TEXT NOT NULL,
                    completed INTEGER NOT NULL CHECK (completed IN (0, 1)),
                    status TEXT NOT NULL CHECK (status IN ('todo', 'in_progress')),
                    priority TEXT NOT NULL CHECK (priority IN ('low', 'normal', 'high')),
                    due_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE INDEX tasks_due_idx ON tasks(completed, due_at);
                CREATE INDEX tasks_completed_idx ON tasks(completed_at);

                CREATE TABLE task_completion_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id INTEGER REFERENCES tasks(id) ON DELETE SET NULL,
                    completed_at TEXT NOT NULL
                );

                CREATE INDEX task_completion_log_time_idx
                    ON task_completion_log(completed_at);

                CREATE TABLE connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL CHECK (provider IN ('github', 'icalendar')),
                    state TEXT NOT NULL CHECK (state IN ('never_synced', 'connected', 'error')),
                    can_sync INTEGER NOT NULL CHECK (can_sync IN (0, 1)),
                    last_synced_at TEXT,
                    error TEXT,
                    account_label TEXT NOT NULL,
                    config_json TEXT NOT NULL,
                    config_key TEXT NOT NULL,
                    sync_etag TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(provider, config_key)
                );

                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    connection_id INTEGER REFERENCES connections(id) ON DELETE CASCADE,
                    external_id TEXT,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    start_at TEXT NOT NULL,
                    end_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    external_url TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(connection_id, external_id)
                );

                CREATE INDEX events_start_idx ON events(start_at);

                CREATE TABLE activities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    connection_id INTEGER NOT NULL REFERENCES connections(id) ON DELETE CASCADE,
                    external_id TEXT NOT NULL,
                    app TEXT NOT NULL,
                    icon TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    external_url TEXT,
                    status TEXT,
                    category TEXT NOT NULL,
                    featured INTEGER,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(connection_id, external_id)
                );

                CREATE INDEX activities_occurred_idx ON activities(occurred_at DESC);
                """
            )
            connection.execute(
                "INSERT INTO profile(id, name, workspace_name, timezone, updated_at) VALUES(1, ?, ?, ?, ?)",
                ("Local User", "My Workspace", default_timezone, timestamp),
            )
            # Fresh databases are created at v1, then pass through the same
            # sequential migration path as existing databases.
            connection.execute("PRAGMA user_version = 1")
            connection.commit()
        except BaseException:
            connection.rollback()
            raise

    def ready(self) -> bool:
        try:
            with self.connect() as connection:
                tables = {
                    row["name"]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
                version = int(connection.execute("PRAGMA user_version").fetchone()[0])
                check = connection.execute("PRAGMA quick_check(1)").fetchone()
                return (
                    REQUIRED_TABLES.issubset(tables)
                    and version == SCHEMA_VERSION
                    and check is not None
                    and check[0] == "ok"
                )
        except (OSError, sqlite3.Error):
            return False

    @staticmethod
    def _profile(row: sqlite3.Row) -> Profile:
        return Profile(
            name=row["name"],
            workspace_name=row["workspace_name"],
            timezone=row["timezone"],
            updated_at=decode_datetime(row["updated_at"]),
        )

    def get_profile(self) -> Profile:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM profile WHERE id = 1").fetchone()
        if row is None:
            raise RuntimeError("The local profile has not been initialized.")
        return self._profile(row)

    def update_profile(self, update: ProfileUpdate, now: datetime) -> Profile:
        values = update.model_dump(exclude_unset=True)
        assignments = [f"{name} = ?" for name in values]
        parameters = list(values.values())
        assignments.append("updated_at = ?")
        parameters.append(encode_datetime(now))
        with self.connect() as connection, connection:
            connection.execute(
                f"UPDATE profile SET {', '.join(assignments)} WHERE id = 1",
                parameters,
            )
            row = connection.execute("SELECT * FROM profile WHERE id = 1").fetchone()
        assert row is not None
        return self._profile(row)

    @staticmethod
    def _owner_account(row: sqlite3.Row) -> OwnerAccount:
        created_at = decode_datetime(row["created_at"])
        updated_at = decode_datetime(row["updated_at"])
        assert created_at is not None and updated_at is not None
        return OwnerAccount(
            user_id=row["user_id"],
            email=row["email"],
            username=row["username"],
            password_hash=row["password_hash"],
            created_at=created_at,
            updated_at=updated_at,
        )

    @staticmethod
    def _normalize_owner_email(email: str) -> str:
        normalized = email.strip().casefold()
        if not normalized:
            raise InvalidRecordError("Owner email cannot be empty")
        return normalized

    def has_owner_account(self) -> bool:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT EXISTS(SELECT 1 FROM owner_accounts WHERE user_id = 1)"
            ).fetchone()
        assert row is not None
        return bool(row[0])

    def create_owner_account(
        self,
        *,
        email: str,
        username: str,
        password_hash: str,
        now: datetime,
    ) -> OwnerAccount:
        normalized_email = self._normalize_owner_email(email)
        normalized_username = username.strip()
        if not normalized_username:
            raise InvalidRecordError("Owner username cannot be empty")
        if not password_hash:
            raise InvalidRecordError("Owner password hash cannot be empty")
        timestamp = encode_datetime(now)

        try:
            with self.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                try:
                    connection.execute(
                        """
                        INSERT INTO owner_accounts(
                            user_id, email, username, password_hash, created_at, updated_at
                        ) VALUES(1, ?, ?, ?, ?, ?)
                        """,
                        (
                            normalized_email,
                            normalized_username,
                            password_hash,
                            timestamp,
                            timestamp,
                        ),
                    )
                    row = connection.execute(
                        "SELECT * FROM owner_accounts WHERE user_id = 1"
                    ).fetchone()
                    connection.commit()
                except BaseException:
                    connection.rollback()
                    raise
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("An owner account already exists") from error

        assert row is not None
        return self._owner_account(row)

    def get_owner_account(self) -> Optional[OwnerAccount]:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM owner_accounts WHERE user_id = 1"
            ).fetchone()
        return None if row is None else self._owner_account(row)

    def get_owner_account_by_email(self, email: str) -> Optional[OwnerAccount]:
        normalized_email = self._normalize_owner_email(email)
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM owner_accounts WHERE email = ?",
                (normalized_email,),
            ).fetchone()
        return None if row is None else self._owner_account(row)

    @staticmethod
    def _task(row: sqlite3.Row) -> DashboardTask:
        return DashboardTask(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            source=row["source"],
            completed=bool(row["completed"]),
            status=TaskStatus(row["status"]),
            priority=TaskPriority(row["priority"]),
            due_at=decode_datetime(row["due_at"]),
            created_at=decode_datetime(row["created_at"]),
            updated_at=decode_datetime(row["updated_at"]),
            completed_at=decode_datetime(row["completed_at"]),
        )

    def list_tasks(self) -> List[DashboardTask]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM tasks
                ORDER BY completed ASC,
                    CASE priority WHEN 'high' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END,
                    due_at IS NULL ASC, due_at ASC, created_at ASC, id ASC
                """
            ).fetchall()
        return [self._task(row) for row in rows]

    def get_task(self, task_id: int) -> DashboardTask:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None:
            raise RecordNotFoundError(f"Task {task_id} was not found")
        return self._task(row)

    def create_task(self, create: TaskCreate, now: datetime) -> DashboardTask:
        timestamp = encode_datetime(now)
        completed_at = timestamp if create.completed else None
        with self.connect() as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO tasks(
                    title, description, source, completed, status, priority, due_at,
                    created_at, updated_at, completed_at
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    create.title,
                    create.description,
                    create.source,
                    int(create.completed),
                    create.status.value,
                    create.priority.value,
                    encode_datetime(create.due_at) if create.due_at else None,
                    timestamp,
                    timestamp,
                    completed_at,
                ),
            )
            row = connection.execute("SELECT * FROM tasks WHERE id = ?", (cursor.lastrowid,)).fetchone()
            if create.completed:
                connection.execute(
                    "INSERT INTO task_completion_log(task_id, completed_at) VALUES(?, ?)",
                    (cursor.lastrowid, timestamp),
                )
        assert row is not None
        return self._task(row)

    def update_task(self, task_id: int, update: TaskUpdate, now: datetime) -> DashboardTask:
        with self.connect() as connection, connection:
            current = connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if current is None:
                raise RecordNotFoundError(f"Task {task_id} was not found")

            values = update.model_dump(exclude_unset=True)
            if "status" in values:
                values["status"] = values["status"].value
            if "priority" in values:
                values["priority"] = values["priority"].value
            if "due_at" in values and values["due_at"] is not None:
                values["due_at"] = encode_datetime(values["due_at"])
            if "completed" in values:
                completed = values["completed"]
                values["completed"] = int(completed)
                if completed and not bool(current["completed"]):
                    values["completed_at"] = encode_datetime(now)
                    connection.execute(
                        "INSERT INTO task_completion_log(task_id, completed_at) VALUES(?, ?)",
                        (task_id, values["completed_at"]),
                    )
                elif not completed:
                    values["completed_at"] = None
            values["updated_at"] = encode_datetime(now)
            assignments = ", ".join(f"{name} = ?" for name in values)
            connection.execute(
                f"UPDATE tasks SET {assignments} WHERE id = ?",
                [*values.values(), task_id],
            )
            row = connection.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        assert row is not None
        return self._task(row)

    def delete_task(self, task_id: int) -> None:
        with self.connect() as connection, connection:
            cursor = connection.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
        if cursor.rowcount == 0:
            raise RecordNotFoundError(f"Task {task_id} was not found")

    def completion_times(self, start_at: datetime, end_at: datetime) -> List[datetime]:
        with self.connect() as connection:
            rows = connection.execute(
                """
                SELECT completed_at FROM task_completion_log
                WHERE completed_at >= ? AND completed_at < ?
                ORDER BY completed_at ASC
                """,
                (encode_datetime(start_at), encode_datetime(end_at)),
            ).fetchall()
        return [decode_datetime(row["completed_at"]) for row in rows]

    @staticmethod
    def _event(row: sqlite3.Row) -> ScheduleEvent:
        return ScheduleEvent(
            id=row["id"],
            title=row["title"],
            detail=row["detail"],
            start_at=decode_datetime(row["start_at"]),
            end_at=decode_datetime(row["end_at"]),
            source=row["source"],
            external_url=row["external_url"],
            connection_id=row["connection_id"],
        )

    def list_events(
        self,
        start_at: Optional[datetime] = None,
        end_at: Optional[datetime] = None,
        limit: int = 250,
        offset: int = 0,
    ) -> List[ScheduleEvent]:
        clauses: List[str] = []
        parameters: List[object] = []
        if start_at is not None:
            clauses.append("(end_at > ? OR (end_at = start_at AND start_at >= ?))")
            encoded_start = encode_datetime(start_at)
            parameters.extend((encoded_start, encoded_start))
        if end_at is not None:
            clauses.append("start_at < ?")
            parameters.append(encode_datetime(end_at))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        parameters.extend((limit, offset))
        with self.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM events {where} ORDER BY start_at ASC, id ASC LIMIT ? OFFSET ?",
                parameters,
            ).fetchall()
        return [self._event(row) for row in rows]

    def count_events(
        self,
        start_at: Optional[datetime] = None,
        end_at: Optional[datetime] = None,
    ) -> int:
        clauses: List[str] = []
        parameters: List[object] = []
        if start_at is not None:
            clauses.append("(end_at > ? OR (end_at = start_at AND start_at >= ?))")
            encoded_start = encode_datetime(start_at)
            parameters.extend((encoded_start, encoded_start))
        if end_at is not None:
            clauses.append("start_at < ?")
            parameters.append(encode_datetime(end_at))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.connect() as connection:
            row = connection.execute(
                f"SELECT COUNT(*) AS count FROM events {where}",
                parameters,
            ).fetchone()
        assert row is not None
        return int(row["count"])

    def get_event(self, event_id: int) -> ScheduleEvent:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if row is None:
            raise RecordNotFoundError(f"Event {event_id} was not found")
        return self._event(row)

    def create_event(self, create: EventCreate, now: datetime) -> ScheduleEvent:
        timestamp = encode_datetime(now)
        with self.connect() as connection, connection:
            cursor = connection.execute(
                """
                INSERT INTO events(
                    connection_id, external_id, title, detail, start_at, end_at,
                    source, external_url, created_at, updated_at
                ) VALUES(NULL, NULL, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    create.title,
                    create.detail,
                    encode_datetime(create.start_at),
                    encode_datetime(create.end_at),
                    create.source,
                    create.external_url,
                    timestamp,
                    timestamp,
                ),
            )
            row = connection.execute("SELECT * FROM events WHERE id = ?", (cursor.lastrowid,)).fetchone()
        assert row is not None
        return self._event(row)

    def update_event(self, event_id: int, update: EventUpdate, now: datetime) -> ScheduleEvent:
        with self.connect() as connection, connection:
            current = connection.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            if current is None:
                raise RecordNotFoundError(f"Event {event_id} was not found")
            if current["connection_id"] is not None:
                raise RecordConflictError("Synced events are read-only; edit them at their source")

            values = update.model_dump(exclude_unset=True)
            resulting_start = values.get("start_at") or decode_datetime(current["start_at"])
            resulting_end = values.get("end_at") or decode_datetime(current["end_at"])
            if resulting_end <= resulting_start:
                raise InvalidRecordError("endAt must be later than startAt")
            for key in ("start_at", "end_at"):
                if key in values:
                    values[key] = encode_datetime(values[key])
            values["updated_at"] = encode_datetime(now)
            assignments = ", ".join(f"{name} = ?" for name in values)
            connection.execute(
                f"UPDATE events SET {assignments} WHERE id = ?",
                [*values.values(), event_id],
            )
            row = connection.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        assert row is not None
        return self._event(row)

    def delete_event(self, event_id: int) -> None:
        with self.connect() as connection, connection:
            current = connection.execute(
                "SELECT connection_id FROM events WHERE id = ?", (event_id,)
            ).fetchone()
            if current is None:
                raise RecordNotFoundError(f"Event {event_id} was not found")
            if current["connection_id"] is not None:
                raise RecordConflictError("Synced events are read-only; delete their connection instead")
            connection.execute("DELETE FROM events WHERE id = ?", (event_id,))

    @staticmethod
    def _redacted_config(provider: ConnectionProvider, config: Dict[str, str]) -> Dict[str, str]:
        if provider == ConnectionProvider.GITHUB:
            return {"username": config["username"]}
        parsed = urlsplit(config["url"])
        port = f":{parsed.port}" if parsed.port else ""
        return {"url": f"{parsed.scheme}://{parsed.hostname}{port}/…"}

    @classmethod
    def _connection(cls, row: sqlite3.Row) -> StoredConnection:
        provider = ConnectionProvider(row["provider"])
        config = json.loads(row["config_json"])
        public = Connection(
            id=row["id"],
            provider=provider,
            state=ConnectionState(row["state"]),
            can_sync=bool(row["can_sync"]),
            last_synced_at=decode_datetime(row["last_synced_at"]),
            error=row["error"],
            account_label=row["account_label"],
            config=cls._redacted_config(provider, config),
        )
        return StoredConnection(public, config, row["sync_etag"])

    def list_connections(self) -> List[Connection]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM connections ORDER BY id ASC").fetchall()
        return [self._connection(row).public for row in rows]

    def get_connection(self, connection_id: int) -> StoredConnection:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM connections WHERE id = ?", (connection_id,)
            ).fetchone()
        if row is None:
            raise RecordNotFoundError(f"Connection {connection_id} was not found")
        return self._connection(row)

    def create_connection(
        self,
        create: ConnectionCreate,
        account_label: str,
        now: datetime,
    ) -> Connection:
        config = create.config.model_dump()
        config_json = json.dumps(config, sort_keys=True, separators=(",", ":"))
        config_key = hashlib.sha256(config_json.encode("utf-8")).hexdigest()
        timestamp = encode_datetime(now)
        try:
            with self.connect() as connection, connection:
                cursor = connection.execute(
                    """
                    INSERT INTO connections(
                        provider, state, can_sync, last_synced_at, error, account_label,
                        config_json, config_key, sync_etag, created_at, updated_at
                    ) VALUES(?, 'never_synced', 1, NULL, NULL, ?, ?, ?, NULL, ?, ?)
                    """,
                    (
                        create.provider.value,
                        account_label,
                        config_json,
                        config_key,
                        timestamp,
                        timestamp,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM connections WHERE id = ?", (cursor.lastrowid,)
                ).fetchone()
        except sqlite3.IntegrityError as error:
            raise RecordConflictError("That connection already exists") from error
        assert row is not None
        return self._connection(row).public

    def delete_connection(self, connection_id: int) -> None:
        with self.connect() as connection, connection:
            cursor = connection.execute("DELETE FROM connections WHERE id = ?", (connection_id,))
        if cursor.rowcount == 0:
            raise RecordNotFoundError(f"Connection {connection_id} was not found")

    def mark_connection_error(self, connection_id: int, message: str, now: datetime) -> Connection:
        with self.connect() as connection, connection:
            cursor = connection.execute(
                "UPDATE connections SET state = 'error', error = ?, updated_at = ? WHERE id = ?",
                (message[:500], encode_datetime(now), connection_id),
            )
            if cursor.rowcount == 0:
                raise RecordNotFoundError(f"Connection {connection_id} was not found")
        return self.get_connection(connection_id).public

    def complete_github_sync(
        self,
        connection_id: int,
        activities: Sequence[Mapping[str, object]],
        now: datetime,
        etag: Optional[str] = None,
    ) -> Connection:
        timestamp = encode_datetime(now)
        with self.connect() as connection, connection:
            for activity in activities:
                connection.execute(
                    """
                    INSERT INTO activities(
                        connection_id, external_id, app, icon, title, description,
                        occurred_at, external_url, status, category, featured,
                        created_at, updated_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(connection_id, external_id) DO UPDATE SET
                        app = excluded.app,
                        icon = excluded.icon,
                        title = excluded.title,
                        description = excluded.description,
                        occurred_at = excluded.occurred_at,
                        external_url = excluded.external_url,
                        status = excluded.status,
                        category = excluded.category,
                        featured = excluded.featured,
                        updated_at = excluded.updated_at
                    """,
                    (
                        connection_id,
                        activity["external_id"],
                        activity["app"],
                        activity["icon"],
                        activity["title"],
                        activity["description"],
                        encode_datetime(activity["occurred_at"]),
                        activity.get("external_url"),
                        activity.get("status"),
                        activity["category"],
                        int(activity["featured"]),
                        timestamp,
                        timestamp,
                    ),
                )
            connection.execute(
                """
                UPDATE connections
                SET state = 'connected', error = NULL, last_synced_at = ?, updated_at = ?,
                    sync_etag = COALESCE(?, sync_etag)
                WHERE id = ?
                """,
                (timestamp, timestamp, etag, connection_id),
            )
        return self.get_connection(connection_id).public

    def complete_icalendar_sync(
        self,
        connection_id: int,
        events: Sequence[Mapping[str, object]],
        now: datetime,
    ) -> Connection:
        timestamp = encode_datetime(now)
        with self.connect() as connection, connection:
            connection.execute("DELETE FROM events WHERE connection_id = ?", (connection_id,))
            for event in events:
                connection.execute(
                    """
                    INSERT INTO events(
                        connection_id, external_id, title, detail, start_at, end_at,
                        source, external_url, created_at, updated_at
                    ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        connection_id,
                        event["external_id"],
                        event["title"],
                        event["detail"],
                        encode_datetime(event["start_at"]),
                        encode_datetime(event["end_at"]),
                        event["source"],
                        event.get("external_url"),
                        timestamp,
                        timestamp,
                    ),
                )
            connection.execute(
                """
                UPDATE connections
                SET state = 'connected', error = NULL, last_synced_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (timestamp, timestamp, connection_id),
            )
        return self.get_connection(connection_id).public

    @staticmethod
    def _activity(row: sqlite3.Row) -> AppActivity:
        return AppActivity(
            id=row["id"],
            app=row["app"],
            icon=AppIconName(row["icon"]),
            title=row["title"],
            description=row["description"],
            occurred_at=decode_datetime(row["occurred_at"]),
            external_url=row["external_url"],
        )

    def list_activities(self, limit: int = 50) -> List[AppActivity]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM activities ORDER BY occurred_at DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._activity(row) for row in rows]
