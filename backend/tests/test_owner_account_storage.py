from __future__ import annotations

import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import pytest

from backend.database import (
    Database,
    InvalidRecordError,
    RecordConflictError,
)
from backend.migrations import (
    V2_TABLES,
    V3_TABLES,
    downgrade_v3_to_v2,
    upgrade_v1_to_v2,
    upgrade_v2_to_v3,
)


NOW = datetime(2026, 7, 22, 18, 30, tzinfo=timezone.utc)


def test_v2_upgrade_and_v3_downgrade_preserve_earlier_schema(tmp_path: Path) -> None:
    database = Database(tmp_path / "owner-migration.sqlite3")
    database.path.parent.mkdir(parents=True, exist_ok=True)

    with database.connect() as connection:
        database._create_schema(connection, NOW, "UTC")
        upgrade_v1_to_v2(connection)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2

        upgrade_v2_to_v3(connection)
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert V2_TABLES.issubset(tables)
        assert V3_TABLES.issubset(tables)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 3

        downgrade_v3_to_v2(connection)
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert V2_TABLES.issubset(tables)
        assert tables.isdisjoint(V3_TABLES)
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 2
        assert connection.execute(
            "SELECT name FROM profile WHERE id = 1"
        ).fetchone()[0] == "Local User"


def test_owner_account_round_trip_normalizes_identity_and_hides_hash(
    tmp_path: Path,
) -> None:
    database = Database(tmp_path / "owner.sqlite3")
    database.initialize(NOW)

    assert database.ready() is True
    assert database.has_owner_account() is False
    assert database.get_owner_account() is None

    account = database.create_owner_account(
        email="  Owner@Example.TEST  ",
        username="  Bryce  ",
        password_hash="pbkdf2_sha256$test-hash",
        now=NOW,
    )

    assert account.user_id == 1
    assert account.email == "owner@example.test"
    assert account.username == "Bryce"
    assert account.password_hash == "pbkdf2_sha256$test-hash"
    assert account.created_at == NOW
    assert account.updated_at == NOW
    assert "test-hash" not in repr(account)
    assert database.has_owner_account() is True
    assert database.get_owner_account() == account
    assert database.get_owner_account_by_email("OWNER@example.test") == account
    assert database.get_owner_account_by_email("someone@example.test") is None
    assert database.get_profile().name == "Local User"


@pytest.mark.parametrize(
    ("email", "username", "password_hash"),
    [
        ("   ", "Bryce", "hash"),
        ("owner@example.test", "   ", "hash"),
        ("owner@example.test", "Bryce", ""),
    ],
)
def test_owner_account_rejects_empty_fields(
    tmp_path: Path,
    email: str,
    username: str,
    password_hash: str,
) -> None:
    database = Database(tmp_path / "owner-invalid.sqlite3")
    database.initialize(NOW)

    with pytest.raises(InvalidRecordError):
        database.create_owner_account(
            email=email,
            username=username,
            password_hash=password_hash,
            now=NOW,
        )

    assert database.has_owner_account() is False


def test_only_one_owner_can_be_created_by_concurrent_callers(tmp_path: Path) -> None:
    database = Database(tmp_path / "owner-race.sqlite3")
    database.initialize(NOW)
    ready = threading.Barrier(2)

    def create(suffix: str) -> str:
        ready.wait(timeout=2)
        try:
            account = database.create_owner_account(
                email=f"owner-{suffix}@example.test",
                username=f"Owner {suffix}",
                password_hash=f"hash-{suffix}",
                now=NOW,
            )
            return account.email
        except RecordConflictError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(create, ("one", "two")))

    assert results.count("conflict") == 1
    assert len(set(results) - {"conflict"}) == 1
    assert database.has_owner_account() is True
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM owner_accounts").fetchone()[0] == 1


def test_v3_upgrade_is_safe_when_two_processes_observe_v2(tmp_path: Path) -> None:
    database = Database(tmp_path / "owner-migration-race.sqlite3")
    database.path.parent.mkdir(parents=True, exist_ok=True)
    with database.connect() as connection:
        database._create_schema(connection, NOW, "UTC")
        upgrade_v1_to_v2(connection)

    ready = threading.Barrier(2)

    def migrate() -> str:
        connection = sqlite3.connect(str(database.path), timeout=5)
        try:
            ready.wait(timeout=2)
            upgrade_v2_to_v3(connection)
            return "ok"
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: migrate(), range(2)))

    assert results == ["ok", "ok"]
    with database.connect() as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 3
        assert connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'owner_accounts'"
        ).fetchone()[0] == 1


def test_singleton_and_foreign_key_constraints_are_enforced(tmp_path: Path) -> None:
    database = Database(tmp_path / "owner-constraints.sqlite3")
    database.initialize(NOW)

    with database.connect() as connection, connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO owner_accounts(
                    user_id, email, username, password_hash, created_at, updated_at
                ) VALUES(2, 'other@example.test', 'Other', 'hash', ?, ?)
                """,
                (NOW.isoformat(), NOW.isoformat()),
            )
