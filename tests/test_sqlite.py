"""Unit tests for read-only SQLite schema inspection, SELECT queries, and write blocking."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from mcp_log_inspector.sanitizer import REDACTED
from mcp_log_inspector.sqlite_tools import (
    InspectSQLiteSchemaInput,
    QuerySQLiteReadOnlyInput,
    inspect_sqlite_schema,
    query_sqlite_readonly,
)


def _create_sample_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            api_token TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO users (username, email, api_token) VALUES (?, ?, ?)",
        ("alice", "alice@example.com", "sk-live-secret1234567890"),
    )
    conn.commit()
    conn.close()


def test_inspect_sqlite_schema(tmp_path: Path):
    db_file = tmp_path / "app.sqlite"
    _create_sample_db(db_file)

    schema = inspect_sqlite_schema(InspectSQLiteSchemaInput(db_path=str(db_file)))
    assert schema["read_only"] is True
    assert schema["table_count"] == 1
    tbl = schema["tables"][0]
    assert tbl["name"] == "users"
    assert tbl["row_count"] == 1
    col_names = [c["name"] for c in tbl["columns"]]
    assert col_names == ["id", "username", "email", "api_token"]


def test_query_sqlite_readonly_select_sanitizes_rows(tmp_path: Path):
    db_file = tmp_path / "app.db"
    _create_sample_db(db_file)

    res = query_sqlite_readonly(
        QuerySQLiteReadOnlyInput(
            db_path=str(db_file),
            query="SELECT id, username, email, api_token FROM users",
        )
    )
    assert res["read_only"] is True
    assert res["returned_rows"] == 1
    row = res["rows"][0]
    assert row["username"] == "alice"
    assert row["email"] == REDACTED
    assert row["api_token"] == REDACTED


@pytest.mark.parametrize(
    "malicious_sql",
    [
        "DROP TABLE users",
        "INSERT INTO users (username, email, api_token) VALUES ('x', 'x@y.com', 't')",
        "UPDATE users SET username = 'hacked'",
        "DELETE FROM users",
        "ALTER TABLE users ADD COLUMN role TEXT",
        "CREATE TABLE evil (id INT)",
        "PRAGMA writable_schema = ON",
        "ATTACH DATABASE ':memory:' AS extra",
        "SELECT * FROM users; DROP TABLE users",
        "WITH cte AS (SELECT 1) DELETE FROM users",
    ],
)
def test_blocks_all_sqlite_mutations_and_ddl(tmp_path: Path, malicious_sql: str):
    db_file = tmp_path / "app.db"
    _create_sample_db(db_file)

    with pytest.raises(ValueError):
        query_sqlite_readonly(QuerySQLiteReadOnlyInput(db_path=str(db_file), query=malicious_sql))

    # Confirm database remained completely intact.
    check = query_sqlite_readonly(
        QuerySQLiteReadOnlyInput(db_path=str(db_file), query="SELECT COUNT(*) AS cnt FROM users")
    )
    assert check["rows"][0]["cnt"] == 1
