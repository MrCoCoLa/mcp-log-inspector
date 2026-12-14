"""Read-only SQLite schema inspection and guarded SELECT query execution."""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from mcp_log_inspector.log_tools import resolve_safe_path
from mcp_log_inspector.sanitizer import sanitize_text, sanitize_value

_FORBIDDEN_SQL_RE = re.compile(
    r"\b("
    r"INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|"
    r"ATTACH|DETACH|VACUUM|REINDEX|PRAGMA|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE"
    r")\b",
    re.IGNORECASE,
)

_ALLOWED_AUTHORIZER_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
}
if hasattr(sqlite3, "SQLITE_RECURSIVE"):
    _ALLOWED_AUTHORIZER_ACTIONS.add(sqlite3.SQLITE_RECURSIVE)


class InspectSQLiteSchemaInput(BaseModel):
    """Validated parameters for inspect_sqlite_schema."""

    db_path: str = Field(..., min_length=1, description="Path to the SQLite .sqlite / .db file.")


class QuerySQLiteReadOnlyInput(BaseModel):
    """Validated parameters for query_sqlite_readonly."""

    db_path: str = Field(..., min_length=1, description="Path to the SQLite .sqlite / .db file.")
    query: str = Field(..., min_length=1, description="Read-only SELECT (or WITH ... SELECT) SQL query.")
    limit: int = Field(
        default=100,
        ge=1,
        le=500,
        description="Maximum number of rows returned to protect context window size.",
    )


def _strip_sql_literals_and_comments(sql: str) -> str:
    """Remove SQL string literals and comments for safe keyword/statement inspection."""
    out: list[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # Line comment -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            i += 2
            while i + 1 < n and not (sql[i] == "*" and sql[i + 1] == "/"):
                i += 1
            i += 2
            out.append(" ")
            continue
        # Single- or double-quoted literal
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" '' ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def validate_readonly_sql(query: str) -> str:
    """Validate that a SQL string is a single read-only SELECT statement."""
    cleaned = query.strip()
    if not cleaned:
        raise ValueError("SQL query must not be empty.")

    stripped = _strip_sql_literals_and_comments(cleaned).strip()
    if not stripped:
        raise ValueError("SQL query contains no executable tokens.")

    # Allow at most a single trailing semicolon.
    no_trailing_semi = stripped.rstrip()
    if no_trailing_semi.endswith(";"):
        no_trailing_semi = no_trailing_semi[:-1].rstrip()
    if ";" in no_trailing_semi:
        raise ValueError("Multiple SQL statements are not allowed in read-only mode.")

    forbidden = _FORBIDDEN_SQL_RE.search(no_trailing_semi)
    if forbidden:
        raise ValueError(
            f"Read-only violation: SQL keyword '{forbidden.group(1).upper()}' is strictly forbidden."
        )

    upper_tokens = no_trailing_semi.lstrip("(").strip().upper()
    if not (
        upper_tokens.startswith("SELECT")
        or upper_tokens.startswith("WITH")
        or upper_tokens.startswith("EXPLAIN QUERY PLAN SELECT")
    ):
        raise ValueError("Only SELECT (or WITH ... SELECT) queries are permitted.")

    return cleaned.rstrip().rstrip(";").strip()


def _readonly_authorizer(
    action_code: int,
    arg1: str | None,
    arg2: str | None,
    db_name: str | None,
    trigger_name: str | None,
) -> int:
    """SQLite C-level authorizer permitting strictly read-only SELECT operations."""
    if action_code == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() == "load_extension":
        return sqlite3.SQLITE_DENY
    if action_code in _ALLOWED_AUTHORIZER_ACTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _open_readonly_connection(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite database file not found: '{db_path}'")
    uri = f"{db_path.as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def inspect_sqlite_schema(params: InspectSQLiteSchemaInput) -> dict[str, Any]:
    """Inspect tables, views, columns, indexes, and row counts in read-only mode."""
    db_path = resolve_safe_path(params.db_path, must_exist=True)
    conn = _open_readonly_connection(db_path)
    try:
        conn.execute("PRAGMA query_only = ON")
        cur = conn.cursor()
        cur.execute(
            """
            SELECT name, type, sql
            FROM sqlite_master
            WHERE type IN ('table', 'view')
              AND name NOT LIKE 'sqlite_%'
            ORDER BY type, name
            """
        )
        objects = cur.fetchall()

        tables: list[dict[str, Any]] = []
        for obj in objects:
            name = str(obj["name"])
            obj_type = str(obj["type"])
            ddl = sanitize_text(str(obj["sql"] or ""))
            safe_ident = '"' + name.replace('"', '""') + '"'

            cols_cur = conn.execute(f"PRAGMA table_info({safe_ident})")
            columns = [
                {
                    "name": row["name"],
                    "type": row["type"] or "ANY",
                    "not_null": bool(row["notnull"]),
                    "primary_key": bool(row["pk"]),
                    "default": sanitize_value(row["dflt_value"]),
                }
                for row in cols_cur.fetchall()
            ]

            indexes: list[dict[str, Any]] = []
            if obj_type == "table":
                idx_cur = conn.execute(f"PRAGMA index_list({safe_ident})")
                indexes = [
                    {
                        "name": row["name"],
                        "unique": bool(row["unique"]),
                    }
                    for row in idx_cur.fetchall()
                ]

            row_count: int | None = None
            try:
                cnt_row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {safe_ident}").fetchone()
                row_count = int(cnt_row["cnt"]) if cnt_row is not None else None
            except sqlite3.Error:
                row_count = None

            tables.append(
                {
                    "name": name,
                    "type": obj_type,
                    "row_count": row_count,
                    "columns": columns,
                    "indexes": indexes,
                    "ddl": ddl,
                }
            )

        return {
            "db_path": str(db_path),
            "read_only": True,
            "table_count": len(tables),
            "tables": tables,
        }
    finally:
        conn.close()


def query_sqlite_readonly(params: QuerySQLiteReadOnlyInput) -> dict[str, Any]:
    """Execute a read-only SELECT query with SQL validation, mode=ro, authorizer, and sanitization."""
    validated_sql = validate_readonly_sql(params.query)
    db_path = resolve_safe_path(params.db_path, must_exist=True)

    conn = _open_readonly_connection(db_path)
    try:
        conn.execute("PRAGMA query_only = ON")
        conn.set_authorizer(_readonly_authorizer)

        cur = conn.execute(validated_sql)
        col_names = [desc[0] for desc in (cur.description or [])]
        fetched = cur.fetchmany(params.limit + 1)
        truncated = len(fetched) > params.limit
        rows_slice = fetched[: params.limit]

        sanitized_rows: list[dict[str, Any]] = []
        for row in rows_slice:
            raw_dict = {col: row[idx] for idx, col in enumerate(col_names)}
            sanitized_rows.append(sanitize_value(raw_dict))

        return {
            "db_path": str(db_path),
            "read_only": True,
            "columns": col_names,
            "returned_rows": len(sanitized_rows),
            "truncated": truncated,
            "rows": sanitized_rows,
        }
    finally:
        conn.close()
