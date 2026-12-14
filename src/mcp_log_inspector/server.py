"""FastMCP server exposing log inspection and read-only SQLite debugging tools."""

from __future__ import annotations

import argparse
import json
import os
from typing import Any

from mcp.server.mcpserver import MCPServer

from mcp_log_inspector import __version__
from mcp_log_inspector.log_tools import (
    ListLogFilesInput,
    SearchErrorsInput,
    TailLogInput,
    list_log_files as _list_log_files,
    search_errors as _search_errors,
    tail_log as _tail_log,
)
from mcp_log_inspector.sqlite_tools import (
    InspectSQLiteSchemaInput,
    QuerySQLiteReadOnlyInput,
    inspect_sqlite_schema as _inspect_sqlite_schema,
    query_sqlite_readonly as _query_sqlite_readonly,
)

mcp = MCPServer(
    name="mcp-log-inspector",
    version=__version__,
    instructions=(
        "Read-only inspector for local project log files and SQLite databases. "
        "All returned text and database rows have API keys, tokens, passwords, and emails redacted."
    ),
)


@mcp.tool()
def list_log_files(
    directory: str = ".",
    max_depth: int = 5,
    include_txt: bool = True,
    limit: int = 100,
) -> dict[str, Any]:
    """Scan a directory for .log, .out, and .txt files and return sizes and modification timestamps."""
    params = ListLogFilesInput(
        directory=directory,
        max_depth=max_depth,
        include_txt=include_txt,
        limit=limit,
    )
    return _list_log_files(params)


@mcp.tool()
def search_errors(
    file_path: str,
    pattern: str | None = None,
    context_lines: int = 5,
    max_matches: int = 50,
    case_sensitive: bool = False,
) -> dict[str, Any]:
    """Search a log file for errors/tracebacks with N lines of surrounding context and secret redaction."""
    params = SearchErrorsInput(
        file_path=file_path,
        pattern=pattern,
        context_lines=context_lines,
        max_matches=max_matches,
        case_sensitive=case_sensitive,
    )
    return _search_errors(params)


@mcp.tool()
def tail_log(
    file_path: str,
    lines: int = 100,
    level: str | None = None,
    keyword: str | None = None,
) -> dict[str, Any]:
    """Return the last N lines of a log file, optionally filtered by log level or keyword (sanitized)."""
    params = TailLogInput(
        file_path=file_path,
        lines=lines,
        level=level,
        keyword=keyword,
    )
    return _tail_log(params)


@mcp.tool()
def inspect_sqlite_schema(db_path: str) -> dict[str, Any]:
    """Inspect tables, columns, indexes, DDL, and row counts of a local SQLite database in read-only mode."""
    params = InspectSQLiteSchemaInput(db_path=db_path)
    return _inspect_sqlite_schema(params)


@mcp.tool()
def query_sqlite_readonly(
    db_path: str,
    query: str,
    limit: int = 100,
) -> dict[str, Any]:
    """Execute a strictly read-only SELECT query against a SQLite database with automatic secret redaction."""
    params = QuerySQLiteReadOnlyInput(db_path=db_path, query=query, limit=limit)
    return _query_sqlite_readonly(params)


@mcp.resource("logs://recent")
def resource_recent_logs() -> str:
    """List recently modified log files inside the current workspace or MCP_LOG_ROOT."""
    result = _list_log_files(ListLogFilesInput(directory=".", max_depth=4, limit=25))
    return json.dumps(result, indent=2)


@mcp.resource("inspector://capabilities")
def resource_capabilities() -> str:
    """Describe mcp-log-inspector tools, secret redaction rules, and read-only SQLite protections."""
    info = {
        "name": "mcp-log-inspector",
        "version": __version__,
        "tools": [
            "list_log_files",
            "search_errors",
            "tail_log",
            "inspect_sqlite_schema",
            "query_sqlite_readonly",
        ],
        "security": {
            "secret_redaction": True,
            "redacted_marker": "[REDACTED]",
            "sqlite_mode": "ro",
            "sqlite_authorizer": "select_only",
            "workspace_root": os.getenv("MCP_LOG_ROOT") or None,
        },
    }
    return json.dumps(info, indent=2)


def main() -> None:
    """Run the mcp-log-inspector MCP server."""
    parser = argparse.ArgumentParser(description="Run mcp-log-inspector MCP server.")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport protocol (default: stdio)",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Optional root directory to confine log and SQLite file access (sets MCP_LOG_ROOT).",
    )
    args = parser.parse_args()

    if args.root:
        os.environ["MCP_LOG_ROOT"] = os.path.abspath(args.root)

    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
