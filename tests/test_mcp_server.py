"""Integration tests verifying FastMCP tool registration, calls, and resources."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from mcp_log_inspector.sanitizer import REDACTED
from mcp_log_inspector.server import mcp


async def test_mcp_lists_expected_tools_and_resources():
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert {
        "list_log_files",
        "search_errors",
        "tail_log",
        "inspect_sqlite_schema",
        "query_sqlite_readonly",
    }.issubset(tool_names)

    resources = await mcp.list_resources()
    uris = {str(r.uri) for r in resources}
    assert "logs://recent" in uris
    assert "inspector://capabilities" in uris


def _extract_payload(call_result) -> dict:
    if getattr(call_result, "structuredContent", None) is not None:
        return call_result.structuredContent
    return json.loads(call_result.content[0].text)


async def test_mcp_call_tools_end_to_end(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MCP_LOG_ROOT", str(tmp_path))

    log_path = tmp_path / "server.log"
    log_path.write_text(
        "INFO ok\nERROR failed auth token=ghp_SecretToken1234567890\nINFO recovered\n",
        encoding="utf-8",
    )

    db_path = tmp_path / "data.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, detail TEXT)")
    conn.execute("INSERT INTO events (detail) VALUES ('user admin@site.io failed')")
    conn.commit()
    conn.close()

    err_res = await mcp.call_tool(
        "search_errors",
        {"file_path": str(log_path), "context_lines": 1},
    )
    err_payload = _extract_payload(err_res)
    assert err_payload["total_matches"] == 1
    block_text = json.dumps(err_payload)
    assert "ghp_SecretToken1234567890" not in block_text
    assert REDACTED in block_text

    sql_res = await mcp.call_tool(
        "query_sqlite_readonly",
        {"db_path": str(db_path), "query": "SELECT id, detail FROM events"},
    )
    sql_payload = _extract_payload(sql_res)
    assert sql_payload["returned_rows"] == 1
    assert "admin@site.io" not in sql_payload["rows"][0]["detail"]
    assert REDACTED in sql_payload["rows"][0]["detail"]
