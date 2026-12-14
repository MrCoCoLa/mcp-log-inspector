# Architecture & Implementation Plan: `mcp-log-inspector`

## 1. Overview
`mcp-log-inspector` is a focused **Model Context Protocol (MCP)** server written in Python. It equips AI coding assistants (Cursor, Claude Desktop, Cline, Google Antigravity) with fast, context-window-friendly, and security-hardened access to local project log files and SQLite databases for debugging, traceback analysis, and schema/data inspection.

---

## 2. Technology Stack & Dependencies

| Package | Purpose |
|---|---|
| **`mcp`** (`mcp>=2.0.0`) | Official Python MCP SDK providing `MCPServer` (FastMCP v2), stdio/HTTP transports, tool schemas, and MCP resources |
| **`pydantic`** (`pydantic>=2.9.0`) | Strict input parameter validation, bounds enforcement (`context_lines`, `limit`), and typed responses |
| **`pytest`** & **`pytest-asyncio`** | Unit and async MCP server tests covering error context extraction, secret redaction, and SQLite write blocking |

Standard library modules (`sqlite3`, `re`, `pathlib`, `collections`, `datetime`, `os`) handle log traversal, streaming tail reads, regex error matching, and read-only SQLite inspection without extra runtime bloat.

---

## 3. Project Structure

```text
mcp-log-inspector/
├── PLAN.md
├── README.md
├── LICENSE
├── .gitignore
├── pyproject.toml
├── requirements.txt
├── src/
│   └── mcp_log_inspector/
│       ├── __init__.py
│       ├── sanitizer.py       # Regex-based secret, token, password, DB URI & email redaction
│       ├── log_tools.py       # list_log_files, search_errors (with context), tail_log (filtered)
│       ├── sqlite_tools.py    # inspect_sqlite_schema, query_sqlite_readonly (mode=ro + authorizer)
│       └── server.py          # MCPServer (FastMCP v2) exposing tools, resources, and CLI entrypoint
└── tests/
    ├── test_sanitizer.py      # Secret redaction unit tests
    ├── test_logs.py           # Log discovery, error context windows, and tail filtering tests
    ├── test_sqlite.py         # Schema inspection, SELECT queries, and write-blocking tests
    └── test_mcp_server.py     # End-to-end FastMCP tool & resource invocation tests
```

---

## 4. MCP Tools & Resources

### Tools
1. **`list_log_files`**: Recursively scans a target directory (default: `.` or `MCP_LOG_ROOT`) for `.log`, `.out`, and `.txt` files (prioritizing `logs/`, `var/log/`, etc., while skipping `.git`, `.venv`, `node_modules`, `__pycache__`), returning paths, byte sizes, and last-modified timestamps sorted newest-first.
2. **`search_errors`**: Scans a log file for error patterns (`ERROR`, `CRITICAL`, `FATAL`, `Exception`, `Traceback`, `panic`, or custom regex), returning matched lines with configurable `context_lines` (default `5`) before and after, merging overlapping windows and capping `max_matches` to protect the LLM context window.
3. **`tail_log`**: Efficiently returns the last `N` lines of a log file with optional `level` (`ERROR`, `WARNING`, `INFO`, `DEBUG`, etc.) and `keyword` filters applied prior to tail slicing.
4. **`inspect_sqlite_schema`**: Opens `.sqlite` / `.db` databases strictly in `mode=ro` URI mode and returns table/view DDL, columns, primary keys, indexes, and row counts.
5. **`query_sqlite_readonly`**: Executes read-only `SELECT` / `WITH ... SELECT` queries enforced via SQL statement validation, `file:...?mode=ro`, `PRAGMA query_only = ON`, and `sqlite3.Connection.set_authorizer` (explicitly rejecting `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, and write `PRAGMA` statements).

### Resources
- `logs://recent`: Quick summary resource of recently modified log files in the configured workspace root.
- `inspector://capabilities`: Machine-readable overview of available tools, redaction rules, and read-only guarantees.

---

## 5. Security Sanitizer Guarantees
Before any log excerpt, error snippet, or SQLite row leaves the server, `sanitizer.py` redacts:
- Authorization tokens (`Bearer ...`, `Basic ...`)
- Provider API keys (`sk-...`, `sk-proj-...`, `sk-ant-...`, `ghp_...`, `gho_...`, `github_pat_...`, `AKIA...`, `AIza...`, `xoxb-...`)
- JWTs (`eyJ...`)
- Key-value / JSON secrets (`password`, `passwd`, `secret`, `api_key`, `access_token`, `refresh_token`, `token`, `private_key`)
- Credentials embedded in URLs (`scheme://user:password@host`)
- Email addresses (`user@example.com` -> `[REDACTED]`)
