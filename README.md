# mcp-log-inspector

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![MCP SDK](https://img.shields.io/badge/MCP-FastMCP-10B981)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A security-hardened **Model Context Protocol (MCP)** server written in Python that gives AI agents (**Claude Desktop**, **Cursor**, **Cline**, **Google Antigravity**) fast, read-only access to local project logs and SQLite databases—without overflowing the context window or leaking secrets.

---

## Features

- **Context-Window-Friendly Log Analysis**:
  - `list_log_files`: Recursively discovers `.log`, `.out`, and `.txt` files (prioritizing `logs/`, `var/log/`, etc., while skipping `.git`, `.venv`, `node_modules`, `__pycache__`) with file sizes and timestamps.
  - `search_errors`: Searches logs using regex (`ERROR`, `CRITICAL`, `FATAL`, `Exception`, `Traceback`, `panic`, or a custom pattern) and returns only the matched lines plus configurable `context_lines` (default `5`), automatically merging overlapping windows.
  - `tail_log`: Efficiently retrieves the last `N` lines of a log file with optional `level` and `keyword` filters applied prior to tailing.
- **Strictly Read-Only SQLite Debugging**:
  - `inspect_sqlite_schema`: Inspects tables, views, DDL, columns, primary keys, indexes, and row counts.
  - `query_sqlite_readonly`: Executes `SELECT` / `WITH ... SELECT` queries protected by four layers: SQL AST/token validation, `file:...?mode=ro` URI opening, `PRAGMA query_only = ON`, and SQLite C-level `set_authorizer` blocking all `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, and write `PRAGMA` statements.
- **Built-In Security Sanitizer (`[REDACTED]`)**:
  - Automatically masks `Bearer`/`Basic` tokens, OpenAI/Anthropic/GitHub/AWS/Google/Slack keys, JWTs, `password`/`secret`/`api_key`/`token` pairs, DB URI credentials, and email addresses before returning any log excerpt or SQLite row to the LLM.
- **Optional Workspace Confinement (`MCP_LOG_ROOT`)**:
  - Restricts all file and database reads to a specific project root when configured.

---

## Installation

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

---

## Available MCP Tools & Resources

### Tools
| Tool | Key Parameters | Purpose |
|---|---|---|
| `list_log_files` | `directory="."`, `max_depth=5`, `include_txt=True`, `limit=100` | Discover log files with size & mtime |
| `search_errors` | `file_path`, `pattern=None`, `context_lines=5`, `max_matches=50` | Regex error search with merged context windows |
| `tail_log` | `file_path`, `lines=100`, `level=None`, `keyword=None` | Filtered trailing lines from a log |
| `inspect_sqlite_schema` | `db_path` | Read-only schema, DDL, indexes & row counts |
| `query_sqlite_readonly` | `db_path`, `query`, `limit=100` | Guarded read-only `SELECT` query execution |

### Resources
- `logs://recent` — Recently modified log files in the workspace
- `inspector://capabilities` — Active security policy and tool summary

---

## Usage Examples (Agent Prompts)

- *"Use `list_log_files` in `logs/` to find the newest backend log, then run `search_errors` with `context_lines=5` to see why payments failed."*
- *"Tail the last 50 `ERROR` lines containing `timeout` from `logs/worker.log`."*
- *"Inspect the schema of `data/app.sqlite` and run a read-only `SELECT` on the last 20 failed jobs."*

---

## Client Configuration (JSON Snippets)

> Replace `/absolute/path/to/mcp-log-inspector` and `/absolute/path/to/your/project` with your actual paths. On Windows, point `command` to `...\\mcp-log-inspector\\.venv\\Scripts\\mcp-log-inspector.exe` (or `python.exe` with `-m mcp_log_inspector.server`).

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "mcp-log-inspector": {
      "command": "/absolute/path/to/mcp-log-inspector/.venv/bin/mcp-log-inspector",
      "args": ["--root", "/absolute/path/to/your/project"],
      "env": {
        "MCP_LOG_ROOT": "/absolute/path/to/your/project"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "mcp-log-inspector": {
      "command": "/absolute/path/to/mcp-log-inspector/.venv/bin/python",
      "args": ["-m", "mcp_log_inspector.server", "--root", "${workspaceFolder}"]
    }
  }
}
```

### Cline (`cline_mcp_settings.json`)

```json
{
  "mcpServers": {
    "mcp-log-inspector": {
      "command": "D:\\Suraev\\Downloads\\dla_github\\mcp-log-inspector\\.venv\\Scripts\\mcp-log-inspector.exe",
      "args": ["--root", "D:\\path\\to\\your\\project"],
      "disabled": false,
      "autoApprove": [
        "list_log_files",
        "search_errors",
        "tail_log",
        "inspect_sqlite_schema",
        "query_sqlite_readonly"
      ]
    }
  }
}
```

---

## Testing & Local Inspection

Run the full `pytest` suite:

```bash
pytest -v
```

Launch the interactive **MCP Inspector** UI locally via the official `mcp` CLI:

```bash
mcp dev src/mcp_log_inspector/server.py
```

---

## License

MIT License — see [LICENSE](LICENSE) for details.
