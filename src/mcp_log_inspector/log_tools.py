"""Log discovery, regex error search with context windows, and filtered tail reading."""

from __future__ import annotations

import os
import re
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from mcp_log_inspector.sanitizer import sanitize_text

DEFAULT_EXTENSIONS = {".log", ".out", ".txt"}
SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "target",
    "dist",
    "build",
}
PRIORITY_LOG_DIR_PARTS = {"logs", "log", "var"}

DEFAULT_ERROR_PATTERN = (
    r"\b(?:ERROR|CRITICAL|FATAL|Exception|panic)\b"
    r"|Traceback\s*\(most recent call last\)"
    r"|^\s*panic:"
)


class ListLogFilesInput(BaseModel):
    """Validated parameters for list_log_files."""

    directory: str = Field(default=".", description="Root directory to scan for log files.")
    max_depth: int = Field(default=5, ge=0, le=15, description="Maximum directory recursion depth.")
    include_txt: bool = Field(default=True, description="Include .txt files alongside .log and .out.")
    limit: int = Field(default=100, ge=1, le=500, description="Maximum number of files to return.")


class SearchErrorsInput(BaseModel):
    """Validated parameters for search_errors."""

    file_path: str = Field(..., min_length=1, description="Path to the log file to inspect.")
    pattern: str | None = Field(
        default=None,
        description="Optional custom regex pattern. Defaults to ERROR/CRITICAL/Exception/Traceback/panic.",
    )
    context_lines: int = Field(
        default=5,
        ge=0,
        le=50,
        description="Number of context lines to include before and after each match.",
    )
    max_matches: int = Field(
        default=50,
        ge=1,
        le=200,
        description="Maximum number of error matches to include in the response.",
    )
    case_sensitive: bool = Field(default=False, description="Whether regex matching is case-sensitive.")


class TailLogInput(BaseModel):
    """Validated parameters for tail_log."""

    file_path: str = Field(..., min_length=1, description="Path to the log file.")
    lines: int = Field(default=100, ge=1, le=1000, description="Number of trailing lines to return.")
    level: str | None = Field(
        default=None,
        description="Optional log level filter (e.g. ERROR, WARNING, INFO, DEBUG, CRITICAL).",
    )
    keyword: str | None = Field(
        default=None,
        description="Optional case-insensitive keyword filter applied before taking trailing lines.",
    )


def get_workspace_root() -> Path | None:
    """Return optional workspace root confinement directory from MCP_LOG_ROOT."""
    raw = os.getenv("MCP_LOG_ROOT", "").strip()
    if not raw:
        return None
    return Path(raw).expanduser().resolve()


def resolve_safe_path(raw_path: str, must_exist: bool = True) -> Path:
    """Resolve a path and enforce MCP_LOG_ROOT confinement when configured."""
    root = get_workspace_root()
    candidate = Path(raw_path).expanduser()
    if not candidate.is_absolute():
        base = root or Path.cwd()
        candidate = base / candidate
    resolved = candidate.resolve()

    if root is not None:
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise ValueError(
                f"Access denied: path '{resolved}' is outside configured MCP_LOG_ROOT '{root}'."
            ) from exc

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Path not found: '{resolved}'")
    return resolved


def _format_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} B" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{num_bytes} B"


def list_log_files(params: ListLogFilesInput) -> dict[str, Any]:
    """Scan directory for .log, .out, and .txt files and return metadata sorted by mtime desc."""
    root_dir = resolve_safe_path(params.directory, must_exist=True)
    if not root_dir.is_dir():
        raise NotADirectoryError(f"Expected a directory, got file: '{root_dir}'")

    allowed_exts = {".log", ".out"}
    if params.include_txt:
        allowed_exts.add(".txt")

    discovered: list[dict[str, Any]] = []

    for current_root, dirs, files in os.walk(root_dir, followlinks=False):
        cur_path = Path(current_root)
        rel_parts = cur_path.relative_to(root_dir).parts
        depth = len(rel_parts)

        # Prune skipped directories and enforce max_depth.
        if depth >= params.max_depth:
            dirs[:] = []
        else:
            dirs[:] = [
                d for d in dirs
                if d.lower() not in SKIP_DIR_NAMES and not (cur_path / d).is_symlink()
            ]

        in_priority_dir = any(part.lower() in PRIORITY_LOG_DIR_PARTS for part in rel_parts)

        for fname in files:
            fpath = cur_path / fname
            if fpath.is_symlink():
                continue
            if fpath.suffix.lower() not in allowed_exts:
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue

            discovered.append(
                {
                    "path": str(fpath),
                    "relative_path": fpath.relative_to(root_dir).as_posix(),
                    "size_bytes": st.st_size,
                    "size_human": _format_size(st.st_size),
                    "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    "mtime_epoch": st.st_mtime,
                    "in_log_dir": in_priority_dir,
                }
            )

    # Sort newest first; break ties by log-directory priority and relative path.
    discovered.sort(key=lambda item: (-item["mtime_epoch"], not item["in_log_dir"], item["relative_path"]))
    total_found = len(discovered)
    items = discovered[: params.limit]
    for item in items:
        item.pop("mtime_epoch", None)

    return {
        "directory": str(root_dir),
        "total_found": total_found,
        "returned": len(items),
        "truncated": total_found > len(items),
        "files": items,
    }


def search_errors(params: SearchErrorsInput) -> dict[str, Any]:
    """Search a log file for error patterns and return merged context windows with secrets redacted."""
    fpath = resolve_safe_path(params.file_path, must_exist=True)
    if not fpath.is_file():
        raise IsADirectoryError(f"Expected a file, got directory: '{fpath}'")

    raw_pattern = params.pattern or DEFAULT_ERROR_PATTERN
    flags = 0 if params.case_sensitive else re.IGNORECASE
    try:
        regex = re.compile(raw_pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression {raw_pattern!r}: {exc}") from exc

    with fpath.open("r", encoding="utf-8", errors="replace") as fh:
        all_lines = fh.read().splitlines()

    match_indices: list[int] = [
        idx for idx, line in enumerate(all_lines) if regex.search(line)
    ]

    total_matches = len(match_indices)
    truncated = total_matches > params.max_matches
    selected_indices = match_indices[: params.max_matches]
    match_set = set(selected_indices)

    # Build and merge overlapping [start, end] context intervals.
    intervals: list[list[int]] = []
    n_lines = len(all_lines)
    for idx in selected_indices:
        start = max(0, idx - params.context_lines)
        end = min(n_lines - 1, idx + params.context_lines)
        if intervals and start <= intervals[-1][1] + 1:
            intervals[-1][1] = max(intervals[-1][1], end)
        else:
            intervals.append([start, end])

    blocks: list[dict[str, Any]] = []
    for start, end in intervals:
        block_lines = [
            {
                "line_number": i + 1,
                "is_match": i in match_set,
                "text": sanitize_text(all_lines[i]),
            }
            for i in range(start, end + 1)
        ]
        blocks.append(
            {
                "start_line": start + 1,
                "end_line": end + 1,
                "lines": block_lines,
            }
        )

    return {
        "file_path": str(fpath),
        "pattern": raw_pattern,
        "context_lines": params.context_lines,
        "total_lines_in_file": n_lines,
        "total_matches": total_matches,
        "returned_matches": len(selected_indices),
        "truncated": truncated,
        "blocks": blocks,
    }


def tail_log(params: TailLogInput) -> dict[str, Any]:
    """Return the last N lines of a log file, optionally filtered by level and/or keyword."""
    fpath = resolve_safe_path(params.file_path, must_exist=True)
    if not fpath.is_file():
        raise IsADirectoryError(f"Expected a file, got directory: '{fpath}'")

    level_re: re.Pattern[str] | None = None
    if params.level and params.level.strip():
        lvl = re.escape(params.level.strip())
        level_re = re.compile(rf"\b{lvl}\b", re.IGNORECASE)

    keyword_lower = params.keyword.strip().lower() if params.keyword and params.keyword.strip() else None

    tail_buf: deque[dict[str, Any]] = deque(maxlen=params.lines)
    total_lines = 0
    matched_lines = 0

    with fpath.open("r", encoding="utf-8", errors="replace") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            total_lines = idx
            line = raw_line.rstrip("\r\n")
            if level_re is not None and not level_re.search(line):
                continue
            if keyword_lower is not None and keyword_lower not in line.lower():
                continue
            matched_lines += 1
            tail_buf.append(
                {
                    "line_number": idx,
                    "text": sanitize_text(line),
                }
            )

    return {
        "file_path": str(fpath),
        "total_lines_in_file": total_lines,
        "matched_lines": matched_lines,
        "returned_lines": len(tail_buf),
        "filters": {
            "level": params.level,
            "keyword": params.keyword,
        },
        "lines": list(tail_buf),
    }
