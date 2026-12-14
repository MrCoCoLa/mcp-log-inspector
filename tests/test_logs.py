"""Unit tests for list_log_files, search_errors with context windows, and tail_log."""

from __future__ import annotations

from pathlib import Path

from mcp_log_inspector.log_tools import (
    ListLogFilesInput,
    SearchErrorsInput,
    TailLogInput,
    list_log_files,
    search_errors,
    tail_log,
)
from mcp_log_inspector.sanitizer import REDACTED


def test_list_log_files_discovers_and_skips_ignored_dirs(tmp_path: Path):
    (tmp_path / "logs").mkdir()
    app_log = tmp_path / "logs" / "app.log"
    app_log.write_text("2026-12-14 INFO started\n", encoding="utf-8")

    worker_out = tmp_path / "worker.out"
    worker_out.write_text("ok\n", encoding="utf-8")

    notes_txt = tmp_path / "notes.txt"
    notes_txt.write_text("debug note\n", encoding="utf-8")

    # Ignored directory & non-log extension
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "ignored.log").write_text("skip\n", encoding="utf-8")
    (tmp_path / "main.py").write_text("print('hi')\n", encoding="utf-8")

    res = list_log_files(ListLogFilesInput(directory=str(tmp_path)))
    rel_paths = {f["relative_path"] for f in res["files"]}

    assert rel_paths == {"logs/app.log", "worker.out", "notes.txt"}
    assert res["total_found"] == 3


def test_search_errors_captures_context_and_redacts_secrets(tmp_path: Path):
    log_file = tmp_path / "api.log"
    lines = [
        "line 1 INFO boot",
        "line 2 INFO loading config",
        "line 3 DEBUG connecting user=bob@example.com",
        "line 4 ERROR failed auth with Bearer secret_token_xyz123",
        "line 5 Traceback (most recent call last):",
        "line 6   File app.py line 10",
        "line 7 INFO retrying",
        "line 8 INFO healthy",
        "line 9 INFO request ok",
        "line 10 INFO idle",
        "line 11 INFO heartbeat",
        "line 12 CRITICAL database password=myDbPassword",
        "line 13 INFO shutdown",
    ]
    log_file.write_text("\n".join(lines), encoding="utf-8")

    # context_lines=1 -> ERROR (4) + Traceback (5) merge into lines 3..6; CRITICAL (12) -> 11..13
    res = search_errors(SearchErrorsInput(file_path=str(log_file), context_lines=1))

    assert res["total_matches"] == 3
    assert len(res["blocks"]) == 2

    first_block = res["blocks"][0]
    assert first_block["start_line"] == 3
    assert first_block["end_line"] == 6
    first_texts = "\n".join(item["text"] for item in first_block["lines"])
    assert "bob@example.com" not in first_texts
    assert "secret_token_xyz123" not in first_texts
    assert REDACTED in first_texts

    second_block = res["blocks"][1]
    assert second_block["start_line"] == 11
    assert second_block["end_line"] == 13
    second_texts = "\n".join(item["text"] for item in second_block["lines"])
    assert "myDbPassword" not in second_texts
    assert f"password={REDACTED}" in second_texts


def test_tail_log_filters_level_and_keyword(tmp_path: Path):
    log_file = tmp_path / "service.log"
    log_file.write_text(
        "\n".join(
            [
                "10:00 INFO startup",
                "10:01 ERROR payment timeout token=sk-secret99999999",
                "10:02 INFO healthcheck",
                "10:03 ERROR payment refused for john@doe.com",
                "10:04 WARNING slow query",
            ]
        ),
        encoding="utf-8",
    )

    res = tail_log(TailLogInput(file_path=str(log_file), lines=1, level="ERROR", keyword="payment"))
    assert res["matched_lines"] == 2
    assert res["returned_lines"] == 1
    assert res["lines"][0]["line_number"] == 4
    assert "john@doe.com" not in res["lines"][0]["text"]
    assert REDACTED in res["lines"][0]["text"]
