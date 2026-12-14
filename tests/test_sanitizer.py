"""Unit tests for Security Sanitizer secret/token/password/email redaction."""

from __future__ import annotations

from mcp_log_inspector.sanitizer import REDACTED, sanitize_text, sanitize_value


def test_redacts_bearer_and_api_keys():
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345678\n"
        "OpenAI key=sk-proj-abc1234567890xyz and legacy sk-1234567890abcdef\n"
        "GitHub token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456\n"
        "AWS access key: AKIAIOSFODNN7EXAMPLE"
    )
    cleaned = sanitize_text(raw)

    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "sk-proj-abc1234567890xyz" not in cleaned
    assert "sk-1234567890abcdef" not in cleaned
    assert "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456" not in cleaned
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert cleaned.count(REDACTED) >= 5


def test_redacts_passwords_json_and_emails():
    raw = (
        '2026-12-14 ERROR login failed for user alice.smith@company.org '
        'with password=SuperSecret123! and {"api_key": "my-secret-val", "token": "tok999"}\n'
        "dsn=postgresql://admin:dbPass99@db.internal:5432/prod"
    )
    cleaned = sanitize_text(raw)

    assert "alice.smith@company.org" not in cleaned
    assert "SuperSecret123!" not in cleaned
    assert "my-secret-val" not in cleaned
    assert "tok999" not in cleaned
    assert "dbPass99" not in cleaned
    assert f"password={REDACTED}" in cleaned
    assert f'"api_key": "{REDACTED}"' in cleaned
    assert f'"token": "{REDACTED}"' in cleaned
    assert f"postgresql://{REDACTED}@db.internal:5432/prod" in cleaned


def test_sanitize_value_recursive():
    payload = {
        "user_email": "dev@example.com",
        "headers": ["Bearer secretTokenValue999", 42, None],
        "nested": {"password": "hunter2"},
    }
    cleaned = sanitize_value(payload)
    assert cleaned["user_email"] == REDACTED
    assert cleaned["headers"][0] == f"Bearer {REDACTED}"
    assert cleaned["headers"][1] == 42
    assert cleaned["nested"]["password"] == REDACTED
