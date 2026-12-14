"""Security Sanitizer: masks API keys, tokens, passwords, DB credentials, and emails."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

# 1. URLs with embedded credentials: postgres://user:secret@host -> postgres://[REDACTED]@host
_URL_CREDS_RE = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"
)

# 2. Authorization headers / Bearer / Basic tokens
_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Basic)\s+([A-Za-z0-9\-._~+/]+=*)",
    re.IGNORECASE,
)

# 3. JSON web tokens (JWT)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)

# 4. Known provider API key / token formats (OpenAI, Anthropic, GitHub, AWS, Google, Slack, Stripe)
_PROVIDER_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{8,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z\-_]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|(?:rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}"
    r")\b"
)

# 5. JSON / dictionary-style secret keys: "password": "secret" -> "password": "[REDACTED]"
_JSON_SECRET_RE = re.compile(
    r'(["\'](?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|'
    r'access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|token)["\']\s*:\s*)'
    r'(["\'])(?:(?!\2).)*\2',
    re.IGNORECASE,
)

# 6. Key=value or Key: value pairs in logs/env/headers: password=12345 -> password=[REDACTED]
_KV_SECRET_RE = re.compile(
    r"\b((?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|token)\s*[:=]\s*)"
    r"([\"']?)([^\s,;}\]]+)\2",
    re.IGNORECASE,
)

# 7. Email addresses: alice@example.com -> [REDACTED]
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# 8. Sensitive dictionary keys / SQLite column names
_SENSITIVE_KEY_RE = re.compile(
    r"^(?:password|passwd|pwd|secret|client_secret|api[_-]?key|apikey|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|"
    r"secret[_-]?key|token)$",
    re.IGNORECASE,
)


def sanitize_text(text: str) -> str:
    """Redact tokens, API keys, passwords, URL credentials, and email addresses from text."""
    if not text:
        return text

    result = _URL_CREDS_RE.sub(rf"\1{REDACTED}@", text)
    result = _AUTH_SCHEME_RE.sub(rf"\1 {REDACTED}", result)
    result = _JWT_RE.sub(REDACTED, result)
    result = _PROVIDER_TOKEN_RE.sub(REDACTED, result)
    result = _JSON_SECRET_RE.sub(rf'\1"{REDACTED}"', result)
    result = _KV_SECRET_RE.sub(rf"\1\2{REDACTED}\2", result)
    result = _EMAIL_RE.sub(REDACTED, result)
    return result


def sanitize_value(value: Any) -> Any:
    """Recursively sanitize strings inside lists and dicts (used for DB rows and tool outputs)."""
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, list):
        return [sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize_value(item) for item in value]
    if isinstance(value, dict):
        sanitized_dict: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _SENSITIVE_KEY_RE.match(k) and isinstance(v, str) and v != "":
                sanitized_dict[k] = REDACTED
            else:
                sanitized_dict[k] = sanitize_value(v)
        return sanitized_dict
    return value
