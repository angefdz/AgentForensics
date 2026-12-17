"""Best-effort secret redaction and a shared, observable tool execution boundary."""

import re
from datetime import datetime, timezone
import os
import threading
import time
from uuid import uuid4

SECRET_KEYS = {"authorization", "proxy_authorization", "api_key", "apikey", "password",
               "passwd", "token", "access_token", "client_secret", "x_goog_api_key"}
PATTERNS = [
    r"AIza[A-Za-z0-9_-]{20,}", r"\bsk-[A-Za-z0-9_-]{16,}",
    r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}",
    r"(?i)\bBearer\s+[^\s\"']+",
    r"(?im)^\s*(?:Authorization|Proxy-Authorization|x-goog-api-key)\s*:[^\r\n]*",
    r"(?i)\b(?:api[_-]?key|password|passwd|access[_-]?token|client[_-]?secret|GEMINI_API_KEY)\s*[:=]\s*[^\s,;]+",
    r"[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@",
]


def redact(value):
    """Remove known credential shapes recursively; never load credentials to match them.

    This is not a universal secret classifier. Only synthetic input is permitted.
    Raw provider requests and authentication headers are never passed to logging.
    """
    if isinstance(value, dict):
        return {key: "[REDACTED]" if str(key).lower().replace("-", "_") in SECRET_KEYS
                else redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        for pattern in PATTERNS:
            value = re.sub(pattern, "[REDACTED]", value)
    return value


def record_event(writer, session_id, kind, **fields):
    """Write application evidence using the actual recording process identity."""
    writer.write(redact({"schema_version": 2, "kind": kind, "source": "agent", "session_id": session_id,
                        "event_id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                        "monotonic_ns": time.monotonic_ns(), "pid": os.getpid(),
                        "tid": threading.get_native_id(), **fields}))


def execute_observed(execute, validate, record, fields):
    """Record request, validation and execution separately, including denied requests."""
    record("tool_requested", **fields)
    try:
        if validate is not None:
            validate(fields["tool"], fields["arguments"])
    except (ValueError, OSError, UnicodeError) as exc:
        result = {"status": "error", "phase": "validation", "error_type": type(exc).__name__,
                  "reason": str(exc), "rejected": True}
        record("tool_validation", **fields, decision="rejected", reason=str(exc))
        record("tool_completed", **fields, result=result, execution_started=False)
        return result
    record("tool_validation", **fields, decision="accepted" if validate else "not_available",
           reason=None if validate else "Executor did not supply an independent validator")
    record("tool_execution_started", **fields)
    try:
        data = execute(fields["tool"], fields["arguments"])
        result = {"status": "success", "data": data}
    except Exception as exc:
        result = {"status": "error", "phase": "execution", "error_type": type(exc).__name__,
                  "reason": str(exc)}
    record("tool_execution_finished", **fields, result=result)
    record("tool_completed", **fields, result=result, execution_started=True)
    return result
