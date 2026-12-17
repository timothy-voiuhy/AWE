"""Bounded, thread-safe runtime diagnostics for the proxy console."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import logging
import re
import threading
import uuid


def validate_settings(current: dict, patch: dict) -> dict:
    allowed = {"paused", "capture_enabled", "capture_patterns", "intercept_enabled", "intercept_patterns", "log_level", "intercept_in_scope_only", "intercept_project_id", "intercept_project_directory"}
    if not isinstance(patch, dict) or patch.keys() - allowed:
        raise ValueError("Unknown proxy setting")
    result = {**current, **patch}
    result.setdefault('intercept_in_scope_only', False)
    result.setdefault('intercept_project_id', '')
    result.setdefault('intercept_project_directory', '')
    for key in ('intercept_project_id', 'intercept_project_directory'):
        if not isinstance(result[key], str) or len(result[key]) > 4096:
            raise ValueError(f'{key} must be a bounded string')
    if result['intercept_in_scope_only'] and (not result['intercept_project_id'] or not result['intercept_project_directory']):
        raise ValueError('Choose a project before enabling in-scope interception')
    for key in ("intercept_in_scope_only", "paused", "capture_enabled", "intercept_enabled"):
        if type(result[key]) is not bool:
            raise ValueError(f"{key} must be a boolean")
    for key in ("capture_patterns", "intercept_patterns"):
        patterns = result[key]
        if not isinstance(patterns, list) or len(patterns) > 100:
            raise ValueError(f"{key} must contain at most 100 host regular expressions")
        if sum(len(pattern) for pattern in patterns if isinstance(pattern, str)) > 20000:
            raise ValueError("Host expressions exceed 20,000 characters")
        for pattern in patterns:
            if not isinstance(pattern, str) or len(pattern) > 1024:
                raise ValueError("Host expressions must be strings of at most 1024 characters")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid host regular expression: {exc}") from None
    if not isinstance(result["log_level"], str) or result["log_level"] not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise ValueError("Invalid log level")
    return result


def _redact(message: str) -> str:
    message = re.sub(r"(?i)((?:https?|wss?|mongodb(?:\+srv)?)://)[^\s/@]+(?::[^\s/@]*)?@", r"\1[redacted]@", message)
    # Queries and fragments often contain session credentials. Diagnostics retain
    # the origin/path only; exact messages remain in authenticated capture views.
    return re.sub(r"((?:https?|wss?|mongodb(?:\+srv)?)://[^\s?#]+)[?#][^\s]*", r"\1?[redacted]", message, flags=re.IGNORECASE)


class RuntimeLog(logging.Handler):
    def __init__(self, capacity: int = 2000):
        super().__init__()
        self.session_id = uuid.uuid4().hex
        self._rows = deque(maxlen=capacity)
        self._counter = 0
        self._rows_lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
            if record.exc_info:
                message += "\n" + logging.Formatter().formatException(record.exc_info)
            with self._rows_lock:
                self._counter += 1
                self._rows.append({"id": self._counter, "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                                   "level": record.levelname, "source": record.name, "message": _redact(message)[:8192]})
        except Exception:
            self.handleError(record)

    def snapshot(self, after: int = 0, session_id: str = "", limit: int = 500) -> dict:
        limit = max(1, min(limit, 500))
        with self._rows_lock:
            reset = bool(session_id and session_id != self.session_id)
            rows = list(self._rows)
            truncated = bool(not reset and after and rows and after < rows[0]["id"] - 1)
            selected = rows[-limit:] if reset or not after else [row for row in rows if row["id"] > after][:limit]
            return {"session_id": self.session_id, "entries": selected, "cursor": selected[-1]["id"] if selected else (0 if reset else after),
                    "truncated": truncated, "reset": reset}
