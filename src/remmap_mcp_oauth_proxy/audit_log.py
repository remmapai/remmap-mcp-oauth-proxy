"""SIEM-ready structured JSONL audit logger (zero raw secrets/tokens/PII)."""

from __future__ import annotations

import json
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, TextIO

from .security import token_fingerprint

_SENSITIVE_KEY_FRAGMENTS = (
    "secret",
    "password",
    "token",
    "authorization",
    "code_verifier",
    "auth_code",
    "cookie",
    "api_key",
)


def _sanitize_value(key: str, value: Any) -> Any:
    k_lower = key.lower()
    if k_lower in ("token_id", "token_family_id", "client_id", "token_type", "grant_type"):
        return value
    if any(frag in k_lower for frag in _SENSITIVE_KEY_FRAGMENTS):
        if isinstance(value, str) and value:
            return token_fingerprint(value)
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(dk): _sanitize_value(str(dk), dv) for dk, dv in value.items()}
    if isinstance(value, list):
        return [_sanitize_value(key, item) for item in value[:50]]
    return value


class AuditLogger:
    """Thread-safe JSONL audit logger."""

    def __init__(self, path: Optional[str] = None, stream: Optional[TextIO] = None) -> None:
        self._path = path
        self._stream = stream
        self._file: Optional[TextIO] = None
        self._lock = threading.Lock()
        if path and path != "-":
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._file = p.open("a", encoding="utf-8")

    def log(
        self,
        event: str,
        *,
        outcome: str = "allow",
        request_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        client_id: Optional[str] = None,
        subject: Optional[str] = None,
        token: Optional[str] = None,
        token_id: Optional[str] = None,
        method: Optional[str] = None,
        path: Optional[str] = None,
        mcp_method: Optional[str] = None,
        tool_name: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        reason: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "ts_epoch": round(time.time(), 3),
            "event": event,
            "outcome": outcome,
        }
        if request_id:
            record["request_id"] = request_id
        if client_ip:
            record["client_ip"] = client_ip
        if client_id:
            record["client_id"] = client_id
        if subject:
            record["subject"] = subject
        if token_id:
            record["token_id"] = token_id
        elif token:
            record["token_id"] = token_fingerprint(token)
        if method:
            record["http_method"] = method
        if path:
            record["http_path"] = path
        if mcp_method:
            record["mcp_method"] = mcp_method
        if tool_name:
            record["tool_name"] = tool_name
        if scopes is not None:
            record["scopes"] = scopes
        if reason:
            record["reason"] = reason
        if extra:
            for k, v in extra.items():
                record[k] = _sanitize_value(k, v)

        line = json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n"
        with self._lock:
            target = self._file or self._stream
            if target is not None:
                target.write(line)
                target.flush()
            elif self._path == "-":
                sys.stderr.write(line)
                sys.stderr.flush()
        return record

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                try:
                    self._file.close()
                finally:
                    self._file = None
