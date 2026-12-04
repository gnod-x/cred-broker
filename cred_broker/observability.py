"""Low-cardinality metrics, bounded request IDs, and sanitized template logging."""

from __future__ import annotations

import json
import logging
import re
import secrets
import threading
import time

_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
_KNOWN_PROVIDERS = frozenset({"gmail", "ssh", "github", "instabox"})
_KNOWN_OUTCOMES = frozenset({
    "ok", "timeout", "overloaded", "outcome_unknown",
    "rate_limited", "reauth_required", "permission_denied", "identity_mismatch", "failed",
})
_AUTH_REJECTION_KEYS = (
    "admin_login_failed",
    "admin_login_rate_limited",
    "admin_api_unauthorized",
    "mcp_unauthorized",
)
_SAFE_LOG_FIELDS = frozenset({
    "request_id", "method", "path", "status", "duration_ms",
    "kind", "provider", "outcome", "code",
})

logger = logging.getLogger("cred_broker.audit")


def sanitize_request_id(raw: str | None) -> str:
    """Accept a bounded ASCII request ID from the caller or generate a fresh one."""
    if isinstance(raw, str) and _REQUEST_ID_RE.fullmatch(raw):
        return raw
    return "req_" + secrets.token_hex(8)


def log_event(event: str, **fields) -> None:
    """Emit a single-line sanitized structured log entry using allowlisted fields only."""
    record = {"ts": int(time.time()), "event": str(event)[:64]}
    for key, value in fields.items():
        if key not in _SAFE_LOG_FIELDS:
            continue
        if isinstance(value, (int, float, bool)):
            record[key] = value
        elif isinstance(value, str):
            record[key] = value[:128]
    logger.info(json.dumps(record, ensure_ascii=False, separators=(",", ":")))


class BrokerMetrics:
    """Process-local, strictly bounded, low-cardinality operational counters."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._started_at = int(time.time())
        self._provider_counts: dict[str, int] = {}
        self._provider_duration_ms: dict[str, float] = {}
        self._auth_rejections: dict[str, int] = {key: 0 for key in _AUTH_REJECTION_KEYS}

    def record_provider_event(self, kind: str, provider: str, outcome: str, duration_ms: float) -> None:
        safe_kind = "test" if kind == "test" else "call"
        safe_provider = provider if provider in _KNOWN_PROVIDERS else "other"
        safe_outcome = outcome if outcome in _KNOWN_OUTCOMES else "failed"
        bucket = f"{safe_kind}:{safe_provider}:{safe_outcome}"
        elapsed = max(0.0, float(duration_ms))
        with self._lock:
            self._provider_counts[bucket] = self._provider_counts.get(bucket, 0) + 1
            self._provider_duration_ms[bucket] = round(
                self._provider_duration_ms.get(bucket, 0.0) + elapsed, 3
            )
        log_event("provider.event", kind=safe_kind, provider=safe_provider,
                  outcome=safe_outcome, duration_ms=round(elapsed, 2))

    def record_auth_rejection(self, category: str) -> None:
        if category not in self._auth_rejections:
            return
        with self._lock:
            self._auth_rejections[category] += 1

    def snapshot(self, *, in_flight_slots: int = 0, active_sessions: int = 0) -> dict:
        with self._lock:
            return {
                "started_at": self._started_at,
                "in_flight_provider_slots": in_flight_slots,
                "active_admin_sessions": active_sessions,
                "auth_rejections": dict(self._auth_rejections),
                "provider_events": dict(self._provider_counts),
                "provider_duration_ms": dict(self._provider_duration_ms),
            }
