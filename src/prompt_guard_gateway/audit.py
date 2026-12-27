"""Privacy-preserving audit logger storing SHA-256 prompt hashes only (zero raw text/PII)."""

from __future__ import annotations

import hashlib
import math
from collections import Counter, deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prompt_guard_gateway.models import AuditEvent, Decision, PIIEntity, RiskFinding


def hash_prompt(text: str) -> str:
    """Return a deterministic SHA-256 digest of input text for correlation without storage."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


class AuditLogger:
    """In-memory ring buffer + optional JSONL sink guaranteed free of raw prompt/PII text."""

    def __init__(self, *, log_path: Path | str | None = None, max_events: int = 2000) -> None:
        self.log_path = Path(log_path) if log_path else None
        self._events: deque[AuditEvent] = deque(maxlen=max_events)

    def record(
        self,
        *,
        raw_prompt: str,
        policy: str,
        decision: Decision,
        risk_score: float,
        findings: list[RiskFinding],
        pii_entities: list[PIIEntity],
        latency_ms: float,
        output_blocked: bool = False,
    ) -> AuditEvent:
        pii_counts: dict[str, int] = dict(Counter(e.entity_type for e in pii_entities))
        event = AuditEvent(
            timestamp=datetime.now(UTC).isoformat(),
            prompt_sha256=hash_prompt(raw_prompt),
            policy=policy,
            decision=decision,
            risk_score=round(risk_score, 4),
            triggered_rules=[f.rule_id for f in findings],
            pii_counts=pii_counts,
            output_blocked=output_blocked,
            latency_ms=round(latency_ms, 3),
        )
        self._events.append(event)

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(event.model_dump_json() + "\n")
        return event

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def summary(self) -> dict[str, Any]:
        total = len(self._events)
        if total == 0:
            return {
                "total_requests": 0,
                "blocked_count": 0,
                "sanitized_count": 0,
                "allowed_count": 0,
                "blocked_rate": 0.0,
                "top_rules": [],
                "pii_counts": {},
                "p50_ms": 0.0,
                "p95_ms": 0.0,
            }

        decisions = Counter(e.decision for e in self._events)
        rules: Counter[str] = Counter()
        pii_totals: Counter[str] = Counter()
        latencies: list[float] = []

        for event in self._events:
            rules.update(event.triggered_rules)
            pii_totals.update(event.pii_counts)
            latencies.append(event.latency_ms)

        blocked = decisions.get("BLOCK", 0)
        return {
            "total_requests": total,
            "blocked_count": blocked,
            "sanitized_count": decisions.get("SANITIZE", 0),
            "allowed_count": decisions.get("ALLOW", 0),
            "blocked_rate": round(blocked / total, 4),
            "top_rules": [{"rule_id": rid, "count": cnt} for rid, cnt in rules.most_common(10)],
            "pii_counts": dict(pii_totals),
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
        }
