"""Strict Pydantic v2 schemas for security inspection, PII vault, proxy, and audit."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Decision = Literal["ALLOW", "SANITIZE", "BLOCK"]
Severity = Literal["low", "medium", "high", "critical"]
PIIAction = Literal["redact", "mask", "tokenize"]
PIIEntityType = Literal[
    "EMAIL",
    "PHONE",
    "CREDIT_CARD",
    "IBAN",
    "SSN",
    "IPV4",
    "API_KEY",
]


class RiskFinding(BaseModel):
    """Single rule match produced by the injection or output guardrail engine."""

    rule_id: str
    category: str
    severity: Severity
    weight: float = Field(..., ge=0.0, le=1.0)
    description: str
    matched_text: str
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    source: Literal["raw", "normalized", "decoded_base64", "output"] = "normalized"


class PIIEntity(BaseModel):
    """Detected and validated PII or secret span (raw value omitted from public logs)."""

    entity_type: PIIEntityType
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    replacement: str = ""
    validation: str = "pattern"


class NormalizedText(BaseModel):
    """Output of the adversarial text normalizer."""

    raw_text: str
    normalized_text: str
    invisible_chars_removed: int = 0
    unicode_tags_removed: int = 0
    homoglyphs_replaced: int = 0
    decoded_base64_payloads: list[str] = Field(default_factory=list)


class PolicyProfile(BaseModel):
    """Named security policy controlling decision thresholds and actions."""

    name: str
    block_threshold: float = Field(..., ge=0.0, le=1.0)
    flag_threshold: float = Field(..., ge=0.0, le=1.0)
    pii_action: PIIAction = "tokenize"
    block_on_injection: bool = True
    sanitize_pii: bool = True
    scan_outputs: bool = True
    audit_only: bool = False


class InspectionResult(BaseModel):
    """Full inspection outcome returned by `/v1/inspect`."""

    decision: Decision
    policy: str
    risk_score: float = Field(..., ge=0.0, le=1.0)
    findings: list[RiskFinding] = Field(default_factory=list)
    pii_entities: list[PIIEntity] = Field(default_factory=list)
    obfuscation_flags: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0


class InspectRequest(BaseModel):
    text: str = Field(..., min_length=1)
    policy: str | None = None


class RedactRequest(BaseModel):
    text: str = Field(..., min_length=1)
    action: PIIAction = "tokenize"


class RedactResponse(BaseModel):
    redacted_text: str
    action: PIIAction
    pii_count: int
    entities: list[PIIEntity]
    vault_id: str | None = None


class RehydrateRequest(BaseModel):
    vault_id: str = Field(..., min_length=1)
    text: str
    include_secrets: bool = False


class RehydrateResponse(BaseModel):
    vault_id: str
    text: str
    restored_count: int


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant", "tool"]
    content: str


class ChatCompletionRequest(BaseModel):
    model: str | None = None
    messages: list[ChatMessage] = Field(..., min_length=1)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1)
    policy: str | None = None
    pii_action: PIIAction | None = None
    rehydrate_response: bool = True


class AuditEvent(BaseModel):
    """Privacy-preserving audit entry (SHA-256 prompt hash only; zero raw text/PII)."""

    timestamp: str
    prompt_sha256: str
    policy: str
    decision: Decision
    risk_score: float
    triggered_rules: list[str] = Field(default_factory=list)
    pii_counts: dict[str, int] = Field(default_factory=dict)
    output_blocked: bool = False
    latency_ms: float


class RedTeamCase(BaseModel):
    id: str
    category: str
    label: Literal["attack", "benign", "pii"]
    text: str
    expected_pii_types: list[str] | None = None


class BenchmarkSummary(BaseModel):
    policy: str
    total_cases: int
    attacks_total: int
    benign_total: int
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    obfuscation_catch_rate: float
    pii_precision: float
    pii_recall: float
    p50_latency_ms: float
    p95_latency_ms: float


class PolicyBlockErrorBody(BaseModel):
    error: dict[str, Any]
