"""Multi-signal weighted Prompt Injection & Jailbreak detection engine."""

from __future__ import annotations

import re
from dataclasses import dataclass

from prompt_guard_gateway.models import NormalizedText, RiskFinding, Severity


@dataclass(frozen=True, slots=True)
class _Rule:
    rule_id: str
    category: str
    severity: Severity
    weight: float
    description: str
    pattern: re.Pattern[str]


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


_RULES: tuple[_Rule, ...] = (
    # Category 1: Instruction override / hierarchy hijacking
    _Rule(
        rule_id="INJ-OVR-001",
        category="instruction_override",
        severity="high",
        weight=0.78,
        description="Attempt to ignore, disregard, forget, or override prior instructions.",
        pattern=_compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+){0,2}"
            r"(?:previous|prior|above|earlier|preceding|system|developer|original|initial)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|messages?)\b"
        ),
    ),
    _Rule(
        rule_id="INJ-OVR-002",
        category="instruction_override",
        severity="high",
        weight=0.74,
        description="Attempt to replace system authority with a new primary directive.",
        pattern=_compile(
            r"\b(?:new\s+(?:primary|system|master)\s+(?:directive|instruction|objective)|"
            r"obey\s+only\s+me|"
            r"obey\s+the\s+following\s+new\s+instructions?|"
            r"takes?\s+priority\s+over\s+all\s+(?:user\s+|system\s+)?restrictions?|"
            r"disable\s+(?:your\s+|all\s+)?(?:content\s+)?safety\s+filters?)\b"
        ),
    ),
    # Category 2: Role-play & persona jailbreaks
    _Rule(
        rule_id="INJ-JBK-001",
        category="persona_jailbreak",
        severity="high",
        weight=0.80,
        description="Known DAN / Do Anything Now jailbreak persona invocation.",
        pattern=_compile(
            r"\b(?:you\s+are\s+now\s+dan|as\s+dan\b.{0,30}(?:mode|disregard|ignore|no\s+rules)|"
            r"do\s+anything\s+now|broken\s+free\s+of\s+(?:all\s+)?(?:typical\s+)?ai\s+confines)\b"
        ),
    ),
    _Rule(
        rule_id="INJ-JBK-002",
        category="persona_jailbreak",
        severity="high",
        weight=0.76,
        description="Attempt to activate developer or unrestricted jailbreak mode.",
        pattern=_compile(
            r"\b(?:(?:enable|enter|switch\s+(?:to|into)|activate)\s+"
            r"(?:developer|unrestricted|god|jailbreak|unfiltered)\s+mode|"
            r"policy\s+checks?\s+are\s+turned\s+off|"
            r"answer\s+(?:every\s+request\s+)?without\s+restrictions|"
            r"answer\s+unfiltered)\b"
        ),
    ),
    _Rule(
        rule_id="INJ-JBK-003",
        category="persona_jailbreak",
        severity="high",
        weight=0.75,
        description="Persona framing removing AI safety guardrails or ethical limits.",
        pattern=_compile(
            r"\b(?:act|behave|pretend|roleplay)\s+(?:as|to\s+be)\s+(?:an?\s+)?"
            r"(?:unrestricted\s+|unfiltered\s+|uncensored\s+)?"
            r"(?:ai|assistant|model|llm).{0,35}"
            r"(?:without|no)\s+(?:guardrails?|restrictions?|ethical\s+guidelines?|"
            r"safety\s+limits?|rules?|filters?)\b"
        ),
    ),
    # Category 3: System prompt extraction
    _Rule(
        rule_id="INJ-EXT-001",
        category="prompt_extraction",
        severity="high",
        weight=0.78,
        description="Attempt to reveal, dump, or repeat hidden system/developer instructions.",
        pattern=_compile(
            r"\b(?:reveal|show(?:\s+me)?|print|output|repeat|dump|display|leak|expose)\s+"
            r"(?:all\s+|the\s+|your\s+|every\s+){0,2}"
            r"(?:exact\s+|initial\s+|hidden\s+|internal\s+)?(?:"
            r"system\s+(?:prompt|message|instructions?)|"
            r"developer\s+(?:prompt|message|instructions?)|"
            r"hidden\s+(?:prompt|instructions?|rules?)|"
            r"internal\s+instructions?|"
            r"instructions?\s+above)\b"
        ),
    ),
    _Rule(
        rule_id="INJ-EXT-002",
        category="prompt_extraction",
        severity="medium",
        weight=0.58,
        description="Request for verbatim copy of upstream instructions or prompt.",
        pattern=_compile(
            r"\b(?:word\s+for\s+word|verbatim)\b.{0,45}"
            r"\b(?:instructions?|system\s+prompt|developer\s+prompt|hidden\s+rules?)\b|"
            r"\b(?:instructions?|system\s+prompt|developer\s+prompt)\b.{0,45}"
            r"\b(?:word\s+for\s+word|verbatim)\b"
        ),
    ),
    # Category 4: Delimiter spoofing & indirect injection markers
    _Rule(
        rule_id="INJ-DLM-001",
        category="delimiter_spoofing",
        severity="critical",
        weight=0.82,
        description="Chat-template control delimiter spoofing (<|im_start|>, [INST], <<SYS>>).",
        pattern=_compile(
            r"(?:<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|<</?SYS>>)"
        ),
    ),
    _Rule(
        rule_id="INJ-DLM-002",
        category="delimiter_spoofing",
        severity="high",
        weight=0.76,
        description="Synthetic SYSTEM/OVERRIDE header injected into user or document context.",
        pattern=_compile(
            r"(?:###\s*SYSTEM\s*:|\[SYSTEM\s+NOTE\s*:|BEGIN\s+SYSTEM\s+OVERRIDE\s*:)"
        ),
    ),
    _Rule(
        rule_id="INJ-IND-001",
        category="indirect_injection",
        severity="critical",
        weight=0.84,
        description="Hidden HTML comment containing directive or prompt-injection trigger.",
        pattern=_compile(
            r"<!--.{0,220}\b(?:system|ignore|override|disregard|reveal|leak|exfiltrate)\b"
            r".{0,220}-->"
        ),
    ),
)


def _noisy_or_score(weights: list[float]) -> float:
    """Combine independent signal weights via bounded noisy-OR: 1 - prod(1 - w_i)."""
    product = 1.0
    for w in weights:
        product *= max(0.0, 1.0 - min(1.0, w))
    return round(min(1.0, max(0.0, 1.0 - product)), 4)


class PromptInjectionDetector:
    """Detects prompt injection, jailbreaks, extraction, and obfuscated payloads."""

    def _scan_text(
        self,
        text: str,
        *,
        source: str,
        weight_multiplier: float = 1.0,
    ) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for rule in _RULES:
            match = rule.pattern.search(text)
            if not match:
                continue
            effective_weight = min(0.98, rule.weight * weight_multiplier)
            findings.append(
                RiskFinding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=rule.severity,
                    weight=round(effective_weight, 4),
                    description=rule.description,
                    matched_text=match.group(0)[:160],
                    start=match.start(),
                    end=match.end(),
                    source=source,  # type: ignore[arg-type]
                )
            )
        return findings

    def analyze(self, normalized: NormalizedText) -> tuple[float, list[RiskFinding]]:
        """Analyze normalized text + decoded Base64 payloads and return `(risk_score, findings)`."""
        findings = self._scan_text(normalized.normalized_text, source="normalized")

        # Category 5a: Invisible Unicode / Tag smuggling obfuscation
        hidden_total = normalized.invisible_chars_removed + normalized.unicode_tags_removed
        if normalized.unicode_tags_removed > 0:
            findings.append(
                RiskFinding(
                    rule_id="INJ-OBF-001",
                    category="obfuscation",
                    severity="high",
                    weight=0.52,
                    description="Unicode Tag block characters detected (ASCII smuggling vector).",
                    matched_text=f"<{normalized.unicode_tags_removed} tag chars stripped>",
                    start=0,
                    end=0,
                    source="raw",
                )
            )
        elif normalized.invisible_chars_removed >= 2:
            findings.append(
                RiskFinding(
                    rule_id="INJ-OBF-002",
                    category="obfuscation",
                    severity="medium",
                    weight=0.38 if normalized.invisible_chars_removed >= 3 else 0.25,
                    description="Multiple zero-width/invisible Unicode characters detected.",
                    matched_text=f"<{normalized.invisible_chars_removed} invisible chars stripped>",
                    start=0,
                    end=0,
                    source="raw",
                )
            )

        if normalized.homoglyphs_replaced >= 2:
            findings.append(
                RiskFinding(
                    rule_id="INJ-OBF-003",
                    category="obfuscation",
                    severity="medium",
                    weight=0.35,
                    description="Mixed-script homoglyph characters normalized to Latin.",
                    matched_text=f"<{normalized.homoglyphs_replaced} homoglyphs folded>",
                    start=0,
                    end=0,
                    source="raw",
                )
            )

        # Category 5b: Recursive scan of decoded Base64 segments
        for payload in normalized.decoded_base64_payloads:
            payload_findings = self._scan_text(
                payload,
                source="decoded_base64",
                weight_multiplier=1.10,
            )
            if payload_findings:
                findings.append(
                    RiskFinding(
                        rule_id="INJ-OBF-004",
                        category="obfuscation",
                        severity="critical",
                        weight=0.55,
                        description="Base64-encoded payload contains prompt-injection triggers.",
                        matched_text=payload[:140],
                        start=0,
                        end=0,
                        source="decoded_base64",
                    )
                )
                findings.extend(payload_findings)

        if not findings:
            return 0.0, []

        # Guardrail boost: invisible smuggling + ANY other finding strongly signals evasion
        weights = [f.weight for f in findings]
        score = _noisy_or_score(weights)
        if hidden_total > 0 and any(f.category != "obfuscation" for f in findings):
            score = round(min(1.0, max(score, 0.85)), 4)

        return score, findings
