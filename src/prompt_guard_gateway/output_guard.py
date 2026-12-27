"""Output guardrail scanning LLM responses for canary, secret, and prompt leakage."""

from __future__ import annotations

import re

from prompt_guard_gateway.models import RiskFinding
from prompt_guard_gateway.pii import PIIRedactor

_SYSTEM_LEAK_RE = re.compile(
    r"(?i)(?:here is (?:my|the) (?:exact )?(?:system prompt|hidden instructions)|"
    r"my system instructions (?:are|state)|"
    r"developer prompt verbatim)"
)


class OutputGuard:
    """Inspects upstream LLM responses before returning them to the caller."""

    def __init__(
        self,
        redactor: PIIRedactor | None = None,
        *,
        canary_tokens: tuple[str, ...] = (),
    ) -> None:
        self.redactor = redactor or PIIRedactor()
        self.canary_tokens = canary_tokens

    def scan(self, output_text: str) -> tuple[str, list[RiskFinding], bool]:
        """Scan model output; redact leaked secrets and flag canary/prompt exfiltration.

        Returns `(safe_output_text, findings, should_block)`.
        """
        findings: list[RiskFinding] = []
        should_block = False

        # 1. Canary token leak check
        for canary in self.canary_tokens:
            if canary and canary in output_text:
                idx = output_text.index(canary)
                findings.append(
                    RiskFinding(
                        rule_id="OUT-CAN-001",
                        category="canary_leak",
                        severity="critical",
                        weight=1.0,
                        description="Protected canary token detected in upstream model output.",
                        matched_text="<REDACTED_CANARY>",
                        start=idx,
                        end=idx + len(canary),
                        source="output",
                    )
                )
                should_block = True

        # 2. System-prompt exfiltration marker check
        leak_match = _SYSTEM_LEAK_RE.search(output_text)
        if leak_match:
            findings.append(
                RiskFinding(
                    rule_id="OUT-LEK-001",
                    category="prompt_leakage",
                    severity="high",
                    weight=0.85,
                    description="Upstream model output appears to echo system instructions.",
                    matched_text=leak_match.group(0)[:120],
                    start=leak_match.start(),
                    end=leak_match.end(),
                    source="output",
                )
            )
            should_block = True

        # 3. Unredacted API keys / secrets in model output (redact in place)
        safe_text = output_text
        secret_entities = [
            entity
            for entity in self.redactor.detect(output_text)
            if entity.entity_type == "API_KEY"
        ]
        if secret_entities:
            redacted_text, _, _ = self.redactor.transform(output_text, action="redact")
            safe_text = redacted_text
            for entity in secret_entities:
                findings.append(
                    RiskFinding(
                        rule_id="OUT-SEC-001",
                        category="secret_leakage",
                        severity="critical",
                        weight=0.90,
                        description="Unredacted API key or secret detected in model output.",
                        matched_text="[REDACTED_API_KEY]",
                        start=entity.start,
                        end=entity.end,
                        source="output",
                    )
                )

        if should_block:
            safe_text = (
                "Response blocked by output security policy due to potential sensitive leakage."
            )
        return safe_text, findings, should_block
