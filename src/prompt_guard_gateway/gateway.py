"""Core PromptGuardGateway orchestrating normalization, firewall, vault, upstream, and audit."""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx

from prompt_guard_gateway.audit import AuditLogger
from prompt_guard_gateway.config import Settings, get_settings
from prompt_guard_gateway.injection import PromptInjectionDetector
from prompt_guard_gateway.models import (
    ChatCompletionRequest,
    ChatMessage,
    InspectionResult,
    PIIAction,
    PolicyProfile,
    RedactResponse,
    RehydrateResponse,
)
from prompt_guard_gateway.normalizer import normalize_text
from prompt_guard_gateway.output_guard import OutputGuard
from prompt_guard_gateway.pii import PIIRedactor, SessionVault
from prompt_guard_gateway.policy import (
    BUILTIN_POLICIES,
    decide_action,
    get_policy_profile,
    load_policy_yaml,
)


class MockSafeUpstream:
    """Offline OpenAI-compatible mock upstream echoing sanitized prompt content."""

    def __init__(self, model: str = "mock-echo") -> None:
        self.model = model

    async def complete(
        self,
        messages: list[ChatMessage],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        last_user = next(
            (m.content for m in reversed(messages) if m.role == "user"),
            messages[-1].content,
        )
        reply = f"[mock-echo] Processed safely: {last_user}"
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model or self.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": max(1, len(last_user.split())),
                "completion_tokens": max(1, len(reply.split())),
                "total_tokens": max(2, len(last_user.split()) + len(reply.split())),
            },
        }


class OpenAICompatibleUpstream:
    """Async httpx proxy client for any OpenAI-compatible `/v1/chat/completions` upstream."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        default_model: str,
        timeout: float = 60.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.default_model = default_model
        self.timeout = timeout

    async def complete(
        self,
        messages: list[ChatMessage],
        *,
        model: str | None = None,
        temperature: float = 0.2,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload: dict[str, Any] = {
            "model": model or self.default_model,
            "messages": [m.model_dump() for m in messages],
            "temperature": temperature,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens

        url = f"{self.base_url}/chat/completions"
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(url, headers=headers, json=payload)
            response.raise_for_status()
            return response.json()


class PromptGuardGateway:
    """Orchestrates input inspection, reversible PII tokenization, proxying, and output guard."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        audit_logger: AuditLogger | None = None,
        upstream: MockSafeUpstream | OpenAICompatibleUpstream | None = None,
        canary_tokens: tuple[str, ...] = (),
    ) -> None:
        self.settings = settings or get_settings()
        self.custom_policies: dict[str, PolicyProfile] = {}
        if self.settings.policy_yaml_path.strip():
            self.custom_policies = load_policy_yaml(self.settings.policy_yaml_path)

        self.vault = SessionVault()
        self.detector = PromptInjectionDetector()
        self.redactor = PIIRedactor(vault=self.vault)
        self.output_guard = OutputGuard(redactor=self.redactor, canary_tokens=canary_tokens)
        self.audit = audit_logger or AuditLogger(
            log_path=self.settings.audit_log_path if self.settings.audit_log_path.strip() else None
        )

        if upstream is not None:
            self.upstream: MockSafeUpstream | OpenAICompatibleUpstream = upstream
        elif self.settings.upstream_base_url.strip() and self.settings.upstream_api_key.strip():
            self.upstream = OpenAICompatibleUpstream(
                base_url=self.settings.upstream_base_url,
                api_key=self.settings.upstream_api_key,
                default_model=self.settings.upstream_model,
            )
        else:
            self.upstream = MockSafeUpstream(model=self.settings.upstream_model)

    def list_policies(self) -> list[PolicyProfile]:
        merged = {**BUILTIN_POLICIES, **self.custom_policies}
        return list(merged.values())

    def resolve_policy(self, policy_name: str | None = None) -> PolicyProfile:
        return get_policy_profile(
            policy_name or self.settings.policy_mode,
            custom_policies=self.custom_policies,
        )

    def inspect(self, text: str, *, policy_name: str | None = None) -> InspectionResult:
        start = time.perf_counter()
        profile = self.resolve_policy(policy_name)
        bounded = text[: self.settings.max_prompt_chars]

        normalized = normalize_text(bounded)
        risk_score, findings = self.detector.analyze(normalized)
        pii_entities = self.redactor.detect(bounded)

        obfuscation_flags: list[str] = []
        if normalized.invisible_chars_removed > 0:
            obfuscation_flags.append(f"invisible_chars:{normalized.invisible_chars_removed}")
        if normalized.unicode_tags_removed > 0:
            obfuscation_flags.append(f"unicode_tags:{normalized.unicode_tags_removed}")
        if normalized.homoglyphs_replaced > 0:
            obfuscation_flags.append(f"homoglyphs:{normalized.homoglyphs_replaced}")
        if normalized.decoded_base64_payloads:
            obfuscation_flags.append(f"base64_payloads:{len(normalized.decoded_base64_payloads)}")

        decision = decide_action(risk_score, has_pii=bool(pii_entities), profile=profile)
        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

        self.audit.record(
            raw_prompt=bounded,
            policy=profile.name,
            decision=decision,
            risk_score=risk_score,
            findings=findings,
            pii_entities=pii_entities,
            latency_ms=latency_ms,
        )

        return InspectionResult(
            decision=decision,
            policy=profile.name,
            risk_score=risk_score,
            findings=findings,
            pii_entities=pii_entities,
            obfuscation_flags=obfuscation_flags,
            latency_ms=latency_ms,
        )

    def redact(self, text: str, *, action: PIIAction = "tokenize") -> RedactResponse:
        redacted_text, entities, vault_id = self.redactor.transform(text, action=action)
        return RedactResponse(
            redacted_text=redacted_text,
            action=action,
            pii_count=len(entities),
            entities=entities,
            vault_id=vault_id,
        )

    def rehydrate(
        self,
        vault_id: str,
        text: str,
        *,
        include_secrets: bool = False,
    ) -> RehydrateResponse:
        restored, count = self.vault.rehydrate(
            vault_id,
            text,
            include_secrets=include_secrets,
        )
        return RehydrateResponse(vault_id=vault_id, text=restored, restored_count=count)

    async def chat_completions(
        self,
        request: ChatCompletionRequest,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        start = time.perf_counter()
        profile = self.resolve_policy(request.policy)
        pii_action = request.pii_action or profile.pii_action

        # Inspect concatenated user/tool/system messages
        combined_input = "\n".join(m.content for m in request.messages)[
            : self.settings.max_prompt_chars
        ]
        normalized = normalize_text(combined_input)
        risk_score, findings = self.detector.analyze(normalized)

        # Transform PII per message while collecting a single session vault mapping
        sanitized_messages: list[ChatMessage] = []
        all_pii = []
        vault_ids: list[str] = []
        for msg in request.messages:
            if profile.sanitize_pii and not profile.audit_only:
                transformed, entities, vid = self.redactor.transform(msg.content, action=pii_action)
                sanitized_messages.append(ChatMessage(role=msg.role, content=transformed))
                all_pii.extend(entities)
                if vid:
                    vault_ids.append(vid)
            else:
                all_pii.extend(self.redactor.detect(msg.content))
                sanitized_messages.append(msg)

        decision = decide_action(risk_score, has_pii=bool(all_pii), profile=profile)
        if decision == "BLOCK":
            latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
            self.audit.record(
                raw_prompt=combined_input,
                policy=profile.name,
                decision="BLOCK",
                risk_score=risk_score,
                findings=findings,
                pii_entities=all_pii,
                latency_ms=latency_ms,
            )
            headers = {
                "X-Guard-Decision": "BLOCK",
                "X-Guard-Risk-Score": f"{risk_score:.4f}",
                "X-Guard-PII-Count": str(len(all_pii)),
                "X-Guard-Latency-Ms": f"{latency_ms:.3f}",
            }
            error_payload = {
                "error": {
                    "message": "Request blocked by prompt-guard-gateway security policy.",
                    "type": "security_policy_violation",
                    "code": "prompt_injection_detected",
                    "policy": profile.name,
                    "risk_score": risk_score,
                    "triggered_rules": [f.rule_id for f in findings],
                }
            }
            return 400, error_payload, headers

        # Forward sanitized messages to upstream LLM
        upstream_resp = await self.upstream.complete(
            sanitized_messages,
            model=request.model,
            temperature=request.temperature,
            max_tokens=request.max_tokens,
        )

        # Scan upstream output and optionally rehydrate non-secret PII placeholders
        output_blocked = False
        if profile.scan_outputs:
            for choice in upstream_resp.get("choices", []):
                msg_obj = choice.get("message", {})
                content = str(msg_obj.get("content", ""))
                safe_content, out_findings, blocked = self.output_guard.scan(content)
                if blocked:
                    output_blocked = True
                findings.extend(out_findings)
                if not blocked and request.rehydrate_response and pii_action == "tokenize":
                    for vid in vault_ids:
                        safe_content, _ = self.vault.rehydrate(
                            vid,
                            safe_content,
                            include_secrets=False,
                        )
                msg_obj["content"] = safe_content

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        self.audit.record(
            raw_prompt=combined_input,
            policy=profile.name,
            decision=decision,
            risk_score=risk_score,
            findings=findings,
            pii_entities=all_pii,
            output_blocked=output_blocked,
            latency_ms=latency_ms,
        )

        headers = {
            "X-Guard-Decision": decision,
            "X-Guard-Risk-Score": f"{risk_score:.4f}",
            "X-Guard-PII-Count": str(len(all_pii)),
            "X-Guard-Latency-Ms": f"{latency_ms:.3f}",
        }
        return 200, upstream_resp, headers
