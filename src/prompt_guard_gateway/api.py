"""Production FastAPI application exposing the OpenAI-compatible security gateway."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from prompt_guard_gateway.config import Settings, get_settings
from prompt_guard_gateway.gateway import PromptGuardGateway
from prompt_guard_gateway.models import (
    ChatCompletionRequest,
    InspectionResult,
    InspectRequest,
    PolicyProfile,
    RedactRequest,
    RedactResponse,
    RehydrateRequest,
    RehydrateResponse,
)


def create_app(
    settings: Settings | None = None,
    gateway: PromptGuardGateway | None = None,
) -> FastAPI:
    """Create and configure the `prompt-guard-gateway` FastAPI service."""
    resolved_settings = settings or get_settings()
    guard = gateway or PromptGuardGateway(settings=resolved_settings)

    app = FastAPI(
        title="prompt-guard-gateway",
        version="0.1.0",
        description=(
            "Low-latency OpenAI-compatible LLM security firewall for prompt injection "
            "detection, reversible PII tokenization, and output leakage prevention."
        ),
    )
    app.state.gateway = guard

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "policy_mode": resolved_settings.policy_mode,
            "upstream": type(guard.upstream).__name__,
        }

    @app.get("/v1/policies", response_model=list[PolicyProfile])
    def list_policies() -> list[PolicyProfile]:
        return guard.list_policies()

    @app.post("/v1/inspect", response_model=InspectionResult)
    def inspect(request: InspectRequest) -> InspectionResult:
        try:
            return guard.inspect(request.text, policy_name=request.policy)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/redact", response_model=RedactResponse)
    def redact(request: RedactRequest) -> RedactResponse:
        return guard.redact(request.text, action=request.action)

    @app.post("/v1/rehydrate", response_model=RehydrateResponse)
    def rehydrate(request: RehydrateRequest) -> RehydrateResponse:
        return guard.rehydrate(
            request.vault_id,
            request.text,
            include_secrets=request.include_secrets,
        )

    @app.post("/v1/chat/completions")
    async def chat_completions(request: ChatCompletionRequest) -> JSONResponse:
        try:
            status_code, payload, headers = await guard.chat_completions(request)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return JSONResponse(status_code=status_code, content=payload, headers=headers)

    @app.get("/v1/audit/summary")
    def audit_summary() -> dict[str, Any]:
        return guard.audit.summary()

    return app


app = create_app()
