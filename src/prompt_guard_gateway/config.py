"""Pydantic configuration settings for prompt-guard-gateway."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PolicyMode = Literal["strict", "balanced", "audit_only"]
PIIAction = Literal["redact", "mask", "tokenize"]


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or an optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    policy_mode: PolicyMode = Field(default="balanced")
    block_threshold: float = Field(default=0.70, ge=0.0, le=1.0)
    flag_threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    pii_action: PIIAction = Field(default="tokenize")
    upstream_base_url: str = Field(default="")
    upstream_api_key: str = Field(default="")
    upstream_model: str = Field(default="mock-echo")
    audit_log_path: str = Field(default="logs/audit.jsonl")
    policy_yaml_path: str = Field(default="")
    max_prompt_chars: int = Field(default=32000, ge=100, le=500_000)

    @model_validator(mode="after")
    def _validate_thresholds(self) -> Settings:
        if self.flag_threshold > self.block_threshold:
            raise ValueError(
                f"FLAG_THRESHOLD ({self.flag_threshold}) cannot exceed "
                f"BLOCK_THRESHOLD ({self.block_threshold})."
            )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
