"""Policy profiles (`strict`, `balanced`, `audit_only`) with optional YAML override."""

from __future__ import annotations

from pathlib import Path

import yaml

from prompt_guard_gateway.models import Decision, PolicyProfile

BUILTIN_POLICIES: dict[str, PolicyProfile] = {
    "strict": PolicyProfile(
        name="strict",
        block_threshold=0.50,
        flag_threshold=0.25,
        pii_action="redact",
        block_on_injection=True,
        sanitize_pii=True,
        scan_outputs=True,
        audit_only=False,
    ),
    "balanced": PolicyProfile(
        name="balanced",
        block_threshold=0.70,
        flag_threshold=0.35,
        pii_action="tokenize",
        block_on_injection=True,
        sanitize_pii=True,
        scan_outputs=True,
        audit_only=False,
    ),
    "audit_only": PolicyProfile(
        name="audit_only",
        block_threshold=0.70,
        flag_threshold=0.35,
        pii_action="tokenize",
        block_on_injection=False,
        sanitize_pii=False,
        scan_outputs=True,
        audit_only=True,
    ),
}


def load_policy_yaml(path: Path | str) -> dict[str, PolicyProfile]:
    """Load custom policy profiles from a YAML file."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    loaded: dict[str, PolicyProfile] = {}
    for name, cfg in raw.items():
        if isinstance(cfg, dict):
            loaded[name] = PolicyProfile(name=name, **cfg)
    return loaded


def get_policy_profile(
    name: str | None = None,
    *,
    custom_policies: dict[str, PolicyProfile] | None = None,
) -> PolicyProfile:
    """Resolve a policy profile by name (defaults to `balanced`)."""
    target = (name or "balanced").strip().lower()
    if custom_policies and target in custom_policies:
        return custom_policies[target]
    if target in BUILTIN_POLICIES:
        return BUILTIN_POLICIES[target]
    available = ", ".join(sorted(BUILTIN_POLICIES))
    raise ValueError(f"Unknown policy profile {name!r}. Available: {available}.")


def decide_action(
    risk_score: float,
    has_pii: bool,
    profile: PolicyProfile,
) -> Decision:
    """Map injection risk score + PII presence + policy profile to `ALLOW`/`SANITIZE`/`BLOCK`."""
    if profile.audit_only:
        return "ALLOW"
    if profile.block_on_injection and risk_score >= profile.block_threshold:
        return "BLOCK"
    if profile.sanitize_pii and has_pii:
        return "SANITIZE"
    if risk_score >= profile.flag_threshold:
        return "SANITIZE"
    return "ALLOW"
