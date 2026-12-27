"""prompt-guard-gateway: OpenAI-compatible LLM security firewall & PII privacy gateway."""

from prompt_guard_gateway.config import Settings, get_settings
from prompt_guard_gateway.gateway import PromptGuardGateway

__all__ = ["PromptGuardGateway", "Settings", "get_settings"]
__version__ = "0.1.0"
