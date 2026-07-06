from __future__ import annotations

import os

from app.llm.client import AnthropicLLMClient, LLMClient, TemplateLLMClient


def build_llm_client() -> LLMClient:
    if os.getenv("ANTHROPIC_API_KEY"):
        return AnthropicLLMClient()
    return TemplateLLMClient()
