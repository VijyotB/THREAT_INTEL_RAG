"""
LLM client abstraction used by the LangGraph synthesis/report nodes.

AnthropicLLMClient is the real production client (Claude via the
Anthropic API) -- this is what the "AI-powered" part of the platform
actually runs on.

TemplateLLMClient is a deterministic, no-API-key fallback that
composes an answer directly from the retrieved context using string
templates instead of a model call. It exists so the LangGraph workflow
is fully runnable and testable offline (no network, no API cost) --
useful for CI and for verifying the graph/RAG plumbing independently
of LLM output quality. Swap to AnthropicLLMClient by setting
ANTHROPIC_API_KEY (see llm/factory.py).
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod


class LLMClient(ABC):
    @abstractmethod
    def complete(self, system_prompt: str, user_prompt: str) -> str: ...


class AnthropicLLMClient(LLMClient):
    def __init__(self, model: str = "claude-sonnet-4-5", max_tokens: int = 1200):
        import anthropic

        self._client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from env
        self._model = model
        self._max_tokens = max_tokens

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        response = self._client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=system_prompt,
            messages=[{"role": "user", "content": user_prompt}],
        )
        return "".join(block.text for block in response.content if block.type == "text")


class TemplateLLMClient(LLMClient):
    """
    Deterministic fallback: does not call any model. Extracts the
    retrieved-context section out of the user prompt (see workflow
    prompts.py, which always includes a clearly delimited CONTEXT
    block) and reformats it directly, so the pipeline stays honest
    about the fact that no generative model produced this text.
    """

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        marker = "CONTEXT:"
        if marker in user_prompt:
            context_block = user_prompt.split(marker, 1)[1].strip()
        else:
            context_block = user_prompt.strip()
        return (
            "[offline template response -- no ANTHROPIC_API_KEY configured, "
            "so this is the retrieved context only, not a generated synthesis]\n\n"
            f"{context_block}"
        )
