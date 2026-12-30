"""Optional local Ollama semantic prompt-injection and intent analyzer."""

from __future__ import annotations

from engine.semantic.ollama_judge import (
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    OllamaSemanticJudge,
)

__all__ = [
    "DEFAULT_OLLAMA_MODEL",
    "DEFAULT_OLLAMA_URL",
    "OllamaSemanticJudge",
]
