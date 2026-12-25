"""Phase 2 Wave 1: MCP-Zero hierarchical semantic tool discovery (CPU-only, 0 VRAM)."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from pydantic import BaseModel, Field

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _tokenize(text: str) -> list[str]:
    return [tok for tok in _TOKEN_RE.findall(text.lower()) if len(tok) > 1]


class ToolDescriptor(BaseModel):
    """Metadata descriptor registered in McpZeroRouter."""

    name: str
    category: str
    description: str
    tags: list[str] = Field(default_factory=list)
    schema_def: dict[str, Any] = Field(default_factory=dict)


class ToolMatch(BaseModel):
    """Scored tool candidate returned by McpZeroRouter."""

    name: str
    category: str
    score: float
    descriptor: ToolDescriptor


class McpZeroRouter:
    """Two-stage hierarchical semantic tool router (zero GPU / embedding daemon needed).

    Stage 1 ranks categories against query tokens.
    Stage 2 scores tools within the top categories using weighted cosine/TF similarity
    so only task-relevant tool schemas enter the LLM context window.
    """

    def __init__(self, tools: list[ToolDescriptor] | None = None) -> None:
        self._categories: dict[str, list[ToolDescriptor]] = {}
        for tool in tools or []:
            self.register(tool)

    def register(self, descriptor: ToolDescriptor) -> None:
        bucket = self._categories.setdefault(descriptor.category, [])
        bucket[:] = [existing for existing in bucket if existing.name != descriptor.name]
        bucket.append(descriptor)

    def _cosine_tf(self, query_counts: Counter[str], doc_counts: Counter[str]) -> float:
        if not query_counts or not doc_counts:
            return 0.0
        dot = sum(q * doc_counts.get(tok, 0) for tok, q in query_counts.items())
        if dot == 0:
            return 0.0
        q_norm = math.sqrt(sum(v * v for v in query_counts.values()))
        d_norm = math.sqrt(sum(v * v for v in doc_counts.values()))
        return dot / (q_norm * d_norm)

    def route(
        self,
        query: str,
        *,
        top_categories: int = 2,
        top_k: int = 3,
        min_score: float = 0.08,
    ) -> list[ToolMatch]:
        """Select only the top relevant tools matching ``query``."""
        query_tokens = _tokenize(query)
        if not query_tokens or not self._categories:
            return []
        query_counts = Counter(query_tokens)

        # Stage 1: Category-level hierarchical scoring.
        category_scores: list[tuple[float, str]] = []
        for cat, items in self._categories.items():
            cat_text = " ".join(
                [cat]
                + [item.name.replace("_", " ") for item in items]
                + [" ".join(item.tags) for item in items]
                + [item.description for item in items]
            )
            score = self._cosine_tf(query_counts, Counter(_tokenize(cat_text)))
            if score > 0.0:
                category_scores.append((score, cat))

        category_scores.sort(key=lambda pair: (-pair[0], pair[1]))
        selected_categories = [cat for _, cat in category_scores[: max(1, top_categories)]]

        # Stage 2: Tool-level scoring within selected categories.
        matches: list[ToolMatch] = []
        for cat in selected_categories:
            for item in self._categories[cat]:
                weighted_text = " ".join(
                    [item.name.replace("_", " ")] * 3
                    + list(item.tags) * 2
                    + [item.category, item.description]
                )
                score = self._cosine_tf(query_counts, Counter(_tokenize(weighted_text)))
                if score >= min_score:
                    matches.append(
                        ToolMatch(
                            name=item.name,
                            category=item.category,
                            score=round(score, 4),
                            descriptor=item,
                        )
                    )

        matches.sort(key=lambda m: (-m.score, m.name))
        return matches[: max(1, top_k)]
