from __future__ import annotations

from typing import Any, TypedDict


class WorkflowState(TypedDict, total=False):
    query: str
    intent: str
    cve_ids: list[str]
    technique_ids: list[str]
    actor_ids: list[str]
    indicator_values: list[str]
    vector_hits: list[dict[str, Any]]
    graph_context: dict[str, Any]
    answer: str
    report_markdown: str
