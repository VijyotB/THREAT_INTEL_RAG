from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class QueryRequest(BaseModel):
    query: str = Field(..., min_length=3, description="Natural-language analyst question")
    top_k: int = Field(default=5, ge=1, le=20)


class QueryResponse(BaseModel):
    query: str
    intent: str
    entities: dict[str, list[str]]
    vector_hits: list[dict[str, Any]]
    graph_context: dict[str, Any]
    answer: str


class ReportRequest(BaseModel):
    topic: str = Field(..., min_length=3, description="What to generate a report about, e.g. an actor name or CVE ID")
    top_k: int = Field(default=8, ge=1, le=30)


class ReportResponse(BaseModel):
    topic: str
    report_markdown: str
    sources: dict[str, Any]


class AttackMappingRequest(BaseModel):
    observed_technique_ids: list[str] = Field(..., min_length=1, description="MITRE ATT&CK technique IDs observed, e.g. ['T1566','T1003']")


class AttackMappingMatch(BaseModel):
    actor: dict[str, Any]
    matched_techniques: list[str]
    match_count: int
    total_known_techniques: int


class AttackMappingResponse(BaseModel):
    observed_technique_ids: list[str]
    ranked_matches: list[AttackMappingMatch]


class ActorProfileResponse(BaseModel):
    actor: dict[str, Any]
    techniques: list[dict[str, Any]]
    malware: list[dict[str, Any]]
    campaigns: list[dict[str, Any]]


class VulnerabilityContextResponse(BaseModel):
    cve: dict[str, Any]
    campaigns: list[dict[str, Any]]
    actors: list[dict[str, Any]]


class HealthResponse(BaseModel):
    status: str
    graph_backend: str
    embedder_backend: str
    llm_backend: str
    graph_stats: dict[str, int]
