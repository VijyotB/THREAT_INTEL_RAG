"""
AI Cybersecurity Threat Intelligence RAG Platform
---------------------------------------------------
FastAPI service combining RAG (semantic search over CVE/ATT&CK/threat
actor text) and GraphRAG (Neo4j/NetworkX knowledge-graph traversal)
through a LangGraph agentic workflow, for vulnerability analysis,
threat hunting, attack mapping, and automated security report
generation.

Run locally:
    uvicorn app.main:app --reload

Then visit http://127.0.0.1:8000/docs for interactive Swagger docs.

Defensive-use note: this platform analyzes and organizes publicly
documented threat intelligence (CVE records, the MITRE ATT&CK
framework, threat-actor attribution) for detection and response
purposes. It does not generate exploit code or offensive tooling --
see workflow/prompts.py for the system prompts enforcing that boundary.
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

from app.dependencies import initialize_context
from app.routes import graph, health, query, reports


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_context()  # seed graph + build vector index once at startup
    yield


app = FastAPI(
    title="AI Cybersecurity Threat Intelligence RAG Platform",
    description=(
        "RAG + GraphRAG platform for vulnerability analysis, threat hunting, "
        "attack mapping, and automated security report generation."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(query.router)
app.include_router(reports.router)
app.include_router(graph.router)
