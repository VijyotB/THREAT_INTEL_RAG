"""
Holds the app-wide singletons (graph store, vector store, LLM client,
compiled LangGraph workflow), built once at startup in main.py's
lifespan handler and exposed to routes via FastAPI's dependency
injection (see routes/*.py using Depends(get_context)).
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from app.embeddings.factory import build_embedder
from app.graph.base import GraphStore
from app.graph.factory import get_graph_store
from app.graph.loader import seed_graph
from app.llm.client import LLMClient
from app.llm.factory import build_llm_client
from app.rag.documents import build_documents
from app.rag.vector_store import VectorStore
from app.workflow.graph import build_workflow


@dataclass
class AppContext:
    graph_store: GraphStore
    vector_store: VectorStore
    llm_client: LLMClient
    workflow: Any


_context: AppContext | None = None


def initialize_context() -> AppContext:
    global _context

    graph_store = get_graph_store()
    seed_graph(graph_store)

    documents = build_documents()
    embedder = build_embedder(corpus_for_tfidf_fallback=[d["text"] for d in documents])
    vector_store = VectorStore(embedder)
    vector_store.index_documents(documents)

    llm_client = build_llm_client()
    workflow = build_workflow(graph_store, vector_store, llm_client)

    _context = AppContext(
        graph_store=graph_store,
        vector_store=vector_store,
        llm_client=llm_client,
        workflow=workflow,
    )
    return _context


def get_context() -> AppContext:
    if _context is None:
        return initialize_context()
    return _context


def backend_labels() -> dict[str, str]:
    return {
        "graph_backend": "neo4j" if os.getenv("USE_NEO4J", "false").lower() == "true" else "in_memory_networkx",
        "embedder_backend": "sentence_transformers" if os.getenv("USE_SENTENCE_TRANSFORMERS", "false").lower() == "true" else "tfidf_fallback",
        "llm_backend": "anthropic_claude" if os.getenv("ANTHROPIC_API_KEY") else "template_fallback",
    }
