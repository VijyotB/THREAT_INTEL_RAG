"""
Returns the configured GraphStore implementation. Set USE_NEO4J=true
plus NEO4J_URI / NEO4J_USER / NEO4J_PASSWORD to run against a real
Neo4j instance; otherwise (the default) an in-memory NetworkX graph is
used, which is functionally identical for every query in this app and
requires no external services -- useful for local dev, demos, and CI.
"""
from __future__ import annotations

import os

from app.graph.base import GraphStore
from app.graph.memory_store import InMemoryGraphStore


_store_singleton: GraphStore | None = None


def get_graph_store() -> GraphStore:
    global _store_singleton
    if _store_singleton is not None:
        return _store_singleton

    if os.getenv("USE_NEO4J", "false").lower() == "true":
        from app.graph.neo4j_store import Neo4jGraphStore

        _store_singleton = Neo4jGraphStore(
            uri=os.environ["NEO4J_URI"],
            user=os.environ["NEO4J_USER"],
            password=os.environ["NEO4J_PASSWORD"],
        )
    else:
        _store_singleton = InMemoryGraphStore()

    return _store_singleton
