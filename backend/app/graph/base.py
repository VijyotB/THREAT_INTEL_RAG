"""
Abstract interface for the threat-intelligence knowledge graph.

Two implementations are provided:
  - Neo4jGraphStore  (graph/neo4j_store.py) -- the real backing store,
    using Cypher against a running Neo4j instance. This is what the
    project is built against in production.
  - InMemoryGraphStore (graph/memory_store.py) -- a NetworkX-backed
    fallback with the exact same interface, used for local development
    and the test suite when a Neo4j server isn't available (e.g. CI
    runners without a database container). Swapping between the two
    is a one-line change (see graph/factory.py) precisely because both
    implement this interface.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class GraphStore(ABC):
    @abstractmethod
    def load_dataset(
        self,
        cves: list[dict],
        tactics: list[dict],
        techniques: list[dict],
        actors: list[dict],
        malware: list[dict],
        indicators: list[dict],
        campaigns: list[dict],
    ) -> None:
        """Load the full sample dataset, creating nodes and relationships."""

    @abstractmethod
    def get_actor_profile(self, actor_id: str) -> dict[str, Any] | None:
        """Return an actor plus its techniques, malware, and campaigns (1-hop+ traversal)."""

    @abstractmethod
    def get_vulnerability_context(self, cve_id: str) -> dict[str, Any] | None:
        """Return a CVE plus which campaigns/actors are linked to exploiting it."""

    @abstractmethod
    def find_actors_by_technique(self, technique_id: str) -> list[dict[str, Any]]:
        """Return threat actors known (in this dataset) to use a given ATT&CK technique."""

    @abstractmethod
    def map_techniques_to_actors(self, technique_ids: list[str]) -> list[dict[str, Any]]:
        """
        Given a set of observed technique IDs (e.g. from a threat hunt),
        rank known actors by how many of those techniques overlap with
        their known TTP profile. This is the core "attack mapping" query.
        """

    @abstractmethod
    def get_technique_context(self, technique_id: str) -> dict[str, Any] | None:
        """Return a technique plus its tactic(s), known actors, and known malware."""

    @abstractmethod
    def resolve_indicator(self, value: str) -> dict[str, Any] | None:
        """Resolve a raw indicator value (domain/IP/hash) to its related malware/actor context."""

    @abstractmethod
    def graph_stats(self) -> dict[str, int]:
        """Node/relationship counts, used by the /health and /dashboard views."""

    @abstractmethod
    def close(self) -> None:
        """Release any underlying connections."""
