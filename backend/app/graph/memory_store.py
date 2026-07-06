"""
In-memory GraphStore implementation backed by NetworkX.

Implements the exact same GraphStore interface as Neo4jGraphStore, so
it's a drop-in replacement for local development, unit tests, and CI
environments that don't have a Neo4j server running. See
graph/factory.py for how the choice between the two is made.
"""
from __future__ import annotations

from typing import Any

import networkx as nx

from app.graph.base import GraphStore


class InMemoryGraphStore(GraphStore):
    def __init__(self):
        self._g = nx.MultiDiGraph()

    def close(self) -> None:
        pass  # nothing to release

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def load_dataset(self, cves, tactics, techniques, actors, malware, indicators, campaigns) -> None:
        self._g.clear()

        for row in cves:
            self._g.add_node(row["id"], label="CVE", **row)

        for row in tactics:
            self._g.add_node(row["id"], label="Tactic", **row)

        for row in techniques:
            self._g.add_node(row["id"], label="Technique", **row)
            for tid in row["tactic_ids"]:
                self._g.add_edge(row["id"], tid, type="PART_OF")

        for row in malware:
            self._g.add_node(row["id"], label="Malware", **row)
            for tid in row["technique_ids"]:
                self._g.add_edge(row["id"], tid, type="IMPLEMENTS")

        for row in actors:
            self._g.add_node(row["id"], label="Actor", **row)
            for tid in row["technique_ids"]:
                self._g.add_edge(row["id"], tid, type="USES_TECHNIQUE")
            for mid in row["malware_ids"]:
                if mid not in self._g:
                    self._g.add_node(mid, label="Malware", id=mid, name=mid)
                self._g.add_edge(row["id"], mid, type="USES_MALWARE")

        for row in indicators:
            self._g.add_node(row["id"], label="Indicator", **row)
            self._g.add_edge(row["id"], row["related_malware_id"], type="INDICATES")

        for row in campaigns:
            self._g.add_node(row["id"], label="Campaign", **row)
            self._g.add_edge(row["id"], row["actor_id"], type="ATTRIBUTED_TO")
            for cve_id in row["cve_ids"]:
                self._g.add_edge(row["id"], cve_id, type="EXPLOITED")

    def _node(self, node_id: str) -> dict[str, Any] | None:
        if node_id not in self._g:
            return None
        return dict(self._g.nodes[node_id])

    def _neighbors_by_edge(self, node_id: str, edge_type: str, reverse: bool = False) -> list[str]:
        edges = self._g.in_edges(node_id, data=True) if reverse else self._g.out_edges(node_id, data=True)
        return [v if not reverse else u for u, v, d in edges if d.get("type") == edge_type]

    # ------------------------------------------------------------------
    # Queries (mirrors Neo4jGraphStore method-for-method)
    # ------------------------------------------------------------------
    def get_actor_profile(self, actor_id: str) -> dict[str, Any] | None:
        actor = self._node(actor_id)
        if not actor or actor.get("label") != "Actor":
            return None
        technique_ids = self._neighbors_by_edge(actor_id, "USES_TECHNIQUE")
        malware_ids = self._neighbors_by_edge(actor_id, "USES_MALWARE")
        campaign_ids = self._neighbors_by_edge(actor_id, "ATTRIBUTED_TO", reverse=True)
        return {
            "actor": actor,
            "techniques": [self._node(t) for t in technique_ids],
            "malware": [self._node(m) for m in malware_ids],
            "campaigns": [self._node(c) for c in campaign_ids],
        }

    def get_vulnerability_context(self, cve_id: str) -> dict[str, Any] | None:
        cve = self._node(cve_id)
        if not cve or cve.get("label") != "CVE":
            return None
        campaign_ids = self._neighbors_by_edge(cve_id, "EXPLOITED", reverse=True)
        actor_ids = set()
        for camp_id in campaign_ids:
            actor_ids.update(self._neighbors_by_edge(camp_id, "ATTRIBUTED_TO"))
        return {
            "cve": cve,
            "campaigns": [self._node(c) for c in campaign_ids],
            "actors": [self._node(a) for a in actor_ids],
        }

    def find_actors_by_technique(self, technique_id: str) -> list[dict[str, Any]]:
        actor_ids = self._neighbors_by_edge(technique_id, "USES_TECHNIQUE", reverse=True)
        return [self._node(a) for a in actor_ids]

    def map_techniques_to_actors(self, technique_ids: list[str]) -> list[dict[str, Any]]:
        wanted = set(technique_ids)
        results = []
        for node_id, data in self._g.nodes(data=True):
            if data.get("label") != "Actor":
                continue
            all_techniques = set(self._neighbors_by_edge(node_id, "USES_TECHNIQUE"))
            matched = sorted(all_techniques & wanted)
            if not matched:
                continue
            results.append(
                {
                    "actor": dict(data),
                    "matched_techniques": matched,
                    "match_count": len(matched),
                    "total_known_techniques": len(all_techniques),
                }
            )
        results.sort(key=lambda r: r["match_count"], reverse=True)
        return results

    def get_technique_context(self, technique_id: str) -> dict[str, Any] | None:
        technique = self._node(technique_id)
        if not technique or technique.get("label") != "Technique":
            return None
        tactic_ids = self._neighbors_by_edge(technique_id, "PART_OF")
        actor_ids = self._neighbors_by_edge(technique_id, "USES_TECHNIQUE", reverse=True)
        malware_ids = self._neighbors_by_edge(technique_id, "IMPLEMENTS", reverse=True)
        return {
            "technique": technique,
            "tactics": [self._node(t) for t in tactic_ids],
            "actors": [self._node(a) for a in actor_ids],
            "malware": [self._node(m) for m in malware_ids],
        }

    def resolve_indicator(self, value: str) -> dict[str, Any] | None:
        match = None
        for node_id, data in self._g.nodes(data=True):
            if data.get("label") == "Indicator" and data.get("value") == value:
                match = node_id
                break
        if match is None:
            return None
        malware_ids = self._neighbors_by_edge(match, "INDICATES")
        if not malware_ids:
            return None
        malware_id = malware_ids[0]
        actor_ids = self._neighbors_by_edge(malware_id, "USES_MALWARE", reverse=True)
        return {
            "indicator": self._node(match),
            "malware": self._node(malware_id),
            "actors": [self._node(a) for a in actor_ids],
        }

    def graph_stats(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for _, data in self._g.nodes(data=True):
            label = data.get("label", "Unknown")
            counts[label] = counts.get(label, 0) + 1
        return counts
