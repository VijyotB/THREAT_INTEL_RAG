"""
Neo4j-backed implementation of GraphStore.

Graph schema:
  (:CVE {id, title, description, cvss_score, severity, published, cwe})
  (:Tactic {id, name})
  (:Technique {id, name, description, detection_hint})
  (:Actor {id, name, aliases, description})
  (:Malware {id, name, type, description})
  (:Indicator {id, type, value, confidence, first_seen})
  (:Campaign {id, name, description, start_date})

  (:Technique)-[:PART_OF]->(:Tactic)
  (:Actor)-[:USES_TECHNIQUE]->(:Technique)
  (:Actor)-[:USES_MALWARE]->(:Malware)
  (:Malware)-[:IMPLEMENTS]->(:Technique)
  (:Indicator)-[:INDICATES]->(:Malware)
  (:Campaign)-[:ATTRIBUTED_TO]->(:Actor)
  (:Campaign)-[:EXPLOITED]->(:CVE)
"""
from __future__ import annotations

from typing import Any

from neo4j import GraphDatabase

from app.graph.base import GraphStore


class Neo4jGraphStore(GraphStore):
    def __init__(self, uri: str, user: str, password: str):
        self._driver = GraphDatabase.driver(uri, auth=(user, password))

    def close(self) -> None:
        self._driver.close()

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def load_dataset(self, cves, tactics, techniques, actors, malware, indicators, campaigns) -> None:
        with self._driver.session() as session:
            session.execute_write(self._clear_all)
            session.execute_write(self._load_cves, cves)
            session.execute_write(self._load_tactics, tactics)
            session.execute_write(self._load_techniques, techniques)
            session.execute_write(self._load_actors, actors)
            session.execute_write(self._load_malware, malware)
            session.execute_write(self._load_indicators, indicators)
            session.execute_write(self._load_campaigns, campaigns)

    @staticmethod
    def _clear_all(tx):
        tx.run("MATCH (n) DETACH DELETE n")

    @staticmethod
    def _load_cves(tx, cves):
        tx.run(
            """
            UNWIND $rows AS row
            MERGE (c:CVE {id: row.id})
            SET c.title = row.title, c.description = row.description,
                c.cvss_score = row.cvss_score, c.severity = row.severity,
                c.published = row.published, c.cwe = row.cwe,
                c.affected_products = row.affected_products
            """,
            rows=cves,
        )

    @staticmethod
    def _load_tactics(tx, tactics):
        tx.run(
            "UNWIND $rows AS row MERGE (t:Tactic {id: row.id}) SET t.name = row.name",
            rows=tactics,
        )

    @staticmethod
    def _load_techniques(tx, techniques):
        tx.run(
            """
            UNWIND $rows AS row
            MERGE (te:Technique {id: row.id})
            SET te.name = row.name, te.description = row.description,
                te.detection_hint = row.detection_hint
            WITH te, row
            UNWIND row.tactic_ids AS tid
            MATCH (ta:Tactic {id: tid})
            MERGE (te)-[:PART_OF]->(ta)
            """,
            rows=techniques,
        )

    @staticmethod
    def _load_actors(tx, actors):
        tx.run(
            """
            UNWIND $rows AS row
            MERGE (a:Actor {id: row.id})
            SET a.name = row.name, a.aliases = row.aliases, a.description = row.description
            WITH a, row
            UNWIND row.technique_ids AS tid
            MATCH (te:Technique {id: tid})
            MERGE (a)-[:USES_TECHNIQUE]->(te)
            """,
            rows=actors,
        )
        tx.run(
            """
            UNWIND $rows AS row
            MATCH (a:Actor {id: row.id})
            UNWIND row.malware_ids AS mid
            MERGE (m:Malware {id: mid})
            MERGE (a)-[:USES_MALWARE]->(m)
            """,
            rows=actors,
        )

    @staticmethod
    def _load_malware(tx, malware):
        tx.run(
            """
            UNWIND $rows AS row
            MERGE (m:Malware {id: row.id})
            SET m.name = row.name, m.type = row.type, m.description = row.description
            WITH m, row
            UNWIND row.technique_ids AS tid
            MATCH (te:Technique {id: tid})
            MERGE (m)-[:IMPLEMENTS]->(te)
            """,
            rows=malware,
        )

    @staticmethod
    def _load_indicators(tx, indicators):
        tx.run(
            """
            UNWIND $rows AS row
            MERGE (i:Indicator {id: row.id})
            SET i.type = row.type, i.value = row.value,
                i.confidence = row.confidence, i.first_seen = row.first_seen
            WITH i, row
            MATCH (m:Malware {id: row.related_malware_id})
            MERGE (i)-[:INDICATES]->(m)
            """,
            rows=indicators,
        )

    @staticmethod
    def _load_campaigns(tx, campaigns):
        tx.run(
            """
            UNWIND $rows AS row
            MERGE (c:Campaign {id: row.id})
            SET c.name = row.name, c.description = row.description, c.start_date = row.start_date
            WITH c, row
            MATCH (a:Actor {id: row.actor_id})
            MERGE (c)-[:ATTRIBUTED_TO]->(a)
            WITH c, row
            UNWIND row.cve_ids AS cveId
            MATCH (cve:CVE {id: cveId})
            MERGE (c)-[:EXPLOITED]->(cve)
            """,
            rows=campaigns,
        )

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------
    def get_actor_profile(self, actor_id: str) -> dict[str, Any] | None:
        query = """
        MATCH (a:Actor {id: $id})
        OPTIONAL MATCH (a)-[:USES_TECHNIQUE]->(te:Technique)
        OPTIONAL MATCH (a)-[:USES_MALWARE]->(m:Malware)
        OPTIONAL MATCH (c:Campaign)-[:ATTRIBUTED_TO]->(a)
        RETURN a AS actor,
               collect(DISTINCT te) AS techniques,
               collect(DISTINCT m) AS malware,
               collect(DISTINCT c) AS campaigns
        """
        with self._driver.session() as session:
            record = session.run(query, id=actor_id).single()
        if not record or record["actor"] is None:
            return None
        return {
            "actor": dict(record["actor"]),
            "techniques": [dict(t) for t in record["techniques"] if t],
            "malware": [dict(m) for m in record["malware"] if m],
            "campaigns": [dict(c) for c in record["campaigns"] if c],
        }

    def get_vulnerability_context(self, cve_id: str) -> dict[str, Any] | None:
        query = """
        MATCH (cve:CVE {id: $id})
        OPTIONAL MATCH (camp:Campaign)-[:EXPLOITED]->(cve)
        OPTIONAL MATCH (camp)-[:ATTRIBUTED_TO]->(a:Actor)
        RETURN cve, collect(DISTINCT camp) AS campaigns, collect(DISTINCT a) AS actors
        """
        with self._driver.session() as session:
            record = session.run(query, id=cve_id).single()
        if not record or record["cve"] is None:
            return None
        return {
            "cve": dict(record["cve"]),
            "campaigns": [dict(c) for c in record["campaigns"] if c],
            "actors": [dict(a) for a in record["actors"] if a],
        }

    def find_actors_by_technique(self, technique_id: str) -> list[dict[str, Any]]:
        query = """
        MATCH (a:Actor)-[:USES_TECHNIQUE]->(te:Technique {id: $id})
        RETURN DISTINCT a
        """
        with self._driver.session() as session:
            result = session.run(query, id=technique_id)
            return [dict(r["a"]) for r in result]

    def map_techniques_to_actors(self, technique_ids: list[str]) -> list[dict[str, Any]]:
        query = """
        MATCH (a:Actor)-[:USES_TECHNIQUE]->(te:Technique)
        WHERE te.id IN $ids
        WITH a, collect(DISTINCT te.id) AS matched
        MATCH (a)-[:USES_TECHNIQUE]->(allTe:Technique)
        WITH a, matched, collect(DISTINCT allTe.id) AS allTechniques
        RETURN a, matched, size(matched) AS matchCount, size(allTechniques) AS totalTechniques
        ORDER BY matchCount DESC
        """
        with self._driver.session() as session:
            result = session.run(query, ids=technique_ids)
            return [
                {
                    "actor": dict(r["a"]),
                    "matched_techniques": r["matched"],
                    "match_count": r["matchCount"],
                    "total_known_techniques": r["totalTechniques"],
                }
                for r in result
            ]

    def get_technique_context(self, technique_id: str) -> dict[str, Any] | None:
        query = """
        MATCH (te:Technique {id: $id})
        OPTIONAL MATCH (te)-[:PART_OF]->(ta:Tactic)
        OPTIONAL MATCH (a:Actor)-[:USES_TECHNIQUE]->(te)
        OPTIONAL MATCH (m:Malware)-[:IMPLEMENTS]->(te)
        RETURN te, collect(DISTINCT ta) AS tactics, collect(DISTINCT a) AS actors, collect(DISTINCT m) AS malware
        """
        with self._driver.session() as session:
            record = session.run(query, id=technique_id).single()
        if not record or record["te"] is None:
            return None
        return {
            "technique": dict(record["te"]),
            "tactics": [dict(t) for t in record["tactics"] if t],
            "actors": [dict(a) for a in record["actors"] if a],
            "malware": [dict(m) for m in record["malware"] if m],
        }

    def resolve_indicator(self, value: str) -> dict[str, Any] | None:
        query = """
        MATCH (i:Indicator {value: $value})-[:INDICATES]->(m:Malware)
        OPTIONAL MATCH (a:Actor)-[:USES_MALWARE]->(m)
        RETURN i, m, collect(DISTINCT a) AS actors
        """
        with self._driver.session() as session:
            record = session.run(query, value=value).single()
        if not record or record["i"] is None:
            return None
        return {
            "indicator": dict(record["i"]),
            "malware": dict(record["m"]),
            "actors": [dict(a) for a in record["actors"] if a],
        }

    def graph_stats(self) -> dict[str, int]:
        query = """
        MATCH (n)
        RETURN labels(n)[0] AS label, count(*) AS count
        """
        with self._driver.session() as session:
            result = session.run(query)
            return {r["label"]: r["count"] for r in result}
