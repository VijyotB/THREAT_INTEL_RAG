"""
Node functions for the threat-intel LangGraph workflow. Each node is a
plain function of (state) -> partial state update, per LangGraph
convention. The graph wiring lives in workflow/graph.py.
"""
from __future__ import annotations

from app.graph.base import GraphStore
from app.llm.client import LLMClient
from app.rag.vector_store import VectorStore
from app.workflow.entities import (
    extract_actor_ids,
    extract_cve_ids,
    extract_indicator_values,
    extract_technique_ids,
)
from app.workflow.intent import classify_intent
from app.workflow.prompts import (
    REPORT_SYSTEM_PROMPT,
    SYNTHESIS_SYSTEM_PROMPT,
    build_report_prompt,
    build_synthesis_prompt,
)
from app.workflow.state import WorkflowState


def make_classify_node():
    def node(state: WorkflowState) -> dict:
        return {"intent": classify_intent(state["query"])}

    return node


def make_extract_entities_node():
    def node(state: WorkflowState) -> dict:
        query = state["query"]
        return {
            "cve_ids": extract_cve_ids(query),
            "technique_ids": extract_technique_ids(query),
            "actor_ids": extract_actor_ids(query),
            "indicator_values": extract_indicator_values(query),
        }

    return node


def make_vector_retrieval_node(vector_store: VectorStore, top_k: int = 5):
    def node(state: WorkflowState) -> dict:
        hits = vector_store.search(state["query"], top_k=top_k)
        return {"vector_hits": hits}

    return node


def make_graph_retrieval_node(graph_store: GraphStore):
    def node(state: WorkflowState) -> dict:
        context: dict = {}

        for cve_id in state.get("cve_ids", []):
            result = graph_store.get_vulnerability_context(cve_id)
            if result:
                context[f"vulnerability:{cve_id}"] = _summarize_vuln_context(result)

        for actor_id in state.get("actor_ids", []):
            result = graph_store.get_actor_profile(actor_id)
            if result:
                context[f"actor:{actor_id}"] = _summarize_actor_profile(result)

        for technique_id in state.get("technique_ids", []):
            result = graph_store.get_technique_context(technique_id)
            if result:
                context[f"technique:{technique_id}"] = _summarize_technique_context(result)

        for value in state.get("indicator_values", []):
            result = graph_store.resolve_indicator(value)
            if result:
                context[f"indicator:{value}"] = _summarize_indicator(result)

        if state.get("intent") == "attack_mapping" and state.get("technique_ids"):
            mapping = graph_store.map_techniques_to_actors(state["technique_ids"])
            if mapping:
                context["attack_mapping_ranked_actors"] = _summarize_attack_mapping(mapping)

        return {"graph_context": context}

    return node


def make_synthesis_node(llm_client: LLMClient):
    def node(state: WorkflowState) -> dict:
        prompt = build_synthesis_prompt(state["query"], state.get("vector_hits", []), state.get("graph_context", {}))
        answer = llm_client.complete(SYNTHESIS_SYSTEM_PROMPT, prompt)
        return {"answer": answer}

    return node


def make_report_node(llm_client: LLMClient):
    def node(state: WorkflowState) -> dict:
        prompt = build_report_prompt(state["query"], state.get("vector_hits", []), state.get("graph_context", {}))
        report = llm_client.complete(REPORT_SYSTEM_PROMPT, prompt)
        return {"report_markdown": report}

    return node


# ----------------------------------------------------------------------
# Context summarization helpers -- turn raw graph query results into
# compact text suitable for prompt inclusion.
# ----------------------------------------------------------------------
def _summarize_vuln_context(result: dict) -> str:
    cve = result["cve"]
    parts = [f"{cve['id']} ({cve.get('severity', 'Unknown')}, CVSS {cve.get('cvss_score', '?')}): {cve.get('title', '')}"]
    if result["actors"]:
        parts.append("Linked actors: " + ", ".join(a["name"] for a in result["actors"]))
    if result["campaigns"]:
        parts.append("Linked campaigns: " + ", ".join(c["name"] for c in result["campaigns"]))
    return " | ".join(parts)


def _summarize_actor_profile(result: dict) -> str:
    actor = result["actor"]
    parts = [f"{actor['name']}: {actor.get('description', '')}"]
    if result["techniques"]:
        parts.append("Known techniques: " + ", ".join(f"{t['id']} {t['name']}" for t in result["techniques"]))
    if result["malware"]:
        parts.append("Known malware: " + ", ".join(m["name"] for m in result["malware"]))
    if result["campaigns"]:
        parts.append("Campaigns: " + ", ".join(c["name"] for c in result["campaigns"]))
    return " | ".join(parts)


def _summarize_technique_context(result: dict) -> str:
    tech = result["technique"]
    parts = [f"{tech['id']} {tech['name']}: {tech.get('description', '')}"]
    if result["tactics"]:
        parts.append("Tactic(s): " + ", ".join(t["name"] for t in result["tactics"]))
    if result["actors"]:
        parts.append("Observed with actors: " + ", ".join(a["name"] for a in result["actors"]))
    parts.append(f"Detection guidance: {tech.get('detection_hint', 'n/a')}")
    return " | ".join(parts)


def _summarize_indicator(result: dict) -> str:
    ind = result["indicator"]
    parts = [f"Indicator {ind['value']} ({ind['type']}, confidence {ind.get('confidence', '?')}) -> {result['malware']['name']}"]
    if result["actors"]:
        parts.append("Associated actors: " + ", ".join(a["name"] for a in result["actors"]))
    return " | ".join(parts)


def _summarize_attack_mapping(mapping: list[dict]) -> str:
    lines = []
    for entry in mapping[:5]:
        lines.append(
            f"{entry['actor']['name']}: matched {entry['match_count']}/{entry['total_known_techniques']} "
            f"known techniques ({', '.join(entry['matched_techniques'])})"
        )
    return "; ".join(lines)
