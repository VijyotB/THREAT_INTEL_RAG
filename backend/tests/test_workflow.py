import pytest

from app.embeddings.embedder import TfidfEmbedder
from app.graph.loader import seed_graph
from app.graph.memory_store import InMemoryGraphStore
from app.llm.client import TemplateLLMClient
from app.rag.documents import build_documents
from app.rag.vector_store import VectorStore
from app.workflow.graph import build_workflow


@pytest.fixture
def workflow():
    graph_store = InMemoryGraphStore()
    seed_graph(graph_store)

    docs = build_documents()
    embedder = TfidfEmbedder(corpus=[d["text"] for d in docs])
    vector_store = VectorStore(embedder)
    vector_store.index_documents(docs)

    return build_workflow(graph_store, vector_store, TemplateLLMClient())


def test_vulnerability_query_routes_to_synthesis_with_cve_entity(workflow):
    result = workflow.invoke({"query": "What is CVE-2021-44228 and how severe is it?"})
    assert result["intent"] == "vulnerability_analysis"
    assert "CVE-2021-44228" in result["cve_ids"]
    assert "answer" in result
    assert "report_markdown" not in result or result.get("report_markdown", "") == ""


def test_attack_mapping_query_populates_ranked_actors_in_graph_context(workflow):
    result = workflow.invoke(
        {"query": "we saw T1566 then T1003 and T1560 on a finance host - map this to known attack techniques"}
    )
    assert result["intent"] == "attack_mapping"
    assert set(result["technique_ids"]) == {"T1003", "T1560", "T1566"}
    assert "attack_mapping_ranked_actors" in result["graph_context"]
    assert "FIN7" in result["graph_context"]["attack_mapping_ranked_actors"]


def test_report_generation_query_routes_to_report_node(workflow):
    result = workflow.invoke({"query": "Generate a report about FIN7"})
    assert result["intent"] == "report_generation"
    assert result.get("report_markdown", "") != ""
    assert "G0046" in result["actor_ids"]


def test_indicator_in_query_resolves_via_graph(workflow):
    result = workflow.invoke({"query": "we observed beaconing to 203.0.113.44, what is this?"})
    assert "203.0.113.44" in result["indicator_values"]
    assert any(key.startswith("indicator:") for key in result["graph_context"])
