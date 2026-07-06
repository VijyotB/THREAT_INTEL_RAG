"""
Assembles the LangGraph StateGraph:

    classify_intent -> extract_entities -> retrieve_vector -> retrieve_graph -+
                                                                               |
                        (intent == report_generation)  --> generate_report --+--> END
                        (otherwise)                    --> synthesize_answer-+
"""
from __future__ import annotations

from langgraph.graph import END, StateGraph

from app.graph.base import GraphStore
from app.llm.client import LLMClient
from app.rag.vector_store import VectorStore
from app.workflow.nodes import (
    make_classify_node,
    make_extract_entities_node,
    make_graph_retrieval_node,
    make_report_node,
    make_synthesis_node,
    make_vector_retrieval_node,
)
from app.workflow.state import WorkflowState


def _route_after_graph_retrieval(state: WorkflowState) -> str:
    return "generate_report" if state.get("intent") == "report_generation" else "synthesize_answer"


def build_workflow(graph_store: GraphStore, vector_store: VectorStore, llm_client: LLMClient):
    builder = StateGraph(WorkflowState)

    builder.add_node("classify_intent", make_classify_node())
    builder.add_node("extract_entities", make_extract_entities_node())
    builder.add_node("retrieve_vector", make_vector_retrieval_node(vector_store))
    builder.add_node("retrieve_graph", make_graph_retrieval_node(graph_store))
    builder.add_node("synthesize_answer", make_synthesis_node(llm_client))
    builder.add_node("generate_report", make_report_node(llm_client))

    builder.set_entry_point("classify_intent")
    builder.add_edge("classify_intent", "extract_entities")
    builder.add_edge("extract_entities", "retrieve_vector")
    builder.add_edge("retrieve_vector", "retrieve_graph")
    builder.add_conditional_edges(
        "retrieve_graph",
        _route_after_graph_retrieval,
        {"generate_report": "generate_report", "synthesize_answer": "synthesize_answer"},
    )
    builder.add_edge("synthesize_answer", END)
    builder.add_edge("generate_report", END)

    return builder.compile()
