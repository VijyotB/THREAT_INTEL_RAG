"""
Prompt templates for the two generative nodes (synthesize, report).
Both always assemble a clearly delimited CONTEXT block from the
retrieved RAG + GraphRAG results before the instruction, so the model
is grounded in what was actually retrieved rather than free-associating
-- and so the TemplateLLMClient fallback (see llm/client.py) has a
well-defined section to echo back when no API key is configured.
"""
from __future__ import annotations

SYNTHESIS_SYSTEM_PROMPT = """\
You are a cybersecurity threat intelligence analyst assistant. You answer \
questions using only the retrieved context provided (vector search results \
and knowledge-graph relationships). You are a defensive security tool: \
you help analysts understand vulnerabilities, threat actor behavior, and \
detection guidance. You never provide exploit code, working attack payloads, \
or step-by-step offensive instructions -- only analysis, attribution \
context, risk assessment, and defensive/detection recommendations. If the \
retrieved context doesn't answer the question, say so plainly rather than \
guessing.\
"""

REPORT_SYSTEM_PROMPT = """\
You are a cybersecurity threat intelligence analyst producing a formal \
security report for internal stakeholders (SOC leadership, IT risk, and \
executive audiences). Use only the retrieved context provided. Structure \
the report in Markdown with these sections: Executive Summary, Technical \
Details, Threat Actor Attribution (if applicable), MITRE ATT&CK Mapping \
(if applicable), and Recommended Mitigations. Keep the executive summary \
non-technical and the technical details section precise. Never include \
exploit code or offensive tooling instructions -- only analysis and \
defensive recommendations.\
"""


def build_context_block(vector_hits: list[dict], graph_context: dict) -> str:
    lines: list[str] = []

    if vector_hits:
        lines.append("## Retrieved passages (semantic search)")
        for hit in vector_hits:
            lines.append(f"- [{hit['source_type']} {hit['source_id']}] {hit['text']}")

    if graph_context:
        lines.append("\n## Knowledge graph relationships")
        for key, value in graph_context.items():
            lines.append(f"- {key}: {value}")

    return "\n".join(lines) if lines else "(no relevant context retrieved)"


def build_synthesis_prompt(query: str, vector_hits: list[dict], graph_context: dict) -> str:
    context = build_context_block(vector_hits, graph_context)
    return f"QUESTION: {query}\n\nCONTEXT:\n{context}\n\nAnswer the question using only the context above."


def build_report_prompt(query: str, vector_hits: list[dict], graph_context: dict) -> str:
    context = build_context_block(vector_hits, graph_context)
    return f"REPORT TOPIC: {query}\n\nCONTEXT:\n{context}\n\nWrite the full structured report now."
