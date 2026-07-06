# AI Cybersecurity Threat Intelligence RAG Platform

A defensive-security platform that combines **RAG** (semantic search over CVE /
MITRE ATT&CK / threat-actor text) with **GraphRAG** (Neo4j knowledge-graph
traversal) through a **LangGraph** agentic workflow, exposed via **FastAPI**,
for vulnerability analysis, threat hunting, attack mapping, and automated
security report generation.

> **Scope note:** this is a defensive threat-intelligence and detection tool.
> It organizes and reasons over *publicly documented* threat intel (NVD-style
> CVE records, the public MITRE ATT&CK framework, public threat-actor
> attribution) to help analysts understand risk and write detection/response
> guidance. It does not generate exploit code or offensive tooling -- that
> boundary is enforced directly in the system prompts (see
> `app/workflow/prompts.py`).

## Architecture

```
                         ┌─────────────────────────┐
   query ───────────────▶│   LangGraph Workflow     │
                         │                          │
                         │  classify_intent          │
                         │       │                   │
                         │  extract_entities         │──▶ regex CVE/ATT&CK/actor/IOC extraction
                         │       │                   │
                         │  retrieve_vector ─────────┼──▶ Chroma vector search (RAG)
                         │       │                   │
                         │  retrieve_graph ──────────┼──▶ Neo4j / NetworkX traversal (GraphRAG)
                         │       │                   │
                         │  (report?) ──yes──▶ generate_report ──▶ Claude
                         │       │no                  │
                         │       ▼                   │
                         │  synthesize_answer ────────┼──▶ Claude
                         └─────────────────────────┘
```

## Why RAG *and* GraphRAG

Vector search alone answers "what does this text say" but not "what's
connected to what" -- e.g. *which actors are known to exploit this CVE* isn't
really a semantic-similarity question, it's a graph traversal. This platform
runs both and merges them into one prompt: vector search surfaces the most
relevant unstructured passages, while the knowledge graph supplies exact
structured relationships (actor → technique → malware → CVE → campaign) that
retrieval alone can't reliably reconstruct.

## Project structure

```
backend/
├── app/
│   ├── data/                  Sample dataset: CVEs, MITRE ATT&CK subset, actors/malware/IOCs/campaigns
│   ├── graph/
│   │   ├── base.py             GraphStore interface (the GraphRAG contract)
│   │   ├── neo4j_store.py      Real Neo4j implementation (Cypher)
│   │   ├── memory_store.py     NetworkX fallback -- same interface, no external DB needed
│   │   ├── factory.py          Picks Neo4j vs in-memory via USE_NEO4J env var
│   │   └── loader.py           Seeds a GraphStore with the sample dataset
│   ├── embeddings/
│   │   ├── embedder.py         SentenceTransformerEmbedder (production) + TfidfEmbedder (offline fallback)
│   │   └── factory.py          Picks embedder via USE_SENTENCE_TRANSFORMERS env var
│   ├── rag/
│   │   ├── documents.py        Flattens structured records into RAG-indexable text
│   │   └── vector_store.py     Chroma wrapper (embedding-agnostic)
│   ├── llm/
│   │   ├── client.py           AnthropicLLMClient (Claude) + TemplateLLMClient (offline fallback)
│   │   └── factory.py          Picks LLM client via ANTHROPIC_API_KEY presence
│   ├── workflow/
│   │   ├── state.py            LangGraph state schema
│   │   ├── entities.py         Deterministic CVE/ATT&CK/actor/IOC extraction
│   │   ├── intent.py            Deterministic intent classifier
│   │   ├── prompts.py          System/user prompts (defensive-use boundary enforced here)
│   │   ├── nodes.py             Node functions (classify, extract, retrieve x2, synthesize, report)
│   │   └── graph.py             StateGraph assembly + conditional routing
│   ├── routes/                 query, reports, graph (actor/CVE/attack-mapping), health
│   ├── schemas/api.py           Pydantic request/response models
│   ├── dependencies.py          App-wide singleton wiring, built once at startup
│   └── main.py                  FastAPI app
├── tests/                       36 passing tests across graph, RAG, workflow, and API layers
├── requirements.txt
└── .env.example
```

## Running it locally

```bash
cd backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # optional -- see "backends" below
uvicorn app.main:app --reload
```

Open **http://127.0.0.1:8000/docs** for interactive Swagger docs, or run the
test suite:

```bash
pytest tests/ -v
```

### Try it

```bash
curl -X POST http://127.0.0.1:8000/api/query \
  -H "Content-Type: application/json" \
  -d '{"query": "What is CVE-2023-34362 and who has exploited it?"}'

curl -X POST http://127.0.0.1:8000/api/graph/attack-mapping \
  -H "Content-Type: application/json" \
  -d '{"observed_technique_ids": ["T1566", "T1003", "T1560"]}'

curl -X POST http://127.0.0.1:8000/api/reports/generate \
  -H "Content-Type: application/json" \
  -d '{"topic": "FIN7 threat actor profile and related CVEs"}'
```

## Three swappable backends -- and why

Every external dependency in this project (graph DB, embedding model, LLM) is
behind an interface with an offline fallback, selected by env var. This is
what let the whole pipeline -- graph traversal, retrieval ranking, LangGraph
routing, and all 36 tests -- be built and verified end-to-end in a sandboxed
environment with no database server and no model-hosting network access,
while still shipping the real production path for each:

| Concern     | Production                          | Offline fallback (default)         | Switch                        |
|-------------|--------------------------------------|-------------------------------------|--------------------------------|
| Graph store | Neo4j (`neo4j_store.py`, real Cypher) | NetworkX in-memory (`memory_store.py`) | `USE_NEO4J=true` + connection env vars |
| Embeddings  | sentence-transformers (`all-MiniLM-L6-v2`) | scikit-learn TF-IDF                | `USE_SENTENCE_TRANSFORMERS=true` |
| LLM         | Claude via Anthropic API             | Deterministic template response     | set `ANTHROPIC_API_KEY`        |

`GET /api/health` reports which backend is active for each.

**What's been actually run and verified:** the full stack end-to-end
(NetworkX graph + TF-IDF embeddings + template LLM) -- all 36 tests pass, and
a live `uvicorn` server was exercised against every endpoint. **What requires
your own setup to verify:** the real Neo4j Cypher queries against a live
database, the sentence-transformers embedder (needs a Hugging Face model
download), and actual Claude-generated synthesis/report text (needs your
Anthropic API key) -- these three production code paths are fully written
but weren't executed against live external services in this build environment.

## Running against real Neo4j

```bash
docker run -d --name threat-intel-neo4j -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/change-me neo4j:5

# .env
USE_NEO4J=true
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=change-me
```

The same `seed_graph()` call and every route work unchanged -- that's the
point of the `GraphStore` interface.

## Sample dataset

`app/data/` ships a small but real-shaped dataset: 6 CVEs (Log4Shell, Citrix
Bleed, MOVEit, Follina, etc.), a 12-technique / 12-tactic subset of the public
MITRE ATT&CK framework, 3 public ATT&CK-catalogued threat actors (APT29,
FIN7, Lazarus Group) with their known techniques/malware, 2 illustrative
campaigns linking actors to CVEs, and 4 IOCs. All indicator values
(IPs/domains/hashes) use RFC 5737 documentation ranges or made-up hashes --
none correspond to real active infrastructure.

## Extending toward production

- Swap in a real NVD/MISP/OpenCTI feed in place of `app/data/sample_cves.py`.
- Add authentication before exposing this outside a trusted SOC network.
- Persist the vector index (Chroma supports a persistent client) instead of
  the current ephemeral in-process one.
- Add a feedback loop: let analysts rate synthesized answers to tune
  retrieval `top_k` and prompt structure over time.
