import pytest

from app.embeddings.embedder import TfidfEmbedder
from app.rag.documents import build_documents
from app.rag.vector_store import VectorStore


@pytest.fixture
def indexed_store():
    docs = build_documents()
    embedder = TfidfEmbedder(corpus=[d["text"] for d in docs])
    vs = VectorStore(embedder)
    vs.index_documents(docs)
    return vs


def test_documents_cover_all_source_types():
    docs = build_documents()
    source_types = {d["source_type"] for d in docs}
    assert source_types == {"CVE", "Technique", "Actor", "Malware", "Campaign"}


def test_search_returns_requested_number_of_hits(indexed_store):
    hits = indexed_store.search("phishing email attachment", top_k=3)
    assert len(hits) == 3


def test_search_surfaces_relevant_cve_for_moveit_query(indexed_store):
    hits = indexed_store.search("unauthenticated SQL injection in a managed file transfer appliance", top_k=3)
    top_ids = [h["source_id"] for h in hits]
    assert "CVE-2023-34362" in top_ids


def test_search_surfaces_ransomware_technique(indexed_store):
    hits = indexed_store.search("ransomware encrypting files and deleting shadow copies", top_k=3)
    top_ids = [h["source_id"] for h in hits]
    assert "T1486" in top_ids
