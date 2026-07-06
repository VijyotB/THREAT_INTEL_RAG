"""
Thin wrapper around a Chroma collection that handles embedding + upsert
+ query, decoupled from which Embedder implementation is behind it.
"""
from __future__ import annotations

from typing import Any

import chromadb

from app.embeddings.embedder import Embedder


class VectorStore:
    def __init__(self, embedder: Embedder, collection_name: str = "threat_intel"):
        self._embedder = embedder
        self._client = chromadb.EphemeralClient()
        # embedding_function=None: we compute + supply embeddings ourselves
        # via `embedder`, rather than relying on Chroma's default
        # downloaded embedding model.
        self._collection = self._client.get_or_create_collection(collection_name, embedding_function=None)

    def index_documents(self, documents: list[dict]) -> None:
        texts = [d["text"] for d in documents]
        embeddings = self._embedder.encode(texts)
        self._collection.add(
            ids=[d["id"] for d in documents],
            embeddings=embeddings,
            documents=texts,
            metadatas=[{"source_type": d["source_type"], "source_id": d["source_id"]} for d in documents],
        )

    def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        query_embedding = self._embedder.encode([query])[0]
        result = self._collection.query(query_embeddings=[query_embedding], n_results=top_k)

        hits = []
        ids = result.get("ids", [[]])[0]
        docs = result.get("documents", [[]])[0]
        metas = result.get("metadatas", [[]])[0]
        distances = result.get("distances", [[]])[0]
        for doc_id, text, meta, distance in zip(ids, docs, metas, distances):
            hits.append(
                {
                    "id": doc_id,
                    "text": text,
                    "source_type": meta["source_type"],
                    "source_id": meta["source_id"],
                    "distance": distance,
                }
            )
        return hits
