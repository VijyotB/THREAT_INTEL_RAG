"""
Selects the embedder based on env config. Defaults to the offline
TF-IDF fallback so the project runs with zero external downloads;
set USE_SENTENCE_TRANSFORMERS=true to use the real dense-embedding
model once you have internet access for the one-time model download.
"""
from __future__ import annotations

import os

from app.embeddings.embedder import Embedder, SentenceTransformerEmbedder, TfidfEmbedder


def build_embedder(corpus_for_tfidf_fallback: list[str]) -> Embedder:
    if os.getenv("USE_SENTENCE_TRANSFORMERS", "false").lower() == "true":
        return SentenceTransformerEmbedder()
    return TfidfEmbedder(corpus_for_tfidf_fallback)
