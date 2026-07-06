"""
Embedding abstraction for the RAG layer.

SentenceTransformerEmbedder is the production embedder (all-MiniLM-L6-v2,
dense semantic embeddings). It requires downloading model weights from
Hugging Face on first run, so it needs outbound internet access once.

TfidfEmbedder is a dependency-light fallback with no model download --
useful for offline development/CI, or as a cheap baseline to compare
retrieval quality against, similar in spirit to the cost-conscious
embedding choices you'd make in a real "cost-efficient RAG" build.

Both implement the same encode(texts) -> list[list[float]] interface,
selected in embeddings/factory.py.
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class Embedder(ABC):
    @abstractmethod
    def encode(self, texts: list[str]) -> list[list[float]]: ...

    @property
    @abstractmethod
    def dimension(self) -> int: ...


class SentenceTransformerEmbedder(Embedder):
    def __init__(self, model_name: str = "all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # deferred import

        self._model = SentenceTransformer(model_name)

    def encode(self, texts: list[str]) -> list[list[float]]:
        return self._model.encode(texts, normalize_embeddings=True).tolist()

    @property
    def dimension(self) -> int:
        return self._model.get_sentence_embedding_dimension()


class TfidfEmbedder(Embedder):
    """
    A fitted TF-IDF vectorizer used as a dependency-light stand-in for
    dense embeddings. Cosine similarity over TF-IDF vectors still
    supports semantic-ish retrieval for keyword-overlapping domains
    like CVE/ATT&CK text, which is why this remains a reasonable
    fallback rather than a purely arbitrary stub.
    """

    def __init__(self, corpus: list[str], max_features: int = 2048):
        from sklearn.feature_extraction.text import TfidfVectorizer

        self._vectorizer = TfidfVectorizer(max_features=max_features, stop_words="english")
        self._vectorizer.fit(corpus)
        self._dim = len(self._vectorizer.vocabulary_)

    def encode(self, texts: list[str]) -> list[list[float]]:
        matrix = self._vectorizer.transform(texts)
        return matrix.toarray().tolist()

    @property
    def dimension(self) -> int:
        return self._dim
