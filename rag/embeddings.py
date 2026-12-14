"""Embedding backends.

- FastEmbedEmbeddings: real local ONNX model (BAAI/bge-small-en-v1.5, 384 dims). No API key.
- HashEmbeddings: deterministic bag-of-words hashing. Lower quality, but needs no download,
  so CI and unit tests run offline.

Both implement LangChain's `Embeddings` interface, so they plug into any LangChain component.
"""

import hashlib
import math
import os
import re
from functools import lru_cache

from langchain_core.embeddings import Embeddings

from core.config import get_settings


class HashEmbeddings(Embeddings):
    def __init__(self, dim: int = 384):
        self.dim = dim

    def _embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        tokens = re.findall(r"[a-z0-9]+", text.lower())
        for tok in tokens + [f"{a}_{b}" for a, b in zip(tokens, tokens[1:], strict=False)]:
            h = int(hashlib.md5(tok.encode(), usedforsecurity=False).hexdigest(), 16)
            vec[h % self.dim] += 1.0 if (h >> 8) % 2 else -1.0
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._embed(text)


class FastEmbedEmbeddings(Embeddings):
    def __init__(self, model_name: str):
        from fastembed import TextEmbedding  # heavy import, keep lazy

        self.model = TextEmbedding(model_name=model_name, cache_dir=os.getenv("FASTEMBED_CACHE_PATH"))

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [v.tolist() for v in self.model.embed(texts)]

    def embed_query(self, text: str) -> list[float]:
        return next(iter(self.model.query_embed(text))).tolist()


@lru_cache
def get_embeddings() -> Embeddings:
    s = get_settings()
    if s.embedding_backend == "hash":
        return HashEmbeddings(s.embedding_dim)
    return FastEmbedEmbeddings(s.embedding_model)
