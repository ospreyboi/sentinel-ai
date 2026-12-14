import os

# Unit tests run fully offline: hash embeddings, no LLM.
os.environ.setdefault("EMBEDDING_BACKEND", "hash")
os.environ.setdefault("LLM_MODEL", "")
