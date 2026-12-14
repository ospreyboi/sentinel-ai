"""Load policy markdown -> split by section -> embed -> store in pgvector.

Run:  python -m rag.ingestion
Re-running is safe: unchanged documents (same SHA-256) are skipped.
"""

import hashlib
import logging
from pathlib import Path

from langchain_core.documents import Document as LCDocument
from langchain_text_splitters import MarkdownHeaderTextSplitter, RecursiveCharacterTextSplitter
from sqlalchemy import delete

from core.database import init_db, session_scope
from core.models import Document, DocumentChunk
from rag.embeddings import get_embeddings

log = logging.getLogger("sentinel.rag")
POLICY_DIR = Path(__file__).resolve().parents[1] / "data" / "policies"


def parse_front_matter(raw: str) -> tuple[dict, str]:
    """Tiny front-matter parser: '---\\nkey: value\\n---\\nbody'."""
    meta: dict[str, str] = {}
    if raw.startswith("---"):
        _, header, body = raw.split("---", 2)
        for line in header.strip().splitlines():
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
        return meta, body.strip()
    return meta, raw


def split_policy(body: str, doc_meta: dict) -> list[LCDocument]:
    """Split on '##' headings first (keeps sections intact), then by size."""
    by_header = MarkdownHeaderTextSplitter(headers_to_split_on=[("##", "section")])
    by_size = RecursiveCharacterTextSplitter(chunk_size=900, chunk_overlap=120)
    chunks = by_size.split_documents(by_header.split_text(body))
    for c in chunks:
        c.metadata.update(doc_meta)
    return chunks


def ingest_directory(directory: Path = POLICY_DIR) -> int:
    embeddings, stored = get_embeddings(), 0
    for path in sorted(directory.glob("*.md")):
        raw = path.read_text(encoding="utf-8")
        sha = hashlib.sha256(raw.encode()).hexdigest()
        meta, body = parse_front_matter(raw)
        doc_id = path.stem
        with session_scope() as s:
            existing = s.get(Document, doc_id)
            if existing and existing.content_sha256 == sha:
                log.info("skip unchanged %s", doc_id)
                continue
            chunks = split_policy(
                body,
                {
                    "document_id": doc_id,
                    "title": meta.get("title", doc_id),
                    "version": meta.get("version", "1.0"),
                },
            )
            vectors = embeddings.embed_documents(
                [f"{c.metadata['title']} - {c.metadata.get('section', '')}\n{c.page_content}" for c in chunks]
            )
            s.execute(delete(DocumentChunk).where(DocumentChunk.document_id == doc_id))
            s.merge(
                Document(
                    id=doc_id,
                    title=meta.get("title", doc_id),
                    version=meta.get("version", "1.0"),
                    path=str(path.name),
                    content_sha256=sha,
                )
            )
            s.flush()
            for i, (chunk, vec) in enumerate(zip(chunks, vectors, strict=True)):
                s.add(
                    DocumentChunk(
                        document_id=doc_id,
                        section=chunk.metadata.get("section", ""),
                        chunk_index=i,
                        content=chunk.page_content,
                        embedding=vec,
                    )
                )
            stored += len(chunks)
            log.info("ingested %s (%d chunks)", doc_id, len(chunks))
    return stored


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    init_db()
    print(f"stored {ingest_directory()} chunks")
