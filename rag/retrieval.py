"""Policy retrieval as a LangChain retriever backed by pgvector cosine distance."""

from langchain_core.callbacks import CallbackManagerForRetrieverRun
from langchain_core.documents import Document as LCDocument
from langchain_core.retrievers import BaseRetriever
from sqlalchemy import select

from core.database import session_scope
from core.models import Document, DocumentChunk
from rag.embeddings import get_embeddings


class PolicyRetriever(BaseRetriever):
    """Returns policy chunks with citation metadata (doc, version, section, score)."""

    k: int = 4
    max_distance: float = 0.8  # drop weak matches instead of padding the context

    def _get_relevant_documents(
        self, query: str, *, run_manager: CallbackManagerForRetrieverRun
    ) -> list[LCDocument]:
        qvec = get_embeddings().embed_query(query)
        distance = DocumentChunk.embedding.cosine_distance(qvec).label("distance")
        stmt = (
            select(DocumentChunk, Document, distance)
            .join(Document, Document.id == DocumentChunk.document_id)
            .order_by(distance)
            .limit(self.k)
        )
        with session_scope() as s:
            rows = s.execute(stmt).all()
        docs = []
        for chunk, doc, dist in rows:
            if dist is not None and dist > self.max_distance:
                continue
            docs.append(
                LCDocument(
                    page_content=chunk.content,
                    metadata={
                        "document_id": doc.id,
                        "title": doc.title,
                        "version": doc.version,
                        "section": chunk.section,
                        "chunk_index": chunk.chunk_index,
                        "score": round(1 - float(dist), 3),
                        "citation": f"{doc.title} v{doc.version}, {chunk.section}",
                    },
                )
            )
        return docs
