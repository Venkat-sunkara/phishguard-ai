"""
Retrieval-Augmented Generation (RAG) engine for PhishGuard AI.

Implements:
  1. Document loading from backend/app/rag/knowledge_base/*.md
  2. Heading-aware overlapping text chunking
  3. Dense vector embeddings (TF-IDF + L2-normalized vectors, optional FAISS index when installed)
  4. Persistent index storage on disk
  5. Cosine-similarity retrieval returning top-k chunks with metadata & scores
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

try:
    import faiss  # type: ignore
    _HAS_FAISS = True
except Exception:
    faiss = None
    _HAS_FAISS = False


class CybersecurityRAG:
    def __init__(
        self,
        kb_dir: Path,
        index_dir: Path,
        chunk_size: int = 550,
        chunk_overlap: int = 80,
    ) -> None:
        self.kb_dir = Path(kb_dir)
        self.index_dir = Path(index_dir)
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap

        self.vectorizer: TfidfVectorizer | None = None
        self.matrix: np.ndarray | None = None
        self.faiss_index: Any = None
        self.chunks: List[Dict[str, Any]] = []
        self.backend_name = "FAISS" if _HAS_FAISS else "NumPy Cosine Vector Store"

    def _load_documents(self) -> List[Dict[str, Any]]:
        docs: List[Dict[str, Any]] = []
        if not self.kb_dir.exists():
            return docs
        for path in sorted(self.kb_dir.glob("*.md")):
            text = path.read_text(encoding="utf-8")
            title_match = re.search(r"^#\s+(.+)$", text, re.MULTILINE)
            title = title_match.group(1).strip() if title_match else path.stem.replace("_", " ").title()
            docs.append({
                "source": path.name,
                "title": title,
                "category": path.stem.replace("_", " ").title(),
                "content": text,
            })
        return docs

    def _chunk_document(self, doc: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Heading-aware overlapping chunker preserving section titles."""
        content = doc["content"]
        sections = re.split(r"(?=^##\s+)", content, flags=re.MULTILINE)
        chunks: List[Dict[str, Any]] = []
        chunk_idx = 0

        for sec in sections:
            sec = sec.strip()
            if not sec:
                continue
            heading_match = re.match(r"^#{1,2}\s+(.+)$", sec, re.MULTILINE)
            section_heading = heading_match.group(1).strip() if heading_match else doc["title"]
            body = re.sub(r"^#{1,2}\s+.+\n?", "", sec, count=1).strip()
            if not body:
                continue

            if len(body) <= self.chunk_size:
                chunks.append({
                    "chunk_id": f"{doc['source']}::{chunk_idx}",
                    "source": doc["source"],
                    "title": doc["title"],
                    "section": section_heading,
                    "category": doc["category"],
                    "text": body,
                })
                chunk_idx += 1
            else:
                step = max(self.chunk_size - self.chunk_overlap, 100)
                start = 0
                while start < len(body):
                    piece = body[start : start + self.chunk_size].strip()
                    if piece:
                        chunks.append({
                            "chunk_id": f"{doc['source']}::{chunk_idx}",
                            "source": doc["source"],
                            "title": doc["title"],
                            "section": section_heading,
                            "category": doc["category"],
                            "text": piece,
                        })
                        chunk_idx += 1
                    start += step
        return chunks

    def build_index(self, force: bool = False) -> Dict[str, Any]:
        self.index_dir.mkdir(parents=True, exist_ok=True)
        vec_path = self.index_dir / "tfidf_vectorizer.joblib"
        mat_path = self.index_dir / "vectors.npy"
        chunks_path = self.index_dir / "chunks.json"

        if not force and vec_path.exists() and mat_path.exists() and chunks_path.exists():
            self.vectorizer = joblib.load(vec_path)
            self.matrix = np.load(mat_path)
            self.chunks = json.loads(chunks_path.read_text(encoding="utf-8"))
            self._init_faiss()
            return self.status()

        docs = self._load_documents()
        all_chunks: List[Dict[str, Any]] = []
        for doc in docs:
            all_chunks.extend(self._chunk_document(doc))

        if not all_chunks:
            self.chunks = []
            return self.status()

        corpus = [f"{c['title']} {c['section']} {c['text']}" for c in all_chunks]
        vectorizer = TfidfVectorizer(
            ngram_range=(1, 2),
            stop_words="english",
            sublinear_tf=True,
            max_features=4000,
        )
        sparse_mat = vectorizer.fit_transform(corpus)
        dense_mat = sparse_mat.toarray().astype(np.float32)

        # L2 normalize for cosine similarity
        norms = np.linalg.norm(dense_mat, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        dense_mat = dense_mat / norms

        self.vectorizer = vectorizer
        self.matrix = dense_mat
        self.chunks = all_chunks

        joblib.dump(vectorizer, vec_path)
        np.save(mat_path, dense_mat)
        chunks_path.write_text(json.dumps(all_chunks, indent=2), encoding="utf-8")
        self._init_faiss()
        return self.status()

    def _init_faiss(self) -> None:
        if _HAS_FAISS and self.matrix is not None and len(self.matrix) > 0:
            dim = self.matrix.shape[1]
            index = faiss.IndexFlatIP(dim)
            index.add(self.matrix.astype(np.float32))
            self.faiss_index = index
            self.backend_name = "FAISS IndexFlatIP (TF-IDF normalized embeddings)"
        else:
            self.faiss_index = None
            self.backend_name = "NumPy Cosine Vector Store (TF-IDF normalized embeddings)"

    def search(self, query: str, top_k: int = 4) -> List[Dict[str, Any]]:
        if not query or not self.chunks or self.vectorizer is None or self.matrix is None:
            return []
        q_vec = self.vectorizer.transform([query]).toarray().astype(np.float32)
        norm = np.linalg.norm(q_vec, axis=1, keepdims=True)
        if norm[0, 0] == 0:
            return []
        q_vec = q_vec / norm

        k = min(max(top_k, 1), len(self.chunks))
        if self.faiss_index is not None:
            scores, indices = self.faiss_index.search(q_vec, k)
            ranked = [(int(idx), float(score)) for idx, score in zip(indices[0], scores[0])]
        else:
            sims = cosine_similarity(q_vec, self.matrix)[0]
            top_indices = np.argsort(sims)[::-1][:k]
            ranked = [(int(idx), float(sims[idx])) for idx in top_indices]

        results = []
        for idx, score in ranked:
            if score <= 0.01:
                continue
            chunk = self.chunks[idx]
            results.append({
                "chunk_id": chunk["chunk_id"],
                "source": chunk["source"],
                "title": chunk["title"],
                "section": chunk["section"],
                "category": chunk["category"],
                "similarity_score": round(score, 4),
                "content": chunk["text"],
            })
        return results

    def list_documents(self) -> List[Dict[str, Any]]:
        docs = self._load_documents()
        return [
            {
                "source": d["source"],
                "title": d["title"],
                "category": d["category"],
                "chunk_count": sum(1 for c in self.chunks if c["source"] == d["source"]),
                "char_count": len(d["content"]),
            }
            for d in docs
        ]

    def status(self) -> Dict[str, Any]:
        return {
            "ready": len(self.chunks) > 0,
            "vector_backend": self.backend_name,
            "document_count": len({c["source"] for c in self.chunks}),
            "chunk_count": len(self.chunks),
            "embedding_dim": int(self.matrix.shape[1]) if self.matrix is not None else 0,
        }
