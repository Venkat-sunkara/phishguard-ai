"""Agent 4: Knowledge Retrieval Agent — retrieves relevant cybersecurity guidance via RAG."""

from __future__ import annotations

from typing import Any, Dict

from app.rag.rag_engine import CybersecurityRAG


class KnowledgeRetrievalAgent:
    agent_id = "agent_4_knowledge_retrieval"
    name = "Knowledge Retrieval Agent"

    def __init__(self, rag_engine: CybersecurityRAG, top_k: int = 4) -> None:
        self.rag_engine = rag_engine
        self.top_k = top_k

    def run(self, detection_result: Dict[str, Any], feature_result: Dict[str, Any]) -> Dict[str, Any]:
        input_type = detection_result["input_type"]
        query = feature_result.get("suggested_rag_query") or f"{input_type} phishing safe browsing"
        if input_type == "sms":
            query += " smishing otp bank scam"
        elif input_type == "email":
            query += " email spoofing spf dkim"
        else:
            query += " url security https lexical indicators"

        chunks = self.rag_engine.search(query, top_k=self.top_k)
        return {
            "agent": self.name,
            "status": "ok",
            "query_used": query,
            "vector_backend": self.rag_engine.backend_name,
            "retrieved_count": len(chunks),
            "retrieved_chunks": chunks,
        }
