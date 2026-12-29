"""
Controlled, bounded 6-Agent sequential orchestrator for PhishGuard AI.

Guarantees:
  - Agents exchange structured JSON dictionaries strictly in sequence.
  - Zero arbitrary command execution, zero network calls to untrusted URLs.
  - Execution time and status recorded for every agent in `agent_trace`.
"""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List

from app.rag.rag_engine import CybersecurityRAG
from app.services.llm_service import LLMAnalystService
from app.services.ml_service import MLDetectionService

from .feature_analysis_agent import FeatureAnalysisAgent
from .input_analysis_agent import InputAnalysisAgent
from .knowledge_retrieval_agent import KnowledgeRetrievalAgent
from .report_generation_agent import ReportGenerationAgent
from .security_explanation_agent import SecurityExplanationAgent
from .threat_detection_agent import ThreatDetectionAgent


class PhishGuardOrchestrator:
    def __init__(
        self,
        ml_service: MLDetectionService,
        rag_engine: CybersecurityRAG,
        llm_service: LLMAnalystService,
        rag_top_k: int = 4,
    ) -> None:
        self.agent_1 = InputAnalysisAgent()
        self.agent_2 = ThreatDetectionAgent(ml_service)
        self.agent_3 = FeatureAnalysisAgent()
        self.agent_4 = KnowledgeRetrievalAgent(rag_engine, top_k=rag_top_k)
        self.agent_5 = SecurityExplanationAgent(llm_service)
        self.agent_6 = ReportGenerationAgent()

    @staticmethod
    def _timed(agent_id: str, name: str, summary_fn: Callable[[Any], str], fn: Callable[[], Any], trace: List[Dict[str, Any]]) -> Any:
        t0 = time.perf_counter()
        result = fn()
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        trace.append({
            "step": len(trace) + 1,
            "agent_id": agent_id,
            "agent_name": name,
            "status": "completed",
            "duration_ms": elapsed_ms,
            "summary": summary_fn(result),
        })
        return result

    def analyze(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        trace: List[Dict[str, Any]] = []

        r1 = self._timed(
            self.agent_1.agent_id,
            self.agent_1.name,
            lambda r: f"Validated input as {r['detected_type'].upper()} ({len(r['extracted_entities']['urls'])} URL(s) extracted).",
            lambda: self.agent_1.run(payload),
            trace,
        )
        r2 = self._timed(
            self.agent_2.agent_id,
            self.agent_2.name,
            lambda r: f"{r['model_name']} predicted {r['prediction']} (risk {r['risk_score']:.1f}/100).",
            lambda: self.agent_2.run(r1),
            trace,
        )
        r3 = self._timed(
            self.agent_3.agent_id,
            self.agent_3.name,
            lambda r: f"Extracted {r['indicator_count']} indicator(s) ({r['high_severity_count']} high/critical).",
            lambda: self.agent_3.run(r2),
            trace,
        )
        r4 = self._timed(
            self.agent_4.agent_id,
            self.agent_4.name,
            lambda r: f"Retrieved {r['retrieved_count']} RAG knowledge chunk(s) via {r['vector_backend'].split(' ')[0]}.",
            lambda: self.agent_4.run(r2, r3),
            trace,
        )
        r5 = self._timed(
            self.agent_5.agent_id,
            self.agent_5.name,
            lambda r: f"Generated explanation & precautions using {r['provider_used']}.",
            lambda: self.agent_5.run(r2, r3, r4),
            trace,
        )

        # Record Agent 6 metadata before building final report
        t6 = time.perf_counter()
        trace.append({
            "step": 6,
            "agent_id": self.agent_6.agent_id,
            "agent_name": self.agent_6.name,
            "status": "completed",
            "duration_ms": 0.0,
            "summary": "Assembled structured security analysis JSON report.",
        })
        report = self.agent_6.run(r1, r2, r3, r4, r5, trace)
        trace[-1]["duration_ms"] = round((time.perf_counter() - t6) * 1000.0, 2)
        return report
