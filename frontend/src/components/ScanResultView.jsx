import { useState } from 'react';
import {
  Activity,
  BookOpen,
  Bot,
  CheckCircle2,
  Cpu,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Workflow,
  XCircle,
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { RiskGauge, SeverityPill, VerdictBadge } from './ui';

export function ScanResultView({ report, scanId, onAskAnalyst }) {
  const [tab, setTab] = useState('overview');
  const navigate = useNavigate();

  if (!report) return null;
  const ml = report.ml_assessment || {};
  const exp = report.explanation || {};
  const rag = report.rag_guidance || {};
  const indicators = report.indicators || [];
  const trace = report.agent_trace || [];
  const features = report.features || {};
  const entities = report.extracted_entities || {};

  const askHandler = () => {
    if (onAskAnalyst) onAskAnalyst(scanId);
    else navigate(`/analyst?scanId=${scanId}`);
  };

  return (
    <div className="space-y-5">
      {/* Top verdict banner */}
      <div className="glass-card rounded-2xl p-6">
        <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
            <RiskGauge score={ml.risk_score} verdict={ml.prediction} />
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <VerdictBadge verdict={ml.prediction} size="lg" />
                <span className="rounded-full border border-navy-600 bg-navy-800 px-3 py-1 text-xs font-medium text-slate-300">
                  Report {report.report_id}
                </span>
                <span className="rounded-full border border-blue-500/30 bg-blue-500/10 px-3 py-1 text-xs font-medium text-blue-300">
                  ML Model: {ml.model_name}
                </span>
              </div>
              <p className="mt-3 max-w-2xl text-sm leading-relaxed text-slate-200">{exp.summary}</p>
              <div className="mt-3 flex flex-wrap gap-4 text-xs text-slate-400">
                <span>
                  Confidence: <strong className="text-slate-200">{((ml.confidence || 0) * 100).toFixed(1)}%</strong>
                </span>
                <span>
                  Phishing Prob: <strong className="text-slate-200">{((ml.phishing_probability || 0) * 100).toFixed(1)}%</strong>
                </span>
                <span>
                  Explanation Mode:{' '}
                  <strong className="text-purple-300">
                    {exp.provider_used === 'rule_based_fallback' ? 'Rule-Based + RAG Fallback' : exp.provider_used}
                  </strong>
                </span>
              </div>
            </div>
          </div>

          {scanId && (
            <button onClick={askHandler} className="btn-secondary shrink-0">
              <Bot className="h-4 w-4 text-purple-400" />
              Ask AI Analyst
            </button>
          )}
        </div>

        {/* Sub-tabs */}
        <div className="mt-6 flex flex-wrap gap-2 border-t border-navy-700/80 pt-4">
          {[
            { id: 'overview', label: 'Indicators & Advice', icon: ShieldAlert },
            { id: 'rag', label: `RAG Guidance (${(rag.sources || []).length})`, icon: BookOpen },
            { id: 'agents', label: `Agent Workflow (${trace.length})`, icon: Workflow },
            { id: 'features', label: 'Extracted Features', icon: Cpu },
          ].map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  active
                    ? 'bg-blue-600/20 text-blue-300 border border-blue-500/40'
                    : 'text-slate-400 hover:bg-navy-800 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab content */}
      {tab === 'overview' && (
        <div className="grid gap-5 lg:grid-cols-2">
          <div className="glass-card rounded-2xl p-5">
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
              <Activity className="h-4 w-4 text-blue-400" />
              Detected Signals (ML & Heuristic Analysis)
            </h3>
            {indicators.length === 0 ? (
              <p className="text-sm text-slate-400">No suspicious indicators triggered.</p>
            ) : (
              <div className="space-y-2.5">
                {indicators.map((ind, idx) => (
                  <div key={idx} className="rounded-xl border border-navy-700 bg-navy-900/70 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-slate-100">{ind.label}</span>
                      <SeverityPill severity={ind.severity} />
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">{ind.detail}</p>
                  </div>
                ))}
              </div>
            )}

            {(entities.urls || []).length > 0 && (
              <div className="mt-4 rounded-xl border border-navy-700 bg-navy-900/60 p-3">
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Extracted URLs (Static — Not Visited)
                </p>
                <ul className="mt-2 space-y-1">
                  {entities.urls.map((u, i) => (
                    <li key={i} className="break-all font-mono text-xs text-cyan-300">
                      {u}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="space-y-5">
            <div className="glass-card rounded-2xl p-5">
              <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-rose-300">
                <XCircle className="h-4 w-4" />
                What You Should Avoid Doing
              </h3>
              <ul className="space-y-2 text-sm text-slate-300">
                {(exp.what_to_avoid || []).map((item, i) => (
                  <li key={i} className="flex items-start gap-2.5">
                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="glass-card rounded-2xl p-5">
              <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-emerald-300">
                <ShieldCheck className="h-4 w-4" />
                Recommended Security Precautions
              </h3>
              <ul className="space-y-2 text-sm text-slate-300">
                {(exp.recommendations || []).map((item, i) => (
                  <li key={i} className="flex items-start gap-2.5">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {tab === 'rag' && (
        <div className="glass-card rounded-2xl p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                <BookOpen className="h-4 w-4 text-purple-400" />
                Retrieved Cybersecurity Knowledge (RAG)
              </h3>
              <p className="mt-1 text-xs text-slate-400">
                Distinct from the ML model prediction above. Grounded from the local cybersecurity knowledge base.
              </p>
            </div>
            <span className="rounded-lg border border-purple-500/30 bg-purple-500/10 px-2.5 py-1 text-[11px] font-medium text-purple-300">
              {rag.vector_backend}
            </span>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            {(rag.sources || []).map((src, i) => (
              <div key={i} className="rounded-xl border border-navy-700 bg-navy-900/75 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="text-xs font-semibold text-purple-300">{src.title}</p>
                    <p className="text-sm font-bold text-white">{src.section}</p>
                  </div>
                  <span className="rounded-md bg-blue-500/15 px-2 py-0.5 font-mono text-[11px] text-blue-300">
                    sim {Number(src.similarity_score || 0).toFixed(3)}
                  </span>
                </div>
                <p className="mt-2.5 text-xs leading-relaxed text-slate-300">{src.content}</p>
                <p className="mt-2 font-mono text-[10px] text-slate-500">source: {src.source}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'agents' && (
        <div className="glass-card rounded-2xl p-5">
          <div className="mb-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Sparkles className="h-4 w-4 text-cyan-400" />
              Controlled 6-Agent Security Workflow Trace
            </h3>
            <p className="mt-1 text-xs text-slate-400">
              Bounded sequential pipeline exchanging structured JSON. Zero arbitrary commands or external URL visits.
            </p>
          </div>
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {trace.map((step) => (
              <div key={step.agent_id} className="rounded-xl border border-navy-700 bg-navy-900/75 p-4">
                <div className="flex items-center justify-between">
                  <span className="inline-flex h-6 w-6 items-center justify-center rounded-full bg-blue-600/25 text-xs font-bold text-blue-300">
                    {step.step}
                  </span>
                  <span className="font-mono text-[11px] text-emerald-400">{step.duration_ms} ms</span>
                </div>
                <p className="mt-2 text-sm font-bold text-white">{step.agent_name}</p>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{step.summary}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'features' && (
        <div className="glass-card rounded-2xl p-5">
          <h3 className="mb-3 text-sm font-semibold text-white">Static Extracted Feature Vector</h3>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4">
            {Object.entries(features).map(([k, v]) => (
              <div key={k} className="rounded-lg border border-navy-700 bg-navy-900/70 px-3 py-2">
                <p className="truncate text-[11px] text-slate-400">{k.replace(/_/g, ' ')}</p>
                <p className="mt-0.5 font-mono text-sm font-semibold text-slate-100">{String(v)}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
