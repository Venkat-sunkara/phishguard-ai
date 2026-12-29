import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { BookOpen, Bot, Loader2, Send, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { Notice, PageHeader, VerdictBadge } from '../components/ui';

const QUICK_PROMPTS = [
  'Why does HTTPS not guarantee a website is safe?',
  'How can I spot a spoofed email or lookalike domain?',
  'What are the top signs of an SMS OTP scam?',
  'What should I do if I already clicked a phishing link?',
];

export default function AnalystPage() {
  const [searchParams] = useSearchParams();
  const initialScanId = searchParams.get('scanId') || '';

  const [question, setQuestion] = useState('');
  const [scanId, setScanId] = useState(initialScanId);
  const [recentScans, setRecentScans] = useState([]);
  const [kbDocs, setKbDocs] = useState([]);
  const [kbStatus, setKbStatus] = useState(null);
  const [messages, setMessages] = useState([
    {
      role: 'assistant',
      text: 'Hello! I am the PhishGuard AI Security Analyst. Ask any cybersecurity question, or attach a recent scan result below to get grounded explanations distinguishing ML predictions from retrieved RAG knowledge.',
      mode: 'info',
      sources: [],
    },
  ]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api.getHistory({ per_page: 20 }).then((r) => setRecentScans(r.items || [])).catch(() => {});
    api
      .getKnowledgeBase()
      .then((r) => {
        setKbDocs(r.documents || []);
        setKbStatus(r.status || null);
      })
      .catch(() => {});
  }, []);

  const submitQuestion = async (qText) => {
    const q = (qText ?? question).trim();
    if (!q) return;
    setError('');
    setLoading(true);
    setMessages((prev) => [...prev, { role: 'user', text: q }]);
    if (!qText) setQuestion('');

    try {
      const res = await api.askAnalyst({
        question: q,
        scan_id: scanId ? Number(scanId) : null,
      });
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: res.answer,
          mode: res.mode,
          provider: res.provider_used,
          sources: res.retrieved_sources || [],
          attachedScan: res.attached_scan,
        },
      ]);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI Security Analyst (RAG + LLM)"
        subtitle="Ask questions grounded in the local cybersecurity knowledge base and your stored scan assessments."
      />

      <div className="grid gap-5 lg:grid-cols-3">
        {/* Chat Column */}
        <div className="glass-card flex flex-col rounded-2xl p-5 lg:col-span-2 min-h-[540px]">
          <div className="mb-4 flex flex-col gap-3 border-b border-navy-700 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-purple-600/20 border border-purple-500/35">
                <Bot className="h-5 w-5 text-purple-300" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">PhishGuard Analyst Console</h3>
                <p className="text-[11px] text-slate-400">
                  Vector Store: {kbStatus?.vector_backend || 'Loading...'}
                </p>
              </div>
            </div>

            <select
              value={scanId}
              onChange={(e) => setScanId(e.target.value)}
              className="input-field sm:w-64 text-xs py-2"
            >
              <option value="">Attach scan context (optional)</option>
              {recentScans.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  #{s.id} [{s.input_type.toUpperCase()}] {s.prediction} ({s.risk_score})
                </option>
              ))}
            </select>
          </div>

          <div className="mb-4 flex flex-wrap gap-2">
            {QUICK_PROMPTS.map((qp) => (
              <button
                key={qp}
                type="button"
                disabled={loading}
                onClick={() => submitQuestion(qp)}
                className="rounded-lg border border-navy-600 bg-navy-900/70 px-2.5 py-1.5 text-[11px] text-slate-300 hover:border-purple-500/40 hover:text-white transition"
              >
                <Sparkles className="mr-1 inline h-3 w-3 text-purple-400" />
                {qp}
              </button>
            ))}
          </div>

          {/* Messages */}
          <div className="flex-1 space-y-4 overflow-y-auto pr-1 max-h-[420px]">
            {messages.map((m, idx) => (
              <div
                key={idx}
                className={`rounded-2xl p-4 text-sm leading-relaxed ${
                  m.role === 'user'
                    ? 'ml-auto max-w-[85%] bg-blue-600/20 border border-blue-500/35 text-blue-50'
                    : 'mr-auto max-w-[95%] bg-navy-900/80 border border-navy-700 text-slate-200'
                }`}
              >
                {m.attachedScan && (
                  <div className="mb-2 flex flex-wrap items-center gap-2 rounded-lg bg-navy-950/70 px-2.5 py-1.5 text-[11px]">
                    <span className="text-slate-400">Attached Scan #{m.attachedScan.id}:</span>
                    <VerdictBadge verdict={m.attachedScan.prediction} />
                    <span className="font-mono text-slate-300">Risk {m.attachedScan.risk_score}/100</span>
                  </div>
                )}

                <div className="whitespace-pre-wrap">{m.text}</div>

                {m.sources && m.sources.length > 0 && (
                  <div className="mt-3 border-t border-navy-700/80 pt-2.5">
                    <p className="mb-1.5 text-[10px] font-bold uppercase tracking-wider text-purple-300">
                      Retrieved RAG Sources
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {m.sources.map((src, i) => (
                        <span
                          key={i}
                          className="rounded-md border border-purple-500/25 bg-purple-500/10 px-2 py-0.5 text-[10px] text-purple-200"
                        >
                          {src.title} § {src.section} ({Number(src.similarity_score).toFixed(2)})
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ))}
            {loading && (
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Loader2 className="h-4 w-4 animate-spin text-purple-400" />
                Searching RAG vector index &amp; synthesizing response...
              </div>
            )}
          </div>

          {error && <div className="mt-3"><Notice type="error">{error}</Notice></div>}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              submitQuestion();
            }}
            className="mt-4 flex gap-2 border-t border-navy-700 pt-4"
          >
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask about phishing tactics, spoofing, URL indicators, or the attached scan..."
              className="input-field"
            />
            <button type="submit" disabled={loading || !question.trim()} className="btn-primary shrink-0 px-5">
              <Send className="h-4 w-4" /> Ask
            </button>
          </form>
        </div>

        {/* Knowledge Base Sidebar */}
        <div className="glass-card rounded-2xl p-5">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <BookOpen className="h-4 w-4 text-purple-400" />
            RAG Knowledge Base
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            {kbStatus?.document_count || 0} indexed docs · {kbStatus?.chunk_count || 0} chunks · dim {kbStatus?.embedding_dim || 0}
          </p>

          <div className="mt-4 space-y-2.5">
            {kbDocs.map((doc) => (
              <div key={doc.source} className="rounded-xl border border-navy-700 bg-navy-900/70 p-3">
                <p className="text-xs font-bold text-white">{doc.title}</p>
                <p className="mt-1 font-mono text-[10px] text-slate-400">{doc.source}</p>
                <div className="mt-1.5 flex gap-3 text-[11px] text-blue-300">
                  <span>{doc.chunk_count} chunks</span>
                  <span className="text-slate-400">{(doc.char_count / 1000).toFixed(1)} KB</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
