import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, Eye, Search, Trash2, X } from 'lucide-react';
import { api } from '../services/api';
import { Notice, PageHeader, SeverityPill, VerdictBadge } from '../components/ui';

export default function HistoryPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [inputType, setInputType] = useState('');
  const [prediction, setPrediction] = useState('');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = async (targetPage = page) => {
    setLoading(true);
    setError('');
    try {
      const res = await api.getHistory({
        page: targetPage,
        per_page: 12,
        ...(inputType ? { input_type: inputType } : {}),
        ...(prediction ? { prediction } : {}),
        ...(q ? { q } : {}),
      });
      setItems(res.items || []);
      setTotal(res.total || 0);
      setPage(res.page || 1);
      setPages(res.pages || 1);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load(1);
  }, [inputType, prediction]);

  const handleDelete = async (id) => {
    try {
      await api.deleteScan(id);
      if (selected?.id === id) setSelected(null);
      load(page);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan History"
        subtitle={`${total} stored scan record(s) with privacy-masked previews.`}
      />

      <div className="glass-card rounded-2xl p-4 flex flex-col gap-3 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && load(1)}
            placeholder="Search preview text..."
            className="input-field pl-10"
          />
        </div>
        <select value={inputType} onChange={(e) => setInputType(e.target.value)} className="input-field sm:w-36">
          <option value="">All Vectors</option>
          <option value="email">Email</option>
          <option value="sms">SMS</option>
          <option value="url">URL</option>
        </select>
        <select value={prediction} onChange={(e) => setPrediction(e.target.value)} className="input-field sm:w-40">
          <option value="">All Verdicts</option>
          <option value="Phishing">Phishing</option>
          <option value="Suspicious">Suspicious</option>
          <option value="Legitimate">Legitimate</option>
        </select>
        <button onClick={() => load(1)} className="btn-secondary shrink-0">Filter</button>
      </div>

      {error && <Notice type="error">{error}</Notice>}

      <div className="glass-card rounded-2xl p-5 overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-navy-700 text-slate-400">
              <th className="pb-2.5 pr-4">ID</th>
              <th className="pb-2.5 pr-4">Type</th>
              <th className="pb-2.5 pr-4">Preview</th>
              <th className="pb-2.5 pr-4">Verdict</th>
              <th className="pb-2.5 pr-4">Risk</th>
              <th className="pb-2.5 pr-4">Model</th>
              <th className="pb-2.5 pr-4">Date</th>
              <th className="pb-2.5 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-navy-800">
            {loading ? (
              <tr><td colSpan={8} className="py-10 text-center text-slate-400">Loading scans...</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={8} className="py-10 text-center text-slate-500">No matching scan records found.</td></tr>
            ) : (
              items.map((s) => (
                <tr key={s.id} className="hover:bg-navy-800/40">
                  <td className="py-3 pr-4 font-mono text-slate-400">#{s.id}</td>
                  <td className="py-3 pr-4 font-bold uppercase text-blue-300">{s.input_type}</td>
                  <td className="max-w-xs truncate py-3 pr-4 text-slate-200">{s.input_preview}</td>
                  <td className="py-3 pr-4"><VerdictBadge verdict={s.prediction} /></td>
                  <td className="py-3 pr-4 font-mono text-slate-200">{s.risk_score}</td>
                  <td className="py-3 pr-4 text-slate-400">{s.model_name}</td>
                  <td className="py-3 pr-4 text-slate-400">{s.created_at ? new Date(s.created_at).toLocaleString() : '-'}</td>
                  <td className="py-3 text-right whitespace-nowrap">
                    <button
                      onClick={() => setSelected(s)}
                      className="rounded-lg p-1.5 text-slate-300 hover:bg-blue-500/15 hover:text-blue-300"
                      title="Inspect details"
                    >
                      <Eye className="h-4 w-4" />
                    </button>
                    <Link
                      to={`/analyst?scanId=${s.id}`}
                      className="ml-1 inline-flex rounded-lg p-1.5 text-slate-300 hover:bg-purple-500/15 hover:text-purple-300"
                      title="Ask AI Analyst"
                    >
                      <Bot className="h-4 w-4" />
                    </Link>
                    <button
                      onClick={() => handleDelete(s.id)}
                      className="ml-1 rounded-lg p-1.5 text-slate-300 hover:bg-rose-500/15 hover:text-rose-300"
                      title="Delete scan"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>

        {pages > 1 && (
          <div className="mt-4 flex items-center justify-between text-xs text-slate-400">
            <span>Page {page} of {pages}</span>
            <div className="flex gap-2">
              <button disabled={page <= 1} onClick={() => load(page - 1)} className="btn-secondary px-3 py-1.5 text-xs">Previous</button>
              <button disabled={page >= pages} onClick={() => load(page + 1)} className="btn-secondary px-3 py-1.5 text-xs">Next</button>
            </div>
          </div>
        )}
      </div>

      {/* Detail modal */}
      {selected && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
          <div className="glass-card max-h-[85vh] w-full max-w-2xl overflow-y-auto rounded-2xl p-6">
            <div className="flex items-start justify-between gap-3 border-b border-navy-700 pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-lg font-bold text-white">Scan #{selected.id}</h3>
                  <VerdictBadge verdict={selected.prediction} />
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  {selected.input_type.toUpperCase()} · {selected.model_name} · Risk {selected.risk_score}/100
                </p>
              </div>
              <button onClick={() => setSelected(null)} className="rounded-lg p-1.5 text-slate-400 hover:text-white">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 space-y-4 text-sm">
              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Preview</p>
                <p className="mt-1 break-all rounded-xl bg-navy-900 p-3 font-mono text-xs text-slate-200">{selected.input_preview}</p>
              </div>

              <div>
                <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Explanation</p>
                <p className="mt-1 text-slate-200 leading-relaxed">{selected.detection_result?.explanation_summary}</p>
              </div>

              {(selected.detection_result?.indicators || []).length > 0 && (
                <div>
                  <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Triggered Indicators</p>
                  <div className="space-y-2">
                    {selected.detection_result.indicators.map((ind, i) => (
                      <div key={i} className="rounded-lg border border-navy-700 bg-navy-900/70 p-2.5 text-xs">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-white">{ind.label}</span>
                          <SeverityPill severity={ind.severity} />
                        </div>
                        <p className="mt-1 text-slate-400">{ind.detail}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <Link to={`/analyst?scanId=${selected.id}`} className="btn-primary">
                  <Bot className="h-4 w-4" /> Ask Analyst About This Scan
                </Link>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
