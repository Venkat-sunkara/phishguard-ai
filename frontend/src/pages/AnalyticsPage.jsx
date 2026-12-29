import { useEffect, useState } from 'react';
import { Award, Cpu } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { Notice, PageHeader } from '../components/ui';

const tooltipStyle = {
  backgroundColor: '#0c1428',
  border: '1px solid #24365f',
  borderRadius: '10px',
  color: '#e2e8f0',
  fontSize: '12px',
};

export default function AnalyticsPage() {
  const [task, setTask] = useState('url');
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .getModelMetrics()
      .then((res) => setReport(res.metrics_report))
      .catch((err) => setError(err.message));
  }, []);

  const taskData = report?.tasks?.[task];
  const models = taskData?.models || [];
  const selectedModel = models.find((m) => m.algorithm_name === taskData?.selected_model) || models[0];

  const comparisonChart = models.map((m) => ({
    name: m.algorithm_name,
    Accuracy: +(m.accuracy * 100).toFixed(2),
    Precision: +(m.precision * 100).toFixed(2),
    Recall: +(m.recall * 100).toFixed(2),
    F1: +(m.f1_score * 100).toFixed(2),
  }));

  const featureData = (selectedModel?.top_features || []).slice(0, 10).map((f) => ({
    feature: f.feature,
    importance: +(f.importance * 100).toFixed(2),
  }));

  return (
    <div className="space-y-6">
      <PageHeader
        title="ML Model Evaluation & Experimentation"
        subtitle="Real hold-out metrics & 5-fold stratified cross-validation recorded during training (no fabricated numbers)."
      />

      {error && <Notice type="error">{error}</Notice>}

      {report?.dataset_note && (
        <Notice type="info">
          <strong>Evaluation protocol:</strong> {report.split_strategy}. {report.dataset_note}
        </Notice>
      )}

      {/* Task Switcher */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: 'url', label: 'URL Models' },
          { id: 'email', label: 'Email NLP Models' },
          { id: 'sms', label: 'SMS NLP Models' },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setTask(t.id)}
            className={`rounded-xl px-4 py-2 text-sm font-semibold transition border ${
              task === t.id
                ? 'bg-gradient-to-r from-blue-600/30 to-purple-600/20 border-blue-500/50 text-white'
                : 'bg-navy-900/70 border-navy-700 text-slate-400 hover:text-white'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {taskData && (
        <>
          <div className="glass-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-500/15 border border-emerald-500/35">
                <Award className="h-6 w-6 text-emerald-400" />
              </div>
              <div>
                <p className="text-xs text-slate-400">Active Production Model ({task.toUpperCase()})</p>
                <p className="text-xl font-extrabold text-white">{taskData.selected_model}</p>
              </div>
            </div>
            <div className="flex flex-wrap gap-5 text-xs text-slate-300">
              <span>Dataset: <strong className="text-white">{taskData.dataset_rows} rows</strong></span>
              <span>Features: <strong className="text-white">{taskData.feature_count}</strong></span>
              <span>Trained: <strong className="text-white">{new Date(report.trained_at).toLocaleString()}</strong></span>
            </div>
          </div>

          {/* Comparison Bar Chart */}
          <div className="glass-card rounded-2xl p-5">
            <h3 className="mb-1 text-sm font-semibold text-white">Model Comparison Metrics (%)</h3>
            <p className="mb-4 text-xs text-slate-400">Hold-out test set performance (stratified 80/20 split)</p>
            <div className="h-72">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={comparisonChart}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#182647" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                  <YAxis domain={[0, 100]} stroke="#64748b" fontSize={12} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="Accuracy" fill="#3b82f6" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="Precision" fill="#06b6d4" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="Recall" fill="#8b5cf6" radius={[5, 5, 0, 0]} />
                  <Bar dataKey="F1" fill="#10b981" radius={[5, 5, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Metrics Table */}
          <div className="glass-card rounded-2xl p-5 overflow-x-auto">
            <h3 className="mb-3 text-sm font-semibold text-white">Detailed Evaluation Table</h3>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-navy-700 text-slate-400">
                  <th className="pb-2.5 pr-4">Algorithm</th>
                  <th className="pb-2.5 pr-4">Accuracy</th>
                  <th className="pb-2.5 pr-4">Precision</th>
                  <th className="pb-2.5 pr-4">Recall</th>
                  <th className="pb-2.5 pr-4">F1-Score</th>
                  <th className="pb-2.5 pr-4">ROC-AUC</th>
                  <th className="pb-2.5 pr-4">5-Fold CV F1</th>
                  <th className="pb-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {models.map((m) => {
                  const active = m.algorithm_name === taskData.selected_model;
                  return (
                    <tr key={m.algorithm_name} className={active ? 'bg-emerald-500/5' : ''}>
                      <td className="py-3 pr-4 font-semibold text-white">{m.algorithm_name}</td>
                      <td className="py-3 pr-4 font-mono text-slate-200">{(m.accuracy * 100).toFixed(2)}%</td>
                      <td className="py-3 pr-4 font-mono text-slate-200">{(m.precision * 100).toFixed(2)}%</td>
                      <td className="py-3 pr-4 font-mono text-slate-200">{(m.recall * 100).toFixed(2)}%</td>
                      <td className="py-3 pr-4 font-mono text-emerald-300 font-bold">{(m.f1_score * 100).toFixed(2)}%</td>
                      <td className="py-3 pr-4 font-mono text-slate-200">{m.roc_auc.toFixed(4)}</td>
                      <td className="py-3 pr-4 font-mono text-slate-300">
                        {(m.cv_f1_mean * 100).toFixed(2)}% ± {(m.cv_f1_std * 100).toFixed(2)}%
                      </td>
                      <td className="py-3">
                        {active ? (
                          <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[10px] font-bold text-emerald-300">
                            ACTIVE
                          </span>
                        ) : (
                          <span className="text-slate-500">Evaluated</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Confusion Matrices & Top Features */}
          <div className="grid gap-5 lg:grid-cols-2">
            <div className="glass-card rounded-2xl p-5">
              <h3 className="mb-3 text-sm font-semibold text-white">Confusion Matrices (Test Set)</h3>
              <div className="grid gap-3 sm:grid-cols-2">
                {models.map((m) => {
                  const cm = m.confusion_matrix || [[0, 0], [0, 0]];
                  return (
                    <div key={m.algorithm_name} className="rounded-xl border border-navy-700 bg-navy-900/70 p-3">
                      <p className="mb-2 text-xs font-bold text-white">{m.algorithm_name}</p>
                      <div className="grid grid-cols-2 gap-1.5 text-center font-mono text-xs">
                        <div className="rounded-lg bg-emerald-500/15 p-2 text-emerald-300">
                          <span className="block text-[9px] text-slate-400">TN</span>
                          {cm[0]?.[0] ?? 0}
                        </div>
                        <div className="rounded-lg bg-amber-500/15 p-2 text-amber-300">
                          <span className="block text-[9px] text-slate-400">FP</span>
                          {cm[0]?.[1] ?? 0}
                        </div>
                        <div className="rounded-lg bg-rose-500/15 p-2 text-rose-300">
                          <span className="block text-[9px] text-slate-400">FN</span>
                          {cm[1]?.[0] ?? 0}
                        </div>
                        <div className="rounded-lg bg-blue-500/20 p-2 text-blue-300">
                          <span className="block text-[9px] text-slate-400">TP</span>
                          {cm[1]?.[1] ?? 0}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="glass-card rounded-2xl p-5">
              <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold text-white">
                <Cpu className="h-4 w-4 text-cyan-400" />
                Top Feature Importances ({selectedModel?.algorithm_name})
              </h3>
              <p className="mb-4 text-xs text-slate-400">Relative contribution (%) in the selected tree ensemble</p>
              {featureData.length > 0 ? (
                <div className="h-72">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={featureData} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#182647" />
                      <XAxis type="number" stroke="#64748b" fontSize={11} />
                      <YAxis dataKey="feature" type="category" width={145} stroke="#94a3b8" fontSize={11} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Bar dataKey="importance" name="Importance %" fill="#06b6d4" radius={[0, 6, 6, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <p className="py-12 text-center text-xs text-slate-500">
                  Selected neural model does not expose direct impurity importances.
                </p>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
