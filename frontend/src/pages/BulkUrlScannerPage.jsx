import { useEffect, useRef, useState } from 'react';
import {
  Download,
  FileSpreadsheet,
  Loader2,
  UploadCloud,
} from 'lucide-react';
import { Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { api } from '../services/api';
import { Notice, PageHeader, StatCard, VerdictBadge } from '../components/ui';

export default function BulkUrlScannerPage() {
  const fileRef = useRef(null);
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState('');
  const [response, setResponse] = useState(null);
  const [jobs, setJobs] = useState([]);

  const loadJobs = () => {
    api.getBulkJobs().then((r) => setJobs(r.jobs || [])).catch(() => {});
  };

  useEffect(() => {
    loadJobs();
  }, []);

  const handleSampleCsv = () => {
    const sample = [
      'url',
      'https://github.com/python/cpython',
      'https://paypal.com.verify-login.k92ab.xyz/auth',
      'https://paypa1-secure.top/login',
      'http://192.168.10.22/chase/verify.php',
      'https://docs.python.org/3/',
      'https://bit.ly/3xYzAbC',
      'https://github.com/python/cpython',
      'not-a-valid-url',
    ].join('\n');
    const blob = new Blob([sample], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'phishguard_sample_urls.csv';
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const handleUpload = async () => {
    if (!file) return;
    setError('');
    setLoading(true);
    setProgress(25);
    const timer = setInterval(() => {
      setProgress((p) => (p < 85 ? p + 12 : p));
    }, 220);

    try {
      const res = await api.bulkScanUrls(file);
      setProgress(100);
      setResponse(res);
      loadJobs();
    } catch (err) {
      setError(err.message);
      setProgress(0);
    } finally {
      clearInterval(timer);
      setLoading(false);
    }
  };

  const job = response?.job;
  const chartData = job
    ? [
        { name: 'Phishing', value: job.phishing_count, color: '#f43f5e' },
        { name: 'Suspicious', value: job.suspicious_count, color: '#f59e0b' },
        { name: 'Legitimate', value: job.legitimate_count, color: '#10b981' },
      ].filter((d) => d.value > 0)
    : [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Bulk URL CSV Scanner"
        subtitle="Upload CSV lists (up to 500 URLs / 5 MB) with automatic validation, deduplication, batch ML scoring, and CSV export."
        action={
          <button onClick={handleSampleCsv} className="btn-secondary">
            <Download className="h-4 w-4" /> Download Sample CSV
          </button>
        }
      />

      {/* Upload Box */}
      <div className="glass-card rounded-2xl p-6">
        <div
          onClick={() => fileRef.current?.click()}
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            const dropped = e.dataTransfer.files?.[0];
            if (dropped) setFile(dropped);
          }}
          className="cursor-pointer rounded-2xl border-2 border-dashed border-navy-600 bg-navy-900/50 p-10 text-center transition hover:border-blue-500/60 hover:bg-navy-900/80"
        >
          <UploadCloud className="mx-auto h-10 w-10 text-blue-400" />
          <p className="mt-3 text-sm font-semibold text-white">
            {file ? file.name : 'Click to select or drag & drop a .csv file'}
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Supports a header column named <code>url</code> or a single-column URL list. Duplicates &amp; invalid rows handled safely.
          </p>
          <input
            ref={fileRef}
            type="file"
            accept=".csv"
            className="hidden"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
          />
        </div>

        {(loading || progress > 0) && (
          <div className="mt-4">
            <div className="mb-1 flex justify-between text-xs text-slate-400">
              <span>{loading ? 'Validating & scanning URLs...' : 'Completed'}</span>
              <span>{progress}%</span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-navy-800">
              <div
                className="h-full bg-gradient-to-r from-blue-500 to-purple-500 transition-all duration-300"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}

        {error && <div className="mt-4"><Notice type="error">{error}</Notice></div>}

        <div className="mt-4 flex justify-end gap-3">
          {job && (
            <button onClick={() => api.downloadBulkCsv(job.id)} className="btn-secondary">
              <Download className="h-4 w-4 text-emerald-400" /> Export Results CSV
            </button>
          )}
          <button onClick={handleUpload} disabled={!file || loading} className="btn-primary">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileSpreadsheet className="h-4 w-4" />}
            {loading ? 'Processing CSV...' : 'Run Bulk Scan'}
          </button>
        </div>
      </div>

      {/* Results Summary */}
      {job && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard label="Valid URLs" value={job.valid_rows} icon={FileSpreadsheet} accent="blue" subtitle={`${job.total_rows} total rows`} />
            <StatCard label="Phishing" value={job.phishing_count} icon={FileSpreadsheet} accent="rose" />
            <StatCard label="Suspicious" value={job.suspicious_count} icon={FileSpreadsheet} accent="amber" />
            <StatCard label="Skipped" value={job.invalid_rows + job.duplicate_rows} icon={FileSpreadsheet} accent="purple" subtitle={`${job.invalid_rows} invalid, ${job.duplicate_rows} dup`} />
          </div>

          <div className="grid gap-5 lg:grid-cols-3">
            <div className="glass-card rounded-2xl p-5">
              <h3 className="mb-3 text-sm font-semibold text-white">Batch Breakdown</h3>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={chartData} dataKey="value" nameKey="name" innerRadius={48} outerRadius={78} paddingAngle={3}>
                      {chartData.map((d) => <Cell key={d.name} fill={d.color} />)}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: '#0c1428', border: '1px solid #24365f', borderRadius: 8 }} />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="glass-card rounded-2xl p-5 lg:col-span-2 overflow-hidden">
              <h3 className="mb-3 text-sm font-semibold text-white">Per-Row Scan Results ({response.results.length})</h3>
              <div className="max-h-80 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-navy-900 text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">#</th>
                      <th className="py-2 pr-3">URL</th>
                      <th className="py-2 pr-3">Verdict</th>
                      <th className="py-2 pr-3">Risk</th>
                      <th className="py-2">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-800">
                    {response.results.map((r, i) => (
                      <tr key={i} className="hover:bg-navy-800/40">
                        <td className="py-2.5 pr-3 text-slate-400">{r.row}</td>
                        <td className="max-w-[220px] truncate py-2.5 pr-3 font-mono text-slate-200">{r.url || '(empty)'}</td>
                        <td className="py-2.5 pr-3"><VerdictBadge verdict={r.prediction} /></td>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{r.risk_score ?? '-'}</td>
                        <td className="py-2.5 text-slate-400">{r.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </>
      )}

      {/* Previous Jobs */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="mb-3 text-sm font-semibold text-white">Past Bulk Scan Jobs</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-navy-700 text-slate-400">
                <th className="pb-2 pr-4">File</th>
                <th className="pb-2 pr-4">Rows</th>
                <th className="pb-2 pr-4">Phishing</th>
                <th className="pb-2 pr-4">Suspicious</th>
                <th className="pb-2 pr-4">Legit</th>
                <th className="pb-2 pr-4">Date</th>
                <th className="pb-2">Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800">
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-slate-500">No bulk jobs yet.</td>
                </tr>
              ) : (
                jobs.map((j) => (
                  <tr key={j.id}>
                    <td className="py-2.5 pr-4 font-medium text-slate-200">{j.filename}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{j.valid_rows}/{j.total_rows}</td>
                    <td className="py-2.5 pr-4 font-semibold text-rose-400">{j.phishing_count}</td>
                    <td className="py-2.5 pr-4 font-semibold text-amber-400">{j.suspicious_count}</td>
                    <td className="py-2.5 pr-4 font-semibold text-emerald-400">{j.legitimate_count}</td>
                    <td className="py-2.5 pr-4 text-slate-400">{new Date(j.created_at).toLocaleString()}</td>
                    <td className="py-2.5">
                      <button onClick={() => api.downloadBulkCsv(j.id)} className="text-blue-400 hover:text-blue-300 font-medium">
                        Download CSV
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
