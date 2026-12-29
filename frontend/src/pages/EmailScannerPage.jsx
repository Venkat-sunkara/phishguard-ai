import { useState } from 'react';
import { Loader2, Mail, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { Notice, PageHeader } from '../components/ui';
import { ScanResultView } from '../components/ScanResultView';

const SAMPLES = [
  {
    label: 'Phishing Alert Sample',
    subject: 'URGENT: Your PayPal account has been suspended',
    body: 'Dear Customer, We detected unauthorized login attempts on your PayPal account. Verify your identity within 24 hours or your account will be permanently suspended. Click here: https://paypal.com.auth-check.x92ab.xyz/login',
  },
  {
    label: 'Legitimate Work Sample',
    subject: 'Weekly Engineering Sync Notes - RAG Evaluation',
    body: 'Hi team, Thanks for joining today’s sync. I uploaded the sprint tasks and evaluation metrics to our internal workspace. Let me know before Friday if you want to adjust any milestones.',
  },
];

export default function EmailScannerPage() {
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.scanEmail({ subject, body });
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Email Phishing Scanner"
        subtitle="Detect urgency, impersonation, credential harvesting, and malicious embedded links via ML + RAG + 6-Agent workflow."
      />

      <div className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap gap-2">
          {SAMPLES.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => {
                setSubject(s.subject);
                setBody(s.body);
                setError('');
              }}
              className="btn-secondary px-3 py-1.5 text-xs"
            >
              <Sparkles className="h-3.5 w-3.5 text-purple-400" />
              Load: {s.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleScan} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Email Subject</label>
            <input
              type="text"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder="e.g., Action Required: Confirm your billing information"
              className="input-field"
            />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Email Body Content</label>
            <textarea
              rows={6}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder="Paste the full email text here for static NLP & link analysis (links are never visited)..."
              className="input-field resize-y"
            />
          </div>

          {error && <Notice type="error">{error}</Notice>}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="flex items-center gap-1.5 text-xs text-slate-400">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Links are inspected statically; zero external network requests.
            </span>
            <button type="submit" disabled={loading || (!subject.trim() && !body.trim())} className="btn-primary">
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Mail className="h-4 w-4" />}
              {loading ? 'Running 6-Agent Analysis...' : 'Analyze Email'}
            </button>
          </div>
        </form>
      </div>

      {result && <ScanResultView report={result.report} scanId={result.scan_id} />}
    </div>
  );
}
