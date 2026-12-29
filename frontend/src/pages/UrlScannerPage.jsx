import { useState } from 'react';
import { Link2, Loader2, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { Notice, PageHeader } from '../components/ui';
import { ScanResultView } from '../components/ScanResultView';

const SAMPLES = [
  { label: 'HTTPS Brand Spoof', url: 'https://paypal.com.security-verify.x9ab2.xyz/login?session=8a9c31f0' },
  { label: 'Typosquatting', url: 'https://paypa1-secure.top/verify/account' },
  { label: 'Raw IP Phishing', url: 'http://185.120.44.91/microsoft/login.php' },
  { label: 'Legitimate Site', url: 'https://github.com/scikit-learn/scikit-learn' },
];

export default function UrlScannerPage() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.scanUrl({ url });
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
        title="URL Phishing Scanner"
        subtitle="Extracts 26 static lexical & structural URL features offline. Never assumes HTTPS equals safe."
      />

      <div className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap gap-2">
          {SAMPLES.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => {
                setUrl(s.url);
                setError('');
              }}
              className="btn-secondary px-3 py-1.5 text-xs"
            >
              <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
              {s.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleScan} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Website URL</label>
            <div className="flex flex-col gap-3 sm:flex-row">
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://example.com/login"
                className="input-field font-mono"
              />
              <button type="submit" disabled={loading || !url.trim()} className="btn-primary shrink-0 px-6">
                {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Link2 className="h-4 w-4" />}
                {loading ? 'Scanning...' : 'Scan URL'}
              </button>
            </div>
          </div>

          {error && <Notice type="error">{error}</Notice>}

          <div className="flex items-center gap-2 rounded-xl border border-amber-500/25 bg-amber-500/5 px-3.5 py-2.5 text-xs text-amber-200">
            <ShieldCheck className="h-4 w-4 shrink-0 text-amber-400" />
            <span>
              <strong>Security reminder:</strong> PhishGuard AI never fetches or visits submitted URLs, and treats
              HTTPS strictly as transit encryption—not proof of legitimacy.
            </span>
          </div>
        </form>
      </div>

      {result && <ScanResultView report={result.report} scanId={result.scan_id} />}
    </div>
  );
}
