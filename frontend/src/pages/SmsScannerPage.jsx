import { useState } from 'react';
import { Loader2, MessageSquareWarning, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../services/api';
import { Notice, PageHeader } from '../components/ui';
import { ScanResultView } from '../components/ScanResultView';

const SAMPLES = [
  {
    label: 'Bank KYC Scam',
    msg: 'URGENT: HDFC account blocked due to incomplete KYC. Update immediately at https://bit.ly/3x9kAbc to avoid permanent suspension.',
  },
  {
    label: 'OTP Theft Scam',
    msg: 'Hi, I mistakenly transferred Rs.15,000 to your UPI. Please reply with the 6-digit OTP code immediately to reverse the payment.',
  },
  {
    label: 'Legitimate Bank OTP',
    msg: 'Your OTP for HDFC login is 482913. Valid 5 mins. Do NOT share this OTP with anyone.',
  },
];

export default function SmsScannerPage() {
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await api.scanSms({ message });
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
        title="SMS Phishing (Smishing) Scanner"
        subtitle="Identify fake bank KYC alerts, OTP theft, lottery scams, urgent payments, and shortened malicious links."
      />

      <div className="glass-card rounded-2xl p-6">
        <div className="mb-4 flex flex-wrap gap-2">
          {SAMPLES.map((s) => (
            <button
              key={s.label}
              type="button"
              onClick={() => {
                setMessage(s.msg);
                setError('');
              }}
              className="btn-secondary px-3 py-1.5 text-xs"
            >
              <Sparkles className="h-3.5 w-3.5 text-purple-400" />
              {s.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleScan} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">SMS Message Content</label>
            <textarea
              rows={4}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste suspicious SMS text here..."
              className="input-field resize-y"
            />
          </div>

          {error && <Notice type="error">{error}</Notice>}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="flex items-center gap-1.5 text-xs text-slate-400">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
              Privacy masking redacts OTPs &amp; phone digits in stored previews.
            </span>
            <button type="submit" disabled={loading || !message.trim()} className="btn-primary">
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <MessageSquareWarning className="h-4 w-4" />}
              {loading ? 'Analyzing SMS...' : 'Analyze SMS'}
            </button>
          </div>
        </form>
      </div>

      {result && <ScanResultView report={result.report} scanId={result.scan_id} />}
    </div>
  );
}
