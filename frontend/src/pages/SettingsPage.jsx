import { useEffect, useState } from 'react';
import { Database, Lock, Save, ShieldCheck, Sparkles } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api } from '../services/api';
import { Notice, PageHeader } from '../components/ui';

export default function SettingsPage() {
  const { user, refreshUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [saveRaw, setSaveRaw] = useState(Boolean(user?.save_raw_content));
  const [maskContent, setMaskContent] = useState(Boolean(user?.privacy_mask_content ?? true));
  const [sysStatus, setSysStatus] = useState(null);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    api.getAnalystStatus().then(setSysStatus).catch(() => {});
  }, []);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    setMsg('');
    setError('');
    try {
      const res = await api.updateSettings({
        full_name: fullName,
        save_raw_content: saveRaw,
        privacy_mask_content: maskContent,
      });
      refreshUser(res.user);
      setMsg('Privacy and account settings saved.');
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings & Privacy Controls"
        subtitle="Manage data minimization preferences and inspect backend AI/DB runtime configuration."
      />

      <div className="grid gap-5 lg:grid-cols-2">
        <form onSubmit={handleSave} className="glass-card rounded-2xl p-6 space-y-5">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Lock className="h-4 w-4 text-blue-400" /> Account &amp; Data Privacy
          </h3>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Full Name</label>
            <input type="text" value={fullName} onChange={(e) => setFullName(e.target.value)} className="input-field" />
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Email (read-only)</label>
            <input type="email" value={user?.email || ''} disabled className="input-field opacity-60 cursor-not-allowed" />
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-navy-700 bg-navy-900/70 p-4">
            <input
              type="checkbox"
              checked={maskContent}
              onChange={(e) => setMaskContent(e.target.checked)}
              className="mt-1 h-4 w-4 accent-blue-500"
            />
            <div>
              <p className="text-sm font-semibold text-white">Mask sensitive content in scan previews</p>
              <p className="mt-0.5 text-xs text-slate-400">
                Redacts email addresses, OTP codes, and 4–16 digit account/card numbers before saving scan history previews.
              </p>
            </div>
          </label>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-navy-700 bg-navy-900/70 p-4">
            <input
              type="checkbox"
              checked={saveRaw}
              onChange={(e) => setSaveRaw(e.target.checked)}
              className="mt-1 h-4 w-4 accent-blue-500"
            />
            <div>
              <p className="text-sm font-semibold text-white">Store raw email/SMS/URL body</p>
              <p className="mt-0.5 text-xs text-slate-400">
                Recommended OFF. When disabled, only the SHA-256 hash and masked preview are persisted.
              </p>
            </div>
          </label>

          {msg && <Notice type="success">{msg}</Notice>}
          {error && <Notice type="error">{error}</Notice>}

          <button type="submit" disabled={saving} className="btn-primary">
            <Save className="h-4 w-4" />
            {saving ? 'Saving...' : 'Save Preferences'}
          </button>
        </form>

        <div className="space-y-5">
          <div className="glass-card rounded-2xl p-6 space-y-3 text-xs">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Database className="h-4 w-4 text-cyan-400" /> Infrastructure Status
            </h3>
            <div className="flex justify-between border-b border-navy-800 pb-2">
              <span className="text-slate-400">Database Engine</span>
              <span className="font-semibold text-white">{sysStatus?.database_engine || 'Loading...'}</span>
            </div>
            <div className="flex justify-between border-b border-navy-800 pb-2">
              <span className="text-slate-400">RAG Vector Backend</span>
              <span className="font-semibold text-white">{sysStatus?.rag?.vector_backend || 'Loading...'}</span>
            </div>
            <div className="flex justify-between border-b border-navy-800 pb-2">
              <span className="text-slate-400">Indexed Knowledge Chunks</span>
              <span className="font-semibold text-white">{sysStatus?.rag?.chunk_count ?? '-'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Security Guarantee</span>
              <span className="font-semibold text-emerald-400">Static Analysis Only</span>
            </div>
          </div>

          <div className="glass-card rounded-2xl p-6 space-y-3 text-xs">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Sparkles className="h-4 w-4 text-purple-400" /> Generative AI / LLM Configuration
            </h3>
            <div className="flex justify-between border-b border-navy-800 pb-2">
              <span className="text-slate-400">Configured Provider</span>
              <span className="font-mono text-purple-300">{sysStatus?.llm?.provider || 'none'}</span>
            </div>
            <div className="flex justify-between border-b border-navy-800 pb-2">
              <span className="text-slate-400">Active Mode</span>
              <span className="font-semibold text-white">
                {sysStatus?.llm?.llm_enabled ? 'Live LLM + RAG' : 'Rule-Based + RAG Fallback'}
              </span>
            </div>
            <p className="text-slate-400 leading-relaxed pt-1">
              API keys stay strictly in backend <code>.env</code> and are never exposed to the browser. Set{' '}
              <code>LLM_PROVIDER</code> (<code>openai</code>, <code>gemini</code>, or <code>openai_compatible</code>)
              and <code>LLM_API_KEY</code> to enable live LLM synthesis.
            </p>
          </div>

          <div className="glass-card rounded-2xl p-4 flex items-center gap-3 text-xs text-slate-300">
            <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />
            <span>Passwords are stored with salted cryptographic hashing (Werkzeug) and sessions use expiring HS256 JWTs.</span>
          </div>
        </div>
      </div>
    </div>
  );
}
