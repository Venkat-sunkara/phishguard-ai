import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Eye, EyeOff, Lock, Mail, Shield, Sparkles, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { Notice } from '../components/ui';

export default function LoginPage() {
  const { login, register } = useAuth();
  const navigate = useNavigate();
  const [mode, setMode] = useState('login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (mode === 'login') {
        await login(email, password);
      } else {
        await register(fullName, email, password);
      }
      navigate('/');
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const fillDemo = () => {
    setMode('login');
    setEmail('analyst@phishguard.ai');
    setPassword('PhishGuard@2026');
    setError('');
  };

  return (
    <div className="min-h-screen bg-navy-950 cyber-grid-bg flex items-center justify-center p-4">
      <div className="grid w-full max-w-5xl overflow-hidden rounded-3xl border border-navy-700/80 glass-card shadow-2xl lg:grid-cols-2">
        {/* Left branding panel */}
        <div className="hidden flex-col justify-between bg-gradient-to-br from-blue-950/90 via-navy-900 to-purple-950/80 p-10 lg:flex">
          <div>
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-gradient-to-br from-blue-500 to-purple-600 shadow-glow">
                <Shield className="h-6 w-6 text-white" />
              </div>
              <div>
                <h1 className="text-xl font-extrabold text-white">PhishGuard AI</h1>
                <p className="text-xs text-blue-300/90">Multi-Vector Threat Detection Platform</p>
              </div>
            </div>

            <h2 className="mt-10 text-3xl font-extrabold leading-tight text-white">
              Detect phishing across <span className="bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">Email, SMS, &amp; URLs</span> in real time.
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-slate-300">
              Combines trained Machine Learning &amp; Neural classifiers, Retrieval-Augmented Generation (RAG),
              configurable LLM explanations, and a bounded 6-Agent cybersecurity workflow.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            {[
              ['ML Ensemble', 'RF, DT, GB & MLP'],
              ['RAG Engine', 'Local KB Vector Search'],
              ['6-Agent Flow', 'Structured JSON Trace'],
              ['Zero Fetching', 'Static Safe Analysis'],
            ].map(([title, sub]) => (
              <div key={title} className="rounded-xl border border-white/10 bg-white/5 p-3">
                <p className="font-semibold text-white">{title}</p>
                <p className="mt-0.5 text-slate-400">{sub}</p>
              </div>
            ))}
          </div>
        </div>

        {/* Right auth form */}
        <div className="p-7 sm:p-10">
          <div className="mb-6 flex items-center gap-2 lg:hidden">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500 to-purple-600">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <span className="text-lg font-extrabold text-white">PhishGuard AI</span>
          </div>

          <h2 className="text-2xl font-bold text-white">
            {mode === 'login' ? 'Sign in to workspace' : 'Create analyst account'}
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            {mode === 'login'
              ? 'Access your phishing scanners, RAG analyst, and live threat telemetry.'
              : 'Register securely with hashed password storage and JWT auth.'}
          </p>

          <div className="mt-6 grid grid-cols-2 rounded-xl bg-navy-900 p-1 border border-navy-700">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError('');
              }}
              className={`rounded-lg py-2 text-xs font-semibold transition ${
                mode === 'login' ? 'bg-blue-600 text-white shadow' : 'text-slate-400 hover:text-white'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError('');
              }}
              className={`rounded-lg py-2 text-xs font-semibold transition ${
                mode === 'register' ? 'bg-blue-600 text-white shadow' : 'text-slate-400 hover:text-white'
              }`}
            >
              Register
            </button>
          </div>

          <form onSubmit={handleSubmit} className="mt-6 space-y-4">
            {mode === 'register' && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-slate-300">Full Name</label>
                <div className="relative">
                  <User className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="input-field pl-10"
                  />
                </div>
              </div>
            )}

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Email Address</label>
              <div className="relative">
                <Mail className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@phishguard.ai"
                  className="input-field pl-10"
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
              <div className="relative">
                <Lock className="absolute left-3.5 top-3 h-4 w-4 text-slate-500" />
                <input
                  type={showPwd ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'register' ? 'Min 8 chars, letters + numbers' : 'Enter password'}
                  className="input-field pl-10 pr-10"
                />
                <button
                  type="button"
                  onClick={() => setShowPwd((s) => !s)}
                  className="absolute right-3 top-2.5 text-slate-400 hover:text-white"
                >
                  {showPwd ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && <Notice type="error">{error}</Notice>}

            <button type="submit" disabled={loading} className="btn-primary w-full py-3">
              {loading ? 'Authenticating...' : mode === 'login' ? 'Sign In' : 'Create Account'}
            </button>
          </form>

          <div className="mt-6 rounded-xl border border-blue-500/25 bg-blue-500/5 p-3.5 flex items-center justify-between gap-3">
            <div className="text-xs">
              <p className="font-semibold text-blue-300 flex items-center gap-1.5">
                <Sparkles className="h-3.5 w-3.5" /> Demo Analyst Account
              </p>
              <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                analyst@phishguard.ai / PhishGuard@2026
              </p>
            </div>
            <button type="button" onClick={fillDemo} className="btn-secondary px-3 py-1.5 text-xs shrink-0">
              Auto-fill
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
