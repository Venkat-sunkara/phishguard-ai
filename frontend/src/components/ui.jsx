import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

export function VerdictBadge({ verdict, size = 'sm' }) {
  const v = (verdict || '').toLowerCase();
  const styles = {
    phishing: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    suspicious: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    legitimate: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
    invalid: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    duplicate: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
  };
  const cls = styles[v] || styles.invalid;
  const pad = size === 'lg' ? 'px-3.5 py-1.5 text-sm' : 'px-2.5 py-0.5 text-xs';
  const Icon =
    v === 'phishing'
      ? ShieldAlert
      : v === 'suspicious'
        ? AlertTriangle
        : v === 'legitimate'
          ? CheckCircle2
          : Info;

  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border font-semibold ${cls} ${pad}`}>
      <Icon className={size === 'lg' ? 'h-4 w-4' : 'h-3.5 w-3.5'} />
      {verdict}
    </span>
  );
}

export function SeverityPill({ severity }) {
  const s = (severity || 'info').toLowerCase();
  const map = {
    critical: 'bg-rose-600/20 text-rose-300 border-rose-500/40',
    high: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    low: 'bg-blue-500/20 text-blue-300 border-blue-500/40',
    info: 'bg-slate-500/20 text-slate-300 border-slate-500/30',
  };
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${map[s] || map.info}`}>
      {s}
    </span>
  );
}

export function RiskGauge({ score = 0, verdict = 'Legitimate' }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const radius = 52;
  const circumference = Math.PI * radius; // semicircle
  const offset = circumference - (clamped / 100) * circumference;

  const color =
    clamped >= 65 || verdict === 'Phishing'
      ? '#f43f5e'
      : clamped >= 35 || verdict === 'Suspicious'
        ? '#f59e0b'
        : '#10b981';

  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 130 76" className="w-40 h-24 overflow-visible">
        <path
          d="M 13 65 A 52 52 0 0 1 117 65"
          fill="none"
          stroke="#1e2f56"
          strokeWidth="12"
          strokeLinecap="round"
        />
        <path
          d="M 13 65 A 52 52 0 0 1 117 65"
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.7s ease, stroke 0.4s ease' }}
        />
        <text
          x="65"
          y="56"
          textAnchor="middle"
          className="fill-white text-2xl font-extrabold"
          style={{ fontSize: '26px', fontWeight: 800 }}
        >
          {clamped.toFixed(0)}
        </text>
        <text
          x="65"
          y="71"
          textAnchor="middle"
          className="fill-slate-400"
          style={{ fontSize: '9px', letterSpacing: '0.08em' }}
        >
          RISK / 100
        </text>
      </svg>
    </div>
  );
}

export function PageHeader({ title, subtitle, action }) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {action && <div>{action}</div>}
    </div>
  );
}

export function StatCard({ label, value, icon: Icon, accent = 'blue', subtitle }) {
  const accentMap = {
    blue: 'from-blue-500/20 to-blue-600/5 border-blue-500/30 text-blue-400',
    rose: 'from-rose-500/20 to-rose-600/5 border-rose-500/30 text-rose-400',
    amber: 'from-amber-500/20 to-amber-600/5 border-amber-500/30 text-amber-400',
    emerald: 'from-emerald-500/20 to-emerald-600/5 border-emerald-500/30 text-emerald-400',
    purple: 'from-purple-500/20 to-purple-600/5 border-purple-500/30 text-purple-400',
  };
  return (
    <div className="glass-card rounded-2xl p-5 transition hover:border-blue-500/40">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
          <p className="mt-2 text-3xl font-extrabold tracking-tight text-white">{value}</p>
          {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
        </div>
        <div className={`rounded-xl border bg-gradient-to-br p-2.5 ${accentMap[accent] || accentMap.blue}`}>
          <Icon className="h-5 w-5" />
        </div>
      </div>
    </div>
  );
}

export function Notice({ type = 'error', children }) {
  if (!children) return null;
  const styles = {
    error: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    success: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    info: 'border-blue-500/40 bg-blue-500/10 text-blue-200',
    warn: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
  };
  return (
    <div className={`rounded-xl border px-4 py-3 text-sm ${styles[type] || styles.info}`}>
      {children}
    </div>
  );
}
