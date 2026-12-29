import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Link2,
  Mail,
  MessageSquareWarning,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import { Notice, PageHeader, StatCard, VerdictBadge } from '../components/ui';

const PIE_COLORS = {
  Phishing: '#f43f5e',
  Suspicious: '#f59e0b',
  Legitimate: '#10b981',
};

const tooltipStyle = {
  backgroundColor: '#0c1428',
  border: '1px solid #24365f',
  borderRadius: '10px',
  color: '#e2e8f0',
  fontSize: '12px',
};

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.getDashboardStats();
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const totals = data?.totals || { total_scans: 0, phishing: 0, suspicious: 0, legitimate: 0, avg_risk_score: 0 };
  const hasScans = totals.total_scans > 0;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Dashboard"
        subtitle="Live telemetry computed strictly from your database scan records."
        action={
          <div className="flex gap-2">
            <button onClick={load} className="btn-secondary">
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <Link to="/scan/url" className="btn-primary">
              New Scan <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        }
      />

      {error && <Notice type="error">{error}</Notice>}

      {/* KPI Row */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard label="Total Scans" value={totals.total_scans} icon={Activity} accent="blue" subtitle={`Avg Risk: ${totals.avg_risk_score}/100`} />
        <StatCard label="Phishing Detected" value={totals.phishing} icon={ShieldAlert} accent="rose" subtitle="High-confidence threats" />
        <StatCard label="Suspicious Items" value={totals.suspicious} icon={AlertTriangle} accent="amber" subtitle="Manual review advised" />
        <StatCard label="Legitimate Items" value={totals.legitimate} icon={CheckCircle2} accent="emerald" subtitle="Low static risk" />
      </div>

      {/* Quick Launch Scanners */}
      {!loading && !hasScans && (
        <div className="glass-card rounded-2xl border-dashed border-blue-500/40 p-6 text-center">
          <h3 className="text-lg font-bold text-white">No scans recorded yet</h3>
          <p className="mx-auto mt-1 max-w-xl text-sm text-slate-400">
            Dashboard metrics always reflect real database records (never hardcoded numbers). Run your first Email,
            SMS, URL, or Bulk CSV scan to populate live charts and security alerts.
          </p>
          <div className="mt-4 flex flex-wrap justify-center gap-3">
            <Link to="/scan/url" className="btn-primary">
              <Link2 className="h-4 w-4" /> Scan a URL
            </Link>
            <Link to="/scan/email" className="btn-secondary">
              <Mail className="h-4 w-4" /> Scan an Email
            </Link>
            <Link to="/scan/sms" className="btn-secondary">
              <MessageSquareWarning className="h-4 w-4" /> Scan an SMS
            </Link>
          </div>
        </div>
      )}

      {/* Charts Row */}
      <div className="grid gap-5 lg:grid-cols-3">
        <div className="glass-card rounded-2xl p-5 lg:col-span-2">
          <h3 className="text-sm font-semibold text-white">Weekly Scanning Activity</h3>
          <p className="mb-4 text-xs text-slate-400">7-day breakdown of scans by ML classification</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data?.weekly_activity || []}>
                <defs>
                  <linearGradient id="gPhish" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gLegit" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#182647" />
                <XAxis dataKey="label" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Area type="monotone" dataKey="phishing" name="Phishing" stroke="#f43f5e" fill="url(#gPhish)" strokeWidth={2} />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#f59e0b" fill="transparent" strokeWidth={2} />
                <Area type="monotone" dataKey="legitimate" name="Legitimate" stroke="#10b981" fill="url(#gLegit)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-card rounded-2xl p-5">
          <h3 className="text-sm font-semibold text-white">Threat Distribution</h3>
          <p className="mb-4 text-xs text-slate-400">Overall verdict proportions</p>
          <div className="h-64">
            {hasScans ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={(data?.threat_distribution || []).filter((d) => d.value > 0)}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={55}
                    outerRadius={85}
                    paddingAngle={4}
                  >
                    {(data?.threat_distribution || [])
                      .filter((d) => d.value > 0)
                      .map((entry) => (
                        <Cell key={entry.name} fill={PIE_COLORS[entry.name] || '#3b82f6'} />
                      ))}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} />
                  <Legend wrapperStyle={{ fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex h-full items-center justify-center text-xs text-slate-500">
                Awaiting scan data
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Type Bar Chart + Recent Alerts */}
      <div className="grid gap-5 lg:grid-cols-3">
        <div className="glass-card rounded-2xl p-5">
          <h3 className="text-sm font-semibold text-white">Detections by Vector</h3>
          <p className="mb-4 text-xs text-slate-400">Total scans across Email, SMS &amp; URL</p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.detection_by_type || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#182647" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="count" name="Scans" radius={[8, 8, 0, 0]}>
                  <Cell fill="#3b82f6" />
                  <Cell fill="#8b5cf6" />
                  <Cell fill="#06b6d4" />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="glass-card rounded-2xl p-5 lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Recent Security Alerts</h3>
            <Link to="/history" className="text-xs font-medium text-blue-400 hover:text-blue-300">
              View all history →
            </Link>
          </div>
          {(data?.recent_alerts || []).length === 0 ? (
            <p className="py-10 text-center text-xs text-slate-500">No Phishing or Suspicious alerts triggered yet.</p>
          ) : (
            <div className="space-y-2.5">
              {data.recent_alerts.map((alert) => (
                <div
                  key={alert.id}
                  className="flex flex-col gap-2 rounded-xl border border-navy-700 bg-navy-900/75 p-3.5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <VerdictBadge verdict={alert.prediction} />
                      <span className="rounded bg-navy-800 px-2 py-0.5 text-[10px] font-bold uppercase text-slate-300">
                        {alert.input_type}
                      </span>
                      <span className="font-mono text-xs text-rose-300">Risk {alert.risk_score}/100</span>
                    </div>
                    <p className="mt-1.5 truncate text-xs text-slate-300">{alert.input_preview}</p>
                  </div>
                  <Link
                    to={`/analyst?scanId=${alert.id}`}
                    className="btn-secondary px-3 py-1.5 text-xs shrink-0"
                  >
                    Investigate
                  </Link>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Scans Table */}
      <div className="glass-card rounded-2xl p-5">
        <h3 className="mb-3 text-sm font-semibold text-white">Recent Scans</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-navy-700 text-slate-400">
                <th className="pb-2.5 pr-4 font-medium">Type</th>
                <th className="pb-2.5 pr-4 font-medium">Input Preview</th>
                <th className="pb-2.5 pr-4 font-medium">Verdict</th>
                <th className="pb-2.5 pr-4 font-medium">Risk</th>
                <th className="pb-2.5 pr-4 font-medium">Model</th>
                <th className="pb-2.5 font-medium">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-navy-800">
              {(data?.recent_scans || []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No scans yet.
                  </td>
                </tr>
              ) : (
                data.recent_scans.map((s) => (
                  <tr key={s.id} className="hover:bg-navy-800/40">
                    <td className="py-3 pr-4 font-bold uppercase text-blue-300">{s.input_type}</td>
                    <td className="max-w-xs truncate py-3 pr-4 text-slate-200">{s.input_preview}</td>
                    <td className="py-3 pr-4">
                      <VerdictBadge verdict={s.prediction} />
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-200">{s.risk_score}</td>
                    <td className="py-3 pr-4 text-slate-400">{s.model_name}</td>
                    <td className="py-3 text-slate-400">
                      {s.created_at ? new Date(s.created_at).toLocaleString() : '-'}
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
