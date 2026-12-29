import { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  BarChart3,
  Bot,
  FileSpreadsheet,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Mail,
  Menu,
  MessageSquareWarning,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api } from '../services/api';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/scan/email', label: 'Email Scanner', icon: Mail },
  { to: '/scan/sms', label: 'SMS Scanner', icon: MessageSquareWarning },
  { to: '/scan/url', label: 'URL Scanner', icon: Link2 },
  { to: '/scan/bulk', label: 'Bulk URL Scanner', icon: FileSpreadsheet },
  { to: '/analyst', label: 'AI Security Analyst', icon: Bot },
  { to: '/history', label: 'Scan History', icon: History },
  { to: '/analytics', label: 'ML Analytics', icon: BarChart3 },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export default function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [health, setHealth] = useState(null);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth({ status: 'offline' }));
  }, []);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen bg-navy-950 cyber-grid-bg text-slate-100 flex">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-navy-700/80 bg-navy-900/95 backdrop-blur-md transition-transform duration-200 lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-navy-700/80 px-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-blue-500 to-purple-600 shadow-glow">
              <Shield className="h-5 w-5 text-white" />
            </div>
            <div>
              <span className="text-base font-extrabold tracking-tight text-white">PhishGuard</span>
              <span className="ml-1 rounded bg-blue-500/20 px-1.5 py-0.5 text-[10px] font-bold text-blue-300">
                AI
              </span>
            </div>
          </div>
          <button
            className="rounded-lg p-1 text-slate-400 hover:text-white lg:hidden"
            onClick={() => setSidebarOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                  isActive
                    ? 'bg-gradient-to-r from-blue-600/25 to-purple-600/15 text-white border border-blue-500/35 shadow-sm'
                    : 'text-slate-400 hover:bg-navy-800/80 hover:text-slate-100 border border-transparent'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        {/* System status summary */}
        <div className="border-t border-navy-700/80 p-3">
          <div className="rounded-xl border border-navy-700 bg-navy-950/70 p-3 text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">API Status</span>
              <span className="inline-flex items-center gap-1.5 font-semibold text-emerald-400">
                <span className={`h-1.5 w-1.5 rounded-full ${health?.status === 'ok' ? 'bg-emerald-400' : 'bg-rose-400'}`} />
                {health?.status === 'ok' ? 'Online' : 'Offline'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">ML Models</span>
              <span className="text-slate-200 font-medium">{health?.ml_models_ready ? '3 Active' : 'Loading'}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">RAG KB</span>
              <span className="text-slate-200 font-medium">{health?.rag?.chunk_count || 0} chunks</span>
            </div>
          </div>

          <div className="mt-3 flex items-center justify-between rounded-xl px-2 py-1.5">
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold text-white">{user?.full_name}</p>
              <p className="truncate text-[11px] text-slate-400">{user?.email}</p>
            </div>
            <button
              onClick={handleLogout}
              title="Sign out"
              className="rounded-lg p-2 text-slate-400 hover:bg-rose-500/15 hover:text-rose-300 transition"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-navy-700/80 bg-navy-900/75 px-4 backdrop-blur-md lg:px-8">
          <div className="flex items-center gap-3">
            <button
              className="rounded-lg p-2 text-slate-300 hover:bg-navy-800 lg:hidden"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu className="h-5 w-5" />
            </button>
            <p className="text-xs font-medium text-slate-400">
              Intelligent Multi-Vector Phishing Detection &amp; Analysis Platform
            </p>
          </div>
          <div className="hidden items-center gap-2 sm:flex">
            <span className="rounded-full border border-purple-500/30 bg-purple-500/10 px-3 py-1 text-[11px] font-semibold text-purple-300">
              {health?.llm?.llm_enabled ? `LLM: ${health.llm.provider}` : 'Analyst: RAG + Rule Fallback'}
            </span>
            <span className="rounded-full border border-blue-500/30 bg-blue-500/10 px-3 py-1 text-[11px] font-semibold text-blue-300">
              6-Agent Pipeline
            </span>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6 lg:p-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
