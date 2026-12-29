const TOKEN_KEY = 'phishguard_jwt_token';

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

async function request(path, options = {}) {
  const token = getToken();
  const headers = { ...(options.headers || {}) };
  if (!(options.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(`/api${path}`, {
    ...options,
    headers,
  });

  if (options.rawResponse) {
    if (!res.ok) {
      let msg = `Request failed (${res.status})`;
      try {
        const err = await res.json();
        msg = err.error || msg;
      } catch {}
      throw new Error(msg);
    }
    return res;
  }

  let data = null;
  try {
    data = await res.json();
  } catch {}

  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export const api = {
  health: () => request('/health'),

  // Auth
  login: (payload) => request('/auth/login', { method: 'POST', body: JSON.stringify(payload) }),
  register: (payload) => request('/auth/register', { method: 'POST', body: JSON.stringify(payload) }),
  me: () => request('/auth/me'),
  updateSettings: (payload) => request('/auth/settings', { method: 'PUT', body: JSON.stringify(payload) }),

  // Scanning
  scanEmail: (payload) => request('/scan/email', { method: 'POST', body: JSON.stringify(payload) }),
  scanSms: (payload) => request('/scan/sms', { method: 'POST', body: JSON.stringify(payload) }),
  scanUrl: (payload) => request('/scan/url', { method: 'POST', body: JSON.stringify(payload) }),
  getHistory: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/scan/history${qs ? `?${qs}` : ''}`);
  },
  getScanDetail: (id) => request(`/scan/history/${id}`),
  deleteScan: (id) => request(`/scan/history/${id}`, { method: 'DELETE' }),

  // Bulk URL
  bulkScanUrls: (file) => {
    const form = new FormData();
    form.append('file', file);
    return request('/bulk/urls', { method: 'POST', body: form });
  },
  getBulkJobs: () => request('/bulk/jobs'),
  downloadBulkCsv: async (jobId) => {
    const res = await request(`/bulk/jobs/${jobId}/download`, { rawResponse: true });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phishguard_results_${jobId}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  },

  // Dashboard & ML metrics
  getDashboardStats: () => request('/dashboard/stats'),
  getModelMetrics: () => request('/models/metrics'),

  // AI Security Analyst & RAG
  askAnalyst: (payload) => request('/analyst/ask', { method: 'POST', body: JSON.stringify(payload) }),
  getKnowledgeBase: () => request('/analyst/knowledge-base'),
  getAnalystStatus: () => request('/analyst/status'),
};
