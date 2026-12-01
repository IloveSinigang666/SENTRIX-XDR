/* Phase 1 live API client — talks to the Go control-plane API.
   Pages keep their mock-data path for demo mode; when a session is created
   through the live API they render real server data instead. */

export const API_URL = (import.meta.env.VITE_API_URL as string | undefined) ?? 'http://localhost:8081'

const TOKEN_KEY = 'aegis-live-token'

export type LiveUser = {
  id: string
  email: string
  name: string
  role: 'admin' | 'analyst' | 'viewer'
  status: string
}

export type LiveEndpoint = {
  id: string
  hostname: string
  ip: string | null
  os: string
  osVersion: string | null
  agentVersion: string
  group: string
  status: 'online' | 'offline'
  health: string
  risk: number
  telemetryMode: string
  isolated: boolean
  enrolledAt: string
  lastHeartbeatAt: string | null
  uptimeSeconds: number
  cpuPct: number | null
  memPct: number | null
  diskPct: number | null
}

export type LiveOverview = {
  total: number
  online: number
  offline: number
  isolated: number
  avgRisk: number
  events24h: number
  detections: number
  incidents: number
  byHealth: Record<string, number>
  eventsByHour: { hour: string; count: number }[]
  topGroups: { group: string; total: number; online: number }[]
}

export type LiveEvent = {
  id: number
  endpointId: string
  hostname: string
  ts: string
  type: string
  label: string
  payload: Record<string, unknown>
  isSynthetic: boolean
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setToken(token: string | null) {
  if (token) localStorage.setItem(TOKEN_KEY, token)
  else localStorage.removeItem(TOKEN_KEY)
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  const token = getToken()
  if (token) headers.Authorization = `Bearer ${token}`
  const res = await fetch(API_URL + path, { ...init, headers: { ...headers, ...init?.headers } })
  if (!res.ok) {
    let msg = `HTTP ${res.status}`
    try {
      const body = (await res.json()) as { error?: string }
      if (body.error) msg = body.error
    } catch { /* keep status code message */ }
    throw new Error(msg)
  }
  return (await res.json()) as T
}

export const liveApi = {
  async login(email: string, password: string): Promise<{ token: string; user: LiveUser }> {
    const out = await call<{ token: string; user: LiveUser }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    })
    setToken(out.token)
    return out
  },

  async me(): Promise<LiveUser> {
    return call<LiveUser>('/api/me')
  },

  logout() {
    setToken(null)
  },

  overview: () => call<LiveOverview>('/api/overview/stats'),

  endpoints: (params: { q?: string; status?: string; group?: string; health?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v) qs.set(k, String(v))
    return call<{ items: LiveEndpoint[]; total: number }>(`/api/endpoints?${qs}`)
  },

  endpoint: (id: string) => call<LiveEndpoint>(`/api/endpoints/${id}`),

  events: (params: { endpointId?: string; type?: string; q?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v) qs.set(k, String(v))
    return call<{ items: LiveEvent[]; total: number }>(`/api/events?${qs}`)
  },

  /* ----- Phase 3: detection plane ----- */

  detections: (params: { status?: string; sev?: string; endpointId?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v) qs.set(k, String(v))
    return call<{ items: LiveDetection[]; total: number }>(`/api/detections?${qs}`)
  },

  setDetectionStatus: (id: string, status: LiveDetection['status']) =>
    call<LiveDetection>(`/api/detections/${id}/status`, { method: 'PATCH', body: JSON.stringify({ status }) }),

  rules: () => call<{ items: LiveRule[] }>('/api/rules'),

  setRuleEnabled: (id: string, enabled: boolean) =>
    call<LiveRule>(`/api/rules/${id}/enabled`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),

  importSigma: (content: string) =>
    call<LiveRule>('/api/rules/import', { method: 'POST', body: JSON.stringify({ content }) }),

  iocs: () => call<{ items: LiveIoc[] }>('/api/iocs'),

  /* ----- Phase 4: investigation plane ----- */

  incidents: (params: { status?: string; limit?: number; offset?: number } = {}) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v) qs.set(k, String(v))
    return call<{ items: LiveIncident[]; total: number }>(`/api/incidents?${qs}`)
  },

  setIncidentStatus: (id: string, status: LiveIncident['status']) =>
    call<LiveIncident>(`/api/incidents/${id}/status`, { method: 'PATCH', body: JSON.stringify({ status }) }),

  addIncidentNote: (id: string, text: string) =>
    call<LiveIncident>(`/api/incidents/${id}/notes`, { method: 'POST', body: JSON.stringify({ text }) }),

  processGraph: (endpointId: string) =>
    call<LiveProcessGraph>(`/api/endpoints/${endpointId}/process-graph`),

  reports: () => call<{ items: LiveReport[] }>('/api/reports'),

  report: (id: string) => call<LiveReport>(`/api/reports/${id}`),

  createReport: (name: string, type: string) =>
    call<LiveReport>('/api/reports', { method: 'POST', body: JSON.stringify({ name, type }) }),

  /* ----- Phase 5: response, intel, integration ----- */

  responses: () => call<{ items: LiveResponseAction[] }>('/api/responses'),

  proposeResponse: (kind: string, endpointId: string, title: string, detail: string) =>
    call<{ id: string; status: string }>('/api/responses', {
      method: 'POST',
      body: JSON.stringify({ kind, endpointId, title, detail }),
    }),

  respond: (id: string, decision: 'approve' | 'reject') =>
    call<{ decision: string }>(`/api/responses/${id}`, { method: 'PATCH', body: JSON.stringify({ decision }) }),

  liftIsolation: (endpointId: string) =>
    call<{ isolated: string }>(`/api/endpoints/${endpointId}/lift-isolation`, { method: 'POST' }),

  enrich: (value: string) =>
    call<EnrichResult>(`/api/iocs/enrich?value=${encodeURIComponent(value)}`),

  addIoc: (value: string) =>
    call<LiveIoc>('/api/iocs', { method: 'POST', body: JSON.stringify({ value }) }),
}

export type LiveResponseAction = {
  id: string
  kind: string
  endpointId: string
  hostname: string
  title: string
  detail: string
  status: 'pending' | 'approved' | 'executing' | 'completed' | 'rejected'
  steps: string[]
  stepIdx: number
  proposedBy: string
  decidedBy?: string
  decidedAt?: string
  createdAt: string
}

export type EnrichResult = {
  value: string
  type: string
  verdict: string
  confidence: number
  sources: string[]
  context: string
  simulated: boolean
}

export type LiveIncident = {
  id: string
  title: string
  sev: 'low' | 'medium' | 'high' | 'critical'
  status: 'open' | 'investigating' | 'contained' | 'closed'
  endpointIds: string[]
  detectionIds: string[]
  summary: string
  timeline: { ts: string; who?: string; text?: string; kind?: string }[]
  notes: { ts: string; who: string; text: string }[]
  openedAt: string
  updatedAt: string
}

export type LiveProcessGraph = {
  nodes: { pid: string; image: string; user?: string; cmdline?: string; count: number; risk?: string }[]
  edges: { from: string; to: string }[]
}

export type LiveReport = {
  id: string
  name: string
  type: string
  status: string
  body?: string
  createdBy: string
  createdAt: string
}

export type LiveDetection = {
  id: string
  ruleId: string | null
  endpointId: string
  hostname: string
  sev: 'low' | 'medium' | 'high' | 'critical'
  confidence: number
  status: 'new' | 'in_progress' | 'contained' | 'resolved' | 'false_positive'
  title: string
  description: string
  evidence: unknown
  mitre: string
  ts: string
  updatedAt: string
}

export type LiveRule = {
  id: string
  name: string
  format: string
  enabled: boolean
  severity: 'low' | 'medium' | 'high' | 'critical'
  mitre: string
  spec: Record<string, unknown>
  content: string
  version: number
  hits7d: number
  lastHit: string | null
  createdAt: string
}

export type LiveIoc = {
  id: string
  type: string
  value: string
  verdict: string
  confidence: number
  source: string
  context: string
  firstSeen: string
}
