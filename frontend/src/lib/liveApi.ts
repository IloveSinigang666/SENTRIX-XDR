/* Phase 1 live API client - talks to the local Go control plane.
   Pages keep their mock-data path for demo mode; when a session is created
   through the live API they render real server data instead. */

import { apiRequest, apiText, API_URL } from './transport'

export { API_URL }

const TOKEN_KEY = 'aegis-live-token'

export type LiveUser = {
  id: string
  email: string
  name: string
  role: 'admin' | 'analyst' | 'viewer'
  status: string
  lastActiveAt?: string | null
  createdAt?: string
}

export type LiveEnrollmentCode = {
  code: string
  createdBy?: string | null
  createdAt: string
  expiresAt: string
  status: 'pending' | 'used' | 'revoked' | 'expired'
  redeemedBy?: string | null
  redeemedAt?: string | null
}

export type LiveAuditEntry = {
  id: string
  ts: string
  actor: string
  action: string
  target: string
  result: 'success' | 'warning' | 'failure'
  ip: string
  prevHash: string
  hash: string
}

export type LiveAuditIntegrity = {
  ok: boolean
  head: string
  brokenAt?: string
  entries: number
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
  const method = init?.method ?? 'GET'
  let body: unknown
  if (init?.body) {
    try {
      body = JSON.parse(String(init.body))
    } catch {
      body = init.body
    }
  }
  const res = await apiRequest(method, path, body, getToken())
  if (res.status < 200 || res.status >= 300) {
    const b = res.body as { error?: string } | undefined
    throw new Error(b?.error ?? `HTTP ${res.status}`)
  }
  return res.body as T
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

  revokeEndpoint: (id: string) =>
    call<LiveEndpoint>(`/api/endpoints/${id}/revoke`, { method: 'POST' }),

  // Admin: bulk-delete events. Omitted fields mean "no restriction" - an
  // empty scope clears the whole table, so the UI must confirm.
  purgeEvents: (scope: { before?: string; types?: string[]; syntheticOnly?: boolean } = {}) =>
    call<{ deleted: number }>('/api/events/purge', {
      method: 'POST',
      body: JSON.stringify(scope),
    }),

  purgeFindings: () =>
    call<{ cleared: { detections: number; incidents: number }; note: string }>('/api/data/purge-findings', {
      method: 'POST',
    }),

  exclusions: () => call<{ items: LiveExclusion[]; total: number }>('/api/exclusions'),

  createExclusion: (kind: string, value: string, note = '') =>
    call<LiveExclusion>('/api/exclusions', {
      method: 'POST',
      body: JSON.stringify({ kind, value, note }),
    }),

  deleteExclusion: (id: string) =>
    call<{ deleted: string }>(`/api/exclusions/${id}`, { method: 'DELETE' }),

  enrollmentCodes: () => call<{ items: LiveEnrollmentCode[] }>('/api/enrollment/codes'),

  revokeEnrollment: (code: string) =>
    call<{ status: string }>(`/api/enrollment/codes/${encodeURIComponent(code)}`, { method: 'DELETE' }),

  users: () => call<{ items: LiveUser[] }>('/api/users'),

  createUser: (name: string, email: string, role: LiveUser['role']) =>
    call<LiveUser>('/api/users', { method: 'POST', body: JSON.stringify({ name, email, role }) }),

  updateUser: (id: string, patch: { role?: LiveUser['role']; status?: 'active' | 'disabled' }) =>
    call<LiveUser>(`/api/users/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),

  audit: (params: { q?: string; result?: string; limit?: number } = {}) => {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v) qs.set(k, String(v))
    return call<{ items: LiveAuditEntry[]; integrity: LiveAuditIntegrity }>(`/api/audit?${qs}`)
  },

  events: (params: { endpointId?: string; type?: string; q?: string; since?: string; limit?: number; offset?: number } = {}) => {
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

  addDetectionNote: (id: string, text: string) =>
    call<LiveDetection>(`/api/detections/${id}/notes`, { method: 'POST', body: JSON.stringify({ text }) }),

  escalateDetection: (id: string) =>
    call<LiveIncident>(`/api/detections/${id}/escalate`, { method: 'POST' }),

  rules: () => call<{ items: LiveRule[] }>('/api/rules'),

  createRule: (input: {
    name: string
    format?: string
    severity?: LiveRule['severity']
    mitre?: string
    content?: string
    enabled?: boolean
    spec: { match: { type: string; field: string; op: string; value: string } }
  }) => call<LiveRule>('/api/rules', { method: 'POST', body: JSON.stringify(input) }),

  setRuleEnabled: (id: string, enabled: boolean) =>
    call<LiveRule>(`/api/rules/${id}/enabled`, { method: 'PATCH', body: JSON.stringify({ enabled }) }),

  importSigma: (content: string) =>
    call<LiveRule>('/api/rules/import', { method: 'POST', body: JSON.stringify({ content }) }),

  iocs: () => call<{ items: LiveIoc[] }>('/api/iocs'),

  iocProviders: () => call<{ items: IocProvider[] }>('/api/iocs/providers'),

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

  proposeResponse: (kind: string, endpointId: string, title: string, detail: string, params?: Record<string, unknown>) =>
    call<{ id: string; status: string }>('/api/responses', {
      method: 'POST',
      body: JSON.stringify({ kind, endpointId, title, detail, params: params ?? {} }),
    }),

  quarantine: () => call<{ items: LiveQuarantineItem[]; total: number }>('/api/quarantine'),

  restoreQuarantine: (id: string) =>
    call<{ status: string; path: string }>(`/api/quarantine/${id}/restore`, { method: 'POST' }),

  discardQuarantine: (id: string) =>
    call<{ deleted: string }>(`/api/quarantine/${id}/delete`, { method: 'POST' }),

  /* TI provider keys (dashboard-entered, stored DPAPI-encrypted on device) */

  intelKeys: () => call<{ items: LiveIntelKeyStatus[]; total: number }>('/api/intel/keys'),

  saveIntelKey: (kind: string, key: string) =>
    call<{ status: string }>('/api/intel/keys', { method: 'POST', body: JSON.stringify({ kind, key }) }),

  clearIntelKey: (kind: string) =>
    call<{ deleted: string }>(`/api/intel/keys/${kind}`, { method: 'DELETE' }),

  testIntelKey: (kind: string) =>
    call<{ ok: boolean; error?: string }>(`/api/intel/keys/${kind}/test`, { method: 'POST' }),

  respond: (id: string, decision: 'approve' | 'reject') =>
    call<{ decision: string }>(`/api/responses/${id}`, { method: 'PATCH', body: JSON.stringify({ decision }) }),

  liftIsolation: (endpointId: string) =>
    call<{ isolated: string }>(`/api/endpoints/${endpointId}/lift-isolation`, { method: 'POST' }),

  enrich: (value: string) =>
    call<EnrichResult>(`/api/iocs/enrich?value=${encodeURIComponent(value)}`),

  addIoc: (value: string) =>
    call<LiveIoc>('/api/iocs', { method: 'POST', body: JSON.stringify({ value }) }),

  /* ----- desktop: local collector + exports ----- */

  collectorStatus: () => call<LiveCollectorStatus>('/api/collector/status'),

  processesLive: () =>
    call<{ items: LiveRunningProcess[]; total: number; capturedAt: string }>('/api/processes/live'),

  webhooks: () => call<{ items: LiveWebhook[] }>('/api/webhooks'),

  createWebhook: (url: string, secret: string, kind = 'detections') =>
    call<LiveWebhook>('/api/webhooks', {
      method: 'POST',
      body: JSON.stringify({ url, secret, kind }),
    }),

  deleteWebhook: (id: string) =>
    call<{ deleted: string }>(`/api/webhooks/${id}`, { method: 'DELETE' }),

  testWebhook: (id: string) =>
    call<{ ok: boolean; status?: number; error?: string }>(`/api/webhooks/${id}/test`, { method: 'POST' }),

  credential: () => call<{ email: string; password: string; note?: string }>('/api/credential'),

  rotateCredential: () =>
    call<{ email: string; password: string; note?: string }>('/api/credential/rotate', { method: 'POST' }),

  sysmonStatus: () =>
    call<{ installed: boolean; scriptAvailable: boolean; installing: boolean; lastError?: string; note?: string }>('/api/sysmon/status'),

  installSysmon: () => call<{ started: boolean }>('/api/sysmon/install', { method: 'POST' }),

  publishers: () =>
    call<{ items: { publisher: string; images: number; firstSeen: string; lastSeen: string; samplePath: string; trusted: boolean }[] }>('/api/publishers'),

  clearPublishers: () => call<{ ok: boolean }>('/api/publishers', { method: 'DELETE' }),

  entities: (type: string, q: string) =>
    call<{ items: { id: string; type: string; key: string; firstSeen: string; lastSeen: string; risk: number }[] }>(
      `/api/entities?type=${encodeURIComponent(type)}&q=${encodeURIComponent(q)}`),

  entityEvents: (key: string) =>
    call<{ items: { endpointId: string; ts: string; type: string; label: string; payload: unknown }[] }>(
      `/api/entities/events?key=${encodeURIComponent(key)}`),

  feedsConfig: () =>
    call<{ authentikUrl: string; authentikToken: string; mailpitUrl: string; intervalSec: number }>('/api/feeds'),

  saveFeedsConfig: (cfg: { authentikUrl: string; authentikToken: string; mailpitUrl: string; intervalSec: number }) =>
    call<{ ok: boolean }>('/api/feeds', { method: 'POST', body: JSON.stringify(cfg) }),

  exportEventsCsv: () => apiText('/api/export/events.csv?limit=1000', getToken()),
  exportDetectionsCsv: () => apiText('/api/export/detections.csv', getToken()),
}

export type LiveCollectorStatus = {
  running: boolean
  events: number
  lastEvent?: string | null
  channels: string[]
  dbPath: string
  dbBytes: number
  eventsPerMin: number
  uptimeSec: number
  version: string
}

export type LiveResponseAction = {
  id: string
  kind: string
  endpointId: string
  hostname: string
  title: string
  detail: string
  status: 'pending' | 'approved' | 'executing' | 'completed' | 'rejected' | 'failed'
  steps: string[]
  stepIdx: number
  params?: { pid?: number; image?: string; createdAt?: string; path?: string; sha256?: string; username?: string }
  error?: string
  proposedBy: string
  decidedBy?: string
  decidedAt?: string
  createdAt: string
}

export type LiveQuarantineItem = {
  id: string
  originalPath: string
  sha256: string
  size: number
  vaultPath: string
  createdAt: string
  createdBy: string
  restoredAt?: string | null
}

export type LiveIntelKeyStatus = {
  provider: string
  envKey: string
  kind: string
  keyed: boolean
  source?: 'dashboard' | 'env'
  preview?: string
}

export type LiveRunningProcess = {
  pid: number
  image: string
  user?: string
  started?: string
  hash?: string
  signed?: boolean
}

export type LiveWebhook = {
  id: string
  url: string
  secret?: string
  kind: string
  active: boolean
  lastFire?: string | null
  lastCode?: number | null
  fireCount: number
}

export type LiveExclusion = {
  id: string
  kind: 'image' | 'path' | 'hash'
  value: string
  note?: string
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

export type LiveProcessNet = {
  destination: string
  port: string
  protocol?: string
  source?: string
}

export type LiveProcessDetection = {
  id: string
  title: string
  sev: 'low' | 'medium' | 'high' | 'critical'
  status: string
  ts: string
}

export type LiveProcessNode = {
  id: string
  pid: string
  ppid?: string
  image: string
  path?: string
  user?: string
  cmdline?: string
  started?: string
  hash?: string
  signed?: boolean
  count: number
  risk?: string
  net?: LiveProcessNet[]
  detections?: LiveProcessDetection[]
}

export type LiveProcessGraph = {
  nodes: LiveProcessNode[]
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
  notes?: { ts: string; who: string; text: string }[]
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

export type IocProvider = {
  name: string
  envKey: string
  kind: string
  enabled: boolean
}
