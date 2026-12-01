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
}
