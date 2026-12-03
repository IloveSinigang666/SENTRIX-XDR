import { create } from 'zustand'
import type { Notification, Role, User } from '../mock/types'
import { seedNotifications, seedUsers } from '../mock/seed'
import { uid } from '../lib/uid'
import { liveApi, type LiveUser } from '../lib/liveApi'

export type ToastKind = 'ok' | 'warn' | 'err' | 'info'

export interface Toast {
  id: string
  kind: ToastKind
  title: string
  msg?: string
}

/* A session either comes from the prefilled demo login (mock store) or from
   the live Go API (Phase 1). Pages branch on `source` to pick a data source. */
export type SessionUser = User & { source: 'demo' | 'live' }

/* Desktop "Sample data" mode: renders the demo dataset while the live
   session token stays saved, so switching back is instant (screenshots,
   demos, support reproduction). */
export type DataMode = 'live' | 'sample'

const DATA_MODE_KEY = 'aegis-data-mode'

export function currentDataMode(): DataMode {
  try {
    return localStorage.getItem(DATA_MODE_KEY) === 'sample' ? 'sample' : 'live'
  } catch {
    return 'live'
  }
}

function setDataMode(m: DataMode) {
  try {
    if (m === 'sample') localStorage.setItem(DATA_MODE_KEY, 'sample')
    else localStorage.removeItem(DATA_MODE_KEY)
  } catch {
    /* ignore */
  }
}

interface UiState {
  theme: 'dark' | 'light'
  sidebarCollapsed: boolean
  session: SessionUser | null
  toasts: Toast[]
  notifications: Notification[]
  cmdkOpen: boolean
  range: '24h' | '7d' | '30d'
  toggleTheme: (origin?: { x: number; y: number }) => void
  toggleSidebar: () => void
  login: (userId: string) => void
  loginLive: (u: LiveUser) => void
  logout: () => void
  switchRole: (role: Role) => void
  useSampleData: () => void
  restoreLiveSession: () => Promise<void>
  pushToast: (kind: ToastKind, title: string, msg?: string) => void
  dismissToast: (id: string) => void
  pushNotification: (n: { sev: Notification['sev']; title: string; body: string; route: string }) => void
  markAllRead: () => void
  markRead: (id: string) => void
  setCmdk: (open: boolean) => void
  setRange: (range: '24h' | '7d' | '30d') => void
}

function initialTheme(): 'dark' | 'light' {
  try {
    const stored = localStorage.getItem('aegis-theme')
    if (stored === 'light' || stored === 'dark') return stored
  } catch {
    /* ignore */
  }
  return 'dark'
}

function applyTheme(theme: 'dark' | 'light') {
  document.documentElement.classList.toggle('dark', theme === 'dark')
  try {
    localStorage.setItem('aegis-theme', theme)
  } catch {
    /* ignore */
  }
}

const startTheme = initialTheme()
applyTheme(startTheme)

export const useUi = create<UiState>()((set, get) => ({
  theme: startTheme,
  sidebarCollapsed: false,
  session: null,
  toasts: [],
  notifications: seedNotifications,
  cmdkOpen: false,
  range: '7d',

  toggleTheme: (origin) => {
    const next = get().theme === 'dark' ? 'light' : 'dark'
    const apply = () => {
      applyTheme(next)
      set({ theme: next })
    }
    // Circular reveal out of the toggle icon (View Transitions API). Falls
    // back to an instant swap when unsupported or reduced-motion is set.
    type VTDocument = Document & {
      startViewTransition?: (cb: () => void) => { ready: Promise<void> }
    }
    const doc = document as VTDocument
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches
    if (!origin || reduced || typeof doc.startViewTransition !== 'function') {
      apply()
      return
    }
    const vt = doc.startViewTransition(() => apply())
    void vt.ready
      .then(() => {
        const { x, y } = origin
        const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y))
        document.documentElement.animate(
          { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
          { duration: 500, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' },
        )
      })
      .catch(() => { /* transition skipped (rapid toggle) */ })
  },

  toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),

  login: (userId) => {
    const user = seedUsers.find((u) => u.id === userId) ?? seedUsers[0]
    set({ session: { ...user, source: 'demo' } })
    get().pushToast('ok', `Signed in as ${user.name}`, `Role: ${user.role}`)
  },

  loginLive: (u) => {
    const seed = seedUsers.find((s) => s.role === u.role) ?? seedUsers[0]
    set({
      session: {
        ...seed,
        id: u.id,
        name: u.name,
        email: u.email,
        role: u.role,
        status: 'active',
        lastActive: Date.now(),
        source: 'live',
      },
      // live feed starts clean — the detection watcher fills it with real events
      notifications: [],
    })
    get().pushToast('ok', `Signed in as ${u.name}`, `Live API session · role: ${u.role}`)
  },

  logout: () => {
    if (get().session?.source === 'live') liveApi.logout()
    setDataMode('live')
    set({ session: null })
    get().pushToast('info', 'Signed out', 'Session cleared')
  },

  /* Sample data mode (desktop): swap to the demo dataset without dropping the
     live session token, so switching back re-resolves /api/me instantly. */
  useSampleData: () => {
    const cur = get().session
    if (cur?.source === 'demo') return
    setDataMode('sample')
    const user = seedUsers.find((u) => u.id === 'U-01') ?? seedUsers[0]
    set({ session: { ...user, source: 'demo' } })
    get().pushToast('info', 'Sample data on', 'Showing the demo dataset · switch back in Settings')
  },

  restoreLiveSession: async () => {
    setDataMode('live')
    try {
      const u = await liveApi.me()
      get().loginLive(u)
    } catch (e) {
      get().pushToast('err', 'Live session unavailable', e instanceof Error ? e.message : 'service unreachable')
    }
  },

  switchRole: (role) => {
    const cur = get().session
    if (!cur) return
    if (cur.source === 'live') {
      get().pushToast('info', 'Live session', 'Roles come from your live account')
      return
    }
    set({ session: { ...cur, role } })
    get().pushToast('info', `Viewing as ${role}`, 'RBAC permissions updated for this demo session')
  },

  pushToast: (kind, title, msg) => {
    const id = uid('toast')
    set((s) => ({ toasts: [...s.toasts, { id, kind, title, msg }] }))
    setTimeout(() => {
      set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }))
    }, 4200)
  },

  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

  pushNotification: (n) => {
    const notif: Notification = { ...n, id: uid('N'), ts: Date.now(), read: false }
    set((s) => ({ notifications: [notif, ...s.notifications].slice(0, 50) }))
  },

  markAllRead: () => set((s) => ({ notifications: s.notifications.map((n) => ({ ...n, read: true })) })),

  markRead: (id) => set((s) => ({ notifications: s.notifications.map((n) => (n.id === id ? { ...n, read: true } : n)) })),

  setCmdk: (open) => set({ cmdkOpen: open }),

  setRange: (range) => set({ range }),
}))
