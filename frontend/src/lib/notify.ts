/* Live detection watcher: high/critical findings announce themselves via the
   bell feed, an in-app toast, and (desktop, window unfocused) a real Windows
   notification. Runs only while a live session is active; sample mode is
   skipped so the demo dataset never triggers alerts. */
import { liveApi } from './liveApi'
import { IS_DESKTOP, isTauri } from './desktop'
import { playAlertSound } from './alertSound'
import { useUi } from '../stores/ui'

const POLL_MS = 5000

let timer: ReturnType<typeof setInterval> | null = null
const seen = new Set<string>()
let primed = false

type Prefs = { critical?: boolean; high?: boolean; degraded?: boolean; digest?: boolean; sound?: boolean }

function prefs(): Prefs {
  try {
    const raw = localStorage.getItem('aegis-live-notifications')
    if (raw) return JSON.parse(raw) as Prefs
  } catch { /* ignore */ }
  return { critical: true, high: true, sound: true }
}

export function startDetectionWatcher() {
  if (timer) return
  primed = false
  seen.clear()
  timer = setInterval(() => void poll(), POLL_MS)
}

export function stopDetectionWatcher() {
  if (timer) {
    clearInterval(timer)
    timer = null
  }
  primed = false
  seen.clear()
}

async function poll() {
  const sess = useUi.getState().session
  if (!sess || sess.source !== 'live') return
  // sample-data mode: never alert on the demo dataset
  if (localStorage.getItem('aegis-data-mode') === 'sample') return

  try {
    const out = await liveApi.detections({ status: 'new', limit: 50 })
    const items = out.items ?? []
    // first pass after start is the baseline - don't flood with existing rows
    if (!primed) {
      for (const d of items) seen.add(d.id)
      primed = true
      return
    }
    const p = prefs()
    for (const d of items) {
      if (seen.has(d.id)) continue
      seen.add(d.id)
      const isCritical = d.sev === 'critical'
      const isHigh = d.sev === 'high'
      if (!isCritical && !isHigh) continue
      if (isCritical && p.critical === false) continue
      if (isHigh && p.high === false) continue

      const label = `${isCritical ? 'Critical' : 'High'} detection: ${d.title}`
      useUi.getState().pushNotification({
        sev: d.sev,
        title: `Detection: ${d.title}`,
        body: `${d.hostname} · confidence ${d.confidence}%`,
        route: '/detections',
      })
      useUi.getState().pushToast(isCritical ? 'err' : 'warn', label, `${d.hostname} · open in Detection Center`)
      if (p.sound !== false) playAlertSound(isCritical ? 'critical' : 'high')

      // OS-level tap on the shoulder only when the window isn't focused
      if (IS_DESKTOP && isTauri() && !document.hasFocus()) {
        void osNotify(label)
      }
    }
    // keep the seen-set bounded
    if (seen.size > 500) {
      const keep = new Set(items.map((d) => d.id))
      for (const id of [...seen]) if (!keep.has(id)) seen.delete(id)
    }
  } catch {
    /* service unreachable - retry next tick */
  }
}

async function osNotify(title: string) {
  try {
    const m = await import('@tauri-apps/plugin-notification')
    let granted = await m.isPermissionGranted()
    if (!granted) {
      const perm = await m.requestPermission()
      granted = perm === 'granted'
    }
    if (granted) {
      m.sendNotification({ title, body: 'Click to open the Kyo dashboard' })
    }
  } catch {
    /* plugin unavailable (e.g. web build) - in-app toast already shown */
  }
}
