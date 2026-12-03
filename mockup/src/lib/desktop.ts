/* Desktop (Tauri) integration helpers. Everything here is a no-op in the
   browser build, so the web mockup keeps its existing behaviour. */

export const IS_DESKTOP = import.meta.env.VITE_DESKTOP === '1'

export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window
}

let probe: Promise<boolean> | null = null

/** Ask the Rust shell whether the local control-plane service answers on its
 *  named pipe. Successes are cached (the service does not un-register);
 *  failures are never cached, so polling loops see recovery immediately. */
export function probeService(force = false): Promise<boolean> {
  if (!IS_DESKTOP || !isTauri()) return Promise.resolve(false)
  if (force) probe = null
  if (probe) return probe
  probe = (async () => {
    try {
      const { invoke } = await import('@tauri-apps/api/core')
      const ok = await invoke<boolean>('service_status')
      if (!ok) probe = null // allow the next call to re-probe
      return ok
    } catch {
      probe = null
      return false
    }
  })()
  return probe
}

/** Save a text payload (CSV export) through the native save dialog.
 *  Resolves to the chosen path, or null when the dialog was cancelled. */
export async function saveText(defaultName: string, contents: string): Promise<string | null> {
  if (!IS_DESKTOP || !isTauri()) return null
  try {
    const { invoke } = await import('@tauri-apps/api/core')
    const path = await invoke<string | null>('save_text', { defaultName, contents })
    return path ?? null
  } catch (e) {
    if (String(e).includes('cancelled')) return null
    throw e
  }
}
