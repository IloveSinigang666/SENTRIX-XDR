import { useEffect, useState } from 'react'
import { Copy, Minus, Square, X } from 'lucide-react'
import { IS_DESKTOP, isTauri } from '../../lib/desktop'

const desktop = IS_DESKTOP && isTauri()

async function currentWindow() {
  const { getCurrentWindow } = await import('@tauri-apps/api/window')
  return getCurrentWindow()
}

/* Frameless-window controls. Rendered only inside the Tauri shell; in the
   browser build the component is empty. */
export function WindowControls() {
  const [maximized, setMaximized] = useState(false)

  useEffect(() => {
    if (!desktop) return
    let cancelled = false
    let unlisten: (() => void) | undefined
    void (async () => {
      const win = await currentWindow()
      if (!cancelled) setMaximized(await win.isMaximized())
      unlisten = await win.onResized(async () => {
        if (!cancelled) setMaximized(await win.isMaximized())
      })
    })()
    return () => {
      cancelled = true
      unlisten?.()
    }
  }, [])

  if (!desktop) return null

  const btn =
    'flex h-8 w-11 items-center justify-center rounded-md text-fg-muted transition-colors hover:bg-panel-2 hover:text-fg'

  return (
    <div className="ml-1 flex flex-none items-center gap-0.5 border-l border-border/60 pl-1.5">
      <button
        className={btn}
        title="Minimize"
        aria-label="Minimize window"
        onClick={() => void currentWindow().then((w) => w.minimize())}
      >
        <Minus size={14} />
      </button>
      <button
        className={btn}
        title={maximized ? 'Restore' : 'Maximize'}
        aria-label={maximized ? 'Restore window' : 'Maximize window'}
        onClick={() => void currentWindow().then((w) => w.toggleMaximize())}
      >
        {maximized ? <Copy size={12} /> : <Square size={11} />}
      </button>
      <button
        className="flex h-8 w-11 items-center justify-center rounded-md text-fg-muted transition-colors hover:bg-[#e81123] hover:text-white"
        title="Hide to tray (keeps protecting)"
        aria-label="Hide window to tray"
        onClick={() => void currentWindow().then((w) => w.close())}
      >
        <X size={15} />
      </button>
    </div>
  )
}
