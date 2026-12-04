/* Alert chime: synthesized with the Web Audio API - no sound assets to ship.
   Critical = three fast rising notes; high = two notes. The AudioContext is
   created lazily and resumed on play; if the browser/webview blocks audio
   before any user interaction, the chime silently skips (the toast and
   notification still fire) and works from the next alert onward. */

let ctx: AudioContext | null = null

function ensureCtx(): AudioContext | null {
  try {
    if (!ctx) {
      const Ctor = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
      if (!Ctor) return null
      ctx = new Ctor()
    }
    if (ctx.state === 'suspended') {
      void ctx.resume().catch(() => { /* blocked until interaction */ })
    }
    return ctx
  } catch {
    return null
  }
}

export function playAlertSound(sev: 'critical' | 'high') {
  const ac = ensureCtx()
  if (!ac || ac.state !== 'running') return

  const t0 = ac.currentTime + 0.02
  // [frequency Hz, start offset s]
  const notes: number[][] =
    sev === 'critical'
      ? [[880, 0], [1174.66, 0.12], [880, 0.24]]
      : [[659.25, 0], [880, 0.14]]

  for (const [freq, at] of notes) {
    const osc = ac.createOscillator()
    const gain = ac.createGain()
    osc.type = 'sine'
    osc.frequency.value = freq
    gain.gain.setValueAtTime(0.0001, t0 + at)
    gain.gain.exponentialRampToValueAtTime(0.22, t0 + at + 0.02)
    gain.gain.exponentialRampToValueAtTime(0.0001, t0 + at + 0.3)
    osc.connect(gain)
    gain.connect(ac.destination)
    osc.start(t0 + at)
    osc.stop(t0 + at + 0.32)
  }
}
