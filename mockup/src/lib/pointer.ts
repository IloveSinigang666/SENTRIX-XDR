/* Center point of the clicked element — the origin for the theme reveal. */
export function centerOf(e: { currentTarget: EventTarget | null }): { x: number; y: number } | undefined {
  const el = e.currentTarget as HTMLElement | null
  if (!el || typeof el.getBoundingClientRect !== 'function') return undefined
  const r = el.getBoundingClientRect()
  return { x: r.left + r.width / 2, y: r.top + r.height / 2 }
}
