let counter = 1000

/** Unique id for client-side objects (notifications, toasts, rows). */
export function uid(prefix: string): string {
  counter += 1
  return `${prefix}-${counter.toString(36)}${Date.now().toString(36).slice(-4)}`
}
