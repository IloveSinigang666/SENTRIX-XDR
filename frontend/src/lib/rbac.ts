import type { Role } from '../mock/types'

export type Capability = 'write' | 'respond' | 'admin'

const MATRIX: Record<Role, Capability[]> = {
  admin: ['write', 'respond', 'admin'],
  analyst: ['write', 'respond'],
  viewer: [],
}

export function can(role: Role | undefined, cap: Capability): boolean {
  if (!role) return false
  return MATRIX[role].includes(cap)
}

export function roleLabel(role: Role): string {
  switch (role) {
    case 'admin': return 'Administrator'
    case 'analyst': return 'Analyst'
    case 'viewer': return 'Viewer (read-only)'
  }
}
