/** Deterministic seeded PRNG (mulberry32) - stable reloads, swap-ready mock layer. */
export function mulberry32(seed: number) {
  let a = seed
  return function rng(): number {
    a |= 0
    a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

export function pick<T>(rng: () => number, arr: readonly T[]): T {
  return arr[Math.floor(rng() * arr.length)]
}

export function intRange(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1))
}
