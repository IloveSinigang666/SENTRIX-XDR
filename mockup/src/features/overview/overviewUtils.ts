export { riskTone } from '../../components/ui'

export function hasAny<T>(items: T[], fn: (item: T) => boolean): boolean {
  return items.some(fn)
}
