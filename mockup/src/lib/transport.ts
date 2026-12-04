/* Single transport for the live API. In the browser build this is fetch();
   in the packaged desktop app every call is a named-pipe frame handled by the
   Go service. No TCP listener exists in either desktop path. */
import { IS_DESKTOP, isTauri } from './desktop'

export const API_URL = (import.meta.env.VITE_API_URL as string | undefined) ?? 'http://localhost:8081'

export type ApiResult = { status: number; body: unknown }

export async function apiRequest(
  method: string,
  path: string,
  body?: unknown,
  token?: string | null,
): Promise<ApiResult> {
  if (IS_DESKTOP && isTauri()) {
    const { invoke } = await import('@tauri-apps/api/core')
    try {
      return await invoke<ApiResult>('pipe_call', {
        method,
        path,
        body: body === undefined ? null : JSON.stringify(body),
      })
    } catch (e) {
      // Tauri invoke rejects with a raw string from Rust - rethrow as a real
      // Error so every catch site shows the actual cause, not 'unknown error'.
      throw e instanceof Error ? e : new Error(typeof e === 'string' ? e : JSON.stringify(e))
    }
  }

  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (token) headers.Authorization = `Bearer ${token}`

  const res = await fetch(API_URL + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await res.text()
  let parsed: unknown = {}
  if (text) {
    try {
      parsed = JSON.parse(text)
    } catch {
      parsed = { error: text }
    }
  }
  return { status: res.status, body: parsed }
}

/** Fetch a raw (non-JSON) payload such as a CSV export. Desktop: the pipe
 *  frame carries it as a JSON string; web: plain fetch text. */
export async function apiText(path: string, token?: string | null): Promise<string> {
  if (IS_DESKTOP && isTauri()) {
    const { invoke } = await import('@tauri-apps/api/core')
    let res: ApiResult
    try {
      res = await invoke<ApiResult>('pipe_call', { method: 'GET', path, body: null })
    } catch (e) {
      throw e instanceof Error ? e : new Error(typeof e === 'string' ? e : JSON.stringify(e))
    }
    if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status}`)
    return typeof res.body === 'string' ? res.body : String(res.body ?? '')
  }
  const headers: Record<string, string> = {}
  if (token) headers.Authorization = `Bearer ${token}`
  const res = await fetch(API_URL + path, { headers })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res.text()
}
