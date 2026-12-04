/* Dev entrypoint: build and start the Go service, then run Vite in desktop
   mode. Tauri waits for :5173; the service listens on the named pipe. */
import { execFileSync, spawn } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const repo = resolve(here, '..', '..')
const service = join(repo, 'service')
const exe = join(service, 'bin', 'aegis-service.exe')
const devDb = join(repo, '.devdata', 'aegis.db')

mkdirSync(dirname(devDb), { recursive: true })

console.log('[desktop] building Go service for dev')
execFileSync('go', ['build', '-o', exe, './cmd/aegis-service'], {
  cwd: service,
  stdio: 'inherit',
})
// the elevated response helper must sit next to the service binary
execFileSync('go', ['build', '-o', join(service, 'bin', 'aegis-action.exe'), './cmd/aegis-action'], {
  cwd: service,
  stdio: 'inherit',
})

const svc = spawn(exe, ['-console', '-db', devDb], { stdio: 'inherit' })

const vite = spawn('npm', ['run', 'dev', '--', '--port', '5173', '--strictPort'], {
  cwd: join(repo, 'frontend'),
  stdio: 'inherit',
  shell: process.platform === 'win32',
  env: { ...process.env, VITE_DESKTOP: '1' },
})

let closing = false
function shutdown() {
  if (closing) return
  closing = true
  try { svc.kill() } catch { /* already gone */ }
  try { vite.kill() } catch { /* already gone */ }
}

vite.on('exit', (code) => {
  shutdown()
  process.exit(code ?? 0)
})
svc.on('exit', (code) => {
  if (code && code !== 0) console.error(`[desktop] service exited with code ${code}`)
})
process.on('SIGINT', () => { shutdown(); process.exit(0) })
process.on('SIGTERM', () => { shutdown(); process.exit(0) })
