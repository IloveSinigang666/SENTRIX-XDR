/* Build the web bundle in desktop mode (hash routing + window controls) and
   stage the Go service as a Tauri resource. */
import { execFileSync, execSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const repo = resolve(here, '..', '..')
const frontend = join(repo, 'frontend')
const service = join(repo, 'service')
const resources = resolve(here, '..', 'src-tauri', 'resources')

console.log('[desktop] building web bundle (desktop mode)')
execSync('npm run build', {
  cwd: frontend,
  stdio: 'inherit',
  env: { ...process.env, VITE_DESKTOP: '1' },
})

console.log('[desktop] building Go control plane')
mkdirSync(resources, { recursive: true })
const out = join(resources, 'aegis-service.exe')
execFileSync('go', ['build', '-trimpath', '-o', out, './cmd/aegis-service'], {
  cwd: service,
  stdio: 'inherit',
  env: { ...process.env, CGO_ENABLED: '0' },
})
const helper = join(resources, 'aegis-action.exe')
execFileSync('go', ['build', '-trimpath', '-ldflags', '-H=windowsgui', '-o', helper, './cmd/aegis-action'], {
  cwd: service,
  stdio: 'inherit',
  env: { ...process.env, CGO_ENABLED: '0' },
})

if (!existsSync(out)) throw new Error('aegis-service.exe was not produced')
if (!existsSync(helper)) throw new Error('aegis-action.exe was not produced')
console.log(`[desktop] ready: ${out} + ${helper}`)
