/* Build the Go control plane into the Tauri resources directory. */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const repo = resolve(here, '..', '..')
const resources = resolve(here, '..', 'src-tauri', 'resources')

mkdirSync(resources, { recursive: true })
const out = join(resources, 'aegis-service.exe')

execFileSync('go', ['build', '-trimpath', '-o', out, './cmd/aegis-service'], {
  cwd: join(repo, 'service'),
  stdio: 'inherit',
  env: { ...process.env, CGO_ENABLED: '0' },
})

if (!existsSync(out)) throw new Error('aegis-service.exe was not produced')
console.log(`[desktop] service ready: ${out}`)
