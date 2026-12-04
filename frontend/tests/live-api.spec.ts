import { test, expect } from '@playwright/test'

/* Phase 1 verification: live-API login, Overview + Endpoints backed by Postgres. */
test('live api mode renders server data', async ({ page }) => {
  const errors: string[] = []
  page.on('console', (m) => {
    if (m.type() === 'error') {
      errors.push(m.text())
      for (const a of m.args()) {
        const info = a.evaluate((v) => {
          if (v instanceof Error) {
            const c = (v as Error & { cause?: unknown }).cause
            return `cause: ${c instanceof Error ? `${c.message}\n${c.stack ?? ''}` : String(c)}`
          }
          return null
        }).catch(() => null)
        void info.then((v) => { if (v) errors.push(v) })
      }
    }
  })
  page.on('pageerror', (e) => {
    const cause = (e as Error & { cause?: unknown }).cause
    errors.push(e.message + (cause ? ` | cause: ${String(cause)}` : ''))
  })

  await page.goto('/')
  await expect(page).toHaveURL(/\/login$/)

  /* enable live mode and sign in with the seeded admin */
  await page.getByRole('button', { name: 'Live API' }).click()
  await page.getByPlaceholder(/Username|name@/i).or(page.locator('input').first()).fill('t.reyes@corp.local')
  const pw = page.locator('input[type="password"]')
  await pw.fill('aegis-demo')
  await page.getByRole('button', { name: /Sign in to live API/i }).click()

  /* Overview should show live stats for the enrolled host */
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await expect(page.getByText('live API data', { exact: false })).toBeVisible()
  await expect(page.getByText('windows-agents').first()).toBeVisible({ timeout: 8000 })

  /* Endpoints page: real inventory table */
  await page.getByRole('link', { name: /^Endpoints$/ }).click()
  await expect(page.getByRole('heading', { name: 'Endpoints' })).toBeVisible()
  await expect(page.getByText('PHOENIX-WS-01').first()).toBeVisible({ timeout: 8000 })

  /* Phase 2: live endpoint detail — click a real host row */
  await page.getByText('PHOENIX-WS-01').first().click()
  await expect(page.getByText('Recent events from this host')).toBeVisible({ timeout: 8000 })
  await expect(page.getByText(/agent version/i).first()).toBeVisible()

  /* Phase 2: live Event Explorer — real ingest stream with drawer */
  await page.getByRole('link', { name: /Event Explorer/ }).click()
  await expect(page.getByRole('heading', { name: 'Event Explorer' })).toBeVisible()
  await expect(page.getByText('live ingest stream', { exact: false })).toBeVisible({ timeout: 8000 })
  await page.locator('tbody tr').first().click()
  await expect(page.getByText('Copy payload')).toBeVisible()
  await page.keyboard.press('Escape')

  /* Phase 4: live Process Explorer — per-PID tree + enriched inspector */
  await page.getByRole('link', { name: /Process Explorer/ }).click()
  await expect(page.getByRole('heading', { name: 'Process Explorer' })).toBeVisible()
  await expect(page.getByText('live process graph', { exact: false })).toBeVisible({ timeout: 8000 })
  /* The inspector renders once the server finishes building the graph; on a
     freshly restored / busy lab DB that build can exceed the 5s default. */
  await expect(page.getByText('Process inspector')).toBeVisible({ timeout: 15_000 })
  const procRows = page.locator('div.group.cursor-pointer')
  if ((await procRows.count()) > 0) {
    await procRows.first().click()
    await expect(page.getByText('Image path')).toBeVisible()
    await expect(page.getByText('SHA-256')).toBeVisible()
    await expect(page.getByText('Signature', { exact: true })).toBeVisible()
  }

  /* Phase 3: live Detection Center — server-side engine output */
  await page.getByRole('link', { name: /Detection Center/ }).click()
  await expect(page.getByRole('heading', { name: 'Detection Center' })).toBeVisible()
  await expect(page.getByText('rule + IOC engine', { exact: false })).toBeVisible({ timeout: 8000 })
  const hasDetections = await page.locator('tbody tr, [class*=border] button').count()
  if (hasDetections > 0) {
    await expect(page.getByText('Evidence', { exact: false }).first()).toBeVisible()
  }

  /* Phase 3: live Detection Rules — inventory + toggle */
  await page.getByRole('link', { name: /Detection Rules/ }).click()
  await expect(page.getByRole('heading', { name: 'Detection Rules' })).toBeVisible()
  await expect(page.getByText('New service installed')).toBeVisible({ timeout: 8000 })

  /* Phase 4: live Incidents — correlation-engine output */
  await page.getByRole('link', { name: /Incidents/ }).click()
  await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible()
  await expect(page.getByText('correlation engine', { exact: false })).toBeVisible({ timeout: 8000 })
  const incRows = await page.locator('tbody tr, button:has-text("Multi-signal")').count()
  if (incRows > 0) {
    await expect(page.getByText('Linked detections', { exact: false }).first()).toBeVisible()
  }

  /* Phase 4: live Reports — generate + preview from real tables */
  await page.getByRole('link', { name: /^Reports$/ }).click()
  await expect(page.getByRole('heading', { name: 'Reports', exact: true })).toBeVisible()
  await page.getByRole('button', { name: /Generate Security posture/i }).click()
  await expect(page.getByText('AEGIS EDR', { exact: false }).first()).toBeVisible({ timeout: 8000 })
  await page.getByRole('button', { name: 'Close', exact: true }).click()

  /* Phase 5: live Response Center — approval gate + isolated flag */
  await page.getByRole('link', { name: /Response Center/ }).click()
  await expect(page.getByRole('heading', { name: 'Response Center' })).toBeVisible()
  await expect(page.getByText('approval-gated', { exact: false })).toBeVisible({ timeout: 8000 })

  /* Phase 5: live Threat Intel — indicators tab + enrichment lookup tab */
  await page.getByRole('link', { name: /Threat Intelligence/ }).click()
  await expect(page.getByRole('heading', { name: 'Threat Intelligence' })).toBeVisible()
  await expect(page.getByText(/live IOC table/).first()).toBeVisible({ timeout: 8000 })
  await page.getByRole('button', { name: 'Enrichment lookup' }).click()
  await page.getByPlaceholder(/185\.220\.101\.47/).fill('185.220.101.47')
  await page.getByRole('button', { name: /^Enrich$/ }).click()
  await expect(page.getByText('malicious', { exact: true }).first()).toBeVisible({ timeout: 8000 })

  /* Phase 5: live Agent Management — fleet + bench */
  await page.getByRole('link', { name: /Agent Management/ }).click()
  await expect(page.getByRole('heading', { name: 'Agent Management' })).toBeVisible()
  await expect(page.getByText('PHOENIX-WS-01')).toBeVisible({ timeout: 8000 })

  expect(errors, `console/page errors:\n${errors.join('\n')}`).toEqual([])
})
