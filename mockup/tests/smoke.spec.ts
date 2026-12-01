import { test, expect } from '@playwright/test'

test.describe('Aegis EDR mockup', () => {
  test('login, visit every page and exercise primary interactions without console errors', async ({ page }) => {
    test.setTimeout(180_000)
    const errors: string[] = []

    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(`console: ${msg.text()}`)
    })
    page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`))

    /* ---------------- login ---------------- */
    await page.goto('/')
    await expect(page).toHaveURL(/\/login$/)
    await page.getByRole('button', { name: /Sign in as T\. Reyes/i }).click()
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()

    /* ---------------- overview ---------------- */
    await page.getByRole('button', { name: /^24h$/ }).click()
    await page.getByRole('button', { name: /Simulate tick/i }).click()
    await expect(page.getByText('Telemetry tick ingested')).toBeVisible()
    await expect(page.getByText('Threat detection trends')).toBeVisible()

    /* ---------------- endpoints ---------------- */
    await page.getByRole('link', { name: /^Endpoints$/ }).click()
    await expect(page.getByRole('heading', { name: 'Endpoints' })).toBeVisible()
    await page.getByPlaceholder('Search hostname, IP, OS, ID…').fill('SRV')
    await expect(page.getByText('SRV-DC-01').first()).toBeVisible()
    await page.getByPlaceholder('Search hostname, IP, OS, ID…').fill('')
    await page.getByText('WS-LAB-01').first().click()
    await expect(page.getByRole('heading', { name: /WS-LAB-01/ })).toBeVisible()

    /* ---------------- endpoint detail ---------------- */
    const main = page.getByRole('main')
    await main.getByRole('button', { name: /^Detections/ }).click()
    await expect(page.getByText('Periodic beacon-like outbound connections').first()).toBeVisible()
    await page.getByRole('button', { name: /Run diagnostics/i }).click()
    await expect(page.getByText('Diagnostics started')).toBeVisible()
    await main.getByRole('button', { name: /^Overview/ }).click()
    await expect(page.getByText(/TLS handshake with ingest gateway/)).toBeVisible({ timeout: 5000 })
    await main.getByRole('button', { name: /^Processes/ }).click()
    await page.getByText('rsash.exe', { exact: true }).first().click()
    await expect(page.getByRole('button', { name: /Propose termination/i })).toBeVisible()

    /* ---------------- detection center ---------------- */
    await page.getByRole('link', { name: /Detection Center/ }).click()
    await expect(page.getByRole('heading', { name: 'Detection Center' })).toBeVisible()
    await page.getByText('Periodic beacon-like outbound connections').first().click()
    await page.getByLabel('Change status').selectOption('in_progress')
    await expect(page.getByText('Detection updated').first()).toBeVisible()
    const noteBox = page.getByPlaceholder(/Add an investigation note/)
    await noteBox.fill('Smoke test note — verifying note cascade and audit trail.')
    await noteBox.press('Enter')
    await expect(page.getByText('Note added').first()).toBeVisible()

    /* ---------------- process explorer ---------------- */
    await page.getByRole('link', { name: /Process Explorer/ }).click()
    await expect(page.getByRole('heading', { name: 'Process Explorer' })).toBeVisible()
    await page.getByText('rsash.exe', { exact: true }).first().click()
    await expect(page.getByRole('button', { name: /Propose termination/i })).toBeVisible()
    await page.getByPlaceholder('Filter process name, PID, path, user…').fill('rsash')
    await expect(page.getByText('rsash.exe', { exact: true }).first()).toBeVisible()
    await page.getByPlaceholder('Filter process name, PID, path, user…').fill('')

    /* ---------------- event explorer ---------------- */
    await page.getByRole('link', { name: /Event Explorer/ }).click()
    await expect(page.getByRole('heading', { name: 'Event Explorer' })).toBeVisible()
    await page.locator('tbody tr').first().click()
    await expect(page.getByText('Payload', { exact: true })).toBeVisible()
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: /Save search/i }).click()
    await page.getByPlaceholder('e.g. Beacon destination hunt').fill('Smoke saved search')
    await page.locator('aside').getByRole('button', { name: 'Save search', exact: true }).click()
    await expect(page.getByText('Search saved', { exact: true })).toBeVisible()

    /* ---------------- incidents ---------------- */
    await page.getByRole('link', { name: /Incidents/ }).click()
    await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible()
    await page.getByText('Approve host isolation (P-301) and capture memory image').click()
    await expect(page.getByText('Remediation updated').first()).toBeVisible()

    /* ---------------- threat intel ---------------- */
    await page.getByRole('link', { name: /Threat Intelligence/ }).click()
    await expect(page.getByRole('heading', { name: 'Threat Intelligence' })).toBeVisible()
    await page.getByRole('button', { name: 'Feed providers', exact: false }).click()
    await page.getByRole('button', { name: /^Sync$/ }).first().click()
    await expect(page.getByText(/sync (finished|degraded)/i).first()).toBeVisible({ timeout: 6000 })
    await page.getByRole('button', { name: 'Enrichment lookup', exact: false }).click()
    await page.getByPlaceholder(/185\.220\.101\.47/).fill('185.220.101.47')
    await page.getByRole('button', { name: /^Enrich$/ }).click()
    await expect(page.getByText('malicious', { exact: true }).first()).toBeVisible({ timeout: 6000 })

    /* ---------------- rules ---------------- */
    await page.getByRole('link', { name: /Detection Rules/ }).click()
    await expect(page.getByRole('heading', { name: 'Detection Rules' })).toBeVisible()
    await page.getByText('Suspicious PowerShell Download Cradle', { exact: true }).click()
    await page.locator('aside').getByRole('button', { name: 'Validate', exact: true }).click()
    await expect(page.getByText('Validation passed').first()).toBeVisible({ timeout: 5000 })
    await page.keyboard.press('Escape')

    /* ---------------- response ---------------- */
    await page.getByRole('link', { name: /Response Center/ }).click()
    await expect(page.getByRole('heading', { name: 'Response Center' })).toBeVisible()
    await page.getByRole('button', { name: /Approve & execute/i }).first().click()
    await expect(page.getByText(/Approved/).first()).toBeVisible()
    await expect(page.getByText('Executing now')).toBeVisible()

    /* ---------------- agents ---------------- */
    await page.getByRole('link', { name: /Agent Management/ }).click()
    await expect(page.getByRole('heading', { name: 'Agent Management' })).toBeVisible()
    await page.getByRole('button', { name: /Generate enrollment code/i }).click()
    await expect(page.getByText('Enrollment code generated')).toBeVisible()
    await page.getByRole('button', { name: /Enrollment codes/ }).click()
    await expect(page.getByText('admin-only · 30-minute TTL')).toBeVisible()

    /* ---------------- reports ---------------- */
    await page.getByRole('link', { name: /^Reports$/ }).click()
    await expect(page.getByRole('heading', { name: 'Reports' })).toBeVisible()
    await page.getByRole('button', { name: /Generate report/i }).click()
    await expect(page.getByText('Report queued')).toBeVisible()
    await page.getByText('Weekly posture report', { exact: true }).first().click()
    await expect(page.getByText('Preview', { exact: true })).toBeVisible()
    await page.keyboard.press('Escape')

    /* ---------------- audit ---------------- */
    await page.getByRole('link', { name: /Audit Log/ }).click()
    await expect(page.getByRole('heading', { name: 'Audit Log' })).toBeVisible()
    await expect(page.getByText('verified', { exact: true }).first()).toBeVisible()
    await page.locator('tbody tr').first().click()
    await expect(page.getByText('Hash chain', { exact: true })).toBeVisible()
    await page.keyboard.press('Escape')

    /* ---------------- settings ---------------- */
    await page.getByRole('link', { name: /^Settings$/ }).click()
    await expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible()
    await page.getByRole('button', { name: 'Appearance', exact: true }).click()
    await page.getByRole('button', { name: /^Light/ }).click()
    await expect(page.locator('html')).not.toHaveClass(/dark/)
    await page.getByRole('button', { name: /^Dark/ }).click()
    await expect(page.locator('html')).toHaveClass(/dark/)
    await page.getByRole('button', { name: /Users & RBAC/ }).click()
    await expect(page.getByText('RBAC matrix')).toBeVisible()

    /* ---------------- command palette ---------------- */
    await page.keyboard.press('Control+K')
    await expect(page.getByPlaceholder(/Search endpoints, detections, incidents/i)).toBeVisible()
    await page.getByPlaceholder(/Search endpoints, detections, incidents/i).fill('WS-LAB-01')
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/endpoints\/EP-101$/)
    await expect(page.getByRole('heading', { name: /WS-LAB-01/ })).toBeVisible()

    expect(errors, `Console/page errors:\n${errors.join('\n')}`).toEqual([])
  })
})
