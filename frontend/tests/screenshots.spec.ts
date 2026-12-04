import { test, expect } from '@playwright/test'
import path from 'node:path'

/**
 * Captures the flagship pages for the README / acceptance pack.
 * Run with an existing preview server: `npx playwright test tests/screenshots.spec.ts`
 */
test.describe('screenshots', () => {
  test('capture flagship pages', async ({ page }) => {
    test.setTimeout(120_000)
    const out = path.resolve(process.cwd(), '..', 'screenshots')

    await page.goto('/')
    await page.getByRole('button', { name: /Sign in as T\. Reyes/i }).click()
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
    await page.waitForTimeout(1200)
    await page.screenshot({ path: path.join(out, '01-overview.png') })

    await page.getByRole('link', { name: /^Endpoints$/ }).click()
    await expect(page.getByRole('heading', { name: 'Endpoints' })).toBeVisible()
    await page.getByText('WS-LAB-01').first().click()
    await expect(page.getByRole('heading', { name: /WS-LAB-01/ })).toBeVisible()
    await page.waitForTimeout(800)
    await page.screenshot({ path: path.join(out, '02-endpoint-detail.png') })

    await page.getByRole('link', { name: /Detection Center/ }).click()
    await expect(page.getByRole('heading', { name: 'Detection Center' })).toBeVisible()
    await page.getByText('Periodic beacon-like outbound connections').first().click()
    await page.waitForTimeout(800)
    await page.screenshot({ path: path.join(out, '03-detection-center.png') })

    await page.getByRole('link', { name: /Process Explorer/ }).click()
    await expect(page.getByRole('heading', { name: 'Process Explorer' })).toBeVisible()
    await page.getByText('rsash.exe', { exact: true }).first().click()
    await page.waitForTimeout(800)
    await page.screenshot({ path: path.join(out, '04-process-explorer.png') })

    await page.getByRole('link', { name: /Incidents/ }).click()
    await expect(page.getByRole('heading', { name: 'Incidents' })).toBeVisible()
    await page.waitForTimeout(800)
    await page.screenshot({ path: path.join(out, '05-incidents.png') })

    await page.getByRole('link', { name: /Response Center/ }).click()
    await expect(page.getByRole('heading', { name: 'Response Center' })).toBeVisible()
    await page.waitForTimeout(600)
    await page.screenshot({ path: path.join(out, '06-response-center.png') })

    await page.getByRole('link', { name: /Threat Intelligence/ }).click()
    await expect(page.getByRole('heading', { name: 'Threat Intelligence' })).toBeVisible()
    await page.waitForTimeout(600)
    await page.screenshot({ path: path.join(out, '07-threat-intel.png') })
  })
})
