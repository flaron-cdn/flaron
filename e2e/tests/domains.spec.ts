import { test, expect } from './fixtures';
import { TEST_DOMAIN } from './helpers';

// HTMX/Alpine static files return 404 on staging, so domain rows
// (loaded via hx-trigger="load") never populate. We manually fetch
// the fragment and inject it to simulate what HTMX would do.
async function loadDomainRows(page: import('@playwright/test').Page) {
  await page.evaluate(async () => {
    const resp = await fetch('/fragment/domains/rows');
    if (resp.ok) {
      const html = await resp.text();
      const el = document.getElementById('domain-rows');
      if (el) el.innerHTML = html;
    }
  });
}

test.describe('Domain Management', () => {
  test.afterEach(async ({ api }) => {
    await api.delete(`/api/v1/domains/${TEST_DOMAIN}`);
  });

  test('lists existing domains', async ({ page }) => {
    await page.goto('/domains');
    await loadDomainRows(page);
    await expect(page.locator('.card__title').filter({ hasText: 'Proxy Domains' })).toBeVisible();
    const table = page.locator('.table');
    await expect(table).toBeVisible();
  });

  test('create domain appears in list', async ({ page, api }) => {
    const resp = await api.post('/api/v1/domains', {
      data: {
        domain: TEST_DOMAIN,
        origin: '127.0.0.1',
        websocket: false,
        waf_enabled: true,
        cache_enabled: true,
        probe_inject: false,
        max_body_size: '10MB',
      },
    });
    expect(resp.ok()).toBeTruthy();

    await page.goto('/domains');
    await loadDomainRows(page);
    await expect(page.locator(`text=${TEST_DOMAIN}`)).toBeVisible({ timeout: 5_000 });
  });

  test('domain row shows WAF/cache/probe toggles', async ({ page, api }) => {
    await api.post('/api/v1/domains', {
      data: {
        domain: TEST_DOMAIN,
        origin: '127.0.0.1',
        websocket: false,
        waf_enabled: true,
        cache_enabled: true,
        probe_inject: true,
        max_body_size: '10MB',
      },
    });

    await page.goto('/domains');
    await loadDomainRows(page);
    await expect(page.locator(`text=${TEST_DOMAIN}`)).toBeVisible({ timeout: 5_000 });

    const row = page.locator('tr', { hasText: TEST_DOMAIN });
    const toggles = row.locator('.toggle__input');
    await expect(toggles).toHaveCount(3);
  });

  test('delete domain via API removes it from list', async ({ page, api }) => {
    await api.post('/api/v1/domains', {
      data: {
        domain: TEST_DOMAIN,
        origin: '127.0.0.1',
        websocket: false,
        waf_enabled: false,
        cache_enabled: false,
        probe_inject: false,
        max_body_size: '10MB',
      },
    });

    await page.goto('/domains');
    await loadDomainRows(page);
    await expect(page.locator(`text=${TEST_DOMAIN}`)).toBeVisible({ timeout: 5_000 });

    // Delete via API (hx-delete buttons don't work without HTMX)
    const delResp = await api.delete(`/api/v1/domains/${TEST_DOMAIN}`);
    expect(delResp.ok()).toBeTruthy();

    // Reload and verify domain is gone
    await page.reload();
    await loadDomainRows(page);
    await expect(page.locator(`text=${TEST_DOMAIN}`)).toBeHidden({ timeout: 5_000 });
  });
});
