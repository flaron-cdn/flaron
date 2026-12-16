import { test, expect } from './fixtures';

test.describe('DNS Zone Management', () => {
  test('lists DNS zones', async ({ page }) => {
    await page.goto('/dns');
    await expect(page.locator('.card__title')).toContainText('DNS Zones');
    const table = page.locator('.table');
    await expect(table).toBeVisible();
  });

  test('zone shows in list', async ({ page }) => {
    await page.goto('/dns');
    const zoneRows = page.locator('#dns-zone-rows tr');
    await expect(zoneRows.first()).toBeVisible();
  });

  test('view zone records page', async ({ page }) => {
    await page.goto('/dns');
    const firstViewBtn = page.locator('a:text("View records")').first();
    await expect(firstViewBtn).toBeVisible();
    await firstViewBtn.click();
    await expect(page.locator('.card__title')).toContainText('Records:', { timeout: 10_000 });
  });

  test('create and verify A record via API', async ({ page, api }) => {
    const zonesResp = await api.get('/api/v1/dns/zones');
    const zones = await zonesResp.json();
    if (!zones.length) {
      test.skip();
      return;
    }
    const zoneName = zones[0].zone;

    // The Go struct uses "value" not "rdata" for the JSON field
    const createResp = await api.post(`/api/v1/dns/zones/${zoneName}/records`, {
      data: { name: 'pw-a', type: 'A', ttl: 300, value: '192.0.2.99' },
    });
    expect(createResp.ok()).toBeTruthy();

    // Verify via API
    const recordsResp = await api.get(`/api/v1/dns/zones/${zoneName}/records`);
    const records = await recordsResp.json();
    const found = records.some((r: { name: string; type: string }) => r.name === 'pw-a' && r.type === 'A');
    expect(found).toBeTruthy();

    // Navigate to records page and check UI renders it
    await page.goto(`/dns/${zoneName}`);
    await expect(page.locator('.card__title')).toContainText(`Records: ${zoneName}`);
    await expect(page.locator('text=pw-a')).toBeVisible({ timeout: 10_000 });

    // Cleanup
    await api.delete(`/api/v1/dns/zones/${zoneName}/records/pw-a/A`);
  });
});
