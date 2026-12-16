import { test, expect } from '@playwright/test';

test.describe('Certificates', () => {
  test('lists certificates', async ({ page }) => {
    await page.goto('/certs');
    await expect(page.locator('.card__title')).toContainText('TLS Certificates');
    const table = page.locator('.table');
    await expect(table).toBeVisible();
  });

  test('shows issuer, expiry, and domain columns', async ({ page }) => {
    await page.goto('/certs');
    await expect(page.locator('th:text("Domain")')).toBeVisible();
    await expect(page.locator('th:text("Issuer")')).toBeVisible();
    await expect(page.locator('th:text("Expires")')).toBeVisible();
    await expect(page.locator('th:text("Days Left")')).toBeVisible();
  });

  test('certificate rows display data', async ({ page }) => {
    await page.goto('/certs');
    const certRows = page.locator('#cert-rows tr');
    const count = await certRows.count();
    if (count === 0) {
      test.skip();
      return;
    }
    const firstRow = certRows.first();
    await expect(firstRow.locator('.font-semibold')).toBeVisible();
    await expect(firstRow.locator('.badge')).toBeVisible();
  });
});
