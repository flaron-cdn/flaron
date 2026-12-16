import { test, expect } from '@playwright/test';

test.describe('Analytics', () => {
  test('analytics page loads', async ({ page }) => {
    await page.goto('/analytics');
    await expect(page.locator('.card__title')).toContainText('Traffic Analytics');
  });

  test('time range selector buttons are present', async ({ page }) => {
    await page.goto('/analytics');
    const rangeButtons = page.locator('#analytics-range button');
    await expect(rangeButtons).toHaveCount(5);
    await expect(rangeButtons.nth(0)).toContainText('1h');
    await expect(rangeButtons.nth(1)).toContainText('6h');
    await expect(rangeButtons.nth(2)).toContainText('24h');
    await expect(rangeButtons.nth(3)).toContainText('7d');
    await expect(rangeButtons.nth(4)).toContainText('30d');
  });

  test('clicking time range button updates view', async ({ page }) => {
    await page.goto('/analytics');
    const btn7d = page.locator('#analytics-range button:text("7d")');
    await btn7d.click();
    // After clicking, the charts area should still be visible (HTMX swap)
    await expect(page.locator('#analytics-charts')).toBeVisible();
    await expect(page.locator('.metrics')).toBeVisible();
  });

  test('metric cards render', async ({ page }) => {
    await page.goto('/analytics');
    await expect(page.locator('.metric__label:text("Total Requests")')).toBeVisible();
    await expect(page.locator('.metric__label:text("Bandwidth In")')).toBeVisible();
    await expect(page.locator('.metric__label:text("Bandwidth Out")')).toBeVisible();
    await expect(page.locator('.metric__label:text("Cache Hit Rate")')).toBeVisible();
    await expect(page.locator('.metric__label:text("WAF Blocks")')).toBeVisible();
  });
});
