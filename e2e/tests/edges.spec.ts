import { test, expect } from '@playwright/test';

test.describe('Edge Network', () => {
  test('shows edge nodes page', async ({ page }) => {
    await page.goto('/nodes');
    await expect(page.locator('.card__title')).toContainText('Edge Network');
  });

  test('displays node cards or empty state', async ({ page }) => {
    await page.goto('/nodes', { waitUntil: 'networkidle' });
    const nodeCards = page.locator('.node-card');
    const emptyState = page.locator('.table__empty-title');
    // staging may or may not have edge nodes registered
    await expect(nodeCards.first().or(emptyState)).toBeVisible({ timeout: 10_000 });
  });

  test('node cards show role and detail labels when present', async ({ page }) => {
    await page.goto('/nodes', { waitUntil: 'networkidle' });
    const nodeCards = page.locator('.node-card');
    const count = await nodeCards.count();
    if (count === 0) {
      // verify empty state message instead
      await expect(page.locator('text=No edge nodes registered')).toBeVisible();
      return;
    }
    const firstCard = nodeCards.first();
    await expect(firstCard.locator('.status-dot')).toBeVisible();
    await expect(firstCard.locator('.node-card__role')).toBeVisible();
    await expect(firstCard.locator('.node-card__detail-label:text("ID:")')).toBeVisible();
    await expect(firstCard.locator('.node-card__detail-label:text("IP:")')).toBeVisible();
  });
});
