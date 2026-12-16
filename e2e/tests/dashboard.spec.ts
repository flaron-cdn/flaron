import { test, expect } from '@playwright/test';

test.describe('Dashboard', () => {
  test('loads after login and shows title', async ({ page }) => {
    await page.goto('/dashboard');
    await expect(page.locator('.topbar__title')).toContainText('Dashboard');
  });

  test('shows cluster health status', async ({ page }) => {
    await page.goto('/dashboard');
    const statusBanner = page.locator('.status-banner');
    await expect(statusBanner).toBeVisible({ timeout: 10_000 });
    await expect(statusBanner).toContainText(/healthy|degraded/i);
  });

  test('shows raft state and voter count', async ({ page }) => {
    await page.goto('/dashboard');
    const raftDetail = page.locator('.detail-grid');
    await expect(raftDetail).toBeVisible();
    await expect(page.locator('text=State')).toBeVisible();
    await expect(page.locator('text=Voters')).toBeVisible();
  });

  test('shows domain count metric', async ({ page }) => {
    await page.goto('/dashboard');
    const domainMetric = page.locator('.metric__label:text("Domains")');
    await expect(domainMetric).toBeVisible();
    const domainValue = domainMetric.locator('..').locator('.metric__value');
    await expect(domainValue).toBeVisible();
  });

  test('shows cluster sections in DOM', async ({ page }) => {
    await page.goto('/dashboard');
    // These sections are present in the initial server render
    await expect(page.locator('#cluster-status')).toBeAttached();
    await expect(page.locator('#cluster-metrics')).toBeAttached();
    await expect(page.locator('#cluster-nodes')).toBeAttached();
  });
});
