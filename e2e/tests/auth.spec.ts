import { test, expect } from '@playwright/test';
import { login, CREDS } from './helpers';

test.describe('Authentication', () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test('login with valid credentials shows dashboard', async ({ page }) => {
    await login(page);
    await expect(page.locator('.topbar__title')).toContainText('Dashboard', { timeout: 15_000 });
    await expect(page.locator('.topbar__user')).toContainText(CREDS.username);
  });

  test('login with invalid credentials shows error', async ({ page }) => {
    await login(page, CREDS.username, 'WrongPassword12345!');
    await expect(page.locator('.login__error')).toBeVisible({ timeout: 10_000 });
  });

  test('login with short password shows error', async ({ page }) => {
    await login(page, CREDS.username, 'short');
    await expect(page.locator('.login__error')).toBeVisible({ timeout: 10_000 });
  });

  test('logout redirects to login', async ({ page }) => {
    await login(page);
    await expect(page.locator('.topbar__title')).toContainText('Dashboard', { timeout: 15_000 });
    await page.locator('.topbar__logout').click();
    await expect(page.locator('#username')).toBeVisible({ timeout: 10_000 });
  });

  test('session persists across page navigation', async ({ page }) => {
    await login(page);
    await expect(page.locator('.topbar__title')).toContainText('Dashboard', { timeout: 15_000 });
    await page.goto('/domains');
    await expect(page.locator('.topbar__user')).toContainText(CREDS.username);
    await page.goto('/dns');
    await expect(page.locator('.topbar__user')).toContainText(CREDS.username);
  });
});
