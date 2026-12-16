import { test as setup, expect } from '@playwright/test';
import { CREDS } from './helpers';

setup('authenticate', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#username').fill(CREDS.username);
  await page.locator('#password').fill(CREDS.password);
  await page.locator('button[type="submit"]').click();
  await expect(page.locator('.topbar__title')).toBeVisible({ timeout: 15_000 });
  await page.context().storageState({ path: '.auth/state.json' });
});
