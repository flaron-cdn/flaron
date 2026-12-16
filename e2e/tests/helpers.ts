import { type Page } from '@playwright/test';

export const ADMIN_URL = process.env.FLARON_ADMIN_URL || 'https://admin.example.com';
export const CREDS = {
  username: process.env.FLARON_ADMIN_USER || 'admin',
  password: process.env.FLARON_ADMIN_PASSWORD || 'TestAdminPass2026!',
};
export const TEST_DOMAIN = 'pw-test.test.example.com';
export const TEST_ZONE = 'pw-zone.test.example.com';
export const TEST_USER = 'pw-testuser';
export const TEST_USER_PASSWORD = 'PwTestPass2026!!';

export async function login(page: Page, username = CREDS.username, password = CREDS.password) {
  await page.goto('/login');
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(password);
  await page.locator('button[type="submit"]').click();
}
