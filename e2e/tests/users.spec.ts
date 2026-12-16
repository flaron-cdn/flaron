import { test, expect } from './fixtures';
import { TEST_USER_PASSWORD, TEST_DOMAIN, login } from './helpers';

// Use unique names per test to avoid cleanup conflicts and reduce API calls
const uniqueName = (suffix: string) => `pw-${suffix}-${Date.now().toString(36).slice(-4)}`;

test.describe('User Management', () => {
  test.setTimeout(90_000);

  test('list users (admin only)', async ({ page }) => {
    await page.goto('/settings');
    await expect(page.locator('.card__title').filter({ hasText: 'Users' })).toBeVisible();
    const userRows = page.locator('#user-rows tr');
    await expect(userRows.first()).toBeVisible();
  });

  test('create user appears on settings page', async ({ page, api }) => {
    const username = uniqueName('crt');

    const resp = await api.post('/api/v1/users', {
      data: {
        username,
        password: TEST_USER_PASSWORD,
        role: 'OPERATOR',
        allowed_domains: ['*'],
      },
    });
    expect(resp.ok()).toBeTruthy();

    await page.goto('/settings');
    await expect(page.locator(`text=${username}`)).toBeVisible({ timeout: 10_000 });

    // Cleanup
    await api.delete(`/api/v1/users/${username}`);
  });

  test('new user can only see allowed domains', async ({ api, browser }) => {
    const username = uniqueName('perm');
    const testDomain = `pw-dom-${Date.now().toString(36).slice(-4)}.test.example.com`;

    await api.post('/api/v1/domains', {
      data: {
        domain: testDomain,
        origin: '127.0.0.1',
        websocket: false,
        waf_enabled: false,
        cache_enabled: false,
        probe_inject: false,
        max_body_size: '10MB',
      },
    });
    await api.post('/api/v1/users', {
      data: {
        username,
        password: TEST_USER_PASSWORD,
        role: 'OPERATOR',
        allowed_domains: [testDomain],
      },
    });

    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const newPage = await context.newPage();
    await login(newPage, username, TEST_USER_PASSWORD);
    await expect(newPage.locator('.topbar__title')).toContainText('Dashboard', { timeout: 15_000 });

    // Verify via API — new user should only see allowed domains
    const domainsResp = await newPage.evaluate(async () => {
      const resp = await fetch('/api/v1/domains');
      return resp.json();
    });
    const domainNames = (domainsResp as { domain: string }[]).map(d => d.domain);
    expect(domainNames).toContain(testDomain);
    for (const d of domainNames) {
      expect(d).toBe(testDomain);
    }

    await context.close();

    // Cleanup
    await api.delete(`/api/v1/users/${username}`);
    await api.delete(`/api/v1/domains/${testDomain}`);
  });

  test('update user password', async ({ api }) => {
    const username = uniqueName('pwd');

    const createResp = await api.post('/api/v1/users', {
      data: {
        username,
        password: TEST_USER_PASSWORD,
        role: 'OPERATOR',
        allowed_domains: ['*'],
      },
    });
    expect(createResp.ok()).toBeTruthy();

    const resp = await api.put(`/api/v1/users/${username}`, {
      data: { password: 'NewPwTestPass2026!!' },
    });
    expect(resp.ok()).toBeTruthy();

    // Cleanup
    await api.delete(`/api/v1/users/${username}`);
  });

  test('delete user removes from list', async ({ page, api }) => {
    const username = uniqueName('del');

    const createResp = await api.post('/api/v1/users', {
      data: {
        username,
        password: TEST_USER_PASSWORD,
        role: 'OPERATOR',
        allowed_domains: ['*'],
      },
    });
    expect(createResp.ok()).toBeTruthy();

    await page.goto('/settings');
    await expect(page.locator(`text=${username}`)).toBeVisible({ timeout: 10_000 });

    await api.delete(`/api/v1/users/${username}`);
    await page.reload();
    await expect(page.locator(`text=${username}`)).toBeHidden({ timeout: 10_000 });
  });
});
