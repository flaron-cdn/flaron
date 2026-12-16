import { test as base, type APIRequestContext, type APIResponse } from '@playwright/test';

type RequestOptions = Parameters<APIRequestContext['post']>[1];

class RateLimitAwareAPI {
  constructor(private ctx: APIRequestContext) {}

  private async withRetry(fn: () => Promise<APIResponse>): Promise<APIResponse> {
    for (let attempt = 0; attempt < 4; attempt++) {
      const resp = await fn();
      if (resp.status() !== 429) return resp;
      const retryAfter = parseInt(resp.headers()['retry-after'] || '10', 10);
      const delay = Math.min(retryAfter, 15) * 1000;
      await new Promise(r => setTimeout(r, delay));
    }
    return fn();
  }

  get(url: string, opts?: RequestOptions) {
    return this.withRetry(() => this.ctx.get(url, opts));
  }
  post(url: string, opts?: RequestOptions) {
    return this.withRetry(() => this.ctx.post(url, opts));
  }
  put(url: string, opts?: RequestOptions) {
    return this.withRetry(() => this.ctx.put(url, opts));
  }
  delete(url: string, opts?: RequestOptions) {
    return this.withRetry(() => this.ctx.delete(url, opts));
  }

  dispose() {
    return this.ctx.dispose();
  }
}

export const test = base.extend<{ api: RateLimitAwareAPI }>({
  api: async ({ playwright }, use) => {
    const ctx = await playwright.request.newContext({
      baseURL: process.env.FLARON_ADMIN_URL || 'https://admin.example.com',
      ignoreHTTPSErrors: true,
      storageState: '.auth/state.json',
      extraHTTPHeaders: { 'X-Flaron-Admin': '1' },
    });
    const api = new RateLimitAwareAPI(ctx);
    await use(api);
    await api.dispose();
  },
});

export { expect } from '@playwright/test';
