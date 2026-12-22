import { goto } from '$app/navigation';
import { api, ApiError } from './api';
import type { AuthMe } from './types';

class AuthStore {
	user = $state<AuthMe | null>(null);
	loading = $state(true);
	checked = $state(false);
	unauthenticated = $state(false);
	loadError = $state<string | null>(null);

	get isAuthenticated(): boolean {
		return this.user !== null;
	}

	get isAdmin(): boolean {
		return Boolean(this.user?.is_admin || this.user?.role === 'admin');
	}

	get canManage(): boolean {
		return Boolean(this.user?.can_manage || this.isAdmin);
	}

	async load(force = false): Promise<AuthMe | null> {
		if (this.checked && !force && !this.loadError) return this.user;
		this.loading = true;
		this.loadError = null;
		const maxAttempts = 2;
		try {
			for (let attempt = 1; attempt <= maxAttempts; attempt++) {
				try {
					const me = await api.get<AuthMe>('/api/v1/me', { redirectOn401: false });
					this.user = me;
					this.checked = true;
					this.unauthenticated = false;
					this.loadError = null;
					return me;
				} catch (err) {
					if (err instanceof ApiError && err.status === 401) {
						this.user = null;
						this.checked = true;
						this.unauthenticated = true;
						this.loadError = null;
						return null;
					}
					// Never clear a valid session or redirect to /login on 429 / 5xx / transient network errors.
					if (attempt < maxAttempts && (!this.user || (err instanceof ApiError && err.status === 429))) {
						await new Promise((r) => setTimeout(r, 800 * attempt));
						continue;
					}
					if (this.user) {
						// Keep existing authenticated session intact on transient refresh errors.
						this.checked = true;
						this.unauthenticated = false;
						return this.user;
					}
					this.loadError =
						err instanceof ApiError
							? err.status === 429
								? 'Admin API rate limit reached while verifying your session. Please retry in a moment.'
								: `Failed to verify session (${err.status}): ${err.message}`
							: 'Unable to reach Flaron Admin API. Check your connection and retry.';
					this.checked = true;
					this.unauthenticated = false;
					return null;
				}
			}
			return this.user;
		} finally {
			this.loading = false;
		}
	}

	async login(username: string, password: string): Promise<AuthMe> {
		const me = await api.post<AuthMe>('/login', { username, password }, { redirectOn401: false });
		this.user = me;
		this.checked = true;
		this.unauthenticated = false;
		this.loadError = null;
		return me;
	}

	async logout(): Promise<void> {
		try {
			await api.post('/logout', undefined, { redirectOn401: false });
		} catch {
			// ignore logout network errors
		}
		this.user = null;
		this.checked = true;
		this.unauthenticated = true;
		this.loadError = null;
		await goto('/login');
	}
}

export const authStore = new AuthStore();
