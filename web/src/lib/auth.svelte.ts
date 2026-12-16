import { goto } from '$app/navigation';
import { api, ApiError } from './api';
import type { AuthMe } from './types';

class AuthStore {
	user = $state<AuthMe | null>(null);
	loading = $state(true);
	checked = $state(false);

	get isAuthenticated(): boolean {
		return this.user !== null;
	}

	get isAdmin(): boolean {
		return Boolean(this.user?.is_admin || this.user?.role === 'admin');
	}

	async load(force = false): Promise<AuthMe | null> {
		if (this.checked && !force) return this.user;
		this.loading = true;
		try {
			const me = await api.get<AuthMe>('/api/v1/me', { redirectOn401: false });
			this.user = me;
			this.checked = true;
			return me;
		} catch (err) {
			if (err instanceof ApiError && err.status === 401) {
				this.user = null;
				this.checked = true;
				return null;
			}
			this.user = null;
			this.checked = true;
			return null;
		} finally {
			this.loading = false;
		}
	}

	async login(username: string, password: string): Promise<AuthMe> {
		const me = await api.post<AuthMe>('/login', { username, password }, { redirectOn401: false });
		this.user = me;
		this.checked = true;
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
		await goto('/login');
	}
}

export const authStore = new AuthStore();
