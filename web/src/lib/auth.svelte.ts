import { goto } from '$app/navigation';
import { api, ApiError } from './api';
import { getPasskeyAssertion } from './webauthn';
import type { AuthMe, LoginChallengeResponse, LoginResult } from './types';

export function isLoginChallenge(res: LoginResult): res is LoginChallengeResponse {
	return Boolean(
		res &&
			typeof res === 'object' &&
			!('is_admin' in res) &&
			(('mfa_required' in res && res.mfa_required) ||
				('mfa_enrollment_required' in res && res.mfa_enrollment_required))
	);
}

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

	get hasMFA(): boolean {
		return Boolean(
			this.user?.mfa_enabled ||
				this.user?.totp_enabled ||
				(this.user?.passkey_count ?? 0) > 0
		);
	}

	get mfaEnrollRequired(): boolean {
		return Boolean(this.user?.mfa_enroll_required);
	}

	setUser(me: AuthMe): void {
		this.user = me;
		this.checked = true;
		this.unauthenticated = false;
		this.loadError = null;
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
					this.setUser(me);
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

	async login(username: string, password: string): Promise<LoginResult> {
		const res = await api.post<LoginResult>(
			'/login',
			{ username, password },
			{ redirectOn401: false }
		);
		if (isLoginChallenge(res)) {
			return res;
		}
		this.setUser(res);
		return res;
	}

	async loginMFATOTP(code: string): Promise<AuthMe> {
		const me = await api.post<AuthMe>(
			'/login/mfa/totp',
			{ code: code.trim() },
			{ redirectOn401: false }
		);
		this.setUser(me);
		return me;
	}

	async loginMFAPasskey(): Promise<AuthMe> {
		const options = await api.post<Record<string, unknown>>(
			'/login/mfa/passkey/begin',
			{},
			{ redirectOn401: false }
		);
		const assertion = await getPasskeyAssertion(options);
		const me = await api.post<AuthMe>('/login/mfa/passkey/finish', assertion, {
			redirectOn401: false
		});
		this.setUser(me);
		return me;
	}

	async loginPasskey(): Promise<AuthMe> {
		const options = await api.post<Record<string, unknown>>(
			'/login/passkey/begin',
			{},
			{ redirectOn401: false }
		);
		const assertion = await getPasskeyAssertion(options);
		const me = await api.post<AuthMe>('/login/passkey/finish', assertion, {
			redirectOn401: false
		});
		this.setUser(me);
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
