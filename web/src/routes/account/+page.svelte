<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import {
		Check,
		Copy,
		Download,
		Eye,
		EyeOff,
		Fingerprint,
		KeyRound,
		LogOut,
		Pencil,
		Plus,
		RefreshCw,
		ShieldAlert,
		ShieldCheck,
		Smartphone,
		Trash2
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { formatDateTime } from '$lib/format';
	import { createPasskeyCredential, isWebAuthnSupported } from '$lib/webauthn';
	import { Modal, PageHeader, PasswordStrengthMeter, ToggleSwitch } from '$lib/components';
	import type {
		AccountSecurity,
		AuthMe,
		PasskeyMetadata,
		PasskeyRegisterFinishResponse,
		RecoveryCodesResponse,
		TOTPConfirmResponse,
		TOTPSetupResponse
	} from '$lib/types';

	let loading = $state(true);
	let security = $state<AccountSecurity | null>(null);
	let webAuthnSupported = $state(false);

	// Passkey registration modal
	let addPasskeyOpen = $state(false);
	let newPasskeyName = $state('');
	let newPasskeyPassword = $state('');
	let addPasskeyNeedsPassword = $state(false);
	let addingPasskey = $state(false);
	let addPasskeyError = $state('');

	// Passkey inline rename
	let renamingId = $state('');
	let renameValue = $state('');
	let savingRename = $state(false);

	// TOTP setup modal
	let totpModalOpen = $state(false);
	let totpSetup = $state<TOTPSetupResponse | null>(null);
	let totpSetupLoading = $state(false);
	let totpNeedsPassword = $state(false);
	let totpCurrentPassword = $state('');
	let totpCode = $state('');
	let totpError = $state('');
	let confirmingTotp = $state(false);
	let secretCopied = $state(false);

	// Re-auth modal (used for disable TOTP, regenerate codes, delete passkey when !webauthn AMR)
	type ReauthAction =
		| { kind: 'disable_totp' }
		| { kind: 'regenerate_codes' }
		| { kind: 'delete_passkey'; passkey: PasskeyMetadata };
	let reauthAction = $state<ReauthAction | null>(null);
	let reauthPassword = $state('');
	let reauthError = $state('');
	let reauthSubmitting = $state(false);

	// One-time recovery codes modal
	let recoveryCodesModal = $state(false);
	let revealedCodes = $state<string[]>([]);
	let ackSavedCodes = $state(false);
	let codesCopied = $state(false);

	// Password change card
	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let showCurrentPw = $state(false);
	let showNewPw = $state(false);
	let pwError = $state('');
	let pwSaving = $state(false);

	// Active sessions
	let revokingSessions = $state(false);

	let hasWebAuthnAMR = $derived(
		Boolean(
			(security?.amr?.includes('webauthn') && security?.amr?.includes('uv')) ||
				(authStore.user?.amr?.includes('webauthn') && authStore.user?.amr?.includes('uv'))
		)
	);

	let mfaPosture = $derived.by(() => {
		const hasPk = (security?.passkey_count ?? 0) > 0;
		const hasTotp = Boolean(security?.totp_enabled);
		if (hasPk && hasTotp) return { label: 'Passkey + TOTP', tone: 'success' as const };
		if (hasPk) return { label: 'Passkey', tone: 'success' as const };
		if (hasTotp) return { label: 'TOTP', tone: 'success' as const };
		return { label: 'Password only', tone: 'warning' as const };
	});

	let qrDataUrl = $derived(
		totpSetup?.qr_svg
			? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(totpSetup.qr_svg)}`
			: ''
	);

	function totalFactors(): number {
		return (security?.passkey_count ?? 0) + (security?.totp_enabled ? 1 : 0);
	}

	function isSoleRequiredFactor(): boolean {
		return Boolean(security?.mfa_required && totalFactors() <= 1);
	}

	function clearSecrets() {
		newPasskeyPassword = '';
		reauthPassword = '';
		currentPassword = '';
		newPassword = '';
		confirmPassword = '';
		totpSetup = null;
		totpCurrentPassword = '';
		totpNeedsPassword = false;
		totpCode = '';
		revealedCodes = [];
		ackSavedCodes = false;
	}

	onDestroy(() => {
		clearSecrets();
	});

	async function loadSecurity() {
		loading = true;
		try {
			const [sec, me] = await Promise.all([
				api.get<AccountSecurity>('/api/v1/me/security'),
				api.get<AuthMe>('/api/v1/me').catch(() => null)
			]);
			security = sec;
			if (me) authStore.setUser(me);
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to load account security settings.'
			);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		webAuthnSupported = isWebAuthnSupported();
		loadSecurity();
	});

	function showOneTimeCodes(codes: string[]) {
		revealedCodes = codes;
		ackSavedCodes = false;
		codesCopied = false;
		recoveryCodesModal = true;
	}

	function closeRecoveryModal() {
		recoveryCodesModal = false;
		revealedCodes = [];
		ackSavedCodes = false;
		codesCopied = false;
	}

	// --- Passkeys ---
	function openAddPasskey() {
		newPasskeyName = '';
		newPasskeyPassword = '';
		addPasskeyNeedsPassword = !hasWebAuthnAMR;
		addPasskeyError = '';
		addPasskeyOpen = true;
	}

	async function handleAddPasskey(e: SubmitEvent) {
		e.preventDefault();
		addPasskeyError = '';
		if (addPasskeyNeedsPassword && !newPasskeyPassword) {
			addPasskeyError = 'Enter your current password to add a passkey.';
			return;
		}
		addingPasskey = true;
		try {
			const pwd = addPasskeyNeedsPassword ? newPasskeyPassword : '';
			const headers = pwd ? { 'X-Flaron-Current-Password': pwd } : undefined;
			const options = await api.post<Record<string, unknown>>(
				'/api/v1/me/passkeys/begin',
				{
					name: newPasskeyName.trim() || undefined,
					current_password: pwd || undefined
				},
				{ headers }
			);
			const credential = await createPasskeyCredential(options);
			const res = await api.post<PasskeyRegisterFinishResponse>(
				'/api/v1/me/passkeys/finish',
				credential
			);
			newPasskeyPassword = '';
			addPasskeyNeedsPassword = false;
			addPasskeyOpen = false;
			toastStore.success(`Registered passkey "${res.passkey?.name || 'Passkey'}".`);
			await loadSecurity();
			if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
				showOneTimeCodes(res.recovery_codes);
			}
		} catch (err) {
			if (err instanceof ApiError && err.status === 403 && !newPasskeyPassword) {
				addPasskeyNeedsPassword = true;
				addPasskeyError =
					'Re-authentication required. Enter your current password to add a passkey.';
			} else {
				addPasskeyError =
					err instanceof ApiError
						? err.message
						: err instanceof Error
							? err.message
							: 'Failed to register passkey.';
			}
		} finally {
			addingPasskey = false;
		}
	}

	function startRename(pk: PasskeyMetadata) {
		renamingId = pk.id;
		renameValue = pk.name;
	}

	async function saveRename(pk: PasskeyMetadata) {
		const trimmed = renameValue.trim();
		if (!trimmed) {
			toastStore.error('Passkey label cannot be empty.');
			return;
		}
		savingRename = true;
		try {
			await api.patch(`/api/v1/me/passkeys/${enc(pk.id)}`, { name: trimmed });
			renamingId = '';
			toastStore.success('Passkey renamed.');
			await loadSecurity();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rename passkey.');
		} finally {
			savingRename = false;
		}
	}

	async function requestDeletePasskey(pk: PasskeyMetadata) {
		if (isSoleRequiredFactor() && (security?.passkey_count ?? 0) === 1 && !security?.totp_enabled) {
			toastStore.error(
				'Cannot remove your only MFA method while MFA is required for your account. Add another passkey or set up an authenticator app first.'
			);
			return;
		}
		const ok = await confirmStore.ask({
			title: `Remove passkey "${pk.name}"?`,
			message: 'This device will no longer be able to sign in with this passkey.',
			confirmLabel: 'Remove Passkey',
			danger: true
		});
		if (!ok) return;

		if (hasWebAuthnAMR) {
			try {
				await performDeletePasskey(pk);
			} catch (err) {
				if (err instanceof ApiError && err.status === 403) {
					reauthPassword = '';
					reauthError = '';
					reauthAction = { kind: 'delete_passkey', passkey: pk };
					return;
				}
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to remove passkey.');
			}
		} else {
			reauthPassword = '';
			reauthError = '';
			reauthAction = { kind: 'delete_passkey', passkey: pk };
		}
	}

	async function performDeletePasskey(pk: PasskeyMetadata, pwd?: string) {
		const headers = pwd ? { 'X-Flaron-Current-Password': pwd } : undefined;
		await api.del(`/api/v1/me/passkeys/${enc(pk.id)}`, { headers });
		toastStore.success(`Removed passkey "${pk.name}".`);
		await loadSecurity();
	}

	// --- TOTP ---
	async function beginTotpSetup(pwd?: string) {
		totpError = '';
		totpSetupLoading = true;
		try {
			const headers = pwd ? { 'X-Flaron-Current-Password': pwd } : undefined;
			const payload = pwd ? { current_password: pwd } : {};
			totpSetup = await api.post<TOTPSetupResponse>('/api/v1/me/totp/begin', payload, {
				headers
			});
			totpNeedsPassword = false;
		} catch (err) {
			if (err instanceof ApiError && err.status === 403 && !pwd) {
				totpNeedsPassword = true;
				totpError = '';
			} else {
				totpError =
					err instanceof ApiError ? err.message : 'Failed to initialize authenticator app.';
			}
		} finally {
			totpSetupLoading = false;
		}
	}

	async function openSetupTotp() {
		totpSetup = null;
		totpCode = '';
		totpError = '';
		totpCurrentPassword = '';
		secretCopied = false;
		totpModalOpen = true;
		if (hasWebAuthnAMR) {
			totpNeedsPassword = false;
			await beginTotpSetup();
		} else {
			totpNeedsPassword = true;
		}
	}

	async function handleTotpBeginSubmit(e: SubmitEvent) {
		e.preventDefault();
		if (!totpCurrentPassword) {
			totpError = 'Enter your current password to continue.';
			return;
		}
		await beginTotpSetup(totpCurrentPassword);
	}

	async function handleConfirmTotp(e: SubmitEvent) {
		e.preventDefault();
		totpError = '';
		if (!totpCode.trim()) {
			totpError = 'Enter the 6-digit verification code.';
			return;
		}
		confirmingTotp = true;
		try {
			const headers = totpCurrentPassword
				? { 'X-Flaron-Current-Password': totpCurrentPassword }
				: undefined;
			const res = await api.post<TOTPConfirmResponse>(
				'/api/v1/me/totp/confirm',
				{ code: totpCode.trim() },
				{ headers }
			);
			totpModalOpen = false;
			totpSetup = null;
			totpCurrentPassword = '';
			totpNeedsPassword = false;
			totpCode = '';
			toastStore.success('Authenticator app enabled.');
			await loadSecurity();
			if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
				showOneTimeCodes(res.recovery_codes);
			}
		} catch (err) {
			totpError = err instanceof ApiError ? err.message : 'Invalid verification code.';
		} finally {
			confirmingTotp = false;
		}
	}

	async function requestDisableTotp() {
		if (isSoleRequiredFactor() && (security?.passkey_count ?? 0) === 0) {
			toastStore.error(
				'Cannot disable your only MFA method while MFA is required for your account. Register a passkey first.'
			);
			return;
		}
		const ok = await confirmStore.ask({
			title: 'Disable Authenticator App (TOTP)?',
			message: 'Your account will stop asking for 6-digit authenticator codes on sign-in.',
			confirmLabel: 'Disable TOTP',
			danger: true
		});
		if (!ok) return;

		if (hasWebAuthnAMR) {
			try {
				await performDisableTotp();
			} catch (err) {
				if (err instanceof ApiError && err.status === 403) {
					reauthPassword = '';
					reauthError = '';
					reauthAction = { kind: 'disable_totp' };
					return;
				}
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to disable TOTP.');
			}
		} else {
			reauthPassword = '';
			reauthError = '';
			reauthAction = { kind: 'disable_totp' };
		}
	}

	async function performDisableTotp(pwd?: string) {
		const headers = pwd ? { 'X-Flaron-Current-Password': pwd } : undefined;
		await api.del('/api/v1/me/totp', { headers });
		toastStore.success('Authenticator app disabled.');
		await loadSecurity();
	}

	// --- Recovery Codes ---
	async function requestRegenerateCodes() {
		const ok = await confirmStore.ask({
			title: 'Regenerate Recovery Codes?',
			message: 'All previously saved recovery codes will immediately stop working.',
			confirmLabel: 'Regenerate Codes',
			danger: true
		});
		if (!ok) return;

		if (hasWebAuthnAMR) {
			try {
				await performRegenerateCodes();
			} catch (err) {
				if (err instanceof ApiError && err.status === 403) {
					reauthPassword = '';
					reauthError = '';
					reauthAction = { kind: 'regenerate_codes' };
					return;
				}
				toastStore.error(
					err instanceof ApiError ? err.message : 'Failed to regenerate recovery codes.'
				);
			}
		} else {
			reauthPassword = '';
			reauthError = '';
			reauthAction = { kind: 'regenerate_codes' };
		}
	}

	async function performRegenerateCodes(pwd?: string) {
		const payload = pwd ? { current_password: pwd } : {};
		const res = await api.post<RecoveryCodesResponse>(
			'/api/v1/me/recovery-codes/regenerate',
			payload
		);
		await loadSecurity();
		if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
			showOneTimeCodes(res.recovery_codes);
		}
	}

	async function handleReauthSubmit(e: SubmitEvent) {
		e.preventDefault();
		if (!reauthAction) return;
		if (!reauthPassword) {
			reauthError = 'Current password is required.';
			return;
		}
		reauthError = '';
		reauthSubmitting = true;
		try {
			const pwd = reauthPassword;
			if (reauthAction.kind === 'disable_totp') {
				await performDisableTotp(pwd);
			} else if (reauthAction.kind === 'regenerate_codes') {
				await performRegenerateCodes(pwd);
			} else {
				await performDeletePasskey(reauthAction.passkey, pwd);
			}
			reauthPassword = '';
			reauthAction = null;
		} catch (err) {
			reauthError = err instanceof ApiError ? err.message : 'Verification failed.';
		} finally {
			reauthSubmitting = false;
		}
	}

	async function copyTotpSecret() {
		if (!totpSetup?.secret_formatted) return;
		await navigator.clipboard.writeText(totpSetup.secret_formatted.replace(/\s+/g, ''));
		secretCopied = true;
		setTimeout(() => (secretCopied = false), 1500);
	}

	async function copyCodes() {
		if (revealedCodes.length === 0) return;
		await navigator.clipboard.writeText(revealedCodes.join('\n'));
		codesCopied = true;
		setTimeout(() => (codesCopied = false), 1500);
	}

	function downloadCodes() {
		if (revealedCodes.length === 0) return;
		const content = [
			`Flaron Admin Recovery Codes (${security?.username || 'account'})`,
			'Each code can be used once to sign in if you lose your authenticator.',
			'',
			...revealedCodes
		].join('\n');
		const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = `flaron-recovery-codes-${security?.username || 'admin'}.txt`;
		document.body.appendChild(a);
		a.click();
		a.remove();
		URL.revokeObjectURL(url);
	}

	// --- Password ---
	async function handlePasswordSubmit(e: SubmitEvent) {
		e.preventDefault();
		pwError = '';
		if (!currentPassword || !newPassword) {
			pwError = 'Both current and new password are required.';
			return;
		}
		if (newPassword.length < 12) {
			pwError = 'New password must be at least 12 characters.';
			return;
		}
		if (newPassword !== confirmPassword) {
			pwError = 'New passwords do not match.';
			return;
		}
		pwSaving = true;
		try {
			await api.put('/api/v1/me/password', {
				current_password: currentPassword,
				new_password: newPassword
			});
			currentPassword = '';
			newPassword = '';
			confirmPassword = '';
			toastStore.success('Password updated successfully.');
		} catch (err) {
			pwError = err instanceof ApiError ? err.message : 'Failed to update password.';
		} finally {
			pwSaving = false;
		}
	}

	// --- Sessions ---
	async function handleRevokeOtherSessions() {
		const ok = await confirmStore.ask({
			title: 'Sign out other sessions?',
			message:
				'All other browsers and devices signed in to this account will be signed out immediately. Your current browser will stay signed in.',
			confirmLabel: 'Sign out others',
			danger: true
		});
		if (!ok) return;

		revokingSessions = true;
		try {
			await api.post('/api/v1/me/revoke-sessions', {});
			toastStore.success('Other sessions have been signed out.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke sessions.');
		} finally {
			revokingSessions = false;
		}
	}

	function pillStyle(tone: 'success' | 'warning' | 'danger' | 'neutral'): string {
		if (tone === 'success') {
			return 'background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);';
		}
		if (tone === 'warning') {
			return 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);';
		}
		if (tone === 'danger') {
			return 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);';
		}
		return 'background: var(--bg-raised); border-color: var(--border-strong); color: var(--text-secondary);';
	}
</script>

<svelte:head>
	<title>Account Security · Flaron</title>
</svelte:head>

<div class="max-w-4xl space-y-5">
	<PageHeader
		title="Account Security"
		subtitle="Manage your passkeys, authenticator app, recovery codes, password, and active browser sessions."
	>
		{#snippet badges()}
			{#if !loading && security}
				<span
					class="inline-flex items-center gap-1.5 rounded-[3px] border px-2 py-0.5 text-xs font-medium"
					style={pillStyle(mfaPosture.tone)}
				>
					{#if mfaPosture.tone === 'success'}
						<ShieldCheck class="h-3.5 w-3.5" />
					{:else}
						<ShieldAlert class="h-3.5 w-3.5" />
					{/if}
					<span>{mfaPosture.label}</span>
				</span>
			{/if}
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="card rounded-[5px]! p-6">
			<div class="h-48 animate-pulse rounded-[5px]" style="background: var(--bg-raised);"></div>
		</div>
	{:else if security}
		{#if security.mfa_required && !security.mfa_enabled}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3.5 py-2.5 text-xs"
				style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
				role="alert"
			>
				<ShieldAlert class="mt-0.5 h-4 w-4 shrink-0" />
				<span>
					MFA is required for your account. Add a Passkey or set up an Authenticator App below.
				</span>
			</div>
		{/if}

		<!-- Card 1: Passkeys -->
		<div class="card rounded-[5px]!">
			<div class="card-header">
				<div class="flex items-center gap-2">
					<Fingerprint class="h-4 w-4" style="color: var(--accent-text);" />
					<div>
						<h2 class="text-sm font-semibold" style="color: var(--text-primary);">Passkeys</h2>
						<p class="text-xs" style="color: var(--text-muted);">
							Sign in with biometrics, device PIN, or a hardware security key.
						</p>
					</div>
				</div>
				<button
					type="button"
					class="btn btn-sm btn-primary rounded-[3px]!"
					disabled={!webAuthnSupported}
					onclick={openAddPasskey}
				>
					<Plus class="h-3.5 w-3.5" />
					<span>Add Passkey</span>
				</button>
			</div>
			<div class="card-body">
				{#if !webAuthnSupported}
					<p class="mb-3 text-xs" style="color: var(--text-muted);">
						Passkey registration requires HTTPS in a compatible browser.
					</p>
				{/if}

				{#if (security.passkeys?.length ?? 0) === 0}
					<p class="text-xs" style="color: var(--text-muted);">
						No passkeys registered yet. Add a passkey for faster, phishing-resistant sign-in.
					</p>
				{:else}
					<div class="divide-y rounded-[5px] border" style="border-color: var(--border);">
						{#each security.passkeys as pk (pk.id)}
							<div class="flex flex-wrap items-center justify-between gap-3 px-3.5 py-3 text-xs">
								<div class="min-w-0 flex-1 space-y-1">
									{#if renamingId === pk.id}
										<form
											class="flex flex-wrap items-center gap-2"
											onsubmit={(e) => {
												e.preventDefault();
												saveRename(pk);
											}}
										>
											<label class="sr-only" for="rename-pk-{pk.id}">Passkey name</label>
											<input
												id="rename-pk-{pk.id}"
												type="text"
												class="input rounded-[3px]! max-w-xs py-1! text-xs"
												bind:value={renameValue}
												required
											/>
											<button
												type="submit"
												class="btn btn-sm btn-primary rounded-[3px]! px-2! py-1! text-xs"
												disabled={savingRename}
											>
												Save
											</button>
											<button
												type="button"
												class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
												onclick={() => (renamingId = '')}
											>
												Cancel
											</button>
										</form>
									{:else}
										<div class="flex flex-wrap items-center gap-2">
											<span class="font-semibold" style="color: var(--text-primary);">
												{pk.name || 'Passkey'}
											</span>
											<span
												class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[10px] font-medium"
												style={pillStyle('neutral')}
											>
												{pk.backup_eligible ? 'Synced' : 'Device-bound'}
											</span>
										</div>
										<div class="text-[11px]" style="color: var(--text-muted);">
											Added {formatDateTime(pk.created_at)}
											{#if pk.last_used_at}
												· Last used {formatDateTime(pk.last_used_at)}
											{/if}
										</div>
									{/if}
								</div>

								{#if renamingId !== pk.id}
									<div class="flex items-center gap-1">
										<button
											type="button"
											class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
											aria-label="Rename passkey {pk.name}"
											onclick={() => startRename(pk)}
										>
											<Pencil class="h-3.5 w-3.5" />
											<span>Rename</span>
										</button>
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
											aria-label="Remove passkey {pk.name}"
											onclick={() => requestDeletePasskey(pk)}
										>
											<Trash2 class="h-3.5 w-3.5" />
											<span>Remove</span>
										</button>
									</div>
								{/if}
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>

		<!-- Card 2: Authenticator App (TOTP) & Recovery Codes -->
		<div class="card rounded-[5px]!">
			<div class="card-header">
				<div class="flex items-center gap-2">
					<Smartphone class="h-4 w-4" style="color: var(--accent-text);" />
					<div>
						<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
							Authenticator App (TOTP) &amp; Recovery Codes
						</h2>
						<p class="text-xs" style="color: var(--text-muted);">
							Use a 6-digit time-based code app and single-use backup codes.
						</p>
					</div>
				</div>
				{#if security.totp_enabled}
					<span
						class="inline-flex items-center rounded-[3px] border px-2 py-0.5 text-[11px] font-medium"
						style={pillStyle('success')}
					>
						Enabled
					</span>
				{/if}
			</div>
			<div class="card-body space-y-4">
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div class="text-xs" style="color: var(--text-secondary);">
						{#if security.totp_enabled}
							Authenticator app verification is active on this account.
						{:else}
							No authenticator app is configured yet.
						{/if}
					</div>
					{#if security.totp_enabled}
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost rounded-[3px]!"
							onclick={requestDisableTotp}
						>
							Disable TOTP
						</button>
					{:else}
						<button
							type="button"
							class="btn btn-sm btn-primary rounded-[3px]!"
							onclick={openSetupTotp}
						>
							Set up Authenticator App
						</button>
					{/if}
				</div>

				<div class="border-t pt-4" style="border-color: var(--border);">
					<div class="flex flex-wrap items-center justify-between gap-3">
						<div class="space-y-0.5">
							<div class="flex flex-wrap items-center gap-2 text-xs font-semibold" style="color: var(--text-primary);">
								<span>Recovery Codes</span>
								{#if security.mfa_enabled}
									{@const rem = security.recovery_codes_remaining ?? 0}
									<span
										class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[11px] font-medium"
										style={pillStyle(rem === 0 ? 'danger' : rem <= 2 ? 'warning' : 'neutral')}
									>
										{rem} of 8 remaining
									</span>
								{/if}
							</div>
							<p class="text-xs" style="color: var(--text-muted);">
								Single-use backup codes if you lose access to your passkeys and authenticator app.
							</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary rounded-[3px]!"
							disabled={!security.mfa_enabled}
							onclick={requestRegenerateCodes}
						>
							<RefreshCw class="h-3.5 w-3.5" />
							<span>Regenerate Codes</span>
						</button>
					</div>
				</div>
			</div>
		</div>

		<!-- Card 3: Password -->
		<div class="card rounded-[5px]!">
			<div class="card-header">
				<div class="flex items-center gap-2">
					<KeyRound class="h-4 w-4" style="color: var(--accent-text);" />
					<div>
						<h2 class="text-sm font-semibold" style="color: var(--text-primary);">Password</h2>
						<p class="text-xs" style="color: var(--text-muted);">
							Minimum 12 characters. Checked against common and breached passwords.
						</p>
					</div>
				</div>
			</div>
			<form class="card-body space-y-4" onsubmit={handlePasswordSubmit}>
				{#if pwError}
					<div
						class="rounded-[5px] border px-3 py-2 text-xs"
						style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
						role="alert"
					>
						{pwError}
					</div>
				{/if}

				<div class="max-w-md space-y-3.5">
					<div>
						<label class="label text-xs" for="acct-pw-current">Current Password</label>
						<div class="relative">
							<input
								id="acct-pw-current"
								type={showCurrentPw ? 'text' : 'password'}
								class="input rounded-[3px]! pr-10!"
								autocomplete="current-password"
								bind:value={currentPassword}
								required
							/>
							<button
								type="button"
								class="absolute right-2 top-1/2 -translate-y-1/2 rounded-[3px] p-1"
								style="color: var(--text-muted);"
								aria-label={showCurrentPw ? 'Hide current password' : 'Show current password'}
								onclick={() => (showCurrentPw = !showCurrentPw)}
							>
								{#if showCurrentPw}<EyeOff class="h-4 w-4" />{:else}<Eye class="h-4 w-4" />{/if}
							</button>
						</div>
					</div>

					<div>
						<label class="label text-xs" for="acct-pw-new">New Password</label>
						<div class="relative">
							<input
								id="acct-pw-new"
								type={showNewPw ? 'text' : 'password'}
								class="input rounded-[3px]! pr-10!"
								autocomplete="new-password"
								minlength="12"
								bind:value={newPassword}
								required
							/>
							<button
								type="button"
								class="absolute right-2 top-1/2 -translate-y-1/2 rounded-[3px] p-1"
								style="color: var(--text-muted);"
								aria-label={showNewPw ? 'Hide new password' : 'Show new password'}
								onclick={() => (showNewPw = !showNewPw)}
							>
								{#if showNewPw}<EyeOff class="h-4 w-4" />{:else}<Eye class="h-4 w-4" />{/if}
							</button>
						</div>
						<PasswordStrengthMeter password={newPassword} username={security.username} />
					</div>

					<div>
						<label class="label text-xs" for="acct-pw-confirm">Confirm New Password</label>
						<input
							id="acct-pw-confirm"
							type="password"
							class="input rounded-[3px]!"
							autocomplete="new-password"
							minlength="12"
							bind:value={confirmPassword}
							required
						/>
					</div>

					<div>
						<button type="submit" class="btn btn-sm btn-primary rounded-[3px]!" disabled={pwSaving}>
							{pwSaving ? 'Updating…' : 'Update Password'}
						</button>
					</div>
				</div>
			</form>
		</div>

		<!-- Card 4: Active Sessions -->
		<div class="card rounded-[5px]!">
			<div class="card-header">
				<div class="flex items-center gap-2">
					<LogOut class="h-4 w-4" style="color: var(--accent-text);" />
					<div>
						<h2 class="text-sm font-semibold" style="color: var(--text-primary);">Active Sessions</h2>
						<p class="text-xs" style="color: var(--text-muted);">
							Sign out all other browsers and devices signed in to this account.
						</p>
					</div>
				</div>
			</div>
			<div class="card-body flex flex-wrap items-center justify-between gap-3">
				<p class="max-w-lg text-xs" style="color: var(--text-secondary);">
					Rotates your account's session epoch cluster-wide so every other browser session immediately expires. Your current browser stays signed in and API keys are unaffected.
				</p>
				<button
					type="button"
					class="btn btn-sm btn-secondary rounded-[3px]!"
					disabled={revokingSessions}
					onclick={handleRevokeOtherSessions}
				>
					<LogOut class="h-3.5 w-3.5" />
					<span>{revokingSessions ? 'Signing out…' : 'Sign out other sessions'}</span>
				</button>
			</div>
		</div>
	{/if}
</div>

<!-- Add Passkey Modal -->
<Modal
	open={addPasskeyOpen}
	title="Add Passkey"
	subtitle="Register a hardware security key or synced device passkey."
	size="sm"
	onClose={() => {
		addPasskeyOpen = false;
		newPasskeyPassword = '';
	}}
>
	<form id="add-passkey-form" class="space-y-3.5" onsubmit={handleAddPasskey}>
		{#if addPasskeyError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{addPasskeyError}
			</div>
		{/if}
		<div>
			<label class="label text-xs" for="new-pk-name">Passkey Label (Optional)</label>
			<input
				id="new-pk-name"
				type="text"
				class="input rounded-[3px]!"
				placeholder="Work laptop or hardware key"
				bind:value={newPasskeyName}
			/>
		</div>
		{#if addPasskeyNeedsPassword}
			<div>
				<label class="label text-xs" for="new-pk-pw">Current Password</label>
				<input
					id="new-pk-pw"
					type="password"
					class="input rounded-[3px]!"
					autocomplete="current-password"
					required
					bind:value={newPasskeyPassword}
				/>
			</div>
		{/if}
	</form>
	{#snippet footer()}
		<button
			type="button"
			class="btn btn-secondary rounded-[3px]!"
			onclick={() => {
				addPasskeyOpen = false;
				newPasskeyPassword = '';
			}}
		>
			Cancel
		</button>
		<button type="submit" form="add-passkey-form" class="btn btn-primary rounded-[3px]!" disabled={addingPasskey}>
			<Fingerprint class="h-4 w-4" />
			<span>{addingPasskey ? 'Waiting for device…' : 'Register Passkey'}</span>
		</button>
	{/snippet}
</Modal>

<!-- Setup TOTP Modal -->
<Modal
	open={totpModalOpen}
	title="Set up Authenticator App"
	subtitle={totpNeedsPassword && !totpSetup
		? 'Confirm your current password to begin authenticator app setup.'
		: 'Scan this QR code with your authenticator app, then enter the 6-digit code.'}
	size="sm"
	onClose={() => {
		totpModalOpen = false;
		totpSetup = null;
		totpCurrentPassword = '';
		totpNeedsPassword = false;
		totpCode = '';
	}}
>
	<div class="space-y-4">
		{#if totpError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{totpError}
			</div>
		{/if}
		{#if totpSetupLoading}
			<div class="h-40 animate-pulse rounded-[5px]" style="background: var(--bg-raised);"></div>
		{:else if totpNeedsPassword && !totpSetup}
			<form id="begin-totp-form" class="space-y-3" onsubmit={handleTotpBeginSubmit}>
				<p class="text-xs" style="color: var(--text-secondary);">
					Password verification is required before enrolling a new authenticator app unless you signed in with a passkey within the last 15 minutes.
				</p>
				<div>
					<label class="label text-xs" for="setup-totp-pw">Current Password</label>
					<input
						id="setup-totp-pw"
						type="password"
						class="input rounded-[3px]!"
						autocomplete="current-password"
						required
						bind:value={totpCurrentPassword}
					/>
				</div>
			</form>
		{:else if totpSetup}
			<div class="flex flex-col items-center gap-3">
				<div class="rounded-[5px] border bg-white p-2" style="border-color: var(--border-strong);">
					<img src={qrDataUrl} alt="Authenticator app QR code" class="h-44 w-44" />
				</div>
				<div class="w-full space-y-1">
					<span class="label text-[11px]">Manual entry key</span>
					<div
						class="flex items-center justify-between gap-2 rounded-[3px] border px-2.5 py-1.5"
						style="background: var(--bg-inset); border-color: var(--border-strong);"
					>
						<code class="truncate font-mono text-xs">{totpSetup.secret_formatted}</code>
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-1.5! py-1!"
							aria-label="Copy authenticator secret"
							onclick={copyTotpSecret}
						>
							{#if secretCopied}
								<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
							{:else}
								<Copy class="h-3.5 w-3.5" />
							{/if}
						</button>
					</div>
				</div>
			</div>
			<form id="confirm-totp-form" class="space-y-3" onsubmit={handleConfirmTotp}>
				<div>
					<label class="label text-xs" for="setup-totp-code">6-Digit Verification Code</label>
					<input
						id="setup-totp-code"
						type="text"
						inputmode="numeric"
						pattern="[0-9\s\-]*"
						maxlength="7"
						autocomplete="one-time-code"
						class="input rounded-[3px]! text-center font-mono text-lg tracking-[0.25em]"
						placeholder="000000"
						required
						bind:value={totpCode}
					/>
				</div>
			</form>
		{/if}
	</div>
	{#snippet footer()}
		<button
			type="button"
			class="btn btn-secondary rounded-[3px]!"
			onclick={() => {
				totpModalOpen = false;
				totpSetup = null;
				totpCurrentPassword = '';
				totpNeedsPassword = false;
				totpCode = '';
			}}
		>
			Cancel
		</button>
		{#if totpNeedsPassword && !totpSetup}
			<button
				type="submit"
				form="begin-totp-form"
				class="btn btn-primary rounded-[3px]!"
				disabled={totpSetupLoading}
			>
				{totpSetupLoading ? 'Verifying…' : 'Continue'}
			</button>
		{:else}
			<button
				type="submit"
				form="confirm-totp-form"
				class="btn btn-primary rounded-[3px]!"
				disabled={confirmingTotp || !totpSetup}
			>
				{confirmingTotp ? 'Verifying…' : 'Verify & Enable'}
			</button>
		{/if}
	{/snippet}
</Modal>

<!-- Re-authentication Modal -->
<Modal
	open={Boolean(reauthAction)}
	title="Confirm Your Password"
	subtitle="Verify your current password to complete this security change."
	size="sm"
	onClose={() => {
		reauthAction = null;
		reauthPassword = '';
	}}
>
	<form id="reauth-form" class="space-y-3" onsubmit={handleReauthSubmit}>
		{#if reauthError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{reauthError}
			</div>
		{/if}
		<div>
			<label class="label text-xs" for="reauth-password">Current Password</label>
			<input
				id="reauth-password"
				type="password"
				class="input rounded-[3px]!"
				autocomplete="current-password"
				required
				bind:value={reauthPassword}
			/>
		</div>
	</form>
	{#snippet footer()}
		<button
			type="button"
			class="btn btn-secondary rounded-[3px]!"
			onclick={() => {
				reauthAction = null;
				reauthPassword = '';
			}}
		>
			Cancel
		</button>
		<button type="submit" form="reauth-form" class="btn btn-danger rounded-[3px]!" disabled={reauthSubmitting}>
			{reauthSubmitting ? 'Confirming…' : 'Confirm'}
		</button>
	{/snippet}
</Modal>

<!-- One-Time Recovery Codes Modal -->
<Modal
	open={recoveryCodesModal}
	title="Save Your Recovery Codes"
	subtitle="Each code can be used once if you lose access to your passkeys and authenticator app."
	size="sm"
	onClose={closeRecoveryModal}
>
	<div class="space-y-4">
		<div
			class="rounded-[5px] border px-3 py-2 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			Save these codes now — they will not be displayed again.
		</div>
		<div
			class="grid grid-cols-2 gap-2 rounded-[5px] border p-3 font-mono text-xs"
			style="background: var(--bg-inset); border-color: var(--border-strong); color: var(--text-primary);"
		>
			{#each revealedCodes as code, idx (`${code}-${idx}`)}
				<div class="rounded-[3px] px-2 py-1 text-center" style="background: var(--bg-raised);">
					{code}
				</div>
			{/each}
		</div>
		<div class="grid grid-cols-2 gap-2">
			<button type="button" class="btn btn-sm btn-secondary rounded-[3px]!" onclick={copyCodes}>
				{#if codesCopied}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
				<span>{codesCopied ? 'Copied' : 'Copy all'}</span>
			</button>
			<button type="button" class="btn btn-sm btn-secondary rounded-[3px]!" onclick={downloadCodes}>
				<Download class="h-3.5 w-3.5" />
				<span>Download .txt</span>
			</button>
		</div>
		<div class="rounded-[5px] border p-2.5" style="background: var(--bg-raised); border-color: var(--border);">
			<ToggleSwitch
				id="acct-ack-codes"
				compact
				bind:checked={ackSavedCodes}
				label="I have saved these recovery codes"
			/>
		</div>
	</div>
	{#snippet footer()}
		<button
			type="button"
			class="btn btn-primary rounded-[3px]!"
			disabled={!ackSavedCodes}
			onclick={closeRecoveryModal}
		>
			Done
		</button>
	{/snippet}
</Modal>
