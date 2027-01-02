<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/stores';
	import { onDestroy, onMount } from 'svelte';
	import {
		ArrowLeft,
		Check,
		Copy,
		Download,
		Eye,
		EyeOff,
		Fingerprint,
		Lock,
		ShieldAlert,
		Smartphone
	} from 'lucide-svelte';
	import { authStore, isLoginChallenge } from '$lib/auth.svelte';
	import { themeStore } from '$lib/theme.svelte';
	import { api, ApiError } from '$lib/api';
	import { createPasskeyCredential, isWebAuthnSupported } from '$lib/webauthn';
	import { ToggleSwitch } from '$lib/components';
	import type {
		AuthMe,
		PasskeyRegisterFinishResponse,
		TOTPConfirmResponse,
		TOTPSetupResponse
	} from '$lib/types';

	type LoginStep = 'credentials' | 'mfa_verify' | 'mfa_enroll' | 'mfa_recovery_codes';

	let step = $state<LoginStep>('credentials');
	let webAuthnSupported = $state(false);

	// Step 1: credentials
	let username = $state('');
	let password = $state('');
	let showPassword = $state(false);

	// Ephemeral MFA state (strictly in $state, never localStorage)
	let pendingUsername = $state('');
	let pendingMethods = $state<string[]>([]);
	let mfaCode = $state('');
	let useRecoveryCode = $state(false);

	// Forced enrollment state
	let enrollTab = $state<'passkey' | 'totp'>('passkey');
	let passkeyLabel = $state('');
	let enrollTotp = $state<TOTPSetupResponse | null>(null);
	let enrollTotpLoading = $state(false);
	let enrollCode = $state('');
	let secretCopied = $state(false);

	// One-time recovery codes
	let recoveryCodes = $state<string[]>([]);
	let savedCodesAck = $state(false);
	let codesCopied = $state(false);

	let submitting = $state(false);
	let error = $state('');

	let hasPendingPasskey = $derived(pendingMethods.includes('passkey') && webAuthnSupported);
	let hasPendingTotp = $derived(pendingMethods.includes('totp'));
	let passkeyOnlyVerify = $derived(hasPendingPasskey && !hasPendingTotp && !useRecoveryCode);

	let qrDataUrl = $derived(
		enrollTotp?.qr_svg
			? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(enrollTotp.qr_svg)}`
			: ''
	);

	function clearEphemeral() {
		password = '';
		pendingUsername = '';
		pendingMethods = [];
		mfaCode = '';
		useRecoveryCode = false;
		passkeyLabel = '';
		enrollTotp = null;
		enrollCode = '';
		recoveryCodes = [];
		savedCodesAck = false;
		secretCopied = false;
		codesCopied = false;
		error = '';
	}

	onDestroy(() => {
		clearEphemeral();
	});

	onMount(async () => {
		themeStore.init();
		webAuthnSupported = isWebAuthnSupported();
		const me = await authStore.load();
		if (me) {
			if (me.mfa_enroll_required || $page.url.searchParams.get('enroll') === '1') {
				pendingUsername = me.username;
				enrollTab = webAuthnSupported ? 'passkey' : 'totp';
				step = 'mfa_enroll';
				if (!webAuthnSupported) {
					await startEnrollTotp();
				}
				return;
			}
			await goto('/');
		}
	});

	function backToSignIn() {
		clearEphemeral();
		step = 'credentials';
	}

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		if (!username.trim() || !password) {
			error = 'Please enter both username and password.';
			return;
		}
		submitting = true;
		try {
			const res = await authStore.login(username.trim(), password);
			password = '';
			if (isLoginChallenge(res) && res.mfa_required) {
				pendingUsername = res.username || username.trim();
				pendingMethods = Array.isArray(res.methods) ? res.methods : ['totp', 'recovery'];
				mfaCode = '';
				useRecoveryCode = false;
				step = 'mfa_verify';
				return;
			}
			if (isLoginChallenge(res) && res.mfa_enrollment_required) {
				pendingUsername = res.username || username.trim();
				pendingMethods = Array.isArray(res.methods) ? res.methods : ['passkey', 'totp'];
				enrollTab = webAuthnSupported ? 'passkey' : 'totp';
				step = 'mfa_enroll';
				if (!webAuthnSupported) {
					await startEnrollTotp();
				}
				return;
			}
			clearEphemeral();
			await goto('/');
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Invalid username or password.';
		} finally {
			submitting = false;
		}
	}

	async function handlePasskeySignIn() {
		error = '';
		submitting = true;
		try {
			await authStore.loginPasskey();
			clearEphemeral();
			await goto('/');
		} catch (err) {
			error =
				err instanceof ApiError
					? err.message
					: err instanceof Error
						? err.message
						: 'Passkey sign-in failed.';
		} finally {
			submitting = false;
		}
	}

	async function handleVerifyTotp(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		if (!mfaCode.trim()) {
			error = useRecoveryCode
				? 'Enter a recovery code.'
				: 'Enter the 6-digit code from your authenticator app.';
			return;
		}
		submitting = true;
		try {
			await authStore.loginMFATOTP(mfaCode.trim());
			clearEphemeral();
			await goto('/');
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Invalid verification code.';
		} finally {
			submitting = false;
		}
	}

	async function handleVerifyPasskey() {
		error = '';
		submitting = true;
		try {
			await authStore.loginMFAPasskey();
			clearEphemeral();
			await goto('/');
		} catch (err) {
			error =
				err instanceof ApiError
					? err.message
					: err instanceof Error
						? err.message
						: 'Passkey verification failed.';
		} finally {
			submitting = false;
		}
	}

	async function startEnrollTotp() {
		if (enrollTotp || enrollTotpLoading) return;
		enrollTotpLoading = true;
		error = '';
		try {
			enrollTotp = await api.post<TOTPSetupResponse>(
				'/api/v1/me/totp/begin',
				{},
				{ redirectOn401: false }
			);
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Failed to start authenticator app setup.';
		} finally {
			enrollTotpLoading = false;
		}
	}

	async function switchEnrollTab(tab: 'passkey' | 'totp') {
		enrollTab = tab;
		error = '';
		if (tab === 'totp' && !enrollTotp) {
			await startEnrollTotp();
		}
	}

	async function handleEnrollPasskey(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		submitting = true;
		try {
			const options = await api.post<Record<string, unknown>>(
				'/api/v1/me/passkeys/begin',
				{ name: passkeyLabel.trim() || undefined },
				{ redirectOn401: false }
			);
			const credential = await createPasskeyCredential(options);
			const res = await api.post<PasskeyRegisterFinishResponse>(
				'/api/v1/me/passkeys/finish',
				credential,
				{ redirectOn401: false }
			);
			const me = await api.get<AuthMe>('/api/v1/me', { redirectOn401: false }).catch(() => null);
			if (me) authStore.setUser(me);
			if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
				recoveryCodes = res.recovery_codes;
				savedCodesAck = false;
				step = 'mfa_recovery_codes';
				return;
			}
			clearEphemeral();
			await goto('/');
		} catch (err) {
			error =
				err instanceof ApiError
					? err.message
					: err instanceof Error
						? err.message
						: 'Passkey registration failed.';
		} finally {
			submitting = false;
		}
	}

	async function handleEnrollTotpConfirm(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		if (!enrollCode.trim()) {
			error = 'Enter the 6-digit code shown in your authenticator app.';
			return;
		}
		submitting = true;
		try {
			const res = await api.post<TOTPConfirmResponse>(
				'/api/v1/me/totp/confirm',
				{ code: enrollCode.trim() },
				{ redirectOn401: false }
			);
			enrollCode = '';
			enrollTotp = null;
			const me = await api.get<AuthMe>('/api/v1/me', { redirectOn401: false }).catch(() => null);
			if (me) authStore.setUser(me);
			if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
				recoveryCodes = res.recovery_codes;
				savedCodesAck = false;
				step = 'mfa_recovery_codes';
				return;
			}
			clearEphemeral();
			await goto('/');
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Invalid authenticator code.';
		} finally {
			submitting = false;
		}
	}

	async function copySecret() {
		if (!enrollTotp?.secret_formatted) return;
		await navigator.clipboard.writeText(enrollTotp.secret_formatted.replace(/\s+/g, ''));
		secretCopied = true;
		setTimeout(() => (secretCopied = false), 1500);
	}

	async function copyRecoveryCodes() {
		if (recoveryCodes.length === 0) return;
		await navigator.clipboard.writeText(recoveryCodes.join('\n'));
		codesCopied = true;
		setTimeout(() => (codesCopied = false), 1500);
	}

	function downloadRecoveryCodes() {
		if (recoveryCodes.length === 0) return;
		const content = [
			`Flaron Admin Recovery Codes (${pendingUsername || 'account'})`,
			'Each code can be used once to sign in if you lose your authenticator.',
			'',
			...recoveryCodes
		].join('\n');
		const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = `flaron-recovery-codes-${pendingUsername || 'admin'}.txt`;
		document.body.appendChild(a);
		a.click();
		a.remove();
		URL.revokeObjectURL(url);
	}

	async function finishEnrollment() {
		clearEphemeral();
		await authStore.load(true);
		await goto('/');
	}
</script>

<svelte:head>
	<title>Sign in · Flaron</title>
</svelte:head>

<div
	class="flex min-h-screen items-center justify-center p-4"
	style="background: var(--bg-canvas);"
>
	<div class="card w-full max-w-sm rounded-[5px]! p-7">
		<div class="mb-6 flex flex-col items-center text-center">
			<img src="/logo.svg" alt="Flaron" class="mb-3 h-14 w-14" />
			<h1
				class="font-mono text-xl font-bold tracking-widest uppercase"
				style="color: var(--text-primary);"
			>
				FLARON
			</h1>
			<p class="mt-1 text-xs" style="color: var(--text-muted);">
				Edge CDN, Security &amp; DNS Control Plane
			</p>
		</div>

		{#if error}
			<div
				class="mb-4 rounded-[5px] border px-3 py-2.5 text-xs font-medium"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{error}
			</div>
		{/if}

		{#if step === 'credentials'}
			<form class="space-y-4" onsubmit={handleSubmit}>
				<div>
					<label class="label" for="login-username">Username</label>
					<input
						id="login-username"
						name="username"
						type="text"
						class="input rounded-[3px]!"
						autocomplete="username webauthn"
						autocapitalize="none"
						spellcheck="false"
						required
						bind:value={username}
					/>
				</div>

				<div>
					<label class="label" for="login-password">Password</label>
					<div class="relative">
						<input
							id="login-password"
							name="password"
							type={showPassword ? 'text' : 'password'}
							class="input rounded-[3px]! pr-10!"
							autocomplete="current-password"
							required
							bind:value={password}
						/>
						<button
							type="button"
							class="absolute right-2 top-1/2 -translate-y-1/2 rounded-[3px] p-1.5"
							style="color: var(--text-muted);"
							aria-label={showPassword ? 'Hide password' : 'Show password'}
							onclick={() => (showPassword = !showPassword)}
						>
							{#if showPassword}
								<EyeOff class="h-4 w-4" />
							{:else}
								<Eye class="h-4 w-4" />
							{/if}
						</button>
					</div>
				</div>

				<button type="submit" class="btn btn-primary w-full rounded-[3px]!" disabled={submitting}>
					<Lock class="h-4 w-4" />
					<span>{submitting ? 'Signing in…' : 'Sign in'}</span>
				</button>
			</form>

			<div class="my-4 flex items-center gap-3 text-[11px]" style="color: var(--text-muted);">
				<div class="h-px flex-1" style="background: var(--border);"></div>
				<span>or</span>
				<div class="h-px flex-1" style="background: var(--border);"></div>
			</div>

			<button
				type="button"
				class="btn btn-secondary w-full rounded-[3px]!"
				disabled={submitting || !webAuthnSupported}
				onclick={handlePasskeySignIn}
			>
				<Fingerprint class="h-4 w-4" />
				<span>Sign in with Passkey</span>
			</button>
			{#if !webAuthnSupported}
				<p class="mt-2 text-center text-[11px]" style="color: var(--text-muted);">
					Passkeys require HTTPS in this browser.
				</p>
			{/if}

			<div
				class="mt-6 border-t pt-4 text-center text-xs"
				style="border-color: var(--border); color: var(--text-muted);"
			>
				Locked out? Reset via CLI:
				<div class="mt-1.5 flex flex-wrap justify-center gap-1.5">
					<code
						class="inline-block rounded-[3px] px-1.5 py-0.5 font-mono text-[11px]"
						style="background: var(--bg-raised); color: var(--text-secondary);"
					>
						flaron user reset-password
					</code>
					<code
						class="inline-block rounded-[3px] px-1.5 py-0.5 font-mono text-[11px]"
						style="background: var(--bg-raised); color: var(--text-secondary);"
					>
						flaron user reset-mfa
					</code>
				</div>
			</div>

		{:else if step === 'mfa_verify'}
			<div class="space-y-4">
				<div class="text-center">
					<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
						Verify your identity
					</h2>
					<p class="mt-1 text-xs" style="color: var(--text-muted);">
						{#if passkeyOnlyVerify}
							Use your registered passkey for <span class="font-mono">{pendingUsername}</span>.
						{:else if useRecoveryCode}
							Enter one single-use recovery code for <span class="font-mono">{pendingUsername}</span>.
						{:else}
							Enter the 6-digit code from your authenticator app for <span class="font-mono">{pendingUsername}</span>.
						{/if}
					</p>
				</div>

				{#if passkeyOnlyVerify}
					<button
						type="button"
						class="btn btn-primary w-full rounded-[3px]!"
						disabled={submitting}
						onclick={handleVerifyPasskey}
					>
						<Fingerprint class="h-4 w-4" />
						<span>{submitting ? 'Verifying…' : 'Verify with Passkey'}</span>
					</button>
				{:else}
					<form class="space-y-3" onsubmit={handleVerifyTotp}>
						<div>
							<label class="label sr-only" for="mfa-code-input">
								{useRecoveryCode ? 'Recovery code' : '6-digit verification code'}
							</label>
							{#if useRecoveryCode}
								<input
									id="mfa-code-input"
									type="text"
									class="input rounded-[3px]! text-center font-mono text-sm tracking-widest"
									placeholder="XXXX-XXXX"
									autocomplete="off"
									spellcheck="false"
									required
									bind:value={mfaCode}
								/>
							{:else}
								<input
									id="mfa-code-input"
									type="text"
									inputmode="numeric"
									pattern="[0-9\s\-]*"
									maxlength="7"
									autocomplete="one-time-code"
									class="input rounded-[3px]! text-center font-mono text-lg tracking-[0.25em]"
									placeholder="000000"
									required
									bind:value={mfaCode}
								/>
							{/if}
						</div>

						<button type="submit" class="btn btn-primary w-full rounded-[3px]!" disabled={submitting}>
							{submitting ? 'Verifying…' : 'Verify'}
						</button>
					</form>

					{#if hasPendingPasskey}
						<button
							type="button"
							class="btn btn-secondary w-full rounded-[3px]!"
							disabled={submitting}
							onclick={handleVerifyPasskey}
						>
							<Fingerprint class="h-4 w-4" />
							<span>Use a Passkey instead</span>
						</button>
					{/if}
				{/if}

				<div class="flex flex-col items-center gap-2 pt-1 text-xs">
					<button
						type="button"
						class="btn btn-sm btn-ghost rounded-[3px]!"
						onclick={() => {
							useRecoveryCode = !useRecoveryCode;
							mfaCode = '';
							error = '';
						}}
					>
						{useRecoveryCode
							? hasPendingTotp
								? 'Back to authenticator code'
								: 'Back to passkey verification'
							: 'Use a recovery code'}
					</button>
					<button
						type="button"
						class="btn btn-sm btn-ghost rounded-[3px]!"
						onclick={backToSignIn}
					>
						<ArrowLeft class="h-3.5 w-3.5" />
						<span>Back to sign in</span>
					</button>
				</div>
			</div>

		{:else if step === 'mfa_enroll'}
			<div class="space-y-4">
				<div
					class="flex items-start gap-2 rounded-[5px] border px-3 py-2.5 text-xs"
					style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					role="note"
				>
					<ShieldAlert class="mt-0.5 h-4 w-4 shrink-0" />
					<span>
						Your cluster requires a Passkey or Authenticator App for admin accounts. Set up one method to continue.
					</span>
				</div>

				<div
					class="grid grid-cols-2 gap-1 rounded-[3px] border p-0.5"
					style="background: var(--bg-raised); border-color: var(--border);"
					role="tablist"
					aria-label="MFA enrollment method"
				>
					<button
						type="button"
						role="tab"
						aria-selected={enrollTab === 'passkey'}
						class="inline-flex items-center justify-center gap-1 rounded-[3px] px-2 py-1.5 text-xs font-medium transition-colors"
						style={enrollTab === 'passkey'
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						onclick={() => switchEnrollTab('passkey')}
					>
						<Fingerprint class="h-3.5 w-3.5" />
						<span>Passkey</span>
					</button>
					<button
						type="button"
						role="tab"
						aria-selected={enrollTab === 'totp'}
						class="inline-flex items-center justify-center gap-1 rounded-[3px] px-2 py-1.5 text-xs font-medium transition-colors"
						style={enrollTab === 'totp'
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						onclick={() => switchEnrollTab('totp')}
					>
						<Smartphone class="h-3.5 w-3.5" />
						<span>Authenticator</span>
					</button>
				</div>

				{#if enrollTab === 'passkey'}
					<form class="space-y-3" onsubmit={handleEnrollPasskey}>
						<div>
							<label class="label text-xs" for="enroll-pk-name">Passkey Label (Optional)</label>
							<input
								id="enroll-pk-name"
								type="text"
								class="input rounded-[3px]!"
								placeholder="Work laptop or hardware key"
								bind:value={passkeyLabel}
							/>
						</div>
						<button
							type="submit"
							class="btn btn-primary w-full rounded-[3px]!"
							disabled={submitting || !webAuthnSupported}
						>
							<Fingerprint class="h-4 w-4" />
							<span>{submitting ? 'Registering…' : 'Register Passkey'}</span>
						</button>
						{#if !webAuthnSupported}
							<p class="text-center text-[11px]" style="color: var(--text-muted);">
								Passkeys require HTTPS in this browser. Switch to Authenticator App.
							</p>
						{/if}
					</form>
				{:else}
					{#if enrollTotpLoading}
						<div class="h-40 animate-pulse rounded-[5px]" style="background: var(--bg-raised);"></div>
					{:else if enrollTotp}
						<div class="flex flex-col items-center gap-3">
							<div class="rounded-[5px] border bg-white p-2" style="border-color: var(--border-strong);">
								<img src={qrDataUrl} alt="Authenticator app QR code" class="h-40 w-40" />
							</div>
							<div class="w-full space-y-1">
								<span class="label text-[11px]">Manual entry key</span>
								<div
									class="flex items-center justify-between gap-2 rounded-[3px] border px-2.5 py-1.5"
									style="background: var(--bg-inset); border-color: var(--border-strong);"
								>
									<code class="truncate font-mono text-xs" style="color: var(--text-primary);">
										{enrollTotp.secret_formatted}
									</code>
									<button
										type="button"
										class="btn btn-sm btn-ghost rounded-[3px]! px-1.5! py-1!"
										aria-label="Copy authenticator secret"
										onclick={copySecret}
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

						<form class="space-y-3" onsubmit={handleEnrollTotpConfirm}>
							<div>
								<label class="label text-xs" for="enroll-totp-code">Verification Code</label>
								<input
									id="enroll-totp-code"
									type="text"
									inputmode="numeric"
									pattern="[0-9\s\-]*"
									maxlength="7"
									autocomplete="one-time-code"
									class="input rounded-[3px]! text-center font-mono text-lg tracking-[0.25em]"
									placeholder="000000"
									required
									bind:value={enrollCode}
								/>
							</div>
							<button type="submit" class="btn btn-primary w-full rounded-[3px]!" disabled={submitting}>
								{submitting ? 'Verifying…' : 'Verify & Enable'}
							</button>
						</form>
					{:else}
						<button
							type="button"
							class="btn btn-secondary w-full rounded-[3px]!"
							onclick={startEnrollTotp}
						>
							Generate QR Code
						</button>
					{/if}
				{/if}

				<div class="text-center">
					<button type="button" class="btn btn-sm btn-ghost rounded-[3px]!" onclick={backToSignIn}>
						<ArrowLeft class="h-3.5 w-3.5" />
						<span>Back to sign in</span>
					</button>
				</div>
			</div>

		{:else if step === 'mfa_recovery_codes'}
			<div class="space-y-4">
				<div
					class="rounded-[5px] border px-3 py-2.5 text-xs"
					style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					role="alert"
				>
					Save these single-use recovery codes now — they will not be shown again.
				</div>

				<div
					class="grid grid-cols-2 gap-2 rounded-[5px] border p-3 font-mono text-xs"
					style="background: var(--bg-inset); border-color: var(--border-strong); color: var(--text-primary);"
				>
					{#each recoveryCodes as code, idx (`${code}-${idx}`)}
						<div class="rounded-[3px] px-2 py-1 text-center" style="background: var(--bg-raised);">
							{code}
						</div>
					{/each}
				</div>

				<div class="grid grid-cols-2 gap-2">
					<button
						type="button"
						class="btn btn-sm btn-secondary rounded-[3px]!"
						onclick={copyRecoveryCodes}
					>
						{#if codesCopied}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
						<span>{codesCopied ? 'Copied' : 'Copy all'}</span>
					</button>
					<button
						type="button"
						class="btn btn-sm btn-secondary rounded-[3px]!"
						onclick={downloadRecoveryCodes}
					>
						<Download class="h-3.5 w-3.5" />
						<span>Download .txt</span>
					</button>
				</div>

				<div
					class="rounded-[5px] border p-2.5"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<ToggleSwitch
						id="ack-recovery-codes"
						compact
						bind:checked={savedCodesAck}
						label="I have saved these recovery codes"
					/>
				</div>

				<button
					type="button"
					class="btn btn-primary w-full rounded-[3px]!"
					disabled={!savedCodesAck}
					onclick={finishEnrollment}
				>
					Continue to Flaron
				</button>
			</div>
		{/if}
	</div>
</div>
