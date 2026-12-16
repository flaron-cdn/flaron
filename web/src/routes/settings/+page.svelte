<script lang="ts">
	import { onMount } from 'svelte';
	import { Settings, Save, KeyRound, AlertTriangle } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes } from '$lib/format';
	import { DirtyGuard } from '$lib/components';
	import type { GlobalSettings } from '$lib/types';

	let loading = $state(true);
	let saving = $state(false);
	let rotating = $state(false);
	let original = $state<GlobalSettings | null>(null);
	let initialSnapshot = $state('');

	// All 14 live GlobalSettings fields
	let adminEmail = $state('');
	let defaultTtl = $state(300);
	let defaultMaxBodyBytes = $state(10_485_760);
	let proxyTimeoutSeconds = $state(30);
	let sessionTtlHours = $state(24);
	let adminRateLimit = $state(120);
	let authLockoutThreshold = $state(5);
	let authLockoutMinutes = $state(15);
	let speedProbeIntervalSeconds = $state(60);
	let healthCheckIntervalSeconds = $state(30);
	let metricsRollupIntervalSeconds = $state(60);
	let webrtcSessionTimeoutSeconds = $state(120);
	let fetchProxyMaxResponseBytes = $state(10_485_760);
	let acmeStaging = $state(false);

	function buildPayload(): GlobalSettings {
		return {
			admin_email: adminEmail.trim(),
			default_ttl: Number(defaultTtl) || 300,
			default_max_body_bytes: Number(defaultMaxBodyBytes) || 0,
			proxy_timeout_seconds: Number(proxyTimeoutSeconds) || 30,
			session_ttl_hours: Number(sessionTtlHours) || 24,
			admin_rate_limit: Number(adminRateLimit) || 60,
			auth_lockout_threshold: Number(authLockoutThreshold) || 5,
			auth_lockout_minutes: Number(authLockoutMinutes) || 15,
			speed_probe_interval_seconds: Number(speedProbeIntervalSeconds) || 60,
			health_check_interval_seconds: Number(healthCheckIntervalSeconds) || 30,
			metrics_rollup_interval_seconds: Number(metricsRollupIntervalSeconds) || 60,
			webrtc_session_timeout_seconds: Number(webrtcSessionTimeoutSeconds) || 120,
			fetch_proxy_max_response_bytes: Number(fetchProxyMaxResponseBytes) || 0,
			acme_staging: acmeStaging
		};
	}

	let dirty = $derived(
		initialSnapshot !== '' && JSON.stringify(buildPayload()) !== initialSnapshot
	);

	function applySettings(s: GlobalSettings) {
		original = s;
		adminEmail = s.admin_email ?? '';
		defaultTtl = s.default_ttl ?? 300;
		defaultMaxBodyBytes = s.default_max_body_bytes ?? 10_485_760;
		proxyTimeoutSeconds = s.proxy_timeout_seconds ?? 30;
		sessionTtlHours = s.session_ttl_hours ?? 24;
		adminRateLimit = s.admin_rate_limit ?? 120;
		authLockoutThreshold = s.auth_lockout_threshold ?? 5;
		authLockoutMinutes = s.auth_lockout_minutes ?? 15;
		speedProbeIntervalSeconds = s.speed_probe_interval_seconds ?? 60;
		healthCheckIntervalSeconds = s.health_check_interval_seconds ?? 30;
		metricsRollupIntervalSeconds = s.metrics_rollup_interval_seconds ?? 60;
		webrtcSessionTimeoutSeconds = s.webrtc_session_timeout_seconds ?? 120;
		fetchProxyMaxResponseBytes = s.fetch_proxy_max_response_bytes ?? 10_485_760;
		acmeStaging = Boolean(s.acme_staging);
		initialSnapshot = JSON.stringify(buildPayload());
	}

	async function loadSettings() {
		loading = true;
		try {
			const data = await api.get<GlobalSettings>('/api/v1/settings');
			applySettings(data);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load global settings');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadSettings();
	});

	async function handleSave() {
		saving = true;
		try {
			const updated = await api.put<GlobalSettings>('/api/v1/settings', buildPayload());
			applySettings(updated);
			toastStore.success('Global settings saved and hot-reloaded across the cluster.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save settings');
		} finally {
			saving = false;
		}
	}

	async function handleRotateSigningKey() {
		const ok = await confirmStore.ask({
			title: 'Rotate Admin Session Signing Key?',
			message:
				'Rotating the HMAC session signing key immediately invalidates ALL active browser admin sessions across the cluster (including yours). You will need to sign in again.',
			confirmLabel: 'Rotate Signing Key',
			danger: true,
			requireText: 'ROTATE'
		});
		if (!ok) return;

		rotating = true;
		try {
			await api.post('/api/v1/settings/rotate-session-key');
			toastStore.warning('Session signing key rotated. Redirecting to login…');
			await authStore.logout();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Key rotation failed');
		} finally {
			rotating = false;
		}
	}
</script>

<svelte:head>
	<title>Global Settings · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Global Cluster Settings</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				All 14 cluster-wide settings hot-reload live across every edge node via Raft replication.
			</p>
		</div>
		{#if authStore.isAdmin}
			<button
				type="button"
				class="btn btn-primary"
				disabled={saving || !dirty}
				onclick={handleSave}
			>
				<Save class="h-4 w-4" />
				{saving ? 'Saving…' : 'Save Settings'}
			</button>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-64 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
			<!-- Proxy, DNS & ACME -->
			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Settings class="h-4 w-4" />
						Proxy, DNS &amp; ACME Defaults
					</h2>
				</div>
				<div class="card-body space-y-4">
					<div>
						<label class="label" for="s-admin-email">Admin / ACME Contact Email</label>
						<input
							id="s-admin-email"
							type="email"
							class="input"
							placeholder="admin@example.com"
							disabled={!authStore.isAdmin}
							bind:value={adminEmail}
						/>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-default-ttl">Default DNS TTL (seconds)</label>
							<input
								id="s-default-ttl"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={defaultTtl}
							/>
						</div>
						<div>
							<label class="label" for="s-proxy-timeout">Proxy Timeout (seconds)</label>
							<input
								id="s-proxy-timeout"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={proxyTimeoutSeconds}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-max-body">Default Max Body (bytes)</label>
							<input
								id="s-max-body"
								type="number"
								min="0"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={defaultMaxBodyBytes}
							/>
							<p class="field-hint">{formatBytes(defaultMaxBodyBytes)}</p>
						</div>
						<div>
							<label class="label" for="s-fetch-max">Fetch Proxy Max Response (bytes)</label>
							<input
								id="s-fetch-max"
								type="number"
								min="0"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={fetchProxyMaxResponseBytes}
							/>
							<p class="field-hint">{formatBytes(fetchProxyMaxResponseBytes)}</p>
						</div>
					</div>

					<label class="flex cursor-pointer items-start gap-3 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
						<input
							id="s-acme-staging"
							type="checkbox"
							class="mt-0.5"
							disabled={!authStore.isAdmin}
							bind:checked={acmeStaging}
						/>
						<span>
							<span class="block text-sm font-medium">Use ACME Staging Directory</span>
							<span class="block text-xs" style="color: var(--text-muted);">
								Issue untrusted test certificates (avoid Let's Encrypt production rate limits while testing).
							</span>
						</span>
					</label>
				</div>
			</div>

			<!-- Auth, Sessions & Intervals -->
			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold">Admin Auth, Rate Limits &amp; Telemetry Intervals</h2>
				</div>
				<div class="card-body space-y-4">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-session-ttl">Session TTL (hours)</label>
							<input
								id="s-session-ttl"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={sessionTtlHours}
							/>
						</div>
						<div>
							<label class="label" for="s-admin-rl">Admin API Rate Limit (req/min)</label>
							<input
								id="s-admin-rl"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={adminRateLimit}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-lockout-thresh">Auth Lockout Threshold (failures)</label>
							<input
								id="s-lockout-thresh"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={authLockoutThreshold}
							/>
						</div>
						<div>
							<label class="label" for="s-lockout-min">Auth Lockout Duration (minutes)</label>
							<input
								id="s-lockout-min"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={authLockoutMinutes}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-hc-int">Health Check Interval (seconds)</label>
							<input
								id="s-hc-int"
								type="number"
								min="5"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={healthCheckIntervalSeconds}
							/>
						</div>
						<div>
							<label class="label" for="s-probe-int">Speed Probe Interval (seconds)</label>
							<input
								id="s-probe-int"
								type="number"
								min="5"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={speedProbeIntervalSeconds}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-metrics-int">Metrics Rollup Interval (seconds)</label>
							<input
								id="s-metrics-int"
								type="number"
								min="5"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={metricsRollupIntervalSeconds}
							/>
						</div>
						<div>
							<label class="label" for="s-webrtc-to">WebRTC Session Timeout (seconds)</label>
							<input
								id="s-webrtc-to"
								type="number"
								min="5"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={webrtcSessionTimeoutSeconds}
							/>
						</div>
					</div>
				</div>
			</div>
		</div>

		<!-- Security Action: Rotate Session Signing Key -->
		{#if authStore.isAdmin}
			<div class="card" style="border-color: var(--danger-text);">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--danger-text);">
						<AlertTriangle class="h-4 w-4" />
						Security Credentials
					</h2>
				</div>
				<div class="card-body flex flex-wrap items-center justify-between gap-4">
					<div>
						<div class="text-sm font-semibold">Rotate Session Signing Key</div>
						<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
							Generates a fresh 256-bit cryptographic signing key in Raft and immediately signs out all active browser sessions.
						</p>
					</div>
					<button
						type="button"
						class="btn btn-danger"
						disabled={rotating}
						onclick={handleRotateSigningKey}
					>
						<KeyRound class="h-4 w-4" />
						{rotating ? 'Rotating…' : 'Rotate Session Signing Key'}
					</button>
				</div>
			</div>
		{/if}

		<DirtyGuard
			{dirty}
			{saving}
			onSave={handleSave}
			onReset={() => original && applySettings(original)}
		/>
	{/if}
</div>
