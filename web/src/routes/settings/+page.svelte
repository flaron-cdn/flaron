<script lang="ts">
	import { onMount } from 'svelte';
	import { Settings, Save, KeyRound, AlertTriangle, Shield } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DirtyGuard,
		DurationInput,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		ToggleSwitch
	} from '$lib/components';
	import type { SectionTabItem, SelectOption } from '$lib/components';
	import type { GlobalSettings, OriginTLSVerifyMode, TriState } from '$lib/types';

	const ADMIN_TABS: SectionTabItem[] = [
		{ id: 'settings', label: 'Cluster Settings', href: '/settings' },
		{ id: 'users', label: 'Users & API Keys', href: '/users' },
		{ id: 'audit', label: 'Audit Log', href: '/audit' }
	];

	const ORIGIN_TLS_DEFAULT_OPTIONS: SelectOption[] = [
		{
			value: '',
			label: 'System Default (Strict / Env Fallback)',
			description: 'Strict X.509 verification unless a node carries legacy FLARON_ORIGIN_TLS_INSECURE=true.'
		},
		{
			value: 'strict',
			label: 'Strict (Recommended)',
			description: 'Enforce X.509 + SNI verification globally across all origins (overrides host env fallback).'
		},
		{
			value: 'permissive_warn',
			label: 'Permissive (Log & Capture CAs)',
			description: 'Allow untrusted origin certs globally while recording issuers under Trusted Origin CAs.'
		},
		{
			value: 'insecure',
			label: 'Insecure (Skip Verification — Dev Only)',
			description: 'Disable origin TLS verification cluster-wide unless overridden per origin.'
		}
	];

	const TRISTATE_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Default (Enabled / Host Fallback)', description: 'Enabled unless disabled via legacy host env' },
		{ value: 'enabled', label: 'Enabled Cluster-Wide', description: 'Enabled across all edge nodes unless overridden per node' },
		{ value: 'disabled', label: 'Disabled Cluster-Wide', description: 'Kill switch across all edge nodes' }
	];

	let loading = $state(true);
	let saving = $state(false);
	let rotating = $state(false);
	let featuresOpen = $state(false);
	let advancedOpen = $state(false);
	let original = $state<GlobalSettings | null>(null);
	let initialSnapshot = $state('');

	// All 14 existing + 8 new GlobalSettings fields preserved 100%
	let adminEmail = $state('');
	let defaultTtl = $state(300);
	let defaultMaxBodyBytes = $state(0);
	let proxyTimeoutSeconds = $state(30);
	let sessionTtlHours = $state(4);
	let adminRateLimit = $state(300);
	let authLockoutThreshold = $state(10);
	let authLockoutMinutes = $state(15);
	let speedProbeIntervalSeconds = $state(60);
	let healthCheckIntervalSeconds = $state(30);
	let metricsRollupIntervalSeconds = $state(60);
	let webrtcSessionTimeoutSeconds = $state(120);
	let fetchProxyMaxResponseBytes = $state(0);
	let acmeStaging = $state(false);

	// New Cluster Granularity fields (#322)
	let defaultOriginTlsVerifyMode = $state<string>('');
	let adminHost = $state('');
	let nsDomain = $state('');
	let probeHost = $state('');
	let fetchProxyAllowedHostsText = $state('');
	let geodnsHealthCheckEnabled = $state<string>('');
	let proxyCacheEnabled = $state<string>('');
	let probeInjectEnabled = $state<string>('');
	let defaultCometCacheMaxBytes = $state(0);
	let torExitListEnabled = $state<string>('');
	let torExitListUrl = $state('');
	let adminRequireMfa = $state(false);
	let geodnsDynaTtl = $state(0);
	let geodnsMaxIpsPerFamily = $state(0);

	function buildPayload(): GlobalSettings {
		return {
			admin_email: adminEmail.trim(),
			default_ttl: Number(defaultTtl) || 300,
			default_max_body_bytes: Math.max(0, Number(defaultMaxBodyBytes) || 0),
			proxy_timeout_seconds: Number(proxyTimeoutSeconds) || 30,
			session_ttl_hours: Number(sessionTtlHours) || 4,
			admin_rate_limit: Number(adminRateLimit) || 300,
			auth_lockout_threshold: Number(authLockoutThreshold) || 10,
			auth_lockout_minutes: Number(authLockoutMinutes) || 15,
			speed_probe_interval_seconds: Number(speedProbeIntervalSeconds) || 60,
			health_check_interval_seconds: Number(healthCheckIntervalSeconds) || 30,
			metrics_rollup_interval_seconds: Number(metricsRollupIntervalSeconds) || 60,
			webrtc_session_timeout_seconds: Number(webrtcSessionTimeoutSeconds) || 120,
			fetch_proxy_max_response_bytes: Math.max(0, Number(fetchProxyMaxResponseBytes) || 0),
			acme_staging: acmeStaging,
			default_origin_tls_verify_mode: defaultOriginTlsVerifyMode as OriginTLSVerifyMode,
			admin_host: adminHost.trim(),
			ns_domain: nsDomain.trim(),
			probe_host: probeHost.trim(),
			fetch_proxy_allowed_hosts: splitLinesOrCommas(fetchProxyAllowedHostsText),
			geodns_health_check_enabled: geodnsHealthCheckEnabled as TriState,
			proxy_cache_enabled: proxyCacheEnabled as TriState,
			probe_inject_enabled: probeInjectEnabled as TriState,
			default_comet_cache_max_bytes: Math.max(0, Number(defaultCometCacheMaxBytes) || 0),
			tor_exit_list_enabled: torExitListEnabled as TriState,
			tor_exit_list_url: torExitListUrl.trim(),
			admin_require_mfa: adminRequireMfa,
			geodns_dyna_ttl: Math.max(0, Math.trunc(Number(geodnsDynaTtl) || 0)),
			geodns_max_ips_per_family: Math.max(0, Math.min(4, Math.trunc(Number(geodnsMaxIpsPerFamily) || 0)))
		};
	}

	let dirty = $derived(
		initialSnapshot !== '' && JSON.stringify(buildPayload()) !== initialSnapshot
	);

	let featuresSummary = $derived.by(() => {
		const parts: string[] = [];
		const hosts = splitLinesOrCommas(fetchProxyAllowedHostsText);
		if (hosts.length > 0) parts.push(`${hosts.length} fetch host(s)`);
		if (probeHost.trim()) parts.push(`Probe: ${probeHost.trim()}`);
		if (proxyCacheEnabled === 'disabled') parts.push('Cache Off');
		if (geodnsHealthCheckEnabled === 'disabled') parts.push('GeoDNS HC Off');
		if (probeInjectEnabled === 'disabled') parts.push('RUM Inject Off');
		if (torExitListEnabled === 'disabled') parts.push('Tor Exit List Off');
		if (defaultCometCacheMaxBytes > 0) parts.push(`Comet ${formatBytes(defaultCometCacheMaxBytes)}`);
		if (geodnsDynaTtl > 0 || geodnsMaxIpsPerFamily > 0) {
			const ttlLabel = geodnsDynaTtl > 0 ? `${geodnsDynaTtl}s` : '60s';
			const ipsLabel = geodnsMaxIpsPerFamily > 0 ? geodnsMaxIpsPerFamily : 2;
			parts.push(`DYNA ${ttlLabel} · ${ipsLabel} IP${ipsLabel === 1 ? '' : 's'}/family`);
		}
		return parts.length > 0 ? parts.join(' · ') : 'All defaults active';
	});

	function applySettings(s: GlobalSettings) {
		original = s;
		adminEmail = s.admin_email ?? '';
		defaultTtl = s.default_ttl || 300;
		defaultMaxBodyBytes = s.default_max_body_bytes ?? 0;
		proxyTimeoutSeconds = s.proxy_timeout_seconds || 30;
		sessionTtlHours = s.session_ttl_hours || 4;
		adminRateLimit = s.admin_rate_limit || 300;
		authLockoutThreshold = s.auth_lockout_threshold || 10;
		authLockoutMinutes = s.auth_lockout_minutes || 15;
		speedProbeIntervalSeconds = s.speed_probe_interval_seconds || 60;
		healthCheckIntervalSeconds = s.health_check_interval_seconds || 30;
		metricsRollupIntervalSeconds = s.metrics_rollup_interval_seconds || 60;
		webrtcSessionTimeoutSeconds = s.webrtc_session_timeout_seconds || 120;
		fetchProxyMaxResponseBytes = s.fetch_proxy_max_response_bytes ?? 0;
		acmeStaging = Boolean(s.acme_staging);
		defaultOriginTlsVerifyMode = s.default_origin_tls_verify_mode ?? '';
		adminHost = s.admin_host ?? '';
		nsDomain = s.ns_domain ?? '';
		probeHost = s.probe_host ?? '';
		fetchProxyAllowedHostsText = joinLines(s.fetch_proxy_allowed_hosts);
		geodnsHealthCheckEnabled = s.geodns_health_check_enabled ?? '';
		proxyCacheEnabled = s.proxy_cache_enabled ?? '';
		probeInjectEnabled = s.probe_inject_enabled ?? '';
		defaultCometCacheMaxBytes = s.default_comet_cache_max_bytes ?? 0;
		torExitListEnabled = s.tor_exit_list_enabled ?? '';
		torExitListUrl = s.tor_exit_list_url ?? '';
		adminRequireMfa = Boolean(s.admin_require_mfa);
		geodnsDynaTtl = s.geodns_dyna_ttl ?? 0;
		geodnsMaxIpsPerFamily = s.geodns_max_ips_per_family ?? 0;
		initialSnapshot = JSON.stringify(buildPayload());
	}

	async function loadSettings() {
		loading = true;
		try {
			const data = await api.get<GlobalSettings>('/api/v1/settings');
			applySettings(data);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load cluster settings');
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
			toastStore.success('Cluster settings saved and applied live across all edge nodes.');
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
				'Rotating the signing key immediately signs out ALL active browser admin sessions across the cluster (including yours). You will need to sign in again.',
			confirmLabel: 'Rotate Signing Key',
			danger: true,
			requireText: 'ROTATE'
		});
		if (!ok) return;

		rotating = true;
		try {
			await api.post('/api/v1/settings/rotate-session-key');
			toastStore.warning('Session signing key rotated. Redirecting to sign in…');
			await authStore.logout();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Key rotation failed');
		} finally {
			rotating = false;
		}
	}
</script>

<svelte:head>
	<title>Cluster Settings · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Settings & Access"
		subtitle="Cluster-wide defaults inherited by origins, sites, DNS zones, and edge nodes (overridable per entity)."
	>
		{#snippet badges()}
			<Badge variant="neutral">Cluster-Wide</Badge>
			{#if !loading && acmeStaging}
				<Badge variant="warning" dot>ACME Staging Active</Badge>
			{/if}
			{#if !loading && defaultOriginTlsVerifyMode === 'insecure'}
				<Badge variant="danger" dot>Origin TLS: Insecure</Badge>
			{:else if !loading && defaultOriginTlsVerifyMode === 'permissive_warn'}
				<Badge variant="warning" dot>Origin TLS: Permissive</Badge>
			{/if}
		{/snippet}
		{#snippet actions()}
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
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={ADMIN_TABS} activeId="settings" ariaLabel="Settings and Access sections" />

	{#if loading}
		<div class="card p-6">
			<div class="h-64 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else}
		{#if acmeStaging}
			<div
				class="flex items-center gap-2.5 rounded-xl border px-4 py-3 text-xs font-medium"
				style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
				role="alert"
			>
				<AlertTriangle class="h-4 w-4 shrink-0" />
				<span>
					ACME Staging Mode is enabled cluster-wide. Newly issued TLS certificates will not be trusted by browsers — turn this off for production or test staging on a single site under Sites → Routing.
				</span>
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
			<!-- Card 1: Core Cluster Defaults -->
			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Settings class="h-4 w-4" />
						Core Cluster Defaults
					</h2>
				</div>
				<div class="card-body space-y-4">
					<div>
						<label class="label" for="s-admin-email">Administrator / ACME Email</label>
						<input
							id="s-admin-email"
							type="email"
							class="input"
							placeholder="admin@example.com"
							disabled={!authStore.isAdmin}
							bind:value={adminEmail}
						/>
						<p class="field-hint">Used for Let's Encrypt TLS certificate registration and renewal notices (takes precedence over host env).</p>
					</div>

					<div>
						<label class="label" for="s-origin-tls-mode">Default Origin TLS Verification</label>
						<FilterableSelect
							id="s-origin-tls-mode"
							options={ORIGIN_TLS_DEFAULT_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={defaultOriginTlsVerifyMode}
						/>
						<p class="field-hint">
							Default policy for HTTPS backends. Individual origins can override this under
							<a href="/origins" class="underline" style="color: var(--accent-text);">Backend Origins</a>.
						</p>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<DurationInput
							id="s-default-ttl"
							label="Default DNS TTL"
							defaultUnit="m"
							min={1}
							disabled={!authStore.isAdmin}
							bind:value={defaultTtl}
						/>
						<DurationInput
							id="s-proxy-timeout"
							label="Upstream Proxy Timeout"
							defaultUnit="s"
							min={1}
							disabled={!authStore.isAdmin}
							bind:value={proxyTimeoutSeconds}
						/>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-ns-domain">Default Nameserver Domain</label>
							<input
								id="s-ns-domain"
								class="input font-mono"
								placeholder="dns.example.com"
								disabled={!authStore.isAdmin}
								bind:value={nsDomain}
							/>
							<p class="field-hint">Generates default ns1..ns4.&lt;domain&gt; on new DNS zones.</p>
						</div>
						<ByteInput
							id="s-max-body"
							label="Default Max Request Body Size"
							defaultUnit="MiB"
							allowZeroDefault
							hint="0 = unlimited (overridable per origin or site)."
							disabled={!authStore.isAdmin}
							bind:value={defaultMaxBodyBytes}
						/>
					</div>

					<ToggleSwitch
						id="s-acme-staging"
						label="Use ACME Staging Directory (Cluster Default)"
						description="Issue untrusted test certificates by default. Individual sites can override this on their Routing tab."
						tone="danger"
						disabled={!authStore.isAdmin}
						bind:checked={acmeStaging}
					/>
				</div>
			</div>

			<!-- Card 2: Admin Security -->
			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Shield class="h-4 w-4" />
						Admin Security &amp; Sessions
					</h2>
				</div>
				<div class="card-body space-y-4">
					<div>
						<label class="label" for="s-admin-host">Admin UI Hostname</label>
						<input
							id="s-admin-host"
							class="input font-mono"
							placeholder="admin.example.com"
							disabled={!authStore.isAdmin}
							bind:value={adminHost}
						/>
						<p class="field-hint">Cluster-wide hostname serving this Admin UI across all edge nodes (replaces per-host env duplication).</p>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="s-session-ttl">Session Lifetime (hours)</label>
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
							<label class="label" for="s-lockout-thresh">Failed Login Lockout Threshold</label>
							<input
								id="s-lockout-thresh"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={authLockoutThreshold}
							/>
							<p class="field-hint">Consecutive failures before temporary lockout.</p>
						</div>
						<div>
							<label class="label" for="s-lockout-min">Lockout Duration (minutes)</label>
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

					<div
						class="space-y-2.5 rounded-[5px] border p-3"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<ToggleSwitch
							id="s-admin-require-mfa"
							compact
							disabled={!authStore.isAdmin}
							bind:checked={adminRequireMfa}
							label="Require Passkey or TOTP MFA for Admin accounts"
							description="Admin users without a Passkey or Authenticator App will be guided to enroll one on their next sign-in."
						/>
						{#if adminRequireMfa && !authStore.hasMFA}
							<div
								class="rounded-[5px] border px-3 py-2 text-xs"
								style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
								role="note"
							>
								Your own account does not have a Passkey or Authenticator App yet.
								<a href="/account" class="font-semibold underline">Set up MFA in Account Security</a>
								before saving or on your next sign-in.
							</div>
						{/if}
					</div>
				</div>
			</div>
		</div>

		<!-- Edge Feature Defaults & Fetch Proxy Policy -->
		<CollapsibleSection
			title="Cluster Feature Defaults & Fetch Proxy"
			subtitle="Cluster-wide kill switches for edge cache, GeoDNS health failover, RUM injection, Tor exit-node detection, probe hostname, fetch proxy host allowlist, and default Comet disk cache quota."
			summary={featuresSummary}
			bind:open={featuresOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<div>
						<label class="label" for="s-proxy-cache">Edge Proxy Cache</label>
						<FilterableSelect
							id="s-proxy-cache"
							options={TRISTATE_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={proxyCacheEnabled}
						/>
						<p class="field-hint">Overridable per edge node under Edge Nodes.</p>
					</div>
					<div>
						<label class="label" for="s-geodns-hc">GeoDNS Health-Aware Failover</label>
						<FilterableSelect
							id="s-geodns-hc"
							options={TRISTATE_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={geodnsHealthCheckEnabled}
						/>
						<p class="field-hint">Automatically route around unhealthy PoPs in DNS answers.</p>
					</div>
					<div>
						<label class="label" for="s-probe-inject">Allow RUM Script Injection</label>
						<FilterableSelect
							id="s-probe-inject"
							options={TRISTATE_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={probeInjectEnabled}
						/>
						<p class="field-hint">Master cluster toggle for per-site RUM probe injection.</p>
					</div>
					<div>
						<label class="label" for="s-tor-exit-list">Tor Exit-Node Detection</label>
						<FilterableSelect
							id="s-tor-exit-list"
							options={TRISTATE_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={torExitListEnabled}
						/>
						<p class="field-hint">Syncs the public Tor exit list across PoPs for Shield Tor policies.</p>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 border-t pt-4 sm:grid-cols-2" style="border-color: var(--border);">
					<div>
						<label class="label" for="s-geodns-dyna-ttl">GeoDNS DYNA TTL (seconds)</label>
						<input
							id="s-geodns-dyna-ttl"
							type="number"
							min="0"
							max="3600"
							class="input rounded-[3px]! font-mono"
							placeholder="60"
							disabled={!authStore.isAdmin}
							bind:value={geodnsDynaTtl}
						/>
						<p class="field-hint">
							DNS TTL for dynamic GeoDNS (DYNA) answers. 0 = default (60s), or 10–3600 seconds. Lower values speed up drain failover during hitless rollouts.
						</p>
					</div>

					<div>
						<span class="label" id="s-geodns-ips-label">Co-located Failover IPs per Family</span>
						<div
							class="grid grid-cols-4 gap-1 rounded-[3px] border p-0.5"
							style="background: var(--bg-raised); border-color: var(--border);"
							role="radiogroup"
							aria-labelledby="s-geodns-ips-label"
						>
							{#each [1, 2, 3, 4] as count (count)}
								{@const active = (geodnsMaxIpsPerFamily > 0 ? geodnsMaxIpsPerFamily : 2) === count}
								<button
									type="button"
									role="radio"
									aria-checked={active}
									disabled={!authStore.isAdmin}
									class="rounded-[3px] px-2 py-1.5 font-mono text-xs font-medium transition-colors disabled:opacity-55"
									style={active
										? 'background: var(--accent); color: var(--on-accent);'
										: 'color: var(--text-secondary);'}
									onclick={() => (geodnsMaxIpsPerFamily = count)}
								>
									{count}
								</button>
							{/each}
						</div>
						<p class="field-hint">
							Maximum healthy A / AAAA IPs returned per metro so clients fail over seamlessly while an edge drains.
						</p>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 lg:grid-cols-3">
					<div>
						<label class="label" for="s-probe-host">Custom RUM Probe Hostname (Optional)</label>
						<input
							id="s-probe-host"
							class="input rounded-[3px]! font-mono"
							placeholder="Leave blank for built-in /.edge/probe.js"
							disabled={!authStore.isAdmin}
							bind:value={probeHost}
						/>
						<p class="field-hint">Leave empty to serve the built-in same-origin /.edge/probe.js script (no CSP changes required). Set a hostname (e.g. probe.example.com) only to override with an external probe host.</p>
					</div>
					<ByteInput
						id="s-fetch-max"
						label="Fetch Proxy Max Response Size"
						defaultUnit="MiB"
						allowZeroDefault
						hint="0 = default ceiling. API keys and Flares can further narrow this limit."
						disabled={!authStore.isAdmin}
						bind:value={fetchProxyMaxResponseBytes}
					/>
					<ByteInput
						id="s-comet-max"
						label="Default Comet Disk Cache Quota (Per Node)"
						defaultUnit="GiB"
						allowZeroDefault
						hint="0 = host env / default. Overridable per edge node under Edge Nodes."
						disabled={!authStore.isAdmin}
						bind:value={defaultCometCacheMaxBytes}
					/>
				</div>

				<div>
					<label class="label" for="s-fetch-hosts">Fetch Proxy Allowed Hosts</label>
					<textarea
						id="s-fetch-hosts"
						rows="3"
						class="textarea font-mono text-xs"
						placeholder="api.example.com&#10;*.cdn.example.com"
						disabled={!authStore.isAdmin}
						bind:value={fetchProxyAllowedHostsText}
					></textarea>
					<p class="field-hint">
						One hostname or wildcard pattern per line or comma-separated. Leave empty to fall back to host env; applied live across all edge nodes and redirect hops.
					</p>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Advanced System Intervals & Feeds -->
		<CollapsibleSection
			title="Advanced System Intervals & Feeds"
			subtitle="Background health check cadence, speed probes, analytics rollup interval, WebRTC timeouts, and Tor exit-list feed URL."
			summary="Health {healthCheckIntervalSeconds}s · Rollup {metricsRollupIntervalSeconds}s{torExitListUrl.trim() ? ' · Custom Tor feed' : ''}"
			bind:open={advancedOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<DurationInput
						id="s-hc-int"
						label="Health Check Interval"
						defaultUnit="s"
						min={5}
						disabled={!authStore.isAdmin}
						bind:value={healthCheckIntervalSeconds}
					/>
					<DurationInput
						id="s-probe-int"
						label="Speed Probe Interval"
						defaultUnit="s"
						min={5}
						disabled={!authStore.isAdmin}
						bind:value={speedProbeIntervalSeconds}
					/>
					<DurationInput
						id="s-metrics-int"
						label="Metrics Rollup Interval"
						defaultUnit="s"
						min={5}
						disabled={!authStore.isAdmin}
						bind:value={metricsRollupIntervalSeconds}
					/>
					<DurationInput
						id="s-webrtc-to"
						label="WebRTC Session Timeout"
						defaultUnit="s"
						min={5}
						disabled={!authStore.isAdmin}
						bind:value={webrtcSessionTimeoutSeconds}
					/>
				</div>
				<div class="border-t pt-4" style="border-color: var(--border);">
					<label class="label" for="s-tor-exit-url">Tor Exit List URL</label>
					<input
						id="s-tor-exit-url"
						type="url"
						class="input font-mono text-xs"
						placeholder="https://check.torproject.org/torbulkexitlist"
						disabled={!authStore.isAdmin}
						bind:value={torExitListUrl}
					/>
					<p class="field-hint">
						Leave blank to use the official Tor Project bulk exit list feed. Must be an HTTPS URL returning one IP per line.
					</p>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Danger Zone: Rotate Session Signing Key -->
		{#if authStore.isAdmin}
			<div class="card" style="border-color: var(--danger-text);">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--danger-text);">
						<AlertTriangle class="h-4 w-4" />
						Danger Zone
					</h2>
				</div>
				<div class="card-body flex flex-wrap items-center justify-between gap-4">
					<div>
						<div class="text-sm font-semibold">Rotate Session Signing Key</div>
						<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
							Generates a fresh cryptographic signing key across the cluster and immediately signs out all active browser sessions.
						</p>
					</div>
					<button
						type="button"
						class="btn btn-danger"
						disabled={rotating}
						onclick={handleRotateSigningKey}
					>
						<KeyRound class="h-4 w-4" />
						{rotating ? 'Rotating…' : 'Rotate Signing Key'}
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
