<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Plus, Trash2, Save, Info } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import {
		formatBytes,
		formatDateTime,
		formatNodeRegion,
		joinLines,
		splitLinesOrCommas
	} from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DirtyGuard,
		DurationInput,
		FilterableMultiSelect,
		FilterableSelect,
		SovereigntyPolicyEditor,
		ToggleSwitch,
		type SelectOption
	} from '$lib/components';
	import type {
		ACMEChallengeMode,
		DomainConfig,
		EdgeNode,
		EdgeSovereigntyPolicy,
		ExtraPort,
		OriginServer,
		SecurityHeadersConfig,
		SovereigntyPolicyGroup,
		TriState
	} from '$lib/types';
	import EdgeCORSSection from '../components/EdgeCORSSection.svelte';

	interface Props {
		domain: DomainConfig;
		origins: OriginServer[];
		edges: EdgeNode[];
		onSaved: (updated: DomainConfig) => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { domain, origins, edges, onSaved, onDirtyChange }: Props = $props();

	let saving = $state(false);
	let error = $state('');
	let advancedOpen = $state(false);
	let redirectTlsOpen = $state(false);
	let sovereigntyOpen = $state(false);
	let secHeadersOpen = $state(false);

	// Edge Sovereignty state
	let sovereigntyGroups = $state<SovereigntyPolicyGroup[]>([]);
	let sovereigntyPolicy = $state<EdgeSovereigntyPolicy | null>(null);
	let sovereigntyGroupId = $state('');
	let sovereigntyForceEmpty = $state(false);
	let sovereigntyBlocked = $state(false);

	let isRedirect = $state(false);
	let origin = $state('');
	let redirectTo = $state('');
	let redirectStatus = $state('301');
	let websocket = $state(false);
	let ipv6Preferred = $state(false);
	let cacheEnabled = $state(false);
	let probeInject = $state(false);
	let probeExcludesText = $state('');
	let maxBodyBytes = $state(0);
	let proxyTimeoutSeconds = $state(0);
	let acmeStaging = $state<TriState>('');
	let acmeChallengeMode = $state<ACMEChallengeMode>('');
	let acmeHttp01Passthrough = $state(false);
	let acmeHttp01Port = $state(0);
	let allowedEdges = $state<string[]>([]);
	let extraPorts = $state<ExtraPort[]>([]);
	let hcPath = $state('');
	let hcInterval = $state(30);
	let hcTimeout = $state(5);
	let hcFailures = $state(3);

	// Security Headers Policy
	let shEnabled = $state<TriState>('');
	let shHstsMaxAge = $state(0);
	let shHstsSubdomains = $state<TriState>('');
	let shHstsPreload = $state<TriState>('');
	let shXFrame = $state('');
	let shReferrer = $state('');
	let shNosniff = $state<TriState>('');

	let initialSnapshot = $state('');

	const REDIRECT_STATUS_OPTIONS: SelectOption[] = [
		{ value: '301', label: '301 Moved Permanently' },
		{ value: '302', label: '302 Found (Temporary)' },
		{ value: '307', label: '307 Temporary Redirect (Preserve Method)' },
		{ value: '308', label: '308 Permanent Redirect (Preserve Method)' }
	];

	const PROTOCOL_OPTIONS: SelectOption[] = [
		{ value: 'https', label: 'HTTPS' },
		{ value: 'http', label: 'HTTP' }
	];

	const ACME_STAGING_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit Cluster Default', description: 'Follow global Cluster Settings ACME mode' },
		{ value: 'disabled', label: 'Production Let\'s Encrypt', description: 'Issue publicly trusted TLS certificates' },
		{ value: 'enabled', label: 'Staging Let\'s Encrypt (Testing)', description: 'Untrusted test certs — avoids production rate limits' }
	];

	let isWildcardDomain = $derived(Boolean(domain.wildcard || domain.domain.startsWith('*.')));

	let acmeChallengeOptions = $derived<SelectOption[]>([
		{
			value: '',
			label: 'Automatic (Recommended)',
			description: 'DNS if on Flaron, else HTTP on port 80.'
		},
		{
			value: 'dns01',
			label: 'DNS Verification (Flaron DNS)',
			description: 'Via DNS TXT record. Required for wildcards.'
		},
		{
			value: 'http01',
			label: 'HTTP Verification (External DNS)',
			description: isWildcardDomain
				? 'Unavailable for wildcard domains.'
				: 'Via port 80 on Flaron. Exact hosts only.',
			disabled: isWildcardDomain
		}
	]);

	let acmeChallengeHint = $derived(
		isWildcardDomain
			? 'Wildcard certificates require DNS verification.'
			: 'Automatic picks DNS when hosted on Flaron, or HTTP over port 80 when DNS is elsewhere.'
	);

	let redirectTlsSummary = $derived.by(() => {
		const parts: string[] = [];
		if (acmeStaging === 'enabled') parts.push('ACME Staging');
		else if (acmeStaging === 'disabled') parts.push('ACME Prod');
		else parts.push('Cluster default CA');
		if (acmeChallengeMode === 'http01') parts.push('HTTP verification');
		else if (acmeChallengeMode === 'dns01') parts.push('DNS verification');
		return parts.join(' · ');
	});

	const TRISTATE_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit / Default' },
		{ value: 'enabled', label: 'Enabled' },
		{ value: 'disabled', label: 'Disabled' }
	];

	const X_FRAME_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Default / Do not override' },
		{ value: 'DENY', label: 'DENY', description: 'Prevent framing on all origins' },
		{ value: 'SAMEORIGIN', label: 'SAMEORIGIN', description: 'Allow framing only on the same origin' }
	];

	const REFERRER_POLICY_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Default / Do not override' },
		{ value: 'strict-origin-when-cross-origin', label: 'strict-origin-when-cross-origin (Recommended)' },
		{ value: 'no-referrer', label: 'no-referrer' },
		{ value: 'same-origin', label: 'same-origin' },
		{ value: 'origin-when-cross-origin', label: 'origin-when-cross-origin' }
	];

	let originOptions = $derived<SelectOption[]>(
		origins.map((o) => ({
			value: o.name,
			label: o.name,
			description: `${o.tls ? 'HTTPS' : 'HTTP'} · ${o.address}:${o.port || (o.tls ? 443 : 80)}`
		}))
	);

	let edgeOptions = $derived<SelectOption[]>(
		edges.map((e) => {
			const reg = formatNodeRegion(e);
			return {
				value: e.id,
				label: e.id,
				description: reg !== '—' ? reg : undefined
			};
		})
	);

	function buildSecurityHeadersPayload(): SecurityHeadersConfig | null {
		const hasAny =
			shEnabled !== '' ||
			Number(shHstsMaxAge) > 0 ||
			shHstsSubdomains !== '' ||
			shHstsPreload !== '' ||
			shXFrame.trim() !== '' ||
			shReferrer.trim() !== '' ||
			shNosniff !== '';
		if (!hasAny) return null;
		return {
			enabled: shEnabled || undefined,
			hsts_max_age_seconds: Number(shHstsMaxAge) || 0,
			hsts_include_subdomains: shHstsSubdomains || undefined,
			hsts_preload: shHstsPreload || undefined,
			x_frame_options: shXFrame.trim() || undefined,
			referrer_policy: shReferrer.trim() || undefined,
			nosniff: shNosniff || undefined
		};
	}

	function serializeForm(): string {
		return JSON.stringify({
			isRedirect,
			origin: origin.trim(),
			redirectTo: redirectTo.trim(),
			redirectStatus: Number(redirectStatus),
			websocket,
			ipv6Preferred,
			cacheEnabled,
			probeInject,
			probeExcludes: splitLinesOrCommas(probeExcludesText),
			maxBodyBytes: Number(maxBodyBytes) || 0,
			proxyTimeoutSeconds: Number(proxyTimeoutSeconds) || 0,
			acmeStaging,
			acmeChallengeMode: acmeChallengeMode === 'auto' ? '' : acmeChallengeMode,
			acmeHttp01Passthrough,
			acmeHttp01Port: Number(acmeHttp01Port) || 0,
			allowedEdges: [...allowedEdges].sort(),
			sovereigntyPolicy,
			sovereigntyGroupId: sovereigntyGroupId.trim(),
			extraPorts: extraPorts.map((p) => ({
				port: Number(p.port) || 0,
				origin_port: Number(p.origin_port) || 0,
				protocol: p.protocol || 'https'
			})),
			hcPath: hcPath.trim(),
			hcInterval: Number(hcInterval) || 30,
			hcTimeout: Number(hcTimeout) || 5,
			hcFailures: Number(hcFailures) || 3,
			securityHeaders: buildSecurityHeadersPayload()
		});
	}

	function hydrate(d: DomainConfig) {
		isRedirect = Boolean(d.redirect_to);
		origin = d.origin ?? '';
		redirectTo = d.redirect_to ?? '';
		redirectStatus = String(d.redirect_status || 301);
		websocket = Boolean(d.websocket);
		ipv6Preferred = Boolean(d.ipv6_preferred);
		cacheEnabled = Boolean(d.cache_enabled);
		probeInject = Boolean(d.probe_inject);
		probeExcludesText = joinLines(d.probe_inject_exclude_prefixes);
		maxBodyBytes = d.max_body_bytes ?? 0;
		proxyTimeoutSeconds = d.proxy_timeout_seconds ?? 0;
		acmeStaging = (d.acme_staging as TriState) ?? '';
		acmeChallengeMode = d.acme_challenge_mode === 'auto' ? '' : ((d.acme_challenge_mode as ACMEChallengeMode) ?? '');
		acmeHttp01Passthrough = Boolean(d.acme_http01_passthrough);
		acmeHttp01Port = d.acme_http01_port ?? 0;
		allowedEdges = [...(d.allowed_edges ?? [])];
		sovereigntyGroupId = d.sovereignty_group_id ?? '';
		sovereigntyPolicy = d.sovereignty ? { ...d.sovereignty } : null;
		sovereigntyForceEmpty = false;
		sovereigntyOpen = Boolean(
			d.sovereignty_group_id ||
				(d.sovereignty && d.sovereignty.mode) ||
				(d.allowed_edges && d.allowed_edges.length > 0)
		);
		extraPorts = (d.extra_ports ?? []).map((ep) => ({
			port: ep.port,
			origin_port: ep.origin_port ?? 0,
			protocol: ep.protocol || 'https'
		}));
		hcPath = d.health_check?.path ?? '';
		hcInterval = d.health_check?.interval_seconds ?? 30;
		hcTimeout = d.health_check?.timeout_seconds ?? 5;
		hcFailures = d.health_check?.failure_threshold ?? 3;

		const sh = d.security_headers;
		shEnabled = (sh?.enabled as TriState) ?? '';
		shHstsMaxAge = sh?.hsts_max_age_seconds ?? 0;
		shHstsSubdomains = (sh?.hsts_include_subdomains as TriState) ?? '';
		shHstsPreload = (sh?.hsts_preload as TriState) ?? '';
		shXFrame = sh?.x_frame_options ?? '';
		shReferrer = sh?.referrer_policy ?? '';
		shNosniff = (sh?.nosniff as TriState) ?? '';

		error = '';
		initialSnapshot = serializeForm();
	}

	onMount(() => {
		api
			.get<SovereigntyPolicyGroup[]>('/api/v1/sovereignty/groups')
			.then((res) => {
				sovereigntyGroups = Array.isArray(res) ? res : [];
			})
			.catch(() => {
				sovereigntyGroups = [];
			});
	});

	$effect(() => {
		const d = domain;
		untrack(() => hydrate(d));
	});

	let dirty = $derived(initialSnapshot !== '' && serializeForm() !== initialSnapshot);

	$effect(() => {
		onDirtyChange?.(dirty);
	});

	let hasExplicitSovereignty = $derived(
		Boolean(sovereigntyGroupId.trim() || (sovereigntyPolicy && sovereigntyPolicy.mode))
	);

	let sovereigntySummary = $derived.by(() => {
		if (sovereigntyGroupId.trim()) {
			const g = sovereigntyGroups.find((x) => x.id === sovereigntyGroupId.trim());
			return g
				? `Group: ${g.name} (${g.compliant_count}/${g.total_nodes} PoPs)`
				: `Group: ${sovereigntyGroupId}`;
		}
		if (sovereigntyPolicy?.mode === 'allow') return 'Custom Allow Rule';
		if (sovereigntyPolicy?.mode === 'deny') return 'Custom Exclude (Deny) Rule';
		if (sovereigntyPolicy?.mode === 'unrestricted') return 'Explicitly Unrestricted';
		if (allowedEdges.length > 0) return `Legacy: ${allowedEdges.length} pinned edge(s)`;
		const eff = domain.effective_sovereignty;
		if (eff && eff.source !== 'unrestricted') {
			return `${eff.source_label} · ${eff.compliant_count}/${eff.total_nodes} PoPs`;
		}
		return 'Inherit (Unrestricted)';
	});

	let advancedSummary = $derived.by(() => {
		const parts: string[] = [];
		parts.push(maxBodyBytes > 0 ? `Max body ${formatBytes(maxBodyBytes)}` : 'Default body limit');
		if (proxyTimeoutSeconds > 0) parts.push(`Timeout ${proxyTimeoutSeconds}s`);
		if (acmeStaging === 'enabled') parts.push('ACME Staging');
		else if (acmeStaging === 'disabled') parts.push('ACME Prod');
		if (acmeChallengeMode === 'http01') parts.push('HTTP verification');
		else if (acmeChallengeMode === 'dns01') parts.push('DNS verification');
		if (acmeHttp01Passthrough) parts.push('Origin HTTP-01 passthrough');
		if (ipv6Preferred) parts.push('IPv6 preferred');
		if (probeInject) parts.push('RUM probe ON');
		if (extraPorts.length > 0) parts.push(`${extraPorts.length} extra port(s)`);
		if (hcPath.trim()) parts.push(`Health check ${hcPath.trim()}`);
		return parts.join(' · ');
	});

	let secHeadersSummary = $derived.by(() => {
		if (shEnabled === 'disabled') return 'Disabled';
		const parts: string[] = [];
		if (shEnabled === 'enabled') parts.push('Enabled');
		if (shHstsMaxAge > 0) parts.push(`HSTS ${shHstsMaxAge}s`);
		if (shXFrame.trim()) parts.push(shXFrame.trim());
		if (shReferrer.trim()) parts.push(shReferrer.trim());
		if (shNosniff === 'enabled') parts.push('nosniff');
		return parts.length > 0 ? parts.join(' · ') : 'Inherit Cluster Default';
	});

	async function save() {
		error = '';
		if (isRedirect && !redirectTo.trim()) {
			error = 'Redirect destination URL is required.';
			return;
		}
		if (authStore.isAdmin && sovereigntyBlocked) {
			error = 'This sovereignty policy leaves 0 compliant PoPs. Confirm the zero-PoP override checkbox or widen the policy before saving.';
			return;
		}
		saving = true;
		try {
			const payload: Record<string, unknown> = {
				...domain,
				domain: domain.domain,
				origin: isRedirect ? '' : origin.trim(),
				redirect_to: isRedirect ? redirectTo.trim() : '',
				redirect_status: isRedirect ? Number(redirectStatus) || 301 : 0,
				websocket,
				ipv6_preferred: ipv6Preferred,
				cache_enabled: cacheEnabled,
				waf_enabled: Boolean(domain.waf_enabled),
				waf_paranoia_level: domain.waf_paranoia_level ?? 0,
				waf_detection_only: Boolean(domain.waf_detection_only),
				waf_max_body_bytes: domain.waf_max_body_bytes ?? 0,
				waf_custom_rules: domain.waf_custom_rules ?? [],
				probe_inject: probeInject,
				probe_inject_exclude_prefixes: splitLinesOrCommas(probeExcludesText),
				max_body_bytes: Number(maxBodyBytes) || 0,
				proxy_timeout_seconds: Number(proxyTimeoutSeconds) || 0,
				acme_staging: acmeStaging,
				acme_challenge_mode: acmeChallengeMode === 'auto' ? '' : acmeChallengeMode,
				acme_http01_passthrough: acmeHttp01Passthrough,
				acme_http01_port: Number(acmeHttp01Port) || 0,
				security_headers: buildSecurityHeadersPayload(),
				allowed_edges: allowedEdges,
				extra_ports: extraPorts
					.filter((ep) => Number(ep.port) > 0)
					.map((ep) => ({
						port: Number(ep.port),
						origin_port: Number(ep.origin_port) || 0,
						protocol: ep.protocol || 'https'
					})),
				bucket_bindings: domain.bucket_bindings ?? []
			};
			if (authStore.isAdmin) {
				payload.sovereignty_group_id = sovereigntyGroupId.trim();
				payload.sovereignty = sovereigntyGroupId.trim() ? null : sovereigntyPolicy;
				if (sovereigntyForceEmpty) {
					payload.force_empty_fleet = true;
				}
			}
			if (hcPath.trim()) {
				payload.health_check = {
					path: hcPath.trim(),
					interval_seconds: Number(hcInterval) || 30,
					timeout_seconds: Number(hcTimeout) || 5,
					failure_threshold: Number(hcFailures) || 3
				};
			} else {
				delete payload.health_check;
			}

			const updated = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, payload);
			toastStore.success('Routing & origin configuration saved.');
			onSaved(updated);
			initialSnapshot = serializeForm();
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Failed to save routing configuration.';
			toastStore.error(error);
		} finally {
			saving = false;
		}
	}
</script>

<div class="space-y-5">
	{#if error}
		<div
			class="rounded-lg border px-3.5 py-2.5 text-xs"
			style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
			role="alert"
		>
			{error}
		</div>
	{/if}

	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Routing &amp; Destination
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Created {formatDateTime(domain.created_at)} · Updated {formatDateTime(domain.updated_at)}
				</p>
			</div>
			<div class="flex items-center gap-2">
				{#if dirty}
					<Badge variant="warning">Unsaved changes</Badge>
				{/if}
				<button
					type="button"
					class="btn btn-sm btn-primary"
					disabled={saving || !dirty || (authStore.isAdmin && sovereigntyBlocked)}
					onclick={save}
				>
					<Save class="h-3.5 w-3.5" />
					<span>{saving ? 'Saving…' : 'Save Routing'}</span>
				</button>
			</div>
		</div>

		<div class="card-body space-y-5">
			<div class="flex items-center gap-2">
				<button
					type="button"
					class="btn btn-sm {!isRedirect ? 'btn-primary' : 'btn-secondary'}"
					onclick={() => (isRedirect = false)}
				>
					Reverse Proxy / Static
				</button>
				<button
					type="button"
					class="btn btn-sm {isRedirect ? 'btn-primary' : 'btn-secondary'}"
					onclick={() => (isRedirect = true)}
				>
					HTTP Redirect
				</button>
			</div>

			{#if isRedirect}
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
					<div class="sm:col-span-2">
						<label class="label" for="rt-redirect-to">Redirect Target URL</label>
						<input
							id="rt-redirect-to"
							type="text"
							class="input font-mono"
							placeholder="https://canonical.example.com"
							bind:value={redirectTo}
						/>
					</div>
					<div>
						<label class="label" for="rt-redirect-status">HTTP Status</label>
						<FilterableSelect
							id="rt-redirect-status"
							bind:value={redirectStatus}
							options={REDIRECT_STATUS_OPTIONS}
						/>
					</div>
				</div>
			{:else}
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="rt-origin">Backend Server (Origin)</label>
						<FilterableSelect
							id="rt-origin"
							mono
							clearable
							allowCustom
							customLabel={(q) => `Use direct host "${q}"`}
							placeholder="None (Static Hosting / Nebula only)"
							bind:value={origin}
							options={originOptions}
						/>
						<p class="field-hint">
							Pick a named Backend Origin or enter a direct host/IP. Leave empty for Nebula-only static sites.
						</p>
					</div>

					<div class="flex flex-col justify-center gap-3 rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
						<ToggleSwitch
							compact
							bind:checked={websocket}
							label="WebSocket Passthrough"
							description="Allow RFC 6455 HTTP/1.1 Upgrade connections to your backend."
						/>
						<ToggleSwitch
							compact
							bind:checked={cacheEnabled}
							label="Edge Cache Enabled"
							description="Configure TTLs and rules in the Edge Cache tab."
						/>
					</div>
				</div>
			{/if}
		</div>
	</div>

	{#if isRedirect}
		<CollapsibleSection
			title="TLS Certificate"
			subtitle="Override Let's Encrypt mode and certificate validation method for this redirect hostname."
			summary={redirectTlsSummary}
			bind:open={redirectTlsOpen}
		>
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="rt-redir-acme-staging">TLS Certificate ACME Mode</label>
					<FilterableSelect
						id="rt-redir-acme-staging"
						value={acmeStaging}
						options={ACME_STAGING_OPTIONS}
						onchange={(v) => (acmeStaging = (v as TriState) || '')}
					/>
					<p class="field-hint">Override cluster ACME staging mode for this site only.</p>
				</div>
				<div>
					<label class="label" for="rt-redir-acme-challenge">Certificate Validation</label>
					<FilterableSelect
						id="rt-redir-acme-challenge"
						value={acmeChallengeMode}
						options={acmeChallengeOptions}
						onchange={(v) => (acmeChallengeMode = (v as ACMEChallengeMode) || '')}
					/>
					<p class="field-hint">{acmeChallengeHint}</p>
				</div>
			</div>
		</CollapsibleSection>
	{:else}
		<CollapsibleSection
			title="Advanced Networking, Timeouts, TLS & Health Checks"
			subtitle="Body size limits, proxy timeout, edge certificate options, IPv6 preference, RUM probe, edge pinning, extra ports, and origin health checks."
			summary={advancedSummary}
			bind:open={advancedOpen}
		>
			<div class="space-y-5">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<ByteInput
						id="rt-max-body"
						label="Max Request Body Size"
						bind:value={maxBodyBytes}
						defaultUnit="MiB"
						hint="0 inherits origin / cluster default"
					/>

					<DurationInput
						id="rt-proxy-timeout"
						label="Proxy Response Timeout Override"
						bind:value={proxyTimeoutSeconds}
						defaultUnit="s"
						min={0}
						hint="0 inherits origin / cluster default"
					/>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="rt-acme-staging">TLS Certificate ACME Mode</label>
						<FilterableSelect
							id="rt-acme-staging"
							value={acmeStaging}
							options={ACME_STAGING_OPTIONS}
							onchange={(v) => (acmeStaging = (v as TriState) || '')}
						/>
						<p class="field-hint">Override cluster ACME staging mode for this site only.</p>
					</div>

					<div>
						<label class="label" for="rt-acme-challenge">Certificate Validation</label>
						<FilterableSelect
							id="rt-acme-challenge"
							value={acmeChallengeMode}
							options={acmeChallengeOptions}
							onchange={(v) => (acmeChallengeMode = (v as ACMEChallengeMode) || '')}
						/>
						<p class="field-hint">{acmeChallengeHint}</p>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 border p-3.5 sm:grid-cols-2" style="background: var(--bg-raised); border-color: var(--border); border-radius: 5px;">
					<ToggleSwitch
						compact
						bind:checked={ipv6Preferred}
						label="Prefer IPv6 Origin Connections"
						description="Dial the origin over IPv6 first when dual-stack addresses exist."
					/>
					<ToggleSwitch
						compact
						bind:checked={probeInject}
						label="Inject Real-User Latency Probe (RUM)"
						description="Injects a lightweight same-origin /.edge/probe.js beacon into HTML pages to measure visitor ping (RTT), TTFB, and page load times for Geo & Global Reach analytics and Geo-Routing (uses your custom probe host if set in Settings)."
					/>
				</div>

				{#if probeInject}
					<div>
						<label class="label" for="rt-probe-excludes">
							RUM Probe Exclude Path Prefixes (one per line)
						</label>
						<textarea
							id="rt-probe-excludes"
							rows="2"
							class="textarea font-mono"
							placeholder="/api/&#10;/admin/"
							bind:value={probeExcludesText}
						></textarea>
					</div>
				{/if}

				<!-- Extra Ports -->
				<div>
					<div class="mb-2 flex items-center justify-between gap-2">
						<div>
							<span class="label !mb-0">Extra Listener Ports</span>
							<p class="field-hint !mt-0">
								Listen on additional ports (e.g. 8448) and optionally forward to a different origin port.
							</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() =>
								(extraPorts = [...extraPorts, { port: 8448, origin_port: 443, protocol: 'https' }])}
						>
							<Plus class="h-3.5 w-3.5" /> Add Port
						</button>
					</div>

					{#if extraPorts.length > 0}
						<div class="space-y-2">
							{#each extraPorts as ep, idx}
								<div
									class="grid grid-cols-1 gap-2 rounded-lg border p-3 sm:grid-cols-4"
									style="background: var(--bg-raised); border-color: var(--border);"
								>
									<div>
										<label class="label text-xs" for="ep-port-{idx}">Listener Port</label>
										<input
											id="ep-port-{idx}"
											type="number"
											min="1"
											max="65535"
											class="input font-mono"
											bind:value={ep.port}
										/>
									</div>
									<div>
										<label class="label text-xs" for="ep-origin-{idx}">Origin Port (0 = same)</label>
										<input
											id="ep-origin-{idx}"
											type="number"
											min="0"
											max="65535"
											class="input font-mono"
											bind:value={ep.origin_port}
										/>
									</div>
									<div>
										<label class="label text-xs" for="ep-proto-{idx}">Protocol</label>
										<FilterableSelect
											id="ep-proto-{idx}"
											value={ep.protocol || 'https'}
											options={PROTOCOL_OPTIONS}
											onchange={(v) => (ep.protocol = v || 'https')}
										/>
									</div>
									<div class="flex items-end">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost w-full"
											onclick={() => (extraPorts = extraPorts.filter((_, i) => i !== idx))}
										>
											<Trash2 class="h-3.5 w-3.5" /> Remove
										</button>
									</div>
								</div>
							{/each}
						</div>
					{/if}
				</div>

				<!-- Origin ACME HTTP-01 & Edge IP Feed -->
				<div class="space-y-3 border p-4" style="border-color: var(--border); border-radius: 5px;">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Origin Certificates &amp; Edge IP Feed
					</h3>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<ToggleSwitch
							id="rt-acme-http01"
							bind:checked={acmeHttp01Passthrough}
							label="ACME HTTP-01 Passthrough"
							description="Proxy validated /.well-known/acme-challenge/* GET requests over HTTP so your origin can renew its own TLS cert behind Flaron."
						/>
						{#if acmeHttp01Passthrough}
							<div>
								<label class="label" for="rt-acme-http01-port">Origin HTTP-01 Port (0 = 80)</label>
								<input
									id="rt-acme-http01-port"
									type="number"
									min="0"
									max="65535"
									class="input font-mono"
									bind:value={acmeHttp01Port}
								/>
							</div>
						{/if}
					</div>
					<div
						class="flex flex-wrap items-center justify-between gap-2 border px-3 py-2 text-xs"
						style="background: var(--bg-raised); border-color: var(--border); border-radius: 3px;"
					>
						<span class="font-mono" style="color: var(--text-primary);">
							https://{domain.domain.replace(/^\*\./, '')}/.edge/ips
						</span>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => {
								navigator.clipboard?.writeText(`https://${domain.domain.replace(/^\*\./, '')}/.edge/ips`);
								toastStore.success('Edge IP feed URL copied.');
							}}
						>
							Copy Feed URL
						</button>
					</div>
				</div>

				<!-- Active Health Check -->
				<div class="space-y-3 rounded-xl border p-4" style="border-color: var(--border);">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Active Origin Health Check Override
					</h3>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div>
							<label class="label" for="rt-hc-path">Probe Path</label>
							<input
								id="rt-hc-path"
								type="text"
								class="input font-mono"
								placeholder="/healthz (leave empty to inherit origin)"
								bind:value={hcPath}
							/>
						</div>
						<div>
							<label class="label" for="rt-hc-fail">Failure Threshold</label>
							<input
								id="rt-hc-fail"
								type="number"
								min="1"
								class="input font-mono"
								bind:value={hcFailures}
							/>
						</div>
						<DurationInput id="rt-hc-interval" label="Probe Interval" bind:value={hcInterval} min={1} />
						<DurationInput id="rt-hc-timeout" label="Probe Timeout" bind:value={hcTimeout} min={1} />
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Edge Sovereignty & Placement -->
		<CollapsibleSection
			title="Edge Sovereignty &amp; Placement"
			subtitle="Control which jurisdictions and edge PoPs may serve traffic, cache objects, and hold TLS private keys for this site."
			summary={sovereigntySummary}
			summaryTone={hasExplicitSovereignty ? 'primary' : allowedEdges.length > 0 ? 'warning' : 'neutral'}
			bind:open={sovereigntyOpen}
		>
			<div class="space-y-4">
				{#if !authStore.isAdmin}
					<div
						class="flex items-center gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
					>
						<Info class="h-3.5 w-3.5 shrink-0" />
						<span>Edge sovereignty and placement policies can only be modified by cluster administrators.</span>
					</div>
				{/if}

				<SovereigntyPolicyEditor
					scope="domain"
					bind:policy={sovereigntyPolicy}
					bind:groupId={sovereigntyGroupId}
					bind:forceEmptyFleet={sovereigntyForceEmpty}
					bind:zeroCompliantBlocked={sovereigntyBlocked}
					groups={sovereigntyGroups}
					{edges}
					domainName={domain.domain}
					effectiveSummary={domain.effective_sovereignty ?? null}
					disabled={!authStore.isAdmin}
					idPrefix="rt-sov"
				/>

				{#if allowedEdges.length > 0 && !hasExplicitSovereignty}
					<div
						class="space-y-2.5 rounded-xl border p-3.5"
						style="background: var(--bg-raised); border-color: var(--warning-text);"
					>
						<div class="flex flex-wrap items-center gap-2 text-xs" style="color: var(--warning-text);">
							<Badge variant="warning">Legacy Pinned Edge Nodes</Badge>
							<span>
								Legacy Pinned Edge Nodes active ({allowedEdges.length} node{allowedEdges.length === 1 ? '' : 's'}) — saving a Sovereignty policy supersedes it.
							</span>
						</div>
						<div>
							<label class="label text-xs" for="rt-edges">Legacy Allowed Edge Nodes</label>
							<FilterableMultiSelect
								id="rt-edges"
								mono
								disabled={!authStore.isAdmin}
								placeholder="All edge nodes"
								bind:selected={allowedEdges}
								options={edgeOptions}
							/>
						</div>
					</div>
				{/if}
			</div>
		</CollapsibleSection>

		<!-- Security Headers Policy -->
		<CollapsibleSection
			title="Security Headers Policy"
			subtitle="Inject HSTS, X-Frame-Options, Referrer-Policy, and X-Content-Type-Options at the edge."
			summary={secHeadersSummary}
			summaryTone={shEnabled === 'enabled' ? 'success' : shEnabled === 'disabled' ? 'warning' : 'neutral'}
			bind:open={secHeadersOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="sh-enabled">Security Headers Injection</label>
						<FilterableSelect
							id="sh-enabled"
							value={shEnabled}
							options={TRISTATE_OPTIONS}
							onchange={(v) => (shEnabled = (v as TriState) || '')}
						/>
					</div>
					<div>
						<label class="label" for="sh-nosniff">X-Content-Type-Options: nosniff</label>
						<FilterableSelect
							id="sh-nosniff"
							disabled={shEnabled === 'disabled'}
							value={shNosniff}
							options={TRISTATE_OPTIONS}
							onchange={(v) => (shNosniff = (v as TriState) || '')}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3 {shEnabled === 'disabled' ? 'opacity-55' : ''}">
					<DurationInput
						id="sh-hsts-age"
						label="HSTS Max-Age"
						bind:value={shHstsMaxAge}
						defaultUnit="d"
						min={0}
						disabled={shEnabled === 'disabled'}
						hint="0 = do not emit Strict-Transport-Security"
					/>
					<div>
						<label class="label" for="sh-hsts-sub">HSTS Include Subdomains</label>
						<FilterableSelect
							id="sh-hsts-sub"
							disabled={shEnabled === 'disabled'}
							value={shHstsSubdomains}
							options={TRISTATE_OPTIONS}
							onchange={(v) => (shHstsSubdomains = (v as TriState) || '')}
						/>
					</div>
					<div>
						<label class="label" for="sh-hsts-pre">HSTS Preload</label>
						<FilterableSelect
							id="sh-hsts-pre"
							disabled={shEnabled === 'disabled'}
							value={shHstsPreload}
							options={TRISTATE_OPTIONS}
							onchange={(v) => (shHstsPreload = (v as TriState) || '')}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 {shEnabled === 'disabled' ? 'opacity-55' : ''}">
					<div>
						<label class="label" for="sh-xframe">X-Frame-Options</label>
						<FilterableSelect
							id="sh-xframe"
							allowCustom
							customLabel="Custom header value"
							disabled={shEnabled === 'disabled'}
							bind:value={shXFrame}
							options={X_FRAME_OPTIONS}
						/>
					</div>
					<div>
						<label class="label" for="sh-referrer">Referrer-Policy</label>
						<FilterableSelect
							id="sh-referrer"
							allowCustom
							customLabel="Custom policy"
							disabled={shEnabled === 'disabled'}
							bind:value={shReferrer}
							options={REFERRER_POLICY_OPTIONS}
						/>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Edge CORS Policy & Learning Mode -->
		<EdgeCORSSection {domain} />
	{/if}

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved routing & origin changes."
		onSave={save}
		onReset={() => hydrate(domain)}
	/>
</div>
