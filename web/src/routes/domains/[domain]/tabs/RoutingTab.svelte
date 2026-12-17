<script lang="ts">
	import { untrack } from 'svelte';
	import { Plus, Trash2, Save } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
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
		ToggleSwitch,
		type SelectOption
	} from '$lib/components';
	import type {
		DomainConfig,
		EdgeNode,
		ExtraPort,
		OriginServer,
		SecurityHeadersConfig,
		TriState
	} from '$lib/types';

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
	let secHeadersOpen = $state(false);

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
			allowedEdges: [...allowedEdges].sort(),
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
		allowedEdges = [...(d.allowed_edges ?? [])];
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

	$effect(() => {
		const d = domain;
		untrack(() => hydrate(d));
	});

	let dirty = $derived(initialSnapshot !== '' && serializeForm() !== initialSnapshot);

	$effect(() => {
		onDirtyChange?.(dirty);
	});

	let advancedSummary = $derived.by(() => {
		const parts: string[] = [];
		parts.push(maxBodyBytes > 0 ? `Max body ${formatBytes(maxBodyBytes)}` : 'Default body limit');
		if (proxyTimeoutSeconds > 0) parts.push(`Timeout ${proxyTimeoutSeconds}s`);
		if (acmeStaging === 'enabled') parts.push('ACME Staging');
		else if (acmeStaging === 'disabled') parts.push('ACME Prod');
		if (ipv6Preferred) parts.push('IPv6 preferred');
		if (probeInject) parts.push('RUM probe ON');
		if (allowedEdges.length > 0) parts.push(`${allowedEdges.length} pinned edge(s)`);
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
				<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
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

	{#if !isRedirect}
		<CollapsibleSection
			title="Advanced Networking, Timeouts, TLS & Health Checks"
			subtitle="Body size limits, proxy timeout, per-site ACME staging override, IPv6 preference, RUM probe, edge pinning, extra ports, and origin health checks."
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

					<div class="space-y-3 rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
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
							description="Measures visitor-to-edge latency for automatic Geo-Routing."
						/>
					</div>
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

				<!-- Allowed Edge Nodes -->
				<div>
					<label class="label" for="rt-edges">
						Restrict to Specific Edge Nodes (leave empty to serve from all nodes)
					</label>
					<FilterableMultiSelect
						id="rt-edges"
						mono
						placeholder="All edge nodes (default)"
						bind:selected={allowedEdges}
						options={edgeOptions}
					/>
				</div>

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
	{/if}

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved routing & origin changes."
		onSave={save}
		onReset={() => hydrate(domain)}
	/>
</div>
