<script lang="ts">
	import { untrack } from 'svelte';
	import { Plus, Trash2, Save } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { formatBytes, formatDateTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DirtyGuard } from '$lib/components';
	import type { DomainConfig, EdgeNode, ExtraPort, OriginServer } from '$lib/types';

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

	let isRedirect = $state(false);
	let origin = $state('');
	let redirectTo = $state('');
	let redirectStatus = $state(301);
	let websocket = $state(false);
	let ipv6Preferred = $state(false);
	let cacheEnabled = $state(false);
	let probeInject = $state(false);
	let probeExcludesText = $state('');
	let maxBodyBytes = $state(0);
	let allowedEdges = $state<string[]>([]);
	let extraPorts = $state<ExtraPort[]>([]);
	let hcPath = $state('');
	let hcInterval = $state(30);
	let hcTimeout = $state(5);
	let hcFailures = $state(3);

	let initialSnapshot = $state('');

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
			allowedEdges: [...allowedEdges].sort(),
			extraPorts: extraPorts.map((p) => ({
				port: Number(p.port) || 0,
				origin_port: Number(p.origin_port) || 0,
				protocol: p.protocol || 'https'
			})),
			hcPath: hcPath.trim(),
			hcInterval: Number(hcInterval) || 30,
			hcTimeout: Number(hcTimeout) || 5,
			hcFailures: Number(hcFailures) || 3
		});
	}

	function hydrate(d: DomainConfig) {
		isRedirect = Boolean(d.redirect_to);
		origin = d.origin ?? '';
		redirectTo = d.redirect_to ?? '';
		redirectStatus = d.redirect_status || 301;
		websocket = Boolean(d.websocket);
		ipv6Preferred = Boolean(d.ipv6_preferred);
		cacheEnabled = Boolean(d.cache_enabled);
		probeInject = Boolean(d.probe_inject);
		probeExcludesText = joinLines(d.probe_inject_exclude_prefixes);
		maxBodyBytes = d.max_body_bytes ?? 0;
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

	function toggleEdge(id: string) {
		if (allowedEdges.includes(id)) {
			allowedEdges = allowedEdges.filter((x) => x !== id);
		} else {
			allowedEdges = [...allowedEdges, id];
		}
	}

	async function save() {
		error = '';
		if (isRedirect && !redirectTo.trim()) {
			error = 'Redirect target is required.';
			return;
		}
		if (!isRedirect && !origin.trim()) {
			error = 'Origin server is required.';
			return;
		}
		saving = true;
		try {
			const payload: Record<string, unknown> = {
				domain: domain.domain,
				origin: isRedirect ? '' : origin.trim(),
				redirect_to: isRedirect ? redirectTo.trim() : '',
				redirect_status: isRedirect ? Number(redirectStatus) || 301 : 0,
				websocket,
				ipv6_preferred: ipv6Preferred,
				cache_enabled: cacheEnabled,
				waf_enabled: Boolean(domain.waf_enabled),
				waf_paranoia_level: domain.waf_paranoia_level ?? 1,
				waf_detection_only: Boolean(domain.waf_detection_only),
				probe_inject: probeInject,
				probe_inject_exclude_prefixes: splitLinesOrCommas(probeExcludesText),
				max_body_bytes: Number(maxBodyBytes) || 0,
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
			}

			const updated = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, payload);
			toastStore.success('Routing & proxy configuration saved.');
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
					Routing &amp; Origin Configuration
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Created {formatDateTime(domain.created_at)} · Updated {formatDateTime(domain.updated_at)}
				</p>
			</div>
			<div class="flex items-center gap-2">
				{#if domain.wildcard || domain.domain.startsWith('*.')}
					<Badge variant="primary">Wildcard</Badge>
				{/if}
				<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
					<Save class="h-3.5 w-3.5" />
					<span>{saving ? 'Saving…' : 'Save Routing'}</span>
				</button>
			</div>
		</div>

		<div class="card-body space-y-5">
			<!-- Mode selector -->
			<div class="flex items-center gap-2">
				<button
					type="button"
					class="btn btn-sm {!isRedirect ? 'btn-primary' : 'btn-secondary'}"
					onclick={() => (isRedirect = false)}
				>
					Reverse Proxy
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
						<label class="label" for="rt-redirect-to">Redirect Target</label>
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
						<select id="rt-redirect-status" class="select" bind:value={redirectStatus}>
							<option value={301}>301 Moved Permanently</option>
							<option value={302}>302 Found</option>
							<option value={307}>307 Temporary Redirect</option>
							<option value={308}>308 Permanent Redirect</option>
						</select>
					</div>
				</div>
			{:else}
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="rt-origin">Origin Server</label>
						<input
							id="rt-origin"
							type="text"
							list="origin-list"
							class="input font-mono"
							placeholder="origin-name or host:port"
							bind:value={origin}
						/>
						<datalist id="origin-list">
							{#each origins as o (o.name)}
								<option value={o.name}>{o.name} ({o.address}:{o.port || 443})</option>
							{/each}
						</datalist>
						<p class="field-hint">Select a named Origin Server or enter a direct host/IP.</p>
					</div>

					<div>
						<label class="label" for="rt-max-body">Max Request Body Size (bytes, 0 = default)</label>
						<input
							id="rt-max-body"
							type="number"
							min="0"
							class="input font-mono"
							bind:value={maxBodyBytes}
						/>
						<p class="field-hint">
							{maxBodyBytes > 0 ? formatBytes(maxBodyBytes) : 'Uses global default_max_body_bytes'}
						</p>
					</div>
				</div>

				<!-- Toggles -->
				<div
					class="grid grid-cols-1 gap-3 rounded-lg border p-4 sm:grid-cols-2 lg:grid-cols-4"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={cacheEnabled} />
						<span>Edge Cache Enabled</span>
					</label>
					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={websocket} />
						<span>WebSocket Passthrough</span>
					</label>
					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={ipv6Preferred} />
						<span>Prefer IPv6 Origin</span>
					</label>
					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={probeInject} />
						<span>RUM Probe Inject</span>
					</label>
				</div>

				{#if probeInject}
					<div>
						<label class="label" for="rt-probe-excludes">Probe Inject Exclude Path Prefixes (one per line)</label>
						<textarea
							id="rt-probe-excludes"
							rows="2"
							class="textarea font-mono"
							placeholder="/api/&#10;/admin/"
							bind:value={probeExcludesText}
						></textarea>
					</div>
				{/if}

				<!-- Allowed Edges -->
				<div>
					<span class="label">Allowed Edge Nodes (empty = advertise &amp; serve on all edges)</span>
					{#if edges.length === 0}
						<p class="field-hint">No edge nodes currently registered.</p>
					{:else}
						<div class="flex flex-wrap gap-2">
							{#each edges as edge (edge.id)}
								{@const active = allowedEdges.includes(edge.id)}
								<button
									type="button"
									class="rounded-full border px-3 py-1 font-mono text-xs transition-colors"
									style={active
										? 'background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent);'
										: 'background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border);'}
									onclick={() => toggleEdge(edge.id)}
								>
									{edge.id}{edge.location ? ` · ${edge.location}` : ''}
								</button>
							{/each}
						</div>
					{/if}
				</div>

				<!-- Extra Ports (with origin_port!) -->
				<div>
					<div class="mb-2 flex items-center justify-between">
						<div>
							<span class="label !mb-0">Extra Listener Ports</span>
							<p class="field-hint !mt-0">
								Map extra TLS/HTTP listener ports (e.g. 8448) to an optional distinct origin port (e.g. 443).
							</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => (extraPorts = [...extraPorts, { port: 8448, origin_port: 443, protocol: 'https' }])}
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
										<input id="ep-port-{idx}" type="number" min="1" max="65535" class="input font-mono" bind:value={ep.port} />
									</div>
									<div>
										<label class="label text-xs" for="ep-origin-{idx}">Origin Port (0 = same)</label>
										<input id="ep-origin-{idx}" type="number" min="0" max="65535" class="input font-mono" bind:value={ep.origin_port} />
									</div>
									<div>
										<label class="label text-xs" for="ep-proto-{idx}">Protocol</label>
										<select id="ep-proto-{idx}" class="select" bind:value={ep.protocol}>
											<option value="https">HTTPS</option>
											<option value="http">HTTP</option>
										</select>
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

				<!-- Health Check -->
				<div class="rounded-lg border p-4" style="border-color: var(--border);">
					<h3 class="mb-3 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Active Origin Health Check
					</h3>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-4">
						<div>
							<label class="label" for="rt-hc-path">Probe Path</label>
							<input id="rt-hc-path" type="text" class="input font-mono" placeholder="/healthz" bind:value={hcPath} />
						</div>
						<div>
							<label class="label" for="rt-hc-interval">Interval (sec)</label>
							<input id="rt-hc-interval" type="number" min="1" class="input font-mono" bind:value={hcInterval} />
						</div>
						<div>
							<label class="label" for="rt-hc-timeout">Timeout (sec)</label>
							<input id="rt-hc-timeout" type="number" min="1" class="input font-mono" bind:value={hcTimeout} />
						</div>
						<div>
							<label class="label" for="rt-hc-fail">Failure Threshold</label>
							<input id="rt-hc-fail" type="number" min="1" class="input font-mono" bind:value={hcFailures} />
						</div>
					</div>
				</div>
			{/if}
		</div>
	</div>

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved routing & origin changes."
		onSave={save}
		onReset={() => hydrate(domain)}
	/>
</div>
