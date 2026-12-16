<script lang="ts">
	import { onMount } from 'svelte';
	import { Plus, Trash2, ExternalLink, RefreshCw, Shield, Lock, AlertTriangle } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal, type ColumnDef, type FacetChip } from '$lib/components';
	import type { DomainBulkUpdateRequest, DomainConfig, EdgeNode, ExtraPort, OriginServer } from '$lib/types';

	let domains = $state<DomainConfig[]>([]);
	let origins = $state<OriginServer[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let loading = $state(true);
	let selected = $state<string[]>([]);
	let bulkBusy = $state(false);

	// Create modal state
	let showCreate = $state(false);
	let creating = $state(false);
	let createError = $state('');
	let isRedirect = $state(false);
	let formDomain = $state('');
	let formOrigin = $state('');
	let formRedirectTo = $state('');
	let formRedirectStatus = $state(301);
	let formWebsocket = $state(false);
	let formIPv6 = $state(false);
	let formCache = $state(true);
	let formWaf = $state(true);
	let formWafParanoia = $state(1);
	let formWafDetectOnly = $state(false);
	let formProbeInject = $state(false);
	let formProbeExcludes = $state('');
	let formMaxBodyMB = $state(0);
	let formAllowedEdges = $state<string[]>([]);
	let formExtraPorts = $state<ExtraPort[]>([]);
	let formHCPath = $state('');
	let formHCInterval = $state(30);
	let formHCTimeout = $state(5);
	let formHCFailures = $state(3);

	async function loadAll() {
		loading = true;
		const [domRes, origRes, edgeRes] = await Promise.allSettled([
			api.get<DomainConfig[]>('/api/v1/domains'),
			api.get<OriginServer[]>('/api/v1/origins'),
			api.get<EdgeNode[]>('/api/v1/edges')
		]);
		if (domRes.status === 'fulfilled') {
			domains = Array.isArray(domRes.value) ? domRes.value : [];
		} else {
			toastStore.error(domRes.reason instanceof ApiError ? domRes.reason.message : 'Failed to load domains.');
		}
		if (origRes.status === 'fulfilled') origins = Array.isArray(origRes.value) ? origRes.value : [];
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		loading = false;
	}

	onMount(() => {
		loadAll();
	});

	function openCreateModal() {
		createError = '';
		isRedirect = false;
		formDomain = '';
		formOrigin = origins[0]?.name ?? '';
		formRedirectTo = '';
		formRedirectStatus = 301;
		formWebsocket = false;
		formIPv6 = false;
		formCache = true;
		formWaf = true;
		formWafParanoia = 1;
		formWafDetectOnly = false;
		formProbeInject = false;
		formProbeExcludes = '';
		formMaxBodyMB = 0;
		formAllowedEdges = [];
		formExtraPorts = [];
		formHCPath = '';
		formHCInterval = 30;
		formHCTimeout = 5;
		formHCFailures = 3;
		showCreate = true;
	}

	function toggleAllowedEdge(id: string) {
		if (formAllowedEdges.includes(id)) {
			formAllowedEdges = formAllowedEdges.filter((e) => e !== id);
		} else {
			formAllowedEdges = [...formAllowedEdges, id];
		}
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		createError = '';
		const d = formDomain.trim().toLowerCase();
		if (!d) {
			createError = 'Domain name is required.';
			return;
		}
		if (isRedirect && !formRedirectTo.trim()) {
			createError = 'Redirect target URL or hostname is required.';
			return;
		}
		if (!isRedirect && !formOrigin.trim()) {
			createError = 'Origin server is required for reverse proxy domains.';
			return;
		}

		creating = true;
		try {
			const payload: Record<string, unknown> = {
				domain: d,
				origin: isRedirect ? '' : formOrigin.trim(),
				redirect_to: isRedirect ? formRedirectTo.trim() : '',
				redirect_status: isRedirect ? Number(formRedirectStatus) || 301 : 0,
				websocket: formWebsocket,
				ipv6_preferred: formIPv6,
				cache_enabled: formCache,
				waf_enabled: formWaf,
				waf_paranoia_level: Number(formWafParanoia) || 1,
				waf_detection_only: formWafDetectOnly,
				probe_inject: formProbeInject,
				probe_inject_exclude_prefixes: splitLinesOrCommas(formProbeExcludes),
				max_body_bytes: formMaxBodyMB > 0 ? Math.round(formMaxBodyMB * 1024 * 1024) : 0,
				allowed_edges: formAllowedEdges,
				extra_ports: formExtraPorts
					.filter((ep) => ep.port > 0)
					.map((ep) => ({
						port: Number(ep.port),
						origin_port: ep.origin_port ? Number(ep.origin_port) : 0,
						protocol: ep.protocol || 'https'
					}))
			};
			if (formHCPath.trim()) {
				payload.health_check = {
					path: formHCPath.trim(),
					interval_seconds: Number(formHCInterval) || 30,
					timeout_seconds: Number(formHCTimeout) || 5,
					failure_threshold: Number(formHCFailures) || 3
				};
			}

			await api.post('/api/v1/domains', payload);
			toastStore.success(`Created proxy domain ${d}.`);
			showCreate = false;
			await loadAll();
		} catch (err) {
			createError = err instanceof ApiError ? err.message : 'Failed to create domain.';
		} finally {
			creating = false;
		}
	}

	async function deleteDomain(domain: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Proxy Domain',
			message: `Permanently delete ${domain} and its routing configuration from the cluster?`,
			confirmLabel: 'Delete Domain',
			danger: true,
			requireText: domain
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domain)}`);
			toastStore.success(`Deleted ${domain}.`);
			selected = selected.filter((k) => k !== domain);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : `Failed to delete ${domain}.`);
		}
	}

	async function runBulk(patch: Omit<DomainBulkUpdateRequest, 'domains'>, label: string, keys: string[], clear: () => void) {
		const ok = await confirmStore.ask({
			title: `Bulk Action: ${label}`,
			message: `Apply "${label}" to ${keys.length} selected domain${keys.length === 1 ? '' : 's'}?`,
			confirmLabel: 'Apply'
		});
		if (!ok) return;
		bulkBusy = true;
		try {
			await api.post('/api/v1/domains/bulk', { domains: keys, ...patch });
			toastStore.success(`Applied "${label}" to ${keys.length} domains.`);
			clear();
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Bulk update failed.');
		} finally {
			bulkBusy = false;
		}
	}

	type DomainRow = DomainConfig & Record<string, unknown>;

	const columns: ColumnDef<DomainRow>[] = [
		{ key: 'domain', label: 'Domain', sortable: true },
		{ key: 'origin', label: 'Origin / Target', sortable: true, sortValue: (r) => r.redirect_to || r.origin || '' },
		{ key: 'protections', label: 'Protections & Features', hideOnMobile: true },
		{ key: 'cert', label: 'TLS', sortable: true, sortValue: (r) => (r.has_cert ? 1 : 0) },
		{ key: 'actions', label: '', align: 'right' }
	];

	const facets: FacetChip<DomainRow>[] = [
		{ id: 'shield', label: 'Shield', predicate: (r) => Boolean(r.shield_enabled) },
		{ id: 'waf', label: 'WAF', predicate: (r) => Boolean(r.waf_enabled) },
		{ id: 'cache', label: 'Cache', predicate: (r) => Boolean(r.cache_enabled) },
		{ id: 'redirect', label: 'Redirects', predicate: (r) => Boolean(r.redirect_to) },
		{ id: 'wildcard', label: 'Wildcards', predicate: (r) => Boolean(r.wildcard || r.domain.startsWith('*.')) },
		{ id: 'nocert', label: 'No Cert', predicate: (r) => !r.has_cert }
	];

	let tableRows = $derived(domains as DomainRow[]);
</script>

<svelte:head>
	<title>Proxy Domains | Flaron</title>
</svelte:head>

<div class="space-y-5">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-xl font-bold tracking-tight" style="color: var(--text-primary);">
				Proxy Domains
			</h1>
			<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
				Manage HTTPS routing, Shield edge protection, caching, WAF, Halo auth, and storage bindings.
			</p>
		</div>
		<div class="flex items-center gap-2">
			<button type="button" class="btn btn-sm btn-secondary" onclick={loadAll} disabled={loading}>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				<span>Refresh</span>
			</button>
			<button type="button" class="btn btn-sm btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				<span>Add Domain</span>
			</button>
		</div>
	</div>

	<DataTable
		rows={tableRows}
		{columns}
		{facets}
		rowKey={(r) => r.domain}
		searchText={(r) => `${r.domain} ${r.origin} ${r.redirect_to ?? ''} ${(r.allowed_edges ?? []).join(' ')}`}
		searchPlaceholder="Search domains, origins, redirects…"
		defaultSort="domain"
		selectable={authStore.isAdmin}
		bind:selectedKeys={selected}
		{loading}
		emptyTitle="No proxy domains configured"
		emptyDescription="Add your first proxy domain or redirect to start routing traffic through Flaron."
	>
		{#snippet bulkActions(keys, clear)}
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ shield_enabled: true, shield_mode: 'enforce' }, 'Enable Shield (Enforce)', keys, clear)}
			>
				Shield Enforce
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ shield_enabled: false }, 'Disable Shield', keys, clear)}
			>
				Shield Off
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ waf_enabled: true }, 'Enable WAF', keys, clear)}
			>
				WAF On
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ cache_enabled: true }, 'Enable Cache', keys, clear)}
			>
				Cache On
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ cache_enabled: false }, 'Disable Cache', keys, clear)}
			>
				Cache Off
			</button>
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-2.5">
				<div class="flex flex-wrap items-center gap-2">
					<a
						href="/domains/{enc(row.domain)}"
						class="font-mono font-semibold hover:underline"
						style="color: var(--accent-text);"
					>
						{row.domain}
					</a>
					{#if row.wildcard || row.domain.startsWith('*.')}
						<Badge variant="neutral">Wildcard</Badge>
					{/if}
					{#if row.extra_ports && row.extra_ports.length > 0}
						<Badge variant="neutral" mono>
							+{row.extra_ports.map((p) => p.port).join(',')}
						</Badge>
					{/if}
				</div>
			</td>

			<td class="px-4 py-2.5">
				{#if row.redirect_to}
					<div class="flex items-center gap-1.5 text-xs">
						<Badge variant="primary">{row.redirect_status || 301}</Badge>
						<span class="font-mono truncate max-w-[220px]" style="color: var(--text-secondary);">
							→ {row.redirect_to}
						</span>
					</div>
				{:else}
					<span class="font-mono text-xs" style="color: var(--text-secondary);">
						{row.origin || '—'}
					</span>
				{/if}
			</td>

			<td class="hidden px-4 py-2.5 md:table-cell">
				<div class="flex flex-wrap items-center gap-1.5">
					{#if row.shield_enabled}
						<Badge variant={row.shield_mode === 'monitor' ? 'warning' : 'success'}>
							<Shield class="h-3 w-3" />
							Shield {row.shield_mode === 'monitor' ? '(Mon)' : ''}
						</Badge>
					{/if}
					{#if row.waf_enabled}
						<Badge variant={row.waf_detection_only ? 'warning' : 'primary'}>WAF</Badge>
					{/if}
					{#if row.cache_enabled}
						<Badge variant="success">Cache</Badge>
					{/if}
					{#if row.websocket}
						<Badge variant="neutral">WS</Badge>
					{/if}
					{#if row.halo_enabled}
						<Badge variant="primary">Halo</Badge>
					{/if}
					{#if row.nebula_enabled}
						<Badge variant="primary">Nebula</Badge>
					{/if}
				</div>
			</td>

			<td class="px-4 py-2.5">
				{#if row.has_cert}
					<Badge variant="success">
						<Lock class="h-3 w-3" /> Valid
					</Badge>
				{:else}
					<Badge variant="warning">
						<AlertTriangle class="h-3 w-3" /> Pending
					</Badge>
				{/if}
			</td>

			<td class="px-4 py-2.5 text-right">
				<div class="inline-flex items-center gap-1">
					<a href="/domains/{enc(row.domain)}" class="btn btn-sm btn-secondary">
						<span>Manage</span>
						<ExternalLink class="h-3 w-3" />
					</a>
					<button
						type="button"
						class="btn btn-sm btn-danger-ghost"
						aria-label="Delete {row.domain}"
						onclick={() => deleteDomain(row.domain)}
					>
						<Trash2 class="h-3.5 w-3.5" />
					</button>
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<!-- Create Proxy Domain Modal -->
<Modal
	open={showCreate}
	title="Add Proxy Domain"
	subtitle="Configure HTTPS reverse proxy or redirect routing."
	size="lg"
	onClose={() => (showCreate = false)}
>
	<form id="create-domain-form" class="space-y-5" onsubmit={handleCreate}>
		{#if createError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{createError}
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="create-domain-name">Domain Name</label>
				<input
					id="create-domain-name"
					type="text"
					class="input font-mono"
					placeholder="app.example.com or *.example.com"
					bind:value={formDomain}
					required
				/>
			</div>

			<div>
				<span class="label">Routing Mode</span>
				<div class="flex gap-2">
					<button
						type="button"
						class="btn btn-sm flex-1 {!isRedirect ? 'btn-primary' : 'btn-secondary'}"
						onclick={() => (isRedirect = false)}
					>
						Reverse Proxy
					</button>
					<button
						type="button"
						class="btn btn-sm flex-1 {isRedirect ? 'btn-primary' : 'btn-secondary'}"
						onclick={() => (isRedirect = true)}
					>
						HTTP Redirect
					</button>
				</div>
			</div>
		</div>

		{#if isRedirect}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
				<div class="sm:col-span-2">
					<label class="label" for="create-redirect-to">Redirect Target</label>
					<input
						id="create-redirect-to"
						type="text"
						class="input font-mono"
						placeholder="https://canonical.example.com"
						bind:value={formRedirectTo}
						required
					/>
				</div>
				<div>
					<label class="label" for="create-redirect-status">Status Code</label>
					<select id="create-redirect-status" class="select" bind:value={formRedirectStatus}>
						<option value={301}>301 Permanent</option>
						<option value={302}>302 Found</option>
						<option value={307}>307 Temporary</option>
						<option value={308}>308 Permanent</option>
					</select>
				</div>
			</div>
		{:else}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="create-origin">Origin Server</label>
					{#if origins.length > 0}
						<select id="create-origin" class="select font-mono" bind:value={formOrigin}>
							<option value="">Select origin…</option>
							{#each origins as o (o.name)}
								<option value={o.name}>{o.name} ({o.address}:{o.port || 443})</option>
							{/each}
						</select>
					{:else}
						<input
							id="create-origin"
							type="text"
							class="input font-mono"
							placeholder="origin-name or 203.0.113.10:443"
							bind:value={formOrigin}
							required
						/>
					{/if}
				</div>
				<div>
					<label class="label" for="create-max-body">Max Body Size (MiB, 0 = default)</label>
					<input
						id="create-max-body"
						type="number"
						min="0"
						step="1"
						class="input font-mono"
						bind:value={formMaxBodyMB}
					/>
					{#if formMaxBodyMB > 0}
						<p class="field-hint">{formatBytes(formMaxBodyMB * 1024 * 1024)}</p>
					{/if}
				</div>
			</div>

			<!-- Feature Toggles -->
			<div class="grid grid-cols-2 gap-3 rounded-lg border p-3.5 sm:grid-cols-3" style="border-color: var(--border); background: var(--bg-raised);">
				<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={formCache} />
					<span>Edge Cache</span>
				</label>
				<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={formWaf} />
					<span>WAF Enabled</span>
				</label>
				<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={formWebsocket} />
					<span>WebSocket</span>
				</label>
				<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={formIPv6} />
					<span>Prefer IPv6 Origin</span>
				</label>
				<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={formProbeInject} />
					<span>RUM Probe Inject</span>
				</label>
				<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={formWafDetectOnly} disabled={!formWaf} />
					<span>WAF Detect Only</span>
				</label>
			</div>

			{#if formWaf}
				<div>
					<label class="label" for="create-waf-paranoia">WAF Paranoia Level</label>
					<select id="create-waf-paranoia" class="select !w-48" bind:value={formWafParanoia}>
						<option value={1}>Level 1 (Standard)</option>
						<option value={2}>Level 2 (Strict)</option>
						<option value={3}>Level 3 (High)</option>
						<option value={4}>Level 4 (Maximum)</option>
					</select>
				</div>
			{/if}

			{#if formProbeInject}
				<div>
					<label class="label" for="create-probe-excludes">Probe Exclude Prefixes (comma or newline)</label>
					<input
						id="create-probe-excludes"
						type="text"
						class="input font-mono"
						placeholder="/api/, /admin/"
						bind:value={formProbeExcludes}
					/>
				</div>
			{/if}

			<!-- Allowed Edges -->
			{#if edges.length > 0}
				<div>
					<span class="label">Allowed Edges (leave empty for all edges)</span>
					<div class="flex flex-wrap gap-2">
						{#each edges as edge (edge.id)}
							{@const checked = formAllowedEdges.includes(edge.id)}
							<button
								type="button"
								class="rounded-full border px-2.5 py-1 font-mono text-xs"
								style={checked
									? 'background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent);'
									: 'background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border);'}
								onclick={() => toggleAllowedEdge(edge.id)}
							>
								{edge.id}{edge.location ? ` (${edge.location})` : ''}
							</button>
						{/each}
					</div>
				</div>
			{/if}

			<!-- Extra Ports (including origin_port) -->
			<div>
				<div class="mb-2 flex items-center justify-between">
					<span class="label !mb-0">Extra Listener Ports</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => (formExtraPorts = [...formExtraPorts, { port: 8448, origin_port: 443, protocol: 'https' }])}
					>
						<Plus class="h-3.5 w-3.5" /> Add Port
					</button>
				</div>
				{#each formExtraPorts as ep, idx}
					<div class="mb-2 grid grid-cols-1 gap-2 sm:grid-cols-4">
						<input
							type="number"
							class="input font-mono"
							placeholder="Listen port"
							aria-label="Listen port"
							bind:value={ep.port}
						/>
						<input
							type="number"
							class="input font-mono"
							placeholder="Origin port (0=same)"
							aria-label="Origin port"
							bind:value={ep.origin_port}
						/>
						<select class="select" aria-label="Protocol" bind:value={ep.protocol}>
							<option value="https">HTTPS</option>
							<option value="http">HTTP</option>
						</select>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							onclick={() => (formExtraPorts = formExtraPorts.filter((_, i) => i !== idx))}
						>
							Remove
						</button>
					</div>
				{/each}
			</div>

			<!-- Health Check -->
			<div class="rounded-lg border p-3.5" style="border-color: var(--border);">
				<div class="mb-2 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Active Health Check (optional)
				</div>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-4">
					<div class="sm:col-span-2">
						<label class="label" for="create-hc-path">Path</label>
						<input id="create-hc-path" type="text" class="input font-mono" placeholder="/healthz" bind:value={formHCPath} />
					</div>
					<div>
						<label class="label" for="create-hc-interval">Interval (s)</label>
						<input id="create-hc-interval" type="number" min="1" class="input font-mono" bind:value={formHCInterval} />
					</div>
					<div>
						<label class="label" for="create-hc-timeout">Timeout (s)</label>
						<input id="create-hc-timeout" type="number" min="1" class="input font-mono" bind:value={formHCTimeout} />
					</div>
					<div>
						<label class="label" for="create-hc-failures">Failure Threshold</label>
						<input id="create-hc-failures" type="number" min="1" class="input font-mono" bind:value={formHCFailures} />
					</div>
				</div>
			</div>
		{/if}
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (showCreate = false)}>
			Cancel
		</button>
		<button type="submit" form="create-domain-form" class="btn btn-primary" disabled={creating}>
			{creating ? 'Creating…' : 'Create Domain'}
		</button>
	{/snippet}
</Modal>
