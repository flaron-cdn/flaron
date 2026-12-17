<script lang="ts">
	import { onMount } from 'svelte';
	import { Cpu, Plus, Pencil, Trash2, Power, PowerOff, Upload } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DataTable,
		DurationInput,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		PageHeader,
		SectionTabs,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem, SelectOption } from '$lib/components';
	import type { DomainConfig, SecretKey } from '$lib/types';

	const EDGE_COMPUTE_TABS: SectionTabItem[] = [
		{ id: 'auroras', label: 'Edge Rules (Aurora)', href: '/auroras' },
		{ id: 'flares', label: 'Edge Functions (Flares)', href: '/flares' }
	];

	const METHOD_OPTIONS: SelectOption[] = ['*', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map(
		(m) => ({ value: m, label: m === '*' ? '* (Any Method)' : m })
	);

	interface FlareRouteWire {
		path: string;
		method: string;
		priority: number;
	}

	interface FlareLimitsWire {
		max_memory_bytes?: number;
		max_fuel?: number;
		max_duration_ms?: number;
		max_fetch_requests?: number;
		max_ttl_secs?: number;
		max_spark_writes_per?: number;
		max_spark_reads_per?: number;
		max_plasma_writes_per?: number;
		max_plasma_reads_per?: number;
		max_kv_value_bytes?: number;
		max_snowflake_per?: number;
		max_concurrent?: number;
		pool_min?: number;
		pool_max?: number;
		fetch_allowed_hosts?: string[];
		fetch_max_response_bytes?: number;
	}

	interface FlareRow extends Record<string, unknown> {
		id: string;
		name: string;
		domain: string;
		routes: FlareRouteWire[];
		limits?: FlareLimitsWire;
		env?: Record<string, string>;
		enabled: boolean;
		deployed_at?: number | string;
		deployed_by?: string;
		checksum?: string;
		requires_body?: boolean;
		requires_raw_auth?: boolean;
		writes_aurora_kv?: boolean;
		writes_spark_kv?: boolean;
		writes_plasma_kv?: boolean;
		requires_web_socket?: boolean;
		max_ws_connections?: number;
		allowed_secrets?: string[];
	}

	let flares = $state<FlareRow[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let domainSecrets = $state<string[]>([]);
	let loading = $state(true);

	// Modal state
	let modalOpen = $state(false);
	let editing = $state<FlareRow | null>(null);
	let saving = $state(false);
	let formError = $state('');

	// Accordion states
	let permsOpen = $state(false);
	let envOpen = $state(false);
	let limitsOpen = $state(false);
	let idOpen = $state(false);

	// Core fields
	let fId = $state('');
	let fName = $state('');
	let fDomain = $state('');
	let fEnabled = $state(true);
	let fRoutes = $state<FlareRouteWire[]>([]);
	let fEnvText = $state('');
	let fWasmFile = $state<File | null>(null);

	// Capabilities (100% preserved)
	let fRequiresBody = $state(false);
	let fRequiresRawAuth = $state(false);
	let fWritesAuroraKV = $state(false);
	let fWritesSparkKV = $state(false);
	let fWritesPlasmaKV = $state(false);
	let fRequiresWebSocket = $state(false);
	let fMaxWSConnections = $state(0);
	let fAllowedSecrets = $state<string[]>([]);

	// All 14 resource & pool limits (100% preserved)
	let limMaxMemoryBytes = $state(16 * 1024 * 1024);
	let limMaxFuel = $state(10_000_000);
	let limMaxDurationMs = $state(50);
	let limMaxFetchRequests = $state(10);
	let limMaxTtlSecs = $state(3600);
	let limMaxSparkWritesPer = $state(0);
	let limMaxSparkReadsPer = $state(0);
	let limMaxPlasmaWritesPer = $state(0);
	let limMaxPlasmaReadsPer = $state(0);
	let limMaxKvValueBytes = $state(0);
	let limMaxSnowflakePer = $state(0);
	let limMaxConcurrent = $state(0);
	let limPoolMin = $state(0);
	let limPoolMax = $state(0);
	let limFetchAllowedHostsText = $state('');
	let limFetchMaxResponseBytes = $state(0);

	let domainOptions = $derived<SelectOption[]>(
		domains.map((d) => ({ value: d.domain, label: d.domain }))
	);

	let secretOptions = $derived<SelectOption[]>(
		Array.from(new Set([...domainSecrets, ...fAllowedSecrets])).map((s) => ({
			value: s,
			label: s
		}))
	);

	let permsSummary = $derived.by(() => {
		const tags: string[] = [];
		if (fRequiresBody) tags.push('Body');
		if (fRequiresRawAuth) tags.push('Raw Auth');
		if (fWritesAuroraKV) tags.push('Aurora KV');
		if (fWritesSparkKV) tags.push('Spark KV');
		if (fWritesPlasmaKV) tags.push('Plasma KV');
		if (fRequiresWebSocket) tags.push('WebSocket');
		if (fAllowedSecrets.length) tags.push(`${fAllowedSecrets.length} secret(s)`);
		return tags.length > 0 ? tags.join(' · ') : 'Minimal sandbox';
	});

	let limitsSummary = $derived(
		`${limMaxMemoryBytes ? formatBytes(limMaxMemoryBytes) : 'Default RAM'} · ${limMaxDurationMs ? `${limMaxDurationMs}ms` : 'Default CPU'}`
	);

	let envCount = $derived(Object.keys(parseEnv(fEnvText)).length);

	async function loadSecretsForDomain(domain: string) {
		if (!domain || !authStore.isAdmin) {
			domainSecrets = [];
			return;
		}
		try {
			const res = await api.get<SecretKey[] | string[]>(
				`/api/v1/domains/${enc(domain)}/secrets`
			);
			domainSecrets = (res ?? []).map((item) => (typeof item === 'string' ? item : item.key));
		} catch {
			domainSecrets = [];
		}
	}

	async function loadAll() {
		loading = true;
		try {
			const [flareList, domList] = await Promise.all([
				api.get<FlareRow[]>('/api/v1/flares'),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[])
			]);
			flares = flareList ?? [];
			domains = domList ?? [];
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load edge functions');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function applyResourcePreset(preset: 'light' | 'standard' | 'defaults') {
		if (preset === 'light') {
			limMaxMemoryBytes = 16 * 1024 * 1024;
			limMaxFuel = 10_000_000;
			limMaxDurationMs = 50;
			limMaxFetchRequests = 10;
			limMaxTtlSecs = 3600;
			limMaxKvValueBytes = 64 * 1024;
			limMaxConcurrent = 16;
		} else if (preset === 'standard') {
			limMaxMemoryBytes = 64 * 1024 * 1024;
			limMaxFuel = 50_000_000;
			limMaxDurationMs = 200;
			limMaxFetchRequests = 25;
			limMaxTtlSecs = 86400;
			limMaxKvValueBytes = 256 * 1024;
			limMaxConcurrent = 64;
		} else {
			limMaxMemoryBytes = 0;
			limMaxFuel = 0;
			limMaxDurationMs = 0;
			limMaxFetchRequests = 0;
			limMaxTtlSecs = 0;
			limMaxSparkWritesPer = 0;
			limMaxSparkReadsPer = 0;
			limMaxPlasmaWritesPer = 0;
			limMaxPlasmaReadsPer = 0;
			limMaxKvValueBytes = 0;
			limMaxSnowflakePer = 0;
			limMaxConcurrent = 0;
			limPoolMin = 0;
			limPoolMax = 0;
			limFetchAllowedHostsText = '';
			limFetchMaxResponseBytes = 0;
		}
	}

	function openCreate() {
		editing = null;
		formError = '';
		fId = '';
		fName = '';
		fDomain = domains[0]?.domain ?? '';
		fEnabled = true;
		fRoutes = [{ path: '/api/*', method: '*', priority: 10 }];
		fEnvText = '';
		fWasmFile = null;
		fRequiresBody = false;
		fRequiresRawAuth = false;
		fWritesAuroraKV = false;
		fWritesSparkKV = false;
		fWritesPlasmaKV = false;
		fRequiresWebSocket = false;
		fMaxWSConnections = 0;
		fAllowedSecrets = [];
		applyResourcePreset('light');
		limMaxSparkWritesPer = 0;
		limMaxSparkReadsPer = 0;
		limMaxPlasmaWritesPer = 0;
		limMaxPlasmaReadsPer = 0;
		limMaxSnowflakePer = 0;
		limPoolMin = 0;
		limPoolMax = 0;
		limFetchAllowedHostsText = '';
		limFetchMaxResponseBytes = 0;
		permsOpen = false;
		envOpen = false;
		limitsOpen = false;
		idOpen = false;
		modalOpen = true;
		if (fDomain) loadSecretsForDomain(fDomain);
	}

	function openEdit(f: FlareRow) {
		editing = f;
		formError = '';
		fId = f.id;
		fName = f.name;
		fDomain = f.domain;
		fEnabled = Boolean(f.enabled);
		fRoutes = (f.routes ?? []).map((r) => ({
			path: r.path ?? '',
			method: r.method ?? '*',
			priority: r.priority ?? 0
		}));
		if (fRoutes.length === 0) fRoutes = [{ path: '/*', method: '*', priority: 10 }];
		fEnvText = Object.entries(f.env ?? {})
			.map(([k, v]) => `${k}=${v}`)
			.join('\n');
		fWasmFile = null;

		fRequiresBody = Boolean(f.requires_body);
		fRequiresRawAuth = Boolean(f.requires_raw_auth);
		fWritesAuroraKV = Boolean(f.writes_aurora_kv);
		fWritesSparkKV = Boolean(f.writes_spark_kv);
		fWritesPlasmaKV = Boolean(f.writes_plasma_kv);
		fRequiresWebSocket = Boolean(f.requires_web_socket);
		fMaxWSConnections = f.max_ws_connections ?? 0;
		fAllowedSecrets = [...(f.allowed_secrets ?? [])];

		const l = f.limits ?? {};
		limMaxMemoryBytes = l.max_memory_bytes ?? 0;
		limMaxFuel = l.max_fuel ?? 0;
		limMaxDurationMs = l.max_duration_ms ?? 0;
		limMaxFetchRequests = l.max_fetch_requests ?? 0;
		limMaxTtlSecs = l.max_ttl_secs ?? 0;
		limMaxSparkWritesPer = l.max_spark_writes_per ?? 0;
		limMaxSparkReadsPer = l.max_spark_reads_per ?? 0;
		limMaxPlasmaWritesPer = l.max_plasma_writes_per ?? 0;
		limMaxPlasmaReadsPer = l.max_plasma_reads_per ?? 0;
		limMaxKvValueBytes = l.max_kv_value_bytes ?? 0;
		limMaxSnowflakePer = l.max_snowflake_per ?? 0;
		limMaxConcurrent = l.max_concurrent ?? 0;
		limPoolMin = l.pool_min ?? 0;
		limPoolMax = l.pool_max ?? 0;
		limFetchAllowedHostsText = joinLines(l.fetch_allowed_hosts);
		limFetchMaxResponseBytes = l.fetch_max_response_bytes ?? 0;

		permsOpen = false;
		envOpen = false;
		limitsOpen = false;
		idOpen = false;
		modalOpen = true;
		if (fDomain) loadSecretsForDomain(fDomain);
	}

	function parseEnv(raw: string): Record<string, string> {
		const out: Record<string, string> = {};
		for (const line of raw.split('\n')) {
			const t = line.trim();
			if (!t) continue;
			const idx = t.indexOf('=');
			if (idx <= 0) continue;
			out[t.slice(0, idx).trim()] = t.slice(idx + 1).trim();
		}
		return out;
	}

	function slugify(name: string): string {
		return name
			.toLowerCase()
			.replace(/[^a-z0-9-]+/g, '-')
			.replace(/^-+|-+$/g, '');
	}

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		if (!fName.trim() || !fDomain.trim()) {
			formError = 'Function name and site domain are required.';
			return;
		}
		if (!editing && !fWasmFile) {
			formError = 'Upload a compiled .wasm module to deploy a new Edge Function.';
			return;
		}

		const configPayload = {
			id: fId.trim() || slugify(fName) || fName.trim(),
			name: fName.trim(),
			domain: fDomain.trim(),
			enabled: fEnabled,
			routes: fRoutes
				.filter((r) => r.path.trim() !== '')
				.map((r) => ({
					path: r.path.trim(),
					method: r.method.trim() || '*',
					priority: Number(r.priority) || 0
				})),
			env: parseEnv(fEnvText),
			requires_body: fRequiresBody,
			requires_raw_auth: fRequiresRawAuth,
			writes_aurora_kv: fWritesAuroraKV,
			writes_spark_kv: fWritesSparkKV,
			writes_plasma_kv: fWritesPlasmaKV,
			requires_web_socket: fRequiresWebSocket,
			max_ws_connections: Number(fMaxWSConnections) || 0,
			allowed_secrets: fAllowedSecrets,
			limits: {
				max_memory_bytes: Number(limMaxMemoryBytes) || 0,
				max_fuel: Number(limMaxFuel) || 0,
				max_duration_ms: Number(limMaxDurationMs) || 0,
				max_fetch_requests: Number(limMaxFetchRequests) || 0,
				max_ttl_secs: Number(limMaxTtlSecs) || 0,
				max_spark_writes_per: Number(limMaxSparkWritesPer) || 0,
				max_spark_reads_per: Number(limMaxSparkReadsPer) || 0,
				max_plasma_writes_per: Number(limMaxPlasmaWritesPer) || 0,
				max_plasma_reads_per: Number(limMaxPlasmaReadsPer) || 0,
				max_kv_value_bytes: Number(limMaxKvValueBytes) || 0,
				max_snowflake_per: Number(limMaxSnowflakePer) || 0,
				max_concurrent: Number(limMaxConcurrent) || 0,
				pool_min: Number(limPoolMin) || 0,
				pool_max: Number(limPoolMax) || 0,
				fetch_allowed_hosts: splitLinesOrCommas(limFetchAllowedHostsText),
				fetch_max_response_bytes: Math.max(0, Number(limFetchMaxResponseBytes) || 0)
			}
		};

		const formData = new FormData();
		formData.append('config', JSON.stringify(configPayload));
		if (fWasmFile) {
			formData.append('wasm', fWasmFile);
		}

		saving = true;
		try {
			if (editing) {
				await api.upload(`/api/v1/flares/${enc(editing.id)}`, formData, 'PUT');
				toastStore.success(`Updated Edge Function "${fName}".`);
			} else {
				await api.upload('/api/v1/flares', formData, 'POST');
				toastStore.success(`Deployed Edge Function "${fName}".`);
			}
			modalOpen = false;
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save Edge Function';
		} finally {
			saving = false;
		}
	}

	async function toggleEnabled(f: FlareRow) {
		const action = f.enabled ? 'disable' : 'enable';
		try {
			await api.post(`/api/v1/flares/${enc(f.id)}/${action}`);
			toastStore.success(`Edge Function "${f.name}" ${f.enabled ? 'paused' : 'activated'}.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : `Failed to ${action} function`);
		}
	}

	async function handleDelete(f: FlareRow) {
		const ok = await confirmStore.ask({
			title: `Delete Edge Function "${f.name}"?`,
			message: `Remove WebAssembly worker "${f.name}" (${f.id}) from ${f.domain}?`,
			confirmLabel: 'Delete Function',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/flares/${enc(f.id)}`);
			toastStore.success(`Deleted Edge Function "${f.name}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete function');
		}
	}

	const columns: ColumnDef<FlareRow>[] = [
		{ key: 'name', label: 'Function', sortable: true },
		{ key: 'domain', label: 'Site', sortable: true },
		{ key: 'enabled', label: 'Status', sortable: true, sortValue: (r) => (r.enabled ? 1 : 0) },
		{ key: 'capabilities', label: 'Permissions', hideOnMobile: true },
		{ key: 'deployed_at', label: 'Deployed', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<FlareRow>[] = [
		{ id: 'enabled', label: 'Active', predicate: (r) => Boolean(r.enabled) },
		{ id: 'disabled', label: 'Paused', predicate: (r) => !r.enabled },
		{ id: 'ws', label: 'WebSocket', predicate: (r) => Boolean(r.requires_web_socket) },
		{
			id: 'kv',
			label: 'KV Access',
			predicate: (r) => Boolean(r.writes_aurora_kv || r.writes_spark_kv || r.writes_plasma_kv)
		}
	];
</script>

<svelte:head>
	<title>Edge Functions (Flares) · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Edge Rules & Functions"
		subtitle="Custom WebAssembly serverless functions (Flares) running directly at every edge node."
	>
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreate}>
					<Plus class="h-4 w-4" />
					Deploy Function
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs
		tabs={EDGE_COMPUTE_TABS}
		activeId="flares"
		ariaLabel="Edge Rules and Functions"
	/>

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Deployed Functions" value={flares.length}>
			{#snippet icon()}<Cpu class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Active"
			value={flares.filter((f) => f.enabled).length}
			tone="success"
		/>
		<StatCard
			label="WebSocket Workers"
			value={flares.filter((f) => f.requires_web_socket).length}
		/>
	</div>

	<DataTable
		rows={flares}
		{columns}
		{facets}
		rowKey={(r) => r.id}
		defaultSort="name"
		searchPlaceholder="Filter functions by name, ID, site, route, or checksum…"
		searchText={(r) =>
			[r.id, r.name, r.domain, r.checksum ?? '', ...(r.routes ?? []).map((x) => x.path)].join(' ')}
		{loading}
		emptyTitle="No Edge Functions deployed"
		emptyDescription="Upload a compiled WebAssembly (.wasm) module to run custom request logic at the edge."
	>
		{#snippet emptyAction()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreate}>
					<Plus class="h-4 w-4" />
					Deploy Your First Function
				</button>
			{/if}
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-3">
				<div class="font-semibold">{row.name}</div>
				<div class="font-mono text-xs" style="color: var(--text-muted);">
					{row.id}{row.checksum ? ` · ${row.checksum.slice(0, 10)}` : ''}
				</div>
			</td>
			<td class="px-4 py-3 font-mono text-xs">{row.domain}</td>
			<td class="px-4 py-3">
				<Badge variant={row.enabled ? 'success' : 'neutral'} dot>
					{row.enabled ? 'Active' : 'Paused'}
				</Badge>
			</td>
			<td class="hidden px-4 py-3 md:table-cell">
				<div class="flex flex-wrap gap-1">
					{#if row.writes_spark_kv}<Badge variant="neutral">Local KV</Badge>{/if}
					{#if row.writes_plasma_kv}<Badge variant="neutral">Global KV</Badge>{/if}
					{#if row.writes_aurora_kv}<Badge variant="neutral">Aurora KV</Badge>{/if}
					{#if row.requires_web_socket}
						<Badge variant="neutral">WS{row.max_ws_connections ? ` (${row.max_ws_connections})` : ''}</Badge>
					{/if}
					{#if row.allowed_secrets?.length}
						<Badge variant="neutral">{row.allowed_secrets.length} secret(s)</Badge>
					{/if}
					{#if row.limits?.fetch_allowed_hosts?.length}
						<Badge variant="neutral" mono>fetch:{row.limits.fetch_allowed_hosts.length} host(s)</Badge>
					{/if}
					{#if row.limits?.fetch_max_response_bytes && row.limits.fetch_max_response_bytes > 0}
						<Badge variant="neutral" mono>fetch≤{formatBytes(row.limits.fetch_max_response_bytes)}</Badge>
					{/if}
				</div>
			</td>
			<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
				{formatDateTime(row.deployed_at)}
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							aria-label="{row.enabled ? 'Disable' : 'Enable'} {row.name}"
							onclick={() => toggleEnabled(row)}
						>
							{#if row.enabled}
								<PowerOff class="h-3.5 w-3.5" />
								Pause
							{:else}
								<Power class="h-3.5 w-3.5" />
								Activate
							{/if}
						</button>
						<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEdit(row)}>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete function {row.name}"
							onclick={() => handleDelete(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					{/if}
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal
	open={modalOpen}
	title={editing ? `Edit Edge Function "${editing.name}"` : 'Deploy Edge Function'}
	subtitle="Upload a compiled WebAssembly (.wasm) module and map it to one or more URL paths."
	size="xl"
	onClose={() => (modalOpen = false)}
>
	<form id="flare-form" class="space-y-4" onsubmit={handleSubmit}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Essentials -->
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="fl-name">Function Name</label>
				<input
					id="fl-name"
					class="input"
					placeholder="Auth Edge Worker"
					required
					bind:value={fName}
				/>
			</div>
			<div>
				<label class="label" for="fl-domain">Site / Domain</label>
				<FilterableSelect
					id="fl-domain"
					mono
					options={domainOptions}
					placeholder="Select a site…"
					bind:value={fDomain}
					onchange={(v) => loadSecretsForDomain(v)}
				/>
			</div>
		</div>

		<!-- WASM Upload -->
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-dashed p-3.5"
			style="border-color: var(--border-strong); background: var(--bg-raised);"
		>
			<div>
				<label class="label !mb-0" for="fl-wasm">
					WebAssembly (.wasm) Binary {editing ? '(optional — leave blank to keep current)' : '(required)'}
				</label>
				<p class="field-hint">
					{fWasmFile
						? `Selected: ${fWasmFile.name} (${formatBytes(fWasmFile.size)})`
						: editing?.checksum
							? `Current SHA-256: ${editing.checksum.slice(0, 20)}…`
							: 'Upload a compiled .wasm module'}
				</p>
			</div>
			<label class="btn btn-sm btn-secondary cursor-pointer">
				<Upload class="h-3.5 w-3.5" />
				Choose .wasm File
				<input
					id="fl-wasm"
					type="file"
					accept=".wasm,application/wasm"
					class="sr-only"
					onchange={(e) => {
						const files = (e.currentTarget as HTMLInputElement).files;
						fWasmFile = files && files[0] ? files[0] : null;
					}}
				/>
			</label>
		</div>

		<!-- Routes -->
		<div class="space-y-2">
			<div class="flex items-center justify-between">
				<h3 class="text-sm font-semibold">Trigger Routes</h3>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => (fRoutes = [...fRoutes, { path: '/*', method: '*', priority: 10 }])}
				>
					<Plus class="h-3.5 w-3.5" />
					Add Route
				</button>
			</div>
			{#each fRoutes as r, i (i)}
				<div class="grid grid-cols-12 items-end gap-2">
					<div class="col-span-6">
						<label class="label" for="fl-r-path-{i}">Path Pattern</label>
						<input id="fl-r-path-{i}" class="input font-mono text-xs" bind:value={r.path} />
					</div>
					<div class="col-span-3">
						<label class="label" for="fl-r-meth-{i}">Method</label>
						<FilterableSelect
							id="fl-r-meth-{i}"
							size="sm"
							mono
							allowCustom
							options={METHOD_OPTIONS}
							bind:value={r.method}
						/>
					</div>
					<div class="col-span-2">
						<label class="label" for="fl-r-prio-{i}">Priority</label>
						<input id="fl-r-prio-{i}" type="number" class="input font-mono text-xs" bind:value={r.priority} />
					</div>
					<div class="col-span-1 text-right">
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost !px-1.5"
							aria-label="Remove route {i + 1}"
							onclick={() => (fRoutes = fRoutes.filter((_, idx) => idx !== i))}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</div>
			{/each}
		</div>

		<ToggleSwitch
			id="fl-enabled"
			label="Enable Function Immediately"
			description="When disabled, the module stays uploaded but does not intercept matching requests."
			bind:checked={fEnabled}
		/>

		<!-- Progressive Disclosure 1: Permissions & Data Access -->
		<CollapsibleSection
			title="Permissions & Data Access"
			subtitle="Grant access to request bodies, KV stores, WebSockets, and encrypted site secrets."
			summary={permsSummary}
			bind:open={permsOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<ToggleSwitch
						label="Read Request Body"
						description="Buffer incoming request payload for inspection."
						compact
						bind:checked={fRequiresBody}
					/>
					<ToggleSwitch
						label="Read Raw Authorization Header"
						description="Expose unredacted Authorization credentials."
						compact
						bind:checked={fRequiresRawAuth}
					/>
					<ToggleSwitch
						label="Write Local Edge KV (Spark)"
						description="Allow node-local key-value mutations."
						compact
						bind:checked={fWritesSparkKV}
					/>
					<ToggleSwitch
						label="Write Global Synced KV (Plasma)"
						description="Allow cluster-replicated KV & counter writes."
						compact
						bind:checked={fWritesPlasmaKV}
					/>
					<ToggleSwitch
						label="Write Aurora KV"
						description="Allow legacy Aurora KV writes."
						compact
						bind:checked={fWritesAuroraKV}
					/>
					<ToggleSwitch
						label="WebSocket Support"
						description="Allow upgrading requests to WebSocket streams."
						compact
						bind:checked={fRequiresWebSocket}
					/>
				</div>

				{#if fRequiresWebSocket}
					<div class="max-w-xs">
						<label class="label" for="fl-max-ws">Max Concurrent WebSocket Connections</label>
						<input
							id="fl-max-ws"
							type="number"
							min="0"
							class="input font-mono text-xs"
							bind:value={fMaxWSConnections}
						/>
						<p class="field-hint">0 uses the cluster default limit.</p>
					</div>
				{/if}

				<div>
					<label class="label" for="fl-secrets">Allowed Site Secrets</label>
					<FilterableMultiSelect
						id="fl-secrets"
						mono
						allowCustom
						placeholder="Select secrets from {fDomain || 'this site'} or type key name…"
						options={secretOptions}
						bind:selected={fAllowedSecrets}
					/>
					<p class="field-hint">
						Only explicitly granted secret keys are readable inside this function.
					</p>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Progressive Disclosure 2: Environment Variables -->
		<CollapsibleSection
			title="Environment Variables"
			subtitle="Non-secret configuration injected into the WebAssembly runtime."
			summary={envCount > 0 ? `${envCount} variable(s)` : 'None'}
			bind:open={envOpen}
		>
			<div>
				<label class="label" for="fl-env">KEY=VALUE (one per line)</label>
				<textarea
					id="fl-env"
					rows="3"
					class="textarea font-mono text-xs"
					placeholder="LOG_LEVEL=info&#10;FEATURE_X=1"
					bind:value={fEnvText}
				></textarea>
			</div>
		</CollapsibleSection>

		<!-- Progressive Disclosure 3: Resource & Instance Pool Limits (All 14 fields preserved!) -->
		<CollapsibleSection
			title="Resource & Instance Pool Limits"
			subtitle="CPU time, memory ceiling, per-request KV quotas, and warm instance pooling. Leave at 0 for cluster defaults."
			summary={limitsSummary}
			bind:open={limitsOpen}
		>
			<div class="space-y-4">
				<div class="flex flex-wrap items-center gap-2">
					<span class="text-xs font-medium" style="color: var(--text-muted);">Presets:</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => applyResourcePreset('light')}
					>
						Lightweight (16 MiB / 50ms)
					</button>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => applyResourcePreset('standard')}
					>
						Standard (64 MiB / 200ms)
					</button>
					<button
						type="button"
						class="btn btn-sm btn-ghost"
						onclick={() => applyResourcePreset('defaults')}
					>
						Reset to Cluster Defaults (0)
					</button>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
					<ByteInput
						id="lim-mem"
						label="Max Memory"
						defaultUnit="MiB"
						allowZeroDefault
						bind:value={limMaxMemoryBytes}
					/>
					<ByteInput
						id="lim-kvb"
						label="Max KV Value Size"
						defaultUnit="KiB"
						allowZeroDefault
						bind:value={limMaxKvValueBytes}
					/>
					<DurationInput
						id="lim-ttl"
						label="Max KV Entry TTL"
						defaultUnit="h"
						bind:value={limMaxTtlSecs}
					/>
				</div>

				<div class="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">
					<div>
						<label class="label" for="lim-dur">Max Duration (ms)</label>
						<input id="lim-dur" type="number" class="input font-mono text-xs" bind:value={limMaxDurationMs} />
					</div>
					<div>
						<label class="label" for="lim-fuel">Max Fuel (instructions)</label>
						<input id="lim-fuel" type="number" class="input font-mono text-xs" bind:value={limMaxFuel} />
					</div>
					<div>
						<label class="label" for="lim-fetch">Max Subrequests</label>
						<input id="lim-fetch" type="number" class="input font-mono text-xs" bind:value={limMaxFetchRequests} />
					</div>
					<div>
						<label class="label" for="lim-conc">Max Concurrent</label>
						<input id="lim-conc" type="number" class="input font-mono text-xs" bind:value={limMaxConcurrent} />
					</div>
					<div>
						<label class="label" for="lim-sw">Spark Writes / req</label>
						<input id="lim-sw" type="number" class="input font-mono text-xs" bind:value={limMaxSparkWritesPer} />
					</div>
					<div>
						<label class="label" for="lim-sr">Spark Reads / req</label>
						<input id="lim-sr" type="number" class="input font-mono text-xs" bind:value={limMaxSparkReadsPer} />
					</div>
					<div>
						<label class="label" for="lim-pw">Plasma Writes / req</label>
						<input id="lim-pw" type="number" class="input font-mono text-xs" bind:value={limMaxPlasmaWritesPer} />
					</div>
					<div>
						<label class="label" for="lim-pr">Plasma Reads / req</label>
						<input id="lim-pr" type="number" class="input font-mono text-xs" bind:value={limMaxPlasmaReadsPer} />
					</div>
					<div>
						<label class="label" for="lim-sf">Snowflake IDs / req</label>
						<input id="lim-sf" type="number" class="input font-mono text-xs" bind:value={limMaxSnowflakePer} />
					</div>
					<div>
						<label class="label" for="lim-pmin">Warm Pool Min</label>
						<input id="lim-pmin" type="number" class="input font-mono text-xs" bind:value={limPoolMin} />
					</div>
					<div>
						<label class="label" for="lim-pmax">Warm Pool Max</label>
						<input id="lim-pmax" type="number" class="input font-mono text-xs" bind:value={limPoolMax} />
					</div>
				</div>

				<div class="space-y-3 border-t pt-4" style="border-color: var(--border);">
					<h4 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Outbound Fetch Proxy Limits
					</h4>
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="lim-fetch-hosts">Allowed Fetch Hosts</label>
							<textarea
								id="lim-fetch-hosts"
								rows="3"
								class="textarea font-mono text-xs"
								placeholder="api.example.com&#10;*.cdn.example.com"
								bind:value={limFetchAllowedHostsText}
							></textarea>
							<p class="field-hint">Leave empty to inherit cluster fetch allowlist. Narrowly scopes outbound hosts this function may fetch.</p>
						</div>
						<ByteInput
							id="lim-fetch-max"
							label="Max Fetch Response Size"
							defaultUnit="MiB"
							allowZeroDefault
							hint="0 = inherit node & cluster fetch ceiling."
							bind:value={limFetchMaxResponseBytes}
						/>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Progressive Disclosure 4: Custom Function ID -->
		<CollapsibleSection
			title="Custom Function ID"
			subtitle="Auto-generated from function name unless customized."
			summary={fId || slugify(fName) || 'Auto'}
			bind:open={idOpen}
		>
			<div class="max-w-md">
				<label class="label" for="fl-id">Function Identifier</label>
				<input
					id="fl-id"
					class="input font-mono text-xs"
					placeholder="auth-edge-worker"
					disabled={Boolean(editing)}
					bind:value={fId}
				/>
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (modalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="flare-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Deploying…' : editing ? 'Save & Update Function' : 'Deploy Function'}
		</button>
	{/snippet}
</Modal>
