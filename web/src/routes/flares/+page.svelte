<script lang="ts">
	import { onMount } from 'svelte';
	import { Cpu, Plus, Pencil, Trash2, Power, PowerOff, Upload } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal, StatCard } from '$lib/components';
	import type { ColumnDef, FacetChip } from '$lib/components';
	import type { DomainConfig } from '$lib/types';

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
		// All 9 v2 FlareResourceLimits fields
		max_spark_writes_per?: number;
		max_spark_reads_per?: number;
		max_plasma_writes_per?: number;
		max_plasma_reads_per?: number;
		max_kv_value_bytes?: number;
		max_snowflake_per?: number;
		max_concurrent?: number;
		pool_min?: number;
		pool_max?: number;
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
		// v2 capability fields
		writes_spark_kv?: boolean;
		writes_plasma_kv?: boolean;
		requires_web_socket?: boolean;
		max_ws_connections?: number;
		allowed_secrets?: string[];
	}

	let flares = $state<FlareRow[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);

	// Modal state
	let modalOpen = $state(false);
	let editing = $state<FlareRow | null>(null);
	let saving = $state(false);
	let formError = $state('');

	// Form fields (every single v1 + v2 field preserved!)
	let fId = $state('');
	let fName = $state('');
	let fDomain = $state('');
	let fEnabled = $state(true);
	let fRoutes = $state<FlareRouteWire[]>([]);
	let fEnvText = $state('');
	let fWasmFile = $state<File | null>(null);

	// Capabilities (v1 + all 5 v2 capability fields)
	let fRequiresBody = $state(false);
	let fRequiresRawAuth = $state(false);
	let fWritesAuroraKV = $state(false);
	let fWritesSparkKV = $state(false);
	let fWritesPlasmaKV = $state(false);
	let fRequiresWebSocket = $state(false);
	let fMaxWSConnections = $state(0);
	let fAllowedSecretsText = $state('');

	// Resource limits (5 v1 + all 9 v2 fields)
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
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Flares');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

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
		fAllowedSecretsText = '';
		limMaxMemoryBytes = 16 * 1024 * 1024;
		limMaxFuel = 10_000_000;
		limMaxDurationMs = 50;
		limMaxFetchRequests = 10;
		limMaxTtlSecs = 3600;
		limMaxSparkWritesPer = 0;
		limMaxSparkReadsPer = 0;
		limMaxPlasmaWritesPer = 0;
		limMaxPlasmaReadsPer = 0;
		limMaxKvValueBytes = 0;
		limMaxSnowflakePer = 0;
		limMaxConcurrent = 0;
		limPoolMin = 0;
		limPoolMax = 0;
		modalOpen = true;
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
		fAllowedSecretsText = (f.allowed_secrets ?? []).join('\n');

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
		modalOpen = true;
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

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		if (!fName.trim() || !fDomain.trim()) {
			formError = 'Flare name and domain are required.';
			return;
		}
		if (!editing && !fWasmFile) {
			formError = 'A compiled .wasm binary file is required when deploying a new Flare.';
			return;
		}

		const configPayload = {
			id: fId.trim() || fName.trim(),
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
			allowed_secrets: splitLinesOrCommas(fAllowedSecretsText),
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
				pool_max: Number(limPoolMax) || 0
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
				toastStore.success(`Updated Flare "${fName}".`);
			} else {
				await api.upload('/api/v1/flares', formData, 'POST');
				toastStore.success(`Deployed Flare "${fName}".`);
			}
			modalOpen = false;
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save Flare';
		} finally {
			saving = false;
		}
	}

	async function toggleEnabled(f: FlareRow) {
		const action = f.enabled ? 'disable' : 'enable';
		try {
			await api.post(`/api/v1/flares/${enc(f.id)}/${action}`);
			toastStore.success(`Flare "${f.name}" ${f.enabled ? 'disabled' : 'enabled'}.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : `Failed to ${action} Flare`);
		}
	}

	async function handleDelete(f: FlareRow) {
		const ok = await confirmStore.ask({
			title: `Delete Flare "${f.name}"?`,
			message: `Remove WASM worker "${f.name}" (${f.id}) from domain ${f.domain}?`,
			confirmLabel: 'Delete Flare',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/flares/${enc(f.id)}`);
			toastStore.success(`Deleted Flare "${f.name}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete Flare');
		}
	}

	const columns: ColumnDef<FlareRow>[] = [
		{ key: 'name', label: 'Flare', sortable: true },
		{ key: 'domain', label: 'Domain', sortable: true },
		{ key: 'enabled', label: 'Status', sortable: true, sortValue: (r) => (r.enabled ? 1 : 0) },
		{ key: 'capabilities', label: 'v2 Capabilities', hideOnMobile: true },
		{ key: 'deployed_at', label: 'Deployed', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<FlareRow>[] = [
		{ id: 'enabled', label: 'Enabled', predicate: (r) => Boolean(r.enabled) },
		{ id: 'disabled', label: 'Disabled', predicate: (r) => !r.enabled },
		{ id: 'ws', label: 'WebSocket', predicate: (r) => Boolean(r.requires_web_socket) },
		{
			id: 'kv',
			label: 'KV Writers',
			predicate: (r) => Boolean(r.writes_aurora_kv || r.writes_spark_kv || r.writes_plasma_kv)
		}
	];
</script>

<svelte:head>
	<title>Flares (WASM) · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Flares (Edge WASM Functions)</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Deploy and configure WebAssembly edge functions with full v2 KV, WebSocket, secret, and pool limits.
			</p>
		</div>
		{#if authStore.isAdmin}
			<button type="button" class="btn btn-primary" onclick={openCreate}>
				<Plus class="h-4 w-4" />
				Deploy Flare
			</button>
		{/if}
	</div>

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Total Flares" value={flares.length}>
			{#snippet icon()}<Cpu class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Active"
			value={flares.filter((f) => f.enabled).length}
			tone="success"
		/>
		<StatCard
			label="WebSocket Enabled"
			value={flares.filter((f) => f.requires_web_socket).length}
			tone="primary"
		/>
	</div>

	<DataTable
		rows={flares}
		{columns}
		{facets}
		rowKey={(r) => r.id}
		defaultSort="name"
		searchPlaceholder="Search Flares by name, id, domain, route, or checksum…"
		searchText={(r) =>
			[r.id, r.name, r.domain, r.checksum ?? '', ...(r.routes ?? []).map((x) => x.path)].join(' ')}
		{loading}
		emptyTitle="No Flares deployed"
		emptyDescription="Upload a compiled .wasm module to execute custom logic at every edge node."
	>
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
					{row.enabled ? 'Enabled' : 'Disabled'}
				</Badge>
			</td>
			<td class="hidden px-4 py-3 md:table-cell">
				<div class="flex flex-wrap gap-1">
					{#if row.writes_spark_kv}<Badge variant="primary">Spark KV</Badge>{/if}
					{#if row.writes_plasma_kv}<Badge variant="primary">Plasma KV</Badge>{/if}
					{#if row.writes_aurora_kv}<Badge variant="neutral">Aurora KV</Badge>{/if}
					{#if row.requires_web_socket}
						<Badge variant="warning">WS{row.max_ws_connections ? ` (${row.max_ws_connections})` : ''}</Badge>
					{/if}
					{#if row.allowed_secrets?.length}
						<Badge variant="neutral">{row.allowed_secrets.length} secrets</Badge>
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
								Disable
							{:else}
								<Power class="h-3.5 w-3.5" />
								Enable
							{/if}
						</button>
						<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEdit(row)}>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete Flare {row.name}"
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
	title={editing ? `Edit Flare "${editing.name}"` : 'Deploy New Flare (WASM)'}
	subtitle="Configure routes, WASM binary, v2 capabilities, and all 14 resource/pool limits."
	size="xl"
	onClose={() => (modalOpen = false)}
>
	<form id="flare-form" class="space-y-5" onsubmit={handleSubmit}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Identity -->
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
			<div>
				<label class="label" for="fl-id">Flare ID</label>
				<input
					id="fl-id"
					class="input font-mono text-xs"
					placeholder="auth-edge-worker"
					disabled={Boolean(editing)}
					bind:value={fId}
				/>
			</div>
			<div>
				<label class="label" for="fl-name">Display Name</label>
				<input id="fl-name" class="input" placeholder="Auth Edge Worker" required bind:value={fName} />
			</div>
			<div>
				<label class="label" for="fl-domain">Domain</label>
				<select id="fl-domain" class="select font-mono text-xs" required bind:value={fDomain}>
					{#each domains as d (d.domain)}
						<option value={d.domain}>{d.domain}</option>
					{/each}
				</select>
			</div>
		</div>

		<!-- WASM Upload -->
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3"
			style="border-color: var(--border); background: var(--bg-raised);"
		>
			<div>
				<label class="label !mb-0" for="fl-wasm">
					WASM Module Binary {editing ? '(optional — leave blank to keep existing)' : '(required)'}
				</label>
				<p class="field-hint">
					{fWasmFile
						? `Selected: ${fWasmFile.name} (${fWasmFile.size.toLocaleString()} bytes)`
						: editing?.checksum
							? `Current SHA-256: ${editing.checksum}`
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
				<h3 class="text-sm font-semibold">Routes</h3>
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
						<input id="fl-r-meth-{i}" class="input font-mono text-xs" placeholder="* or GET" bind:value={r.method} />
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

		<!-- Capabilities (v1 + v2) -->
		<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
			<h3 class="text-sm font-semibold">Capabilities &amp; Permissions (v1 + v2)</h3>
			<div class="grid grid-cols-2 gap-3 sm:grid-cols-3">
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fEnabled} />
					Enabled
				</label>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fRequiresBody} />
					Requires Request Body
				</label>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fRequiresRawAuth} />
					Requires Raw Auth Header
				</label>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fWritesAuroraKV} />
					Writes Aurora KV
				</label>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fWritesSparkKV} />
					Writes Spark KV (v2)
				</label>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fWritesPlasmaKV} />
					Writes Plasma KV (v2)
				</label>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={fRequiresWebSocket} />
					Requires WebSocket (v2)
				</label>
			</div>

			<div class="grid grid-cols-1 gap-4 pt-2 sm:grid-cols-2">
				<div>
					<label class="label" for="fl-max-ws">Max WebSocket Connections (v2)</label>
					<input
						id="fl-max-ws"
						type="number"
						min="0"
						class="input font-mono text-xs"
						bind:value={fMaxWSConnections}
					/>
				</div>
				<div>
					<label class="label" for="fl-secrets">Allowed Domain Secrets (v2, one per line)</label>
					<textarea
						id="fl-secrets"
						rows="2"
						class="textarea font-mono text-xs"
						placeholder="API_TOKEN&#10;SIGNING_KEY"
						bind:value={fAllowedSecretsText}
					></textarea>
				</div>
			</div>
		</div>

		<!-- All 14 Resource Limits (5 v1 + 9 v2) -->
		<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
			<h3 class="text-sm font-semibold">Resource &amp; Instance Pool Limits (v1 + all 9 v2 fields)</h3>
			<div class="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
				<div>
					<label class="label" for="lim-mem">Max Memory (bytes)</label>
					<input id="lim-mem" type="number" class="input font-mono text-xs" bind:value={limMaxMemoryBytes} />
				</div>
				<div>
					<label class="label" for="lim-fuel">Max Fuel</label>
					<input id="lim-fuel" type="number" class="input font-mono text-xs" bind:value={limMaxFuel} />
				</div>
				<div>
					<label class="label" for="lim-dur">Max Duration (ms)</label>
					<input id="lim-dur" type="number" class="input font-mono text-xs" bind:value={limMaxDurationMs} />
				</div>
				<div>
					<label class="label" for="lim-fetch">Max Fetch Requests</label>
					<input id="lim-fetch" type="number" class="input font-mono text-xs" bind:value={limMaxFetchRequests} />
				</div>
				<div>
					<label class="label" for="lim-ttl">Max TTL (secs)</label>
					<input id="lim-ttl" type="number" class="input font-mono text-xs" bind:value={limMaxTtlSecs} />
				</div>

				<!-- All 9 v2 limits -->
				<div>
					<label class="label" for="lim-sw">Max Spark Writes/inv</label>
					<input id="lim-sw" type="number" class="input font-mono text-xs" bind:value={limMaxSparkWritesPer} />
				</div>
				<div>
					<label class="label" for="lim-sr">Max Spark Reads/inv</label>
					<input id="lim-sr" type="number" class="input font-mono text-xs" bind:value={limMaxSparkReadsPer} />
				</div>
				<div>
					<label class="label" for="lim-pw">Max Plasma Writes/inv</label>
					<input id="lim-pw" type="number" class="input font-mono text-xs" bind:value={limMaxPlasmaWritesPer} />
				</div>
				<div>
					<label class="label" for="lim-pr">Max Plasma Reads/inv</label>
					<input id="lim-pr" type="number" class="input font-mono text-xs" bind:value={limMaxPlasmaReadsPer} />
				</div>
				<div>
					<label class="label" for="lim-kvb">Max KV Value (bytes)</label>
					<input id="lim-kvb" type="number" class="input font-mono text-xs" bind:value={limMaxKvValueBytes} />
				</div>
				<div>
					<label class="label" for="lim-sf">Max Snowflake IDs/inv</label>
					<input id="lim-sf" type="number" class="input font-mono text-xs" bind:value={limMaxSnowflakePer} />
				</div>
				<div>
					<label class="label" for="lim-conc">Max Concurrent</label>
					<input id="lim-conc" type="number" class="input font-mono text-xs" bind:value={limMaxConcurrent} />
				</div>
				<div>
					<label class="label" for="lim-pmin">Pool Min Instances</label>
					<input id="lim-pmin" type="number" class="input font-mono text-xs" bind:value={limPoolMin} />
				</div>
				<div>
					<label class="label" for="lim-pmax">Pool Max Instances</label>
					<input id="lim-pmax" type="number" class="input font-mono text-xs" bind:value={limPoolMax} />
				</div>
			</div>
		</div>

		<div>
			<label class="label" for="fl-env">Environment Variables (KEY=VALUE per line)</label>
			<textarea
				id="fl-env"
				rows="3"
				class="textarea font-mono text-xs"
				placeholder="LOG_LEVEL=info&#10;FEATURE_X=1"
				bind:value={fEnvText}
			></textarea>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (modalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="flare-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Deploying…' : editing ? 'Save & Update Flare' : 'Deploy Flare'}
		</button>
	{/snippet}
</Modal>
