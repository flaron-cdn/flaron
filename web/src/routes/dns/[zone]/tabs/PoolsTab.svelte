<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Activity,
		Plus,
		Pencil,
		Trash2,
		RefreshCw,
		Link2,
		CheckCircle2,
		AlertTriangle,
		XCircle
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatRelativeTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		DurationInput,
		FilterableSelect,
		SlideOver,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SelectOption } from '$lib/components';

	interface Props {
		zoneName?: string;
		onBindPool?: (poolName: string) => void;
		onPoolsChanged?: () => void;
	}

	let { zoneName, onBindPool, onPoolsChanged }: Props = $props();

	interface PoolEndpointWire {
		id: string;
		address: string;
		weight?: number;
		priority?: number;
		region?: string;
		lat?: number;
		lon?: number;
		enabled: boolean;
	}

	interface PoolHealthCheckWire {
		protocol: '' | 'http' | 'https' | 'tcp' | string;
		path?: string;
		port?: number;
		host_header?: string;
		expected_status?: number;
		interval_seconds?: number;
		timeout_seconds?: number;
		failure_threshold?: number;
		tls_verify_mode?: '' | 'strict' | 'permissive_warn' | 'insecure' | string;
	}

	interface PoolEndpointHealthWire {
		id: string;
		address: string;
		healthy: boolean;
		latency_ms?: number;
		last_checked?: string;
		last_error?: string;
	}

	interface PoolHealthSummaryWire {
		healthy_count: number;
		total_count: number;
		endpoints?: PoolEndpointHealthWire[];
	}

	interface DNSPoolWire {
		name: string;
		description?: string;
		strategy: 'WEIGHTED' | 'FAILOVER' | 'GEO_PROXIMITY' | string;
		endpoints: PoolEndpointWire[];
		health_check?: PoolHealthCheckWire | null;
		fallback_addresses?: string[];
		used_by?: string[];
		health?: PoolHealthSummaryWire | null;
		created_at?: string;
		updated_at?: string;
	}

	interface EditableEndpoint {
		_id: number;
		id: string;
		address: string;
		weight: number;
		priority: number;
		region: string;
		lat: string;
		lon: string;
		enabled: boolean;
	}

	type PoolRow = DNSPoolWire & Record<string, unknown>;

	const STRATEGY_OPTIONS: SelectOption[] = [
		{
			value: 'FAILOVER',
			label: 'Active-Passive Failover',
			description: 'Always answer with the lowest-priority healthy endpoint(s).'
		},
		{
			value: 'WEIGHTED',
			label: 'Weighted Round-Robin',
			description: 'Distribute healthy answers proportionally by endpoint weight.'
		},
		{
			value: 'GEO_PROXIMITY',
			label: 'Geographic Proximity',
			description: 'Answer with the healthy endpoint closest to the resolver.'
		}
	];

	const HC_PROTOCOL_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Disabled (No Active Probes)', description: 'Assume all enabled endpoints are healthy.' },
		{ value: 'https', label: 'HTTPS Probe', description: 'Send periodic HTTPS GET requests and verify status code.' },
		{ value: 'http', label: 'HTTP Probe', description: 'Send periodic HTTP GET requests and verify status code.' },
		{ value: 'tcp', label: 'TCP Connect Probe', description: 'Verify TCP handshake succeeds on the configured port.' }
	];

	const TLS_VERIFY_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit Cluster Default', description: 'Follow Default Origin TLS Verification from Settings.' },
		{ value: 'strict', label: 'Strict (Recommended)', description: 'Verify certificate chain & hostname against system + cluster CAs.' },
		{ value: 'permissive_warn', label: 'Permissive (Log Warning)', description: 'Allow untrusted certs while logging warnings.' },
		{ value: 'insecure', label: 'Insecure (Skip Verification)', description: 'Skip TLS certificate verification on probes.' }
	];

	let nextRowId = 1;
	function makeEndpoint(partial?: Partial<Omit<EditableEndpoint, '_id'>>): EditableEndpoint {
		const n = nextRowId++;
		return {
			_id: n,
			id: partial?.id ?? `ep-${n}`,
			address: partial?.address ?? '',
			weight: partial?.weight ?? 100,
			priority: partial?.priority ?? 10,
			region: partial?.region ?? '',
			lat: partial?.lat ?? '',
			lon: partial?.lon ?? '',
			enabled: partial?.enabled ?? true
		};
	}

	let pools = $state<PoolRow[]>([]);
	let loading = $state(true);
	let refreshing = $state(false);

	// SlideOver state
	let drawerOpen = $state(false);
	let editingPool = $state<PoolRow | null>(null);
	let saving = $state(false);
	let formError = $state('');
	let hcOpen = $state(false);
	let fallbackOpen = $state(false);

	// Form fields
	let fName = $state('');
	let fDescription = $state('');
	let fStrategy = $state<string>('FAILOVER');
	let fEndpoints = $state<EditableEndpoint[]>([makeEndpoint({ id: 'primary', priority: 10 })]);
	let fFallbackText = $state('');

	// Health check fields
	let hcProtocol = $state<string>('https');
	let hcPort = $state(443);
	let hcPath = $state('/healthz');
	let hcHostHeader = $state('');
	let hcExpectedStatus = $state(200);
	let hcIntervalSeconds = $state(15);
	let hcTimeoutSeconds = $state(5);
	let hcFailureThreshold = $state(3);
	let hcTlsVerifyMode = $state<string>('');

	let hcSummary = $derived.by(() => {
		if (!hcProtocol) return 'Disabled';
		const proto = hcProtocol.toUpperCase();
		const pathPart = hcProtocol === 'tcp' ? `:${hcPort || 443}` : `${hcPath.trim() || '/'} :${hcPort || (hcProtocol === 'https' ? 443 : 80)}`;
		return `${proto} ${pathPart} · ${hcIntervalSeconds || 15}s`;
	});

	let fallbackCount = $derived(splitLinesOrCommas(fFallbackText).length);

	function poolStatus(p: PoolRow): 'healthy' | 'degraded' | 'down' | 'unknown' {
		if (!p.health || p.health.total_count === 0) return 'unknown';
		if (p.health.healthy_count === p.health.total_count) return 'healthy';
		if (p.health.healthy_count > 0) return 'degraded';
		return 'down';
	}

	function strategyLabel(s: string): string {
		if (s === 'WEIGHTED') return 'Weighted';
		if (s === 'GEO_PROXIMITY') return 'Geo-Proximity';
		return 'Failover';
	}

	let healthyPoolsCount = $derived(pools.filter((p) => poolStatus(p) === 'healthy').length);
	let degradedPoolsCount = $derived(
		pools.filter((p) => poolStatus(p) === 'degraded' || poolStatus(p) === 'down').length
	);
	let totalEndpointsCount = $derived(pools.reduce((acc, p) => acc + (p.endpoints?.length ?? 0), 0));

	async function loadPools(isRefresh = false) {
		if (isRefresh) refreshing = true;
		else loading = true;
		try {
			const data = await api.get<DNSPoolWire[]>('/api/v1/dns/pools');
			pools = (Array.isArray(data) ? data : []).map((p) => ({ ...p }));
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load DNS failover pools');
		} finally {
			loading = false;
			refreshing = false;
		}
	}

	onMount(() => {
		loadPools();
	});

	function openCreatePool() {
		editingPool = null;
		formError = '';
		fName = '';
		fDescription = '';
		fStrategy = 'FAILOVER';
		fEndpoints = [
			makeEndpoint({ id: 'primary', priority: 10, weight: 100 }),
			makeEndpoint({ id: 'backup', priority: 20, weight: 50 })
		];
		fFallbackText = '';
		hcProtocol = 'https';
		hcPort = 443;
		hcPath = '/healthz';
		hcHostHeader = '';
		hcExpectedStatus = 200;
		hcIntervalSeconds = 15;
		hcTimeoutSeconds = 5;
		hcFailureThreshold = 3;
		hcTlsVerifyMode = '';
		hcOpen = true;
		fallbackOpen = false;
		drawerOpen = true;
	}

	function openEditPool(p: PoolRow) {
		editingPool = p;
		formError = '';
		fName = p.name;
		fDescription = p.description ?? '';
		fStrategy = p.strategy || 'FAILOVER';
		fEndpoints =
			p.endpoints && p.endpoints.length > 0
				? p.endpoints.map((ep) => {
						const hasCoords = Boolean(ep.lat) || Boolean(ep.lon);
						return makeEndpoint({
							id: ep.id,
							address: ep.address,
							weight: ep.weight ?? 100,
							priority: ep.priority ?? 10,
							region: ep.region ?? '',
							lat: hasCoords ? String(ep.lat ?? 0) : '',
							lon: hasCoords ? String(ep.lon ?? 0) : '',
							enabled: ep.enabled !== false
						});
					})
				: [makeEndpoint({ id: 'primary' })];
		fFallbackText = joinLines(p.fallback_addresses);

		if (p.health_check && p.health_check.protocol) {
			hcProtocol = p.health_check.protocol;
			hcPort = p.health_check.port ?? (hcProtocol === 'https' ? 443 : 80);
			hcPath = p.health_check.path ?? '/healthz';
			hcHostHeader = p.health_check.host_header ?? '';
			hcExpectedStatus = p.health_check.expected_status ?? 200;
			hcIntervalSeconds = p.health_check.interval_seconds ?? 15;
			hcTimeoutSeconds = p.health_check.timeout_seconds ?? 5;
			hcFailureThreshold = p.health_check.failure_threshold ?? 3;
			hcTlsVerifyMode = p.health_check.tls_verify_mode ?? '';
			hcOpen = true;
		} else {
			hcProtocol = '';
			hcPort = 443;
			hcPath = '/healthz';
			hcHostHeader = '';
			hcExpectedStatus = 200;
			hcIntervalSeconds = 15;
			hcTimeoutSeconds = 5;
			hcFailureThreshold = 3;
			hcTlsVerifyMode = '';
			hcOpen = false;
		}
		fallbackOpen = (p.fallback_addresses?.length ?? 0) > 0;
		drawerOpen = true;
	}

	function addEndpointRow() {
		const nextPriority = (fEndpoints.length + 1) * 10;
		fEndpoints = [...fEndpoints, makeEndpoint({ priority: nextPriority, weight: 100 })];
	}

	function removeEndpointRow(rowId: number) {
		const next = fEndpoints.filter((e) => e._id !== rowId);
		fEndpoints = next.length > 0 ? next : [makeEndpoint({ id: 'primary' })];
	}

	async function handleSavePool(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		const name = fName.trim();
		if (!editingPool && !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) {
			formError = 'Pool name must match ^[a-z0-9][a-z0-9._-]{0,63}$ (lowercase alphanumeric, dots, dashes, underscores).';
			return;
		}

		const endpoints: PoolEndpointWire[] = [];
		const seenIds = new Set<string>();
		for (const ep of fEndpoints) {
			const addr = ep.address.trim();
			if (!addr) continue;
			const id = ep.id.trim() || `ep-${endpoints.length + 1}`;
			if (seenIds.has(id)) {
				formError = `Duplicate endpoint ID "${id}". Each endpoint ID in a pool must be unique.`;
				return;
			}
			seenIds.add(id);
			const latNum = ep.lat.trim() ? Number(ep.lat.trim()) : undefined;
			const lonNum = ep.lon.trim() ? Number(ep.lon.trim()) : undefined;
			if (
				(latNum !== undefined && (!Number.isFinite(latNum) || latNum < -90 || latNum > 90)) ||
				(lonNum !== undefined && (!Number.isFinite(lonNum) || lonNum < -180 || lonNum > 180))
			) {
				formError = `Endpoint "${id}" has invalid latitude/longitude coordinates.`;
				return;
			}
			endpoints.push({
				id,
				address: addr,
				weight: Math.max(0, Number(ep.weight) || 0),
				priority: Math.max(0, Number(ep.priority) || 0),
				region: ep.region.trim() || undefined,
				lat: latNum,
				lon: lonNum,
				enabled: ep.enabled
			});
		}
		if (endpoints.length === 0) {
			formError = 'Add at least one endpoint IPv4 or IPv6 address.';
			return;
		}

		const payload: DNSPoolWire = {
			name,
			description: fDescription.trim(),
			strategy: fStrategy,
			endpoints,
			health_check: hcProtocol
				? {
						protocol: hcProtocol,
						port: Number(hcPort) || (hcProtocol === 'https' ? 443 : 80),
						path: hcProtocol === 'tcp' ? '' : hcPath.trim() || '/',
						host_header: hcProtocol === 'tcp' ? '' : hcHostHeader.trim(),
						expected_status: hcProtocol === 'tcp' ? 0 : Number(hcExpectedStatus) || 200,
						interval_seconds: Math.max(5, Number(hcIntervalSeconds) || 15),
						timeout_seconds: Math.max(1, Number(hcTimeoutSeconds) || 5),
						failure_threshold: Math.max(1, Number(hcFailureThreshold) || 3),
						tls_verify_mode: hcProtocol === 'https' ? hcTlsVerifyMode : ''
					}
				: null,
			fallback_addresses: splitLinesOrCommas(fFallbackText)
		};

		saving = true;
		try {
			if (editingPool) {
				await api.put(`/api/v1/dns/pools/${enc(editingPool.name)}`, payload);
				toastStore.success(`Updated failover pool "${editingPool.name}".`);
			} else {
				await api.post('/api/v1/dns/pools', payload);
				toastStore.success(`Created failover pool "${name}".`);
			}
			drawerOpen = false;
			await loadPools();
			onPoolsChanged?.();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save failover pool';
		} finally {
			saving = false;
		}
	}

	async function handleDeletePool(p: PoolRow) {
		const used = p.used_by ?? [];
		const ok = await confirmStore.ask({
			title: `Delete failover pool "${p.name}"?`,
			message:
				used.length > 0
					? `This pool is referenced by ${used.join(', ')}. Update or remove those POOL records before deleting.`
					: `Permanently delete DNS failover pool "${p.name}" and stop its background health probes?`,
			confirmLabel: 'Delete Pool',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/dns/pools/${enc(p.name)}`);
			toastStore.success(`Deleted failover pool "${p.name}".`);
			await loadPools();
			onPoolsChanged?.();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete failover pool');
		}
	}

	const columns: ColumnDef<PoolRow>[] = [
		{ key: 'name', label: 'Pool', sortable: true },
		{ key: 'strategy', label: 'Strategy', sortable: true },
		{ key: 'health', label: 'Live Endpoint Health' },
		{ key: 'used_by', label: 'Referenced By', hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<PoolRow>[] = [
		{ id: 'healthy', label: 'Healthy', predicate: (r) => poolStatus(r) === 'healthy' },
		{
			id: 'degraded',
			label: 'Degraded / Down',
			predicate: (r) => poolStatus(r) === 'degraded' || poolStatus(r) === 'down'
		},
		{ id: 'failover', label: 'Failover', predicate: (r) => r.strategy === 'FAILOVER' },
		{ id: 'weighted', label: 'Weighted', predicate: (r) => r.strategy === 'WEIGHTED' },
		{ id: 'geo', label: 'Geo-Proximity', predicate: (r) => r.strategy === 'GEO_PROXIMITY' }
	];
</script>

<div class="space-y-5">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h2 class="text-sm font-semibold">
				{zoneName ? 'Health-Checked Failover & Weighted Pools' : `Failover & Weighted Pools (${pools.length})`}
			</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				{#if zoneName}
					Pools are reusable across zones. Create or monitor a pool below, then bind it to <code class="font-mono">{zoneName}</code> via a <code class="font-mono">POOL</code> DNS record.
				{:else}
					Actively probed multi-IP pools with automatic failover, weighted traffic splitting, or geographic proximity routing for <code class="font-mono">POOL</code> records.
				{/if}
			</p>
		</div>
		<div class="flex items-center gap-2">
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={loading || refreshing}
				onclick={() => loadPools(true)}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading || refreshing ? 'animate-spin' : ''}" />
				Refresh Health
			</button>
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-sm btn-primary" onclick={openCreatePool}>
					<Plus class="h-3.5 w-3.5" />
					New Pool
				</button>
			{/if}
		</div>
	</div>

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Failover Pools" value={pools.length}>
			{#snippet icon()}<Activity class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Healthy Pools"
			value={healthyPoolsCount}
			sub={degradedPoolsCount > 0 ? `${degradedPoolsCount} degraded or down` : 'All probed pools healthy'}
			tone={degradedPoolsCount > 0 ? 'warning' : 'success'}
		/>
		<StatCard label="Tracked Endpoints" value={totalEndpointsCount} sub="Across all DNS pools" />
	</div>

	<DataTable
		rows={pools}
		{columns}
		{facets}
		rowKey={(r) => r.name}
		defaultSort="name"
		searchPlaceholder="Filter pools by name, endpoint IP, strategy, or referencing zone…"
		searchText={(r) =>
			[
				r.name,
				r.description ?? '',
				r.strategy,
				...(r.endpoints ?? []).map((e) => `${e.id} ${e.address} ${e.region ?? ''}`),
				...(r.used_by ?? [])
			].join(' ')}
		{loading}
		emptyTitle="No DNS failover pools yet"
		emptyDescription="Create a health-checked pool of IPv4/IPv6 endpoints to power automatic DNS failover, weighted balancing, or geo-proximity routing."
	>
		{#snippet emptyAction()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreatePool}>
					<Plus class="h-4 w-4" />
					Create Your First Pool
				</button>
			{/if}
		{/snippet}

		{#snippet rowSnippet(row)}
			{@const status = poolStatus(row)}
			{@const inUse = (row.used_by?.length ?? 0) > 0}
			<td class="px-4 py-3">
				<div class="font-mono text-sm font-semibold">{row.name}</div>
				{#if row.description}
					<div class="max-w-xs truncate text-xs" style="color: var(--text-muted);">
						{row.description}
					</div>
				{/if}
			</td>
			<td class="px-4 py-3">
				<Badge variant="neutral">{strategyLabel(row.strategy)}</Badge>
			</td>
			<td class="px-4 py-3">
				<div class="space-y-1.5">
					<div class="flex items-center gap-1.5">
						{#if status === 'healthy'}
							<Badge variant="success" dot>
								Healthy ({row.health?.healthy_count}/{row.health?.total_count})
							</Badge>
						{:else if status === 'degraded'}
							<Badge variant="warning" dot>
								Degraded ({row.health?.healthy_count}/{row.health?.total_count})
							</Badge>
						{:else if status === 'down'}
							<Badge variant="danger" dot>
								Down (0/{row.health?.total_count})
							</Badge>
						{:else}
							<Badge variant="neutral">{row.endpoints?.length ?? 0} endpoint(s)</Badge>
						{/if}
						{#if row.health_check?.protocol}
							<Badge variant="neutral" mono>{row.health_check.protocol.toUpperCase()}</Badge>
						{/if}
					</div>
					{#if row.health?.endpoints?.length}
						<div class="flex flex-wrap gap-1.5">
							{#each row.health.endpoints as ep, idx (`${row.name}-hep-${ep.id}-${idx}`)}
								<span
									class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px]"
									style="border-color: var(--border); background: var(--bg-raised);"
									title={ep.last_error
										? `Error: ${ep.last_error} (${formatRelativeTime(ep.last_checked)})`
										: `Checked ${formatRelativeTime(ep.last_checked)}`}
								>
									{#if ep.healthy}
										<CheckCircle2 class="h-3 w-3" style="color: var(--success-text);" />
									{:else}
										<XCircle class="h-3 w-3" style="color: var(--danger-text);" />
									{/if}
									<span>{ep.address}</span>
									{#if ep.healthy && ep.latency_ms !== undefined && ep.latency_ms > 0}
										<span style="color: var(--text-muted);">{ep.latency_ms}ms</span>
									{:else if !ep.healthy && ep.last_error}
										<AlertTriangle class="h-3 w-3" style="color: var(--danger-text);" />
									{/if}
								</span>
							{/each}
						</div>
					{:else if row.endpoints?.length}
						<div class="flex flex-wrap gap-1">
							{#each row.endpoints.slice(0, 3) as ep, idx (`${row.name}-ep-${ep.id}-${idx}`)}
								<Badge variant={ep.enabled ? 'neutral' : 'warning'} mono>
									{ep.address}{!ep.enabled ? ' (off)' : ''}
								</Badge>
							{/each}
							{#if row.endpoints.length > 3}
								<Badge variant="neutral">+{row.endpoints.length - 3}</Badge>
							{/if}
						</div>
					{/if}
				</div>
			</td>
			<td class="hidden px-4 py-3 md:table-cell">
				{#if inUse}
					<div class="flex flex-wrap gap-1">
						{#each (row.used_by ?? []).slice(0, 3) as ref, idx (`${row.name}-ref-${ref}-${idx}`)}
							<Badge variant="primary" mono>{ref}</Badge>
						{/each}
						{#if (row.used_by?.length ?? 0) > 3}
							<Badge variant="neutral">+{(row.used_by?.length ?? 0) - 3}</Badge>
						{/if}
					</div>
				{:else}
					<span class="text-xs" style="color: var(--text-muted);">Unused</span>
				{/if}
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					{#if zoneName && onBindPool}
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => onBindPool?.(row.name)}
						>
							<Link2 class="h-3.5 w-3.5" />
							Bind as POOL Record
						</button>
					{/if}
					{#if authStore.isAdmin}
						<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEditPool(row)}>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							disabled={inUse}
							title={inUse
								? `Referenced by ${(row.used_by ?? []).join(', ')}. Remove those POOL records before deleting.`
								: `Delete pool ${row.name}`}
							aria-label="Delete pool {row.name}"
							onclick={() => handleDeletePool(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					{/if}
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<!-- Create / Edit DNS Pool SlideOver -->
<SlideOver
	open={drawerOpen}
	title={editingPool ? `Edit Failover Pool "${editingPool.name}"` : 'New DNS Failover Pool'}
	subtitle="Configure multi-IP endpoints, routing strategy, and active health checks for POOL DNS records."
	wide
	onClose={() => (drawerOpen = false)}
>
	<form id="dns-pool-form" class="space-y-5" onsubmit={handleSavePool}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Essentials -->
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="pool-name">Pool Name</label>
				<input
					id="pool-name"
					class="input font-mono"
					placeholder="app-origin-pool"
					disabled={Boolean(editingPool)}
					required
					bind:value={fName}
				/>
				<p class="field-hint">Referenced by POOL DNS records across any zone.</p>
			</div>
			<div>
				<label class="label" for="pool-strategy">Routing Strategy</label>
				<FilterableSelect
					id="pool-strategy"
					options={STRATEGY_OPTIONS}
					bind:value={fStrategy}
				/>
			</div>
		</div>

		<div>
			<label class="label" for="pool-desc">Description (Optional)</label>
			<input
				id="pool-desc"
				class="input"
				placeholder="Primary + standby web origin IPs"
				bind:value={fDescription}
			/>
		</div>

		<!-- Endpoints -->
		<div class="space-y-2.5 border-t pt-4" style="border-color: var(--border);">
			<div class="flex items-center justify-between">
				<div>
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Pool Endpoints ({fEndpoints.length})
					</h3>
					<p class="text-xs" style="color: var(--text-muted);">
						Add IPv4 or IPv6 addresses. Unhealthy endpoints are automatically removed from DNS answers.
					</p>
				</div>
				<button type="button" class="btn btn-sm btn-secondary" onclick={addEndpointRow}>
					<Plus class="h-3.5 w-3.5" />
					Add Endpoint
				</button>
			</div>

			<div class="space-y-2.5">
				{#each fEndpoints as ep, idx (ep._id)}
					<div
						class="space-y-2.5 rounded-lg border p-3"
						style="border-color: var(--border); background: var(--bg-raised);"
					>
						<div class="grid grid-cols-1 items-end gap-2.5 sm:grid-cols-12">
							<div class="sm:col-span-3">
								<label class="label" for="ep-id-{ep._id}">ID</label>
								<input
									id="ep-id-{ep._id}"
									class="input font-mono text-xs"
									placeholder="primary"
									bind:value={ep.id}
								/>
							</div>
							<div class="sm:col-span-5">
								<label class="label" for="ep-addr-{ep._id}">IPv4 or IPv6 Address</label>
								<input
									id="ep-addr-{ep._id}"
									class="input font-mono text-xs"
									placeholder="192.0.2.10 or 2001:db8::10"
									required={idx === 0}
									bind:value={ep.address}
								/>
							</div>
							{#if fStrategy === 'WEIGHTED'}
								<div class="sm:col-span-3">
									<label class="label" for="ep-weight-{ep._id}">Weight</label>
									<input
										id="ep-weight-{ep._id}"
										type="number"
										min="1"
										max="10000"
										class="input font-mono text-xs"
										bind:value={ep.weight}
									/>
								</div>
							{:else if fStrategy === 'FAILOVER'}
								<div class="sm:col-span-3">
									<label class="label" for="ep-prio-{ep._id}">Priority (lower = first)</label>
									<input
										id="ep-prio-{ep._id}"
										type="number"
										min="0"
										max="65535"
										class="input font-mono text-xs"
										bind:value={ep.priority}
									/>
								</div>
							{:else}
								<div class="sm:col-span-3">
									<label class="label" for="ep-region-{ep._id}">Region</label>
									<input
										id="ep-region-{ep._id}"
										class="input font-mono text-xs"
										placeholder="EU / NA / OC"
										bind:value={ep.region}
									/>
								</div>
							{/if}
							<div class="text-right sm:col-span-1">
								<button
									type="button"
									class="btn btn-sm btn-danger-ghost !px-1.5"
									aria-label="Remove endpoint {ep.id}"
									onclick={() => removeEndpointRow(ep._id)}
								>
									<Trash2 class="h-3.5 w-3.5" />
								</button>
							</div>
						</div>

						{#if fStrategy === 'GEO_PROXIMITY'}
							<div class="grid grid-cols-2 gap-2.5">
								<div>
									<label class="label" for="ep-lat-{ep._id}">Latitude</label>
									<input
										id="ep-lat-{ep._id}"
										class="input font-mono text-xs"
										placeholder="50.1109"
										bind:value={ep.lat}
									/>
								</div>
								<div>
									<label class="label" for="ep-lon-{ep._id}">Longitude</label>
									<input
										id="ep-lon-{ep._id}"
										class="input font-mono text-xs"
										placeholder="8.6821"
										bind:value={ep.lon}
									/>
								</div>
							</div>
						{/if}

						<ToggleSwitch
							id="ep-enabled-{ep._id}"
							label="Endpoint Enabled"
							compact
							bind:checked={ep.enabled}
						/>
					</div>
				{/each}
			</div>
		</div>

		<!-- Active Health Check -->
		<CollapsibleSection
			title="Active Health Check"
			subtitle="Periodically probe each endpoint over HTTPS, HTTP, or TCP to fail over automatically."
			summary={hcSummary}
			summaryTone={hcProtocol ? 'success' : 'neutral'}
			bind:open={hcOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="hc-proto">Probe Protocol</label>
						<FilterableSelect
							id="hc-proto"
							options={HC_PROTOCOL_OPTIONS}
							bind:value={hcProtocol}
							onchange={(v) => {
								if (v === 'https' && hcPort === 80) hcPort = 443;
								if (v === 'http' && hcPort === 443) hcPort = 80;
							}}
						/>
					</div>
					{#if hcProtocol}
						<div>
							<label class="label" for="hc-port">Probe Port</label>
							<input
								id="hc-port"
								type="number"
								min="1"
								max="65535"
								class="input font-mono"
								bind:value={hcPort}
							/>
						</div>
					{/if}
				</div>

				{#if hcProtocol === 'http' || hcProtocol === 'https'}
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<div>
							<label class="label" for="hc-path">Path</label>
							<input id="hc-path" class="input font-mono" placeholder="/healthz" bind:value={hcPath} />
						</div>
						<div>
							<label class="label" for="hc-host">Host Header (Optional)</label>
							<input id="hc-host" class="input font-mono" placeholder="app.example.com" bind:value={hcHostHeader} />
						</div>
						<div>
							<label class="label" for="hc-status">Expected Status</label>
							<input
								id="hc-status"
								type="number"
								min="100"
								max="599"
								class="input font-mono"
								bind:value={hcExpectedStatus}
							/>
						</div>
					</div>
				{/if}

				{#if hcProtocol}
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<DurationInput
							id="hc-interval"
							label="Probe Interval"
							defaultUnit="s"
							min={5}
							bind:value={hcIntervalSeconds}
						/>
						<DurationInput
							id="hc-timeout"
							label="Timeout"
							defaultUnit="s"
							min={1}
							bind:value={hcTimeoutSeconds}
						/>
						<div>
							<label class="label" for="hc-threshold">Failure Threshold</label>
							<input
								id="hc-threshold"
								type="number"
								min="1"
								max="50"
								class="input font-mono"
								bind:value={hcFailureThreshold}
							/>
						</div>
					</div>
				{/if}

				{#if hcProtocol === 'https'}
					<div>
						<label class="label" for="hc-tls-mode">TLS Verification</label>
						<FilterableSelect
							id="hc-tls-mode"
							options={TLS_VERIFY_OPTIONS}
							bind:value={hcTlsVerifyMode}
						/>
					</div>
				{/if}
			</div>
		</CollapsibleSection>

		<!-- Emergency Fallback Addresses -->
		<CollapsibleSection
			title="Fallback Addresses (All Endpoints Down)"
			subtitle="Last-resort IPv4/IPv6 answers returned if every endpoint in the pool fails health checks."
			summary={fallbackCount > 0 ? `${fallbackCount} fallback IP(s)` : 'None'}
			bind:open={fallbackOpen}
		>
			<div>
				<label class="label" for="pool-fallback">Fallback IP Addresses</label>
				<textarea
					id="pool-fallback"
					rows="3"
					class="textarea font-mono text-xs"
					placeholder="198.51.100.5&#10;2001:db8::5"
					bind:value={fFallbackText}
				></textarea>
				<p class="field-hint">One IPv4 or IPv6 address per line or comma-separated.</p>
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (drawerOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="dns-pool-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Saving…' : editingPool ? 'Save Pool' : 'Create Pool'}
		</button>
	{/snippet}
</SlideOver>
