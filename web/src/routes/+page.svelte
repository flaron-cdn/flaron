<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Activity,
		Globe,
		Network,
		Lock,
		Cpu,
		ShieldCheck,
		ArrowRight,
		RefreshCw
	} from 'lucide-svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { api } from '$lib/api';
	import { nodeColor } from '$lib/theme.svelte';
	import { formatBytes, formatNumber } from '$lib/format';
	import { Badge, StatCard, EmptyState } from '$lib/components';
	import type { AnalyticsResponse, ClusterStatusResponse, EdgeNode } from '$lib/types';

	let clusterFallback = $state<ClusterStatusResponse | null>(null);
	let edgesFallback = $state<EdgeNode[]>([]);
	let analytics24h = $state<AnalyticsResponse | null>(null);
	let loading = $state(true);

	function formatUptime(sec: number | undefined): string {
		if (!sec || sec <= 0) return '—';
		const d = Math.floor(sec / 86400);
		const h = Math.floor((sec % 86400) / 3600);
		const m = Math.floor((sec % 3600) / 60);
		if (d > 0) return `${d}d ${h}h`;
		if (h > 0) return `${h}h ${m}m`;
		return `${m}m`;
	}

	async function loadSnapshot() {
		loading = true;
		const now = Math.floor(Date.now() / 1000);
		const dayAgo = now - 86400;
		const [statusRes, edgesRes, analyticsRes] = await Promise.allSettled([
			api.get<ClusterStatusResponse>('/api/v1/cluster/status'),
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<AnalyticsResponse>(`/api/v1/analytics?from=${dayAgo}&to=${now}&tier=1`)
		]);
		if (statusRes.status === 'fulfilled') clusterFallback = statusRes.value;
		if (edgesRes.status === 'fulfilled') edgesFallback = Array.isArray(edgesRes.value) ? edgesRes.value : [];
		if (analyticsRes.status === 'fulfilled') analytics24h = analyticsRes.value;
		loading = false;
	}

	onMount(() => {
		loadSnapshot();
	});

	let live = $derived(sseStore.data);
	let nodes = $derived.by(() => {
		if (live?.nodes && live.nodes.length > 0) return live.nodes;
		return edgesFallback.map((e) => ({
			...e,
			raft_role: clusterFallback?.leader === e.id ? 'leader' : 'voter',
			draining: Boolean(e.draining),
			healthy: e.healthy !== false
		}));
	});

	let trafficSummary = $derived.by(() => {
		const buckets = analytics24h?.buckets ?? [];
		let totalReq = analytics24h?.total_requests ?? 0;
		let hits = analytics24h?.cache_hits ?? 0;
		let misses = analytics24h?.cache_misses ?? 0;
		let bytesOut = analytics24h?.bytes_out ?? 0;
		let wafBlocks = analytics24h?.waf_blocks ?? 0;
		if (totalReq === 0 && buckets.length > 0) {
			for (const b of buckets) {
				for (const c of b.requests ?? []) totalReq += c;
				hits += b.cache_hits ?? 0;
				misses += b.cache_misses ?? 0;
				bytesOut += b.bytes_out ?? 0;
				wafBlocks += b.waf_blocks ?? 0;
			}
		}
		const cacheTotal = hits + misses;
		const hitRate = cacheTotal > 0 ? Math.round((hits / cacheTotal) * 100) : 0;
		return { totalReq, hitRate, bytesOut, wafBlocks };
	});

	let healthTone = $derived<'success' | 'warning'>(
		(live?.health_status ?? (clusterFallback?.state === 'Leader' || clusterFallback?.state === 'Follower' ? 'healthy' : 'warning')) === 'healthy'
			? 'success'
			: 'warning'
	);
</script>

<svelte:head>
	<title>Dashboard | Flaron</title>
</svelte:head>

<div class="space-y-6">
	<!-- Page header -->
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-xl font-bold tracking-tight" style="color: var(--text-primary);">
				Cluster Overview
			</h1>
			<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
				Real-time Raft consensus, edge fleet health, and 24-hour traffic telemetry.
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-2">
			<Badge variant={healthTone} dot>
				{healthTone === 'success' ? 'Cluster Healthy' : 'Cluster Degraded'}
			</Badge>
			<button type="button" class="btn btn-sm btn-secondary" onclick={loadSnapshot} disabled={loading}>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				<span>Refresh</span>
			</button>
		</div>
	</div>

	<!-- Primary KPIs -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
		<StatCard
			label="Proxy Domains"
			value={live?.domain_count ?? '—'}
			sub="Configured edge routes"
		>
			{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="DNS Zones"
			value={live?.zone_count ?? '—'}
			sub="Authoritative zones"
		>
			{#snippet icon()}<Network class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="TLS Certificates"
			value={live?.cert_count ?? '—'}
			sub={live?.expiring_cert_count ? `${live.expiring_cert_count} expiring soon` : 'All active certs healthy'}
			tone={live?.expiring_cert_count ? 'warning' : 'success'}
		>
			{#snippet icon()}<Lock class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Raft Index"
			value={live?.raft_index ?? '—'}
			sub={`Term ${live?.raft_term ?? clusterFallback?.term ?? '—'} · ${live?.voter_count ?? clusterFallback?.voters ?? '—'} voters · Uptime ${formatUptime(live?.uptime_seconds)}`}
			mono
		>
			{#snippet icon()}<Activity class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<!-- 24h Traffic & Cache Strip -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
		<StatCard label="Requests (24h)" value={formatNumber(trafficSummary.totalReq)} sub="Edge HTTP traffic" />
		<StatCard label="Bandwidth Out (24h)" value={formatBytes(trafficSummary.bytesOut)} sub="Egress served" />
		<StatCard
			label="Cache Hit Rate (24h)"
			value="{trafficSummary.hitRate}%"
			sub="Auth-aware edge cache"
			tone={trafficSummary.hitRate >= 50 ? 'success' : 'default'}
		/>
		<StatCard
			label="WAF Blocks (24h)"
			value={formatNumber(trafficSummary.wafBlocks)}
			sub="Blocked malicious requests"
			tone={trafficSummary.wafBlocks > 0 ? 'warning' : 'default'}
		>
			{#snippet icon()}<ShieldCheck class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<!-- Edge Fleet Cards -->
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Edge Fleet ({nodes.length})
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Leader: <span class="font-mono">{live?.leader_id || clusterFallback?.leader || '—'}</span> · State: {live?.raft_state || clusterFallback?.state || '—'}
				</p>
			</div>
			<a href="/nodes" class="btn btn-sm btn-secondary">
				<span>Manage Nodes &amp; Peers</span>
				<ArrowRight class="h-3.5 w-3.5" />
			</a>
		</div>
		<div class="card-body">
			{#if nodes.length === 0}
				<EmptyState
					title="No edge nodes registered"
					description="Authorize peer IPs in Edge Nodes & Peers to join nodes into the Raft cluster."
				>
					{#snippet icon()}<Cpu class="h-5 w-5" />{/snippet}
				</EmptyState>
			{:else}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
					{#each nodes as node (node.id)}
						{@const isSelf = live?.node_id === node.id}
						<div
							class="rounded-xl border p-3.5 transition-colors"
							style="background: var(--bg-raised); border-color: {isSelf ? 'var(--accent)' : 'var(--border)'};"
						>
							<div class="flex items-center justify-between gap-2">
								<div class="flex min-w-0 items-center gap-2">
									<span
										class="h-2.5 w-2.5 shrink-0 rounded-full"
										style="background: {nodeColor(node.id)};"
									></span>
									<span class="truncate font-semibold" style="color: var(--text-primary);">
										{node.location || node.id}
									</span>
									{#if isSelf}
										<Badge variant="primary">This Node</Badge>
									{/if}
								</div>
								<div class="flex items-center gap-1.5">
									{#if node.draining}
										<Badge variant="warning">Draining</Badge>
									{/if}
									<Badge variant={node.raft_role === 'leader' ? 'success' : 'neutral'}>
										{node.raft_role}
									</Badge>
								</div>
							</div>

							<dl class="mt-3 grid grid-cols-2 gap-x-3 gap-y-1.5 text-xs">
								<div>
									<dt style="color: var(--text-muted);">ID</dt>
									<dd class="truncate font-mono" style="color: var(--text-secondary);">{node.id}</dd>
								</div>
								<div>
									<dt style="color: var(--text-muted);">Region</dt>
									<dd style="color: var(--text-secondary);">
										{[node.continent, node.country].filter(Boolean).join(' / ') || '—'}
									</dd>
								</div>
								<div>
									<dt style="color: var(--text-muted);">IPv4</dt>
									<dd class="truncate font-mono" style="color: var(--text-secondary);">
										{node.public_ip || '—'}
									</dd>
								</div>
								<div>
									<dt style="color: var(--text-muted);">Status</dt>
									<dd>
										<Badge variant={node.healthy ? 'success' : 'danger'} dot>
											{node.healthy ? 'Healthy' : 'Degraded'}
										</Badge>
									</dd>
								</div>
							</dl>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</div>

	<!-- Quick Actions -->
	<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
		<a href="/domains" class="card flex items-center justify-between p-4 transition-colors hover:bg-[var(--bg-hover)]">
			<div>
				<div class="text-sm font-semibold" style="color: var(--text-primary);">Proxy Domains</div>
				<div class="text-xs" style="color: var(--text-muted);">Routing, Shield, Cache, Halo</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>
		<a href="/dns" class="card flex items-center justify-between p-4 transition-colors hover:bg-[var(--bg-hover)]">
			<div>
				<div class="text-sm font-semibold" style="color: var(--text-primary);">DNS Zones</div>
				<div class="text-xs" style="color: var(--text-muted);">SOA, Records &amp; GeoDNS DYNA</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>
		<a href="/certs" class="card flex items-center justify-between p-4 transition-colors hover:bg-[var(--bg-hover)]">
			<div>
				<div class="text-sm font-semibold" style="color: var(--text-primary);">Certificates</div>
				<div class="text-xs" style="color: var(--text-muted);">ACME renewal, PEM import, locks</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>
		<a href="/analytics" class="card flex items-center justify-between p-4 transition-colors hover:bg-[var(--bg-hover)]">
			<div>
				<div class="text-sm font-semibold" style="color: var(--text-primary);">Analytics</div>
				<div class="text-xs" style="color: var(--text-muted);">Status codes, cache &amp; geo charts</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>
	</div>
</div>
