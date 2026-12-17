<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Activity,
		Globe,
		Network,
		Lock,
		Cpu,
		ShieldAlert,
		ArrowRight,
		RefreshCw,
		AlertTriangle,
		Zap,
		Plus
	} from 'lucide-svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { authStore } from '$lib/auth.svelte';
	import { api } from '$lib/api';
	import { nodeColor } from '$lib/theme.svelte';
	import { formatBytes, formatNodeRegion, formatNumber } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		EmptyState,
		PageHeader,
		StatCard
	} from '$lib/components';
	import type {
		AnalyticsBucket,
		AnalyticsResponse,
		ClusterStatusResponse,
		EdgeNode,
		GlobalSettings,
		MitigationRule
	} from '$lib/types';

	let clusterFallback = $state<ClusterStatusResponse | null>(null);
	let edgesFallback = $state<EdgeNode[]>([]);
	let analytics24h = $state<AnalyticsResponse | AnalyticsBucket[] | null>(null);
	let settings = $state<GlobalSettings | null>(null);
	let activeMitigations = $state<MitigationRule[]>([]);
	let loading = $state(true);
	let consensusOpen = $state(false);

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
		const requests: Promise<unknown>[] = [
			api.get<ClusterStatusResponse>('/api/v1/cluster/status'),
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<AnalyticsResponse | AnalyticsBucket[]>(
				`/api/v1/analytics?from=${dayAgo}&to=${now}&tier=1&node=all`
			)
		];
		if (authStore.isAdmin) {
			requests.push(
				api.get<GlobalSettings>('/api/v1/settings'),
				api.get<MitigationRule[]>('/api/v1/security/mitigations')
			);
		}
		const results = await Promise.allSettled(requests);
		if (results[0].status === 'fulfilled') clusterFallback = results[0].value as ClusterStatusResponse;
		if (results[1].status === 'fulfilled') {
			const val = results[1].value;
			edgesFallback = Array.isArray(val) ? (val as EdgeNode[]) : [];
		}
		if (results[2].status === 'fulfilled') {
			const val = results[2].value as AnalyticsResponse | AnalyticsBucket[] | null;
			analytics24h = Array.isArray(val) ? { buckets: val } : (val ?? { buckets: [] });
		}
		if (authStore.isAdmin && results[3]?.status === 'fulfilled') {
			settings = results[3].value as GlobalSettings;
		}
		if (authStore.isAdmin && results[4]?.status === 'fulfilled') {
			const m = results[4].value;
			activeMitigations = Array.isArray(m) ? (m as MitigationRule[]) : [];
		}
		loading = false;
	}

	onMount(() => {
		loadSnapshot();
	});

	let live = $derived(sseStore.data);
	let nodes = $derived.by(() => {
		const list =
			live?.nodes && live.nodes.length > 0
				? live.nodes
				: edgesFallback.map((e) => ({
						...e,
						raft_role: clusterFallback?.leader === e.id ? 'leader' : 'voter',
						draining: Boolean(e.draining),
						healthy: e.healthy !== false
					}));
		return [...list].sort((a, b) => a.id.localeCompare(b.id));
	});

	let healthyNodeCount = $derived(nodes.filter((n) => n.healthy && !n.draining).length);
	let degradedNodes = $derived(nodes.filter((n) => !n.healthy));
	let drainingNodes = $derived(nodes.filter((n) => n.draining));

	let trafficSummary = $derived.by(() => {
		const wrapped = Array.isArray(analytics24h) ? null : analytics24h;
		const buckets: AnalyticsBucket[] = Array.isArray(analytics24h)
			? analytics24h
			: (wrapped?.buckets ?? []);
		let totalReq = wrapped?.total_requests ?? 0;
		let hits = wrapped?.cache_hits ?? 0;
		let misses = wrapped?.cache_misses ?? 0;
		let bytesOut = wrapped?.bytes_out ?? 0;
		let wafBlocks = wrapped?.waf_blocks ?? 0;
		let shieldDrops = wrapped?.shield_drops ?? 0;
		let rateLimits = wrapped?.shield_ratelimits ?? 0;
		if (totalReq === 0 && buckets.length > 0) {
			for (const b of buckets) {
				for (const c of b.requests ?? []) totalReq += c;
				hits += b.cache_hits ?? 0;
				misses += b.cache_misses ?? 0;
				bytesOut += b.bytes_out ?? 0;
				wafBlocks += b.waf_blocks ?? 0;
				shieldDrops += b.shield_drops ?? 0;
				rateLimits += b.shield_ratelimits ?? 0;
			}
		}
		const cacheTotal = hits + misses;
		const hitRate = cacheTotal > 0 ? Math.round((hits / cacheTotal) * 100) : 0;
		const threatsBlocked = wafBlocks + shieldDrops + rateLimits;
		const originSavedPct =
			totalReq > 0 ? Math.min(100, Math.round(((hits + threatsBlocked) / totalReq) * 100)) : 0;
		return { totalReq, hitRate, bytesOut, wafBlocks, shieldDrops, rateLimits, threatsBlocked, originSavedPct };
	});

	let healthTone = $derived<'success' | 'warning'>(
		(live?.health_status ??
			(clusterFallback?.state === 'Leader' || clusterFallback?.state === 'Follower'
				? 'healthy'
				: 'warning')) === 'healthy' && degradedNodes.length === 0
			? 'success'
			: 'warning'
	);

	interface AttentionItem {
		id: string;
		tone: 'danger' | 'warning';
		message: string;
		href: string;
		cta: string;
	}

	let attentionItems = $derived.by<AttentionItem[]>(() => {
		const list: AttentionItem[] = [];
		if (degradedNodes.length > 0) {
			list.push({
				id: 'degraded-nodes',
				tone: 'danger',
				message: `${degradedNodes.length} edge ${degradedNodes.length === 1 ? 'node is' : 'nodes are'} reporting degraded health (${degradedNodes.map((n) => n.id).join(', ')}).`,
				href: '/nodes',
				cta: 'Inspect Nodes'
			});
		}
		if (drainingNodes.length > 0) {
			list.push({
				id: 'draining-nodes',
				tone: 'warning',
				message: `${drainingNodes.length} edge ${drainingNodes.length === 1 ? 'node is' : 'nodes are'} currently draining traffic (${drainingNodes.map((n) => n.id).join(', ')}).`,
				href: '/nodes',
				cta: 'Manage Fleet'
			});
		}
		if ((live?.expiring_cert_count ?? 0) > 0) {
			const c = live!.expiring_cert_count;
			list.push({
				id: 'expiring-certs',
				tone: 'warning',
				message: `${c} TLS ${c === 1 ? 'certificate is' : 'certificates are'} expiring soon.`,
				href: '/certs',
				cta: 'Review Certificates'
			});
		}
		if (settings?.acme_staging) {
			list.push({
				id: 'acme-staging',
				tone: 'warning',
				message:
					'ACME Staging mode is enabled — newly issued TLS certificates will not be trusted by public browsers.',
				href: '/settings',
				cta: 'Cluster Settings'
			});
		}
		if (activeMitigations.length > 0) {
			list.push({
				id: 'active-mitigations',
				tone: 'warning',
				message: `${activeMitigations.length} temporary security block ${activeMitigations.length === 1 ? 'rule is' : 'rules are'} actively enforced across the fleet.`,
				href: '/security',
				cta: 'View Active Blocks'
			});
		}
		return list;
	});

	let consensusSummary = $derived(
		`Leader: ${live?.leader_id || clusterFallback?.leader || '—'} · Term ${live?.raft_term ?? clusterFallback?.term ?? '—'} · ${live?.voter_count ?? clusterFallback?.voters ?? '—'} voters · Uptime ${formatUptime(live?.uptime_seconds)}`
	);
</script>

<svelte:head>
	<title>Overview · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Overview"
		subtitle="Live edge fleet health, 24-hour traffic performance, and active alerts."
	>
		{#snippet badges()}
			<Badge variant={healthTone} dot>
				{healthTone === 'success' ? 'Fleet Healthy' : 'Attention Needed'}
			</Badge>
		{/snippet}
		{#snippet actions()}
			<button type="button" class="btn btn-sm btn-secondary" onclick={loadSnapshot} disabled={loading}>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				<span>Refresh</span>
			</button>
			<a href="/domains?new=1" class="btn btn-sm btn-primary">
				<Plus class="h-3.5 w-3.5" />
				<span>Add Website</span>
			</a>
		{/snippet}
	</PageHeader>

	<!-- Contextual Attention Banners -->
	{#if attentionItems.length > 0}
		<div class="space-y-2">
			{#each attentionItems as item (item.id)}
				<div
					class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
					style={item.tone === 'danger'
						? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
						: 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);'}
					role="alert"
				>
					<div class="flex items-center gap-2.5 font-medium">
						<AlertTriangle class="h-4 w-4 shrink-0" />
						<span>{item.message}</span>
					</div>
					<a href={item.href} class="btn btn-sm btn-secondary shrink-0">
						<span>{item.cta}</span>
						<ArrowRight class="h-3.5 w-3.5" />
					</a>
				</div>
			{/each}
		</div>
	{/if}

	<!-- 4 Clickable Hero KPIs -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
		<StatCard
			label="Requests (24h)"
			value={formatNumber(trafficSummary.totalReq)}
			sub="Bandwidth out: {formatBytes(trafficSummary.bytesOut)}"
			href="/analytics"
		>
			{#snippet icon()}<Activity class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Cache Hit Rate (24h)"
			value="{trafficSummary.hitRate}%"
			sub="Origin load saved: {trafficSummary.originSavedPct}%"
			tone={trafficSummary.hitRate >= 50 ? 'success' : 'default'}
			href="/analytics"
		>
			{#snippet icon()}<Zap class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Threats Blocked (24h)"
			value={formatNumber(trafficSummary.threatsBlocked)}
			sub="WAF {formatNumber(trafficSummary.wafBlocks)} · Drops {formatNumber(trafficSummary.shieldDrops)} · 429 {formatNumber(trafficSummary.rateLimits)}"
			tone={trafficSummary.threatsBlocked > 0 ? 'warning' : 'default'}
			href="/security"
		>
			{#snippet icon()}<ShieldAlert class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Edge Fleet Online"
			value="{healthyNodeCount} / {nodes.length}"
			sub="{live?.domain_count ?? '—'} sites · {live?.cert_count ?? '—'} certs · {live?.zone_count ?? '—'} zones"
			tone={degradedNodes.length > 0 ? 'danger' : nodes.length > 0 ? 'success' : 'default'}
			href="/nodes"
		>
			{#snippet icon()}<Cpu class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<!-- Compact Resource Summary Strip -->
	<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
		<a
			href="/domains"
			class="card flex items-center justify-between px-4 py-3 transition-colors hover:border-[var(--accent-text)] hover:bg-[var(--bg-raised)]"
		>
			<div class="flex items-center gap-3">
				<div
					class="flex h-9 w-9 items-center justify-center rounded-lg"
					style="background: var(--bg-raised); color: var(--accent-text);"
				>
					<Globe class="h-4 w-4" />
				</div>
				<div>
					<div class="text-xs" style="color: var(--text-muted);">Sites &amp; Domains</div>
					<div class="text-base font-semibold" style="color: var(--text-primary);">
						{live?.domain_count ?? '—'}
					</div>
				</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>

		<a
			href="/dns"
			class="card flex items-center justify-between px-4 py-3 transition-colors hover:border-[var(--accent-text)] hover:bg-[var(--bg-raised)]"
		>
			<div class="flex items-center gap-3">
				<div
					class="flex h-9 w-9 items-center justify-center rounded-lg"
					style="background: var(--bg-raised); color: var(--accent-text);"
				>
					<Network class="h-4 w-4" />
				</div>
				<div>
					<div class="text-xs" style="color: var(--text-muted);">Authoritative DNS Zones</div>
					<div class="text-base font-semibold" style="color: var(--text-primary);">
						{live?.zone_count ?? '—'}
					</div>
				</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>

		<a
			href="/certs"
			class="card flex items-center justify-between px-4 py-3 transition-colors hover:border-[var(--accent-text)] hover:bg-[var(--bg-raised)]"
		>
			<div class="flex items-center gap-3">
				<div
					class="flex h-9 w-9 items-center justify-center rounded-lg"
					style="background: var(--bg-raised); color: {live?.expiring_cert_count
						? 'var(--warning-text)'
						: 'var(--success-text)'};"
				>
					<Lock class="h-4 w-4" />
				</div>
				<div>
					<div class="text-xs" style="color: var(--text-muted);">TLS Certificates</div>
					<div class="flex items-center gap-2 text-base font-semibold" style="color: var(--text-primary);">
						<span>{live?.cert_count ?? '—'}</span>
						{#if live?.expiring_cert_count}
							<Badge variant="warning">{live.expiring_cert_count} expiring</Badge>
						{/if}
					</div>
				</div>
			</div>
			<ArrowRight class="h-4 w-4" style="color: var(--text-muted);" />
		</a>
	</div>

	<!-- Edge Fleet Cards -->
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Edge Fleet ({nodes.length})
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Live status of all edge nodes serving HTTP, HTTPS, and DNS traffic.
				</p>
			</div>
			<a href="/nodes" class="btn btn-sm btn-secondary">
				<span>Manage Edge Nodes</span>
				<ArrowRight class="h-3.5 w-3.5" />
			</a>
		</div>
		<div class="card-body">
			{#if nodes.length === 0}
				<EmptyState
					title="No edge nodes registered"
					description="Authorize a node's IP address on the Edge Nodes page to join it into the cluster."
				>
					{#snippet icon()}<Cpu class="h-5 w-5" />{/snippet}
					{#snippet action()}
						<a href="/nodes" class="btn btn-sm btn-primary">Add Edge Node</a>
					{/snippet}
				</EmptyState>
			{:else}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
					{#each nodes as node, idx (`${node.id}-${idx}`)}
						{@const isSelf = live?.node_id === node.id}
						<div
							class="rounded-xl border p-3.5 transition-colors"
							style="background: var(--bg-raised); border-color: {isSelf
								? 'var(--accent)'
								: 'var(--border)'};"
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
										<Badge variant="neutral">Connected</Badge>
									{/if}
								</div>
								<div class="flex items-center gap-1.5">
									{#if node.draining}
										<Badge variant="warning">Draining</Badge>
									{/if}
									<Badge variant={node.healthy ? 'success' : 'danger'} dot>
										{node.healthy ? 'Healthy' : 'Degraded'}
									</Badge>
								</div>
							</div>

							<dl class="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
								<div>
									<dt style="color: var(--text-muted);">Node ID</dt>
									<dd class="truncate font-mono" style="color: var(--text-secondary);">{node.id}</dd>
								</div>
								<div>
									<dt style="color: var(--text-muted);">Region</dt>
									<dd class="truncate" style="color: var(--text-secondary);" title={formatNodeRegion(node)}>
										{formatNodeRegion(node)}
									</dd>
								</div>
								<div>
									<dt style="color: var(--text-muted);">Public IPv4</dt>
									<dd class="truncate font-mono" style="color: var(--text-secondary);">
										{node.public_ip || '—'}
									</dd>
								</div>
								<div>
									<dt style="color: var(--text-muted);">Role</dt>
									<dd class="capitalize" style="color: var(--text-secondary);">
										{node.raft_role}
									</dd>
								</div>
							</dl>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</div>

	<!-- Collapsed Raft Consensus Details (demoted from hero row, zero fields lost) -->
	<CollapsibleSection
		title="Consensus Details (Raft)"
		subtitle="Distributed cluster state replication metadata."
		summary={consensusSummary}
		bind:open={consensusOpen}
	>
		<dl class="grid grid-cols-2 gap-4 text-xs sm:grid-cols-3 lg:grid-cols-6">
			<div>
				<dt style="color: var(--text-muted);">Leader Node</dt>
				<dd class="mt-1 font-mono font-semibold" style="color: var(--text-primary);">
					{live?.leader_id || clusterFallback?.leader || '—'}
				</dd>
			</div>
			<div>
				<dt style="color: var(--text-muted);">Local State</dt>
				<dd class="mt-1 font-mono font-semibold" style="color: var(--text-primary);">
					{live?.raft_state || clusterFallback?.state || '—'}
				</dd>
			</div>
			<div>
				<dt style="color: var(--text-muted);">Raft Term</dt>
				<dd class="mt-1 font-mono font-semibold" style="color: var(--text-primary);">
					{live?.raft_term ?? clusterFallback?.term ?? '—'}
				</dd>
			</div>
			<div>
				<dt style="color: var(--text-muted);">Raft Index</dt>
				<dd class="mt-1 font-mono font-semibold" style="color: var(--text-primary);">
					{live?.raft_index ?? '—'}
				</dd>
			</div>
			<div>
				<dt style="color: var(--text-muted);">Quorum Voters</dt>
				<dd class="mt-1 font-mono font-semibold" style="color: var(--text-primary);">
					{live?.voter_count ?? clusterFallback?.voters ?? '—'}
				</dd>
			</div>
			<div>
				<dt style="color: var(--text-muted);">Connected Node Uptime</dt>
				<dd class="mt-1 font-mono font-semibold" style="color: var(--text-primary);">
					{formatUptime(live?.uptime_seconds)}
				</dd>
			</div>
		</dl>
	</CollapsibleSection>
</div>
