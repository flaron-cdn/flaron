<script lang="ts">
	import { onMount } from 'svelte';
	import { RefreshCw, BarChart3, ShieldAlert, Globe2, ArrowRight, Route } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { formatBytes, formatNumber } from '$lib/format';
	import { Badge, StatCard, SvgChart, EmptyState } from '$lib/components';
	import { toastStore } from '$lib/toast.svelte';
	import type {
		AnalyticsBucket,
		AnalyticsResponse,
		DomainConfig,
		EdgeNode,
		PathStat
	} from '$lib/types';

	interface RangeOption {
		id: string;
		label: string;
		seconds: number;
		tier: number;
	}

	const RANGES: RangeOption[] = [
		{ id: '1h', label: '1h', seconds: 3600, tier: 0 },
		{ id: '6h', label: '6h', seconds: 6 * 3600, tier: 1 },
		{ id: '24h', label: '24h', seconds: 24 * 3600, tier: 1 },
		{ id: '7d', label: '7d', seconds: 7 * 86400, tier: 2 },
		{ id: '30d', label: '30d', seconds: 30 * 86400, tier: 2 },
		{ id: '1y', label: '1y', seconds: 365 * 86400, tier: 3 }
	];

	let selectedRange = $state<string>('24h');
	let selectedNode = $state<string>('all');
	let selectedDomain = $state<string>('');
	let edges = $state<EdgeNode[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);
	let data = $state<AnalyticsResponse | null>(null);

	function formatBucketLabel(ts: number | string, rangeId: string): string {
		const d = typeof ts === 'number' ? new Date(ts > 1e12 ? ts : ts * 1000) : new Date(ts);
		if (Number.isNaN(d.getTime())) return String(ts);
		if (rangeId === '1h' || rangeId === '6h' || rangeId === '24h') {
			return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
		}
		return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
	}

	async function loadAnalytics(
		rangeId = selectedRange,
		node = selectedNode,
		domain = selectedDomain
	) {
		selectedRange = rangeId;
		selectedNode = node;
		selectedDomain = domain;
		const opt = RANGES.find((r) => r.id === rangeId) ?? RANGES[2];
		loading = true;
		try {
			const to = Math.floor(Date.now() / 1000);
			const from = to - opt.seconds;
			const params = new URLSearchParams({
				from: String(from),
				to: String(to),
				tier: String(opt.tier),
				node: node || 'all'
			});
			if (domain) params.set('domain', domain);

			const resp = await api.get<AnalyticsResponse | AnalyticsBucket[]>(
				`/api/v1/analytics?${params.toString()}`
			);
			if (Array.isArray(resp)) {
				data = { buckets: resp };
			} else {
				data = resp ?? { buckets: [] };
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load analytics.');
			data = { buckets: [] };
		} finally {
			loading = false;
		}
	}

	onMount(async () => {
		const [edgeRes, domRes] = await Promise.allSettled([
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<DomainConfig[]>('/api/v1/domains')
		]);
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		if (domRes.status === 'fulfilled') domains = Array.isArray(domRes.value) ? domRes.value : [];
		await loadAnalytics();
	});

	let buckets = $derived(data?.buckets ?? []);

	let agg = $derived.by(() => {
		let totalReq = 0;
		let bytesIn = 0;
		let bytesOut = 0;
		let cacheHits = 0;
		let cacheMisses = 0;
		let cacheBypasses = 0;
		let wafBlocks = 0;
		let shieldDrops = 0;
		let shieldRateLimits = 0;
		let shieldChallenges = 0;
		let shieldPowPassed = 0;
		let shieldPowFailed = 0;
		let shieldAuthBypasses = 0;

		const domainsMap: Record<string, number> = { ...(data?.domains ?? {}) };
		const countriesMap: Record<string, number> = { ...(data?.countries ?? {}) };
		const protocolsMap: Record<string, number> = { ...(data?.protocols ?? {}) };
		const pathsMap = new Map<string, PathStat>();

		const hasTopDomains = Object.keys(domainsMap).length > 0;
		const hasTopCountries = Object.keys(countriesMap).length > 0;
		const hasTopProtocols = Object.keys(protocolsMap).length > 0;

		for (const p of data?.paths ?? []) {
			pathsMap.set(p.path, { ...p });
		}
		const hasTopPaths = pathsMap.size > 0;

		for (const b of buckets) {
			for (const c of b.requests ?? []) totalReq += c;
			bytesIn += b.bytes_in ?? 0;
			bytesOut += b.bytes_out ?? 0;
			cacheHits += b.cache_hits ?? 0;
			cacheMisses += b.cache_misses ?? 0;
			cacheBypasses += b.cache_bypasses ?? 0;
			wafBlocks += b.waf_blocks ?? 0;
			shieldDrops += b.shield_drops ?? 0;
			shieldRateLimits += b.shield_ratelimits ?? 0;
			shieldChallenges += b.shield_challenges ?? 0;
			shieldPowPassed += b.shield_pow_passed ?? 0;
			shieldPowFailed += b.shield_pow_failed ?? 0;
			shieldAuthBypasses += b.shield_auth_bypasses ?? 0;

			if (!hasTopDomains && b.domains) {
				for (const [k, v] of Object.entries(b.domains)) {
					domainsMap[k] = (domainsMap[k] ?? 0) + v;
				}
			}
			if (!hasTopCountries && b.countries) {
				for (const [k, v] of Object.entries(b.countries)) {
					countriesMap[k] = (countriesMap[k] ?? 0) + v;
				}
			}
			if (!hasTopProtocols && b.protocols) {
				for (const [k, v] of Object.entries(b.protocols)) {
					protocolsMap[k] = (protocolsMap[k] ?? 0) + v;
				}
			}
			if (!hasTopPaths && b.paths) {
				for (const p of b.paths) {
					const cur = pathsMap.get(p.path);
					if (cur) {
						cur.requests += p.requests;
						cur.blocked = (cur.blocked ?? 0) + (p.blocked ?? 0);
						cur.challenged = (cur.challenged ?? 0) + (p.challenged ?? 0);
					} else {
						pathsMap.set(p.path, { ...p });
					}
				}
			}
		}

		totalReq = data?.total_requests ?? totalReq;
		bytesIn = data?.bytes_in ?? bytesIn;
		bytesOut = data?.bytes_out ?? bytesOut;
		cacheHits = data?.cache_hits ?? cacheHits;
		cacheMisses = data?.cache_misses ?? cacheMisses;
		cacheBypasses = data?.cache_bypasses ?? cacheBypasses;
		wafBlocks = data?.waf_blocks ?? wafBlocks;
		shieldDrops = data?.shield_drops ?? shieldDrops;
		shieldRateLimits = data?.shield_ratelimits ?? shieldRateLimits;
		shieldChallenges = data?.shield_challenges ?? shieldChallenges;
		shieldPowPassed = data?.shield_pow_passed ?? shieldPowPassed;
		shieldPowFailed = data?.shield_pow_failed ?? shieldPowFailed;
		shieldAuthBypasses = data?.shield_auth_bypasses ?? shieldAuthBypasses;

		const cacheEvaluated = cacheHits + cacheMisses;
		const hitRate = cacheEvaluated > 0 ? Math.round((cacheHits / cacheEvaluated) * 100) : 0;
		const originSavedPct =
			totalReq > 0
				? Math.min(100, Math.round(((cacheHits + wafBlocks + shieldDrops + shieldRateLimits) / totalReq) * 100))
				: 0;
		const totalMitigated = wafBlocks + shieldDrops + shieldRateLimits + shieldChallenges;

		const topDomains = Object.entries(domainsMap)
			.sort((a, b) => b[1] - a[1])
			.slice(0, 12);
		const topCountries = Object.entries(countriesMap)
			.sort((a, b) => b[1] - a[1])
			.slice(0, 12);
		const topPaths = Array.from(pathsMap.values())
			.sort((a, b) => b.requests - a.requests)
			.slice(0, 20);

		return {
			totalReq,
			bytesIn,
			bytesOut,
			cacheHits,
			cacheMisses,
			cacheBypasses,
			hitRate,
			originSavedPct,
			wafBlocks,
			shieldDrops,
			shieldRateLimits,
			shieldChallenges,
			shieldPowPassed,
			shieldPowFailed,
			shieldAuthBypasses,
			totalMitigated,
			protocolsMap,
			topDomains,
			topCountries,
			topPaths
		};
	});

	let chartLabels = $derived(buckets.map((b) => formatBucketLabel(b.timestamp, selectedRange)));

	let statusSeries = $derived([
		{ name: '2xx', color: '#22c55e', values: buckets.map((b) => b.requests?.[0] ?? 0) },
		{ name: '3xx', color: '#3b82f6', values: buckets.map((b) => b.requests?.[1] ?? 0) },
		{ name: '4xx', color: '#f59e0b', values: buckets.map((b) => b.requests?.[2] ?? 0) },
		{ name: '5xx', color: '#ef4444', values: buckets.map((b) => b.requests?.[3] ?? 0) }
	]);

	let securitySeries = $derived([
		{ name: 'WAF Blocks', color: '#ef4444', values: buckets.map((b) => b.waf_blocks ?? 0) },
		{ name: 'Shield Drops', color: '#f97316', values: buckets.map((b) => b.shield_drops ?? 0) },
		{ name: '429 Rate Limits', color: '#f59e0b', values: buckets.map((b) => b.shield_ratelimits ?? 0) },
		{ name: 'PoW Challenges', color: '#a855f7', values: buckets.map((b) => b.shield_challenges ?? 0) },
		{ name: 'PoW Passed', color: '#38bdf8', values: buckets.map((b) => b.shield_pow_passed ?? 0) },
		{ name: 'PoW Failed', color: '#f43f5e', values: buckets.map((b) => b.shield_pow_failed ?? 0) },
		{ name: 'Auth Bypasses', color: '#22c55e', values: buckets.map((b) => b.shield_auth_bypasses ?? 0) }
	]);

	let bandwidthSeries = $derived([
		{ name: 'Bytes Out', color: '#38bdf8', values: buckets.map((b) => b.bytes_out ?? 0) },
		{ name: 'Bytes In', color: '#a78bfa', values: buckets.map((b) => b.bytes_in ?? 0) }
	]);

	let cacheSlices = $derived([
		{ label: 'Cache Hits', value: agg.cacheHits, color: '#22c55e' },
		{ label: 'Cache Misses', value: agg.cacheMisses, color: '#f59e0b' },
		{ label: 'Bypassed', value: agg.cacheBypasses, color: '#64748b' }
	]);

	let protocolSlices = $derived([
		{ label: 'HTTP/2 (h2)', value: agg.protocolsMap['h2'] ?? 0, color: '#38bdf8' },
		{ label: 'HTTP/1.1', value: agg.protocolsMap['http11'] ?? 0, color: '#f59e0b' },
		{ label: 'HTTP/1.0', value: agg.protocolsMap['http10'] ?? 0, color: '#ef4444' },
		{ label: 'HTTP/3 (h3)', value: agg.protocolsMap['h3'] ?? 0, color: '#22c55e' }
	]);

	let securityLink = $derived.by(() => {
		const p = new URLSearchParams();
		if (selectedNode && selectedNode !== 'all') p.set('node', selectedNode);
		if (selectedDomain) p.set('domain', selectedDomain);
		const qs = p.toString();
		return qs ? `/security?${qs}` : '/security';
	});
</script>

<svelte:head>
	<title>Analytics | Flaron</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-xl font-bold tracking-tight" style="color: var(--text-primary);">
				Fleet Traffic Analytics
			</h1>
			<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
				Fleet-wide HTTP status codes, security mitigations, cache efficiency, protocol mix, and hot paths.
			</p>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<select
				class="select !w-auto !py-1.5 !text-xs font-mono"
				aria-label="Filter by edge node"
				value={selectedNode}
				onchange={(e) => loadAnalytics(selectedRange, (e.currentTarget as HTMLSelectElement).value, selectedDomain)}
			>
				<option value="all">All Nodes (Fleet)</option>
				{#each edges as edge (edge.id)}
					<option value={edge.id}>{edge.id}{edge.location ? ` (${edge.location})` : ''}</option>
				{/each}
			</select>

			<select
				class="select !w-auto !py-1.5 !text-xs font-mono"
				aria-label="Filter by domain"
				value={selectedDomain}
				onchange={(e) => loadAnalytics(selectedRange, selectedNode, (e.currentTarget as HTMLSelectElement).value)}
			>
				<option value="">All Domains</option>
				{#each domains as d (d.domain)}
					<option value={d.domain}>{d.domain}</option>
				{/each}
			</select>

			<div
				class="inline-flex rounded-lg border p-0.5"
				style="background: var(--bg-surface); border-color: var(--border);"
				role="group"
				aria-label="Time range"
			>
				{#each RANGES as r (r.id)}
					<button
						type="button"
						class="rounded-md px-2.5 py-1 text-xs font-medium transition-colors"
						style={selectedRange === r.id
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						onclick={() => loadAnalytics(r.id, selectedNode, selectedDomain)}
					>
						{r.label}
					</button>
				{/each}
			</div>

			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={loading}
				onclick={() => loadAnalytics(selectedRange, selectedNode, selectedDomain)}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
			</button>

			<a href={securityLink} class="btn btn-sm btn-primary">
				<ShieldAlert class="h-3.5 w-3.5" />
				<span>Security &amp; Bots</span>
				<ArrowRight class="h-3.5 w-3.5" />
			</a>
		</div>
	</div>

	<!-- KPI Strip -->
	<div class="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
		<StatCard label="Total Requests" value={formatNumber(agg.totalReq)} />
		<StatCard label="Bandwidth Out" value={formatBytes(agg.bytesOut)} sub="In: {formatBytes(agg.bytesIn)}" />
		<StatCard
			label="Cache Hit Rate"
			value="{agg.hitRate}%"
			sub="Bypass: {formatNumber(agg.cacheBypasses)}"
			tone={agg.hitRate >= 50 ? 'success' : 'default'}
		/>
		<StatCard
			label="Origin Load Saved"
			value="{agg.originSavedPct}%"
			sub="Cached + edge-blocked"
			tone={agg.originSavedPct >= 50 ? 'success' : 'primary'}
		/>
		<StatCard
			label="Edge Mitigated"
			value={formatNumber(agg.totalMitigated)}
			sub="WAF {formatNumber(agg.wafBlocks)} · Drop {formatNumber(agg.shieldDrops)} · 429 {formatNumber(agg.shieldRateLimits)}"
			tone={agg.totalMitigated > 0 ? 'warning' : 'default'}
		/>
		<StatCard
			label="Auth Bypasses"
			value={formatNumber(agg.shieldAuthBypasses)}
			sub="PoW pass {formatNumber(agg.shieldPowPassed)} / fail {formatNumber(agg.shieldPowFailed)}"
			tone="success"
		/>
	</div>

	<!-- Charts Grid -->
	<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<BarChart3 class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Requests by Status Code</span>
				</h2>
			</div>
			<div class="card-body">
				<SvgChart
					type="stacked-bar"
					title="HTTP status code distribution"
					labels={chartLabels}
					series={statusSeries}
				/>
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<ShieldAlert class="h-4 w-4" style="color: var(--danger-text);" />
					<span>Security &amp; Shield Action Breakdown</span>
				</h2>
			</div>
			<div class="card-body">
				<SvgChart
					type="stacked-bar"
					title="Security breakdown: WAF blocks, Shield drops, 429s, PoW, and Auth bypasses"
					labels={chartLabels}
					series={securitySeries}
				/>
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Bandwidth (Ingress vs Egress)
				</h2>
			</div>
			<div class="card-body">
				<SvgChart
					type="area"
					title="Bandwidth over time"
					labels={chartLabels}
					series={bandwidthSeries}
					valueFormatter={formatBytes}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
						Edge Cache Mix
					</h2>
				</div>
				<div class="card-body">
					<SvgChart type="donut" title="Edge cache hit, miss, and bypass ratio" slices={cacheSlices} />
				</div>
			</div>

			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
						HTTP Protocol Split
					</h2>
				</div>
				<div class="card-body">
					<SvgChart type="donut" title="HTTP/2 vs HTTP/1.1 vs HTTP/1.0 split" slices={protocolSlices} />
				</div>
			</div>
		</div>
	</div>

	<!-- Top Paths -->
	<div class="card overflow-hidden">
		<div class="card-header">
			<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
				<Route class="h-4 w-4" style="color: var(--accent-text);" />
				<span>Top Request Paths</span>
			</h2>
			<span class="text-xs" style="color: var(--text-muted);">{agg.topPaths.length} paths</span>
		</div>
		{#if agg.topPaths.length === 0}
			<EmptyState title="No path telemetry yet" description="Normalized top paths will appear here as traffic is served." />
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full border-collapse text-left text-xs">
					<thead>
						<tr class="border-b uppercase" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);">
							<th class="px-4 py-2">Path</th>
							<th class="px-4 py-2 text-right">Requests</th>
							<th class="px-4 py-2 text-right">Blocked</th>
							<th class="px-4 py-2 text-right">Challenged</th>
						</tr>
					</thead>
					<tbody class="divide-y" style="border-color: var(--border);">
						{#each agg.topPaths as p (p.path)}
							<tr class="hover:bg-[var(--bg-hover)]">
								<td class="px-4 py-2 font-mono" style="color: var(--text-primary);">{p.path}</td>
								<td class="px-4 py-2 text-right font-mono font-medium">{formatNumber(p.requests)}</td>
								<td class="px-4 py-2 text-right font-mono">
									{#if p.blocked}
										<Badge variant="danger" mono>{formatNumber(p.blocked)}</Badge>
									{:else}
										<span style="color: var(--text-muted);">0</span>
									{/if}
								</td>
								<td class="px-4 py-2 text-right font-mono">
									{#if p.challenged}
										<Badge variant="warning" mono>{formatNumber(p.challenged)}</Badge>
									{:else}
										<span style="color: var(--text-muted);">0</span>
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</div>

	<!-- Top Domains & Top Countries -->
	<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
		<div class="card">
			<div class="card-header">
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">Top Domains</h2>
			</div>
			<div class="card-body">
				{#if agg.topDomains.length === 0}
					<EmptyState title="No domain breakdown yet" description="Requests by domain will populate as traffic flows through the edge." />
				{:else}
					{@const maxDom = agg.topDomains[0][1] || 1}
					<div class="space-y-2.5">
						{#each agg.topDomains as [domain, count]}
							<div>
								<div class="mb-1 flex items-center justify-between text-xs">
									<a href="/domains/{enc(domain)}" class="font-mono hover:underline" style="color: var(--accent-text);">
										{domain}
									</a>
									<span class="font-mono font-medium" style="color: var(--text-primary);">
										{formatNumber(count)}
									</span>
								</div>
								<div class="h-1.5 overflow-hidden rounded-full" style="background: var(--bg-raised);">
									<div
										class="h-full rounded-full"
										style="width: {Math.max(2, (count / maxDom) * 100)}%; background: var(--accent);"
									></div>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<Globe2 class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Top Countries</span>
				</h2>
			</div>
			<div class="card-body">
				{#if agg.topCountries.length === 0}
					<EmptyState title="No country breakdown yet" description="GeoIP traffic counts will appear here once requests arrive." />
				{:else}
					{@const maxCountry = agg.topCountries[0][1] || 1}
					<div class="space-y-2.5">
						{#each agg.topCountries as [country, count]}
							<div>
								<div class="mb-1 flex items-center justify-between text-xs">
									<span class="font-mono font-medium" style="color: var(--text-secondary);">
										{country || 'Unknown'}
									</span>
									<span class="font-mono font-medium" style="color: var(--text-primary);">
										{formatNumber(count)}
									</span>
								</div>
								<div class="h-1.5 overflow-hidden rounded-full" style="background: var(--bg-raised);">
									<div
										class="h-full rounded-full"
										style="width: {Math.max(2, (count / maxCountry) * 100)}%; background: var(--success);"
									></div>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>
	</div>
</div>
