<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import {
		RefreshCw,
		BarChart3,
		ShieldAlert,
		ArrowRight,
		AlertTriangle
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { formatBytes, formatNumber } from '$lib/format';
	import {
		Badge,
		EmptyState,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		StatCard,
		SvgChart,
		type SelectOption,
		type SectionTabItem
	} from '$lib/components';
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

	let securityChartMode = $state<'threats' | 'verified'>('threats');
	let breakdownTab = $state<'paths' | 'domains' | 'countries' | 'protocols'>('paths');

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
		const qNode = $page.url.searchParams.get('node');
		const qDomain = $page.url.searchParams.get('domain');
		if (qNode) selectedNode = qNode;
		if (qDomain) selectedDomain = qDomain;

		const [edgeRes, domRes] = await Promise.allSettled([
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<DomainConfig[]>('/api/v1/domains')
		]);
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		if (domRes.status === 'fulfilled') domains = Array.isArray(domRes.value) ? domRes.value : [];
		await loadAnalytics(selectedRange, selectedNode, selectedDomain);
	});

	let nodeOptions = $derived<SelectOption[]>([
		{ value: 'all', label: 'All Edge Nodes (Fleet)' },
		...edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: e.location || undefined
		}))
	]);

	let domainOptions = $derived<SelectOption[]>([
		{ value: '', label: 'All Sites & Domains' },
		...domains.map((d) => ({
			value: d.domain,
			label: d.domain,
			description: d.origin || d.redirect_to || undefined
		}))
	]);

	let buckets = $derived(data?.buckets ?? []);

	let agg = $derived.by(() => {
		let totalReq = 0;
		let req5xx = 0;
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
			req5xx += b.requests?.[3] ?? 0;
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
				? Math.min(
						100,
						Math.round(((cacheHits + wafBlocks + shieldDrops + shieldRateLimits) / totalReq) * 100)
					)
				: 0;
		const totalMitigated = wafBlocks + shieldDrops + shieldRateLimits + shieldChallenges;
		const totalVerified = shieldAuthBypasses + shieldPowPassed;
		const error5xxPct = totalReq > 0 ? (req5xx / totalReq) * 100 : 0;

		const topDomains = Object.entries(domainsMap)
			.sort((a, b) => b[1] - a[1])
			.slice(0, 15);
		const topCountries = Object.entries(countriesMap)
			.sort((a, b) => b[1] - a[1])
			.slice(0, 15);
		const topPaths = Array.from(pathsMap.values())
			.sort((a, b) => b.requests - a.requests)
			.slice(0, 20);

		return {
			totalReq,
			req5xx,
			error5xxPct,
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
			totalVerified,
			protocolsMap,
			topDomains,
			topCountries,
			topPaths
		};
	});

	let chartLabels = $derived(buckets.map((b) => formatBucketLabel(b.timestamp, selectedRange)));

	let statusSeries = $derived([
		{ name: '2xx OK', color: '#22c55e', values: buckets.map((b) => b.requests?.[0] ?? 0) },
		{ name: '3xx Redirect', color: '#3b82f6', values: buckets.map((b) => b.requests?.[1] ?? 0) },
		{ name: '4xx Client', color: '#f59e0b', values: buckets.map((b) => b.requests?.[2] ?? 0) },
		{ name: '5xx Server', color: '#ef4444', values: buckets.map((b) => b.requests?.[3] ?? 0) }
	]);

	// Separated: Security Threats & Blocks ONLY (never mixed with allowed auth bypasses!)
	let threatSeries = $derived([
		{ name: 'Firewall (WAF) Blocks', color: '#ef4444', values: buckets.map((b) => b.waf_blocks ?? 0) },
		{ name: 'Shield Drops', color: '#f97316', values: buckets.map((b) => b.shield_drops ?? 0) },
		{ name: '429 Rate Limits', color: '#f59e0b', values: buckets.map((b) => b.shield_ratelimits ?? 0) },
		{ name: 'Browser Checks', color: '#a855f7', values: buckets.map((b) => b.shield_challenges ?? 0) },
		{ name: 'Checks Failed', color: '#f43f5e', values: buckets.map((b) => b.shield_pow_failed ?? 0) }
	]);

	// Separated: Allowed / Verified Traffic
	let verifiedSeries = $derived([
		{ name: 'Logged-In Bypasses', color: '#22c55e', values: buckets.map((b) => b.shield_auth_bypasses ?? 0) },
		{ name: 'Browser Checks Passed', color: '#38bdf8', values: buckets.map((b) => b.shield_pow_passed ?? 0) }
	]);

	let bandwidthSeries = $derived([
		{ name: 'Egress (Out)', color: '#38bdf8', values: buckets.map((b) => b.bytes_out ?? 0) },
		{ name: 'Ingress (In)', color: '#a78bfa', values: buckets.map((b) => b.bytes_in ?? 0) }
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

	let breakdownTabs = $derived<SectionTabItem[]>([
		{ id: 'paths', label: 'Top Paths', badge: agg.topPaths.length },
		{ id: 'domains', label: 'Top Sites', badge: agg.topDomains.length },
		{ id: 'countries', label: 'Top Countries', badge: agg.topCountries.length },
		{ id: 'protocols', label: 'HTTP Protocols' }
	]);
</script>

<svelte:head>
	<title>Traffic &amp; Analytics · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Traffic & Analytics"
		subtitle="HTTP status codes, edge cache savings, bandwidth, and security actions across your fleet."
	>
		{#snippet actions()}
			<div class="w-48">
				<FilterableSelect
					size="sm"
					mono
					value={selectedNode}
					options={nodeOptions}
					ariaLabel="Filter by edge node"
					onchange={(val) => loadAnalytics(selectedRange, val || 'all', selectedDomain)}
				/>
			</div>

			<div class="w-52">
				<FilterableSelect
					size="sm"
					mono
					value={selectedDomain}
					options={domainOptions}
					ariaLabel="Filter by site"
					onchange={(val) => loadAnalytics(selectedRange, selectedNode, val)}
				/>
			</div>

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
				aria-label="Refresh analytics"
				disabled={loading}
				onclick={() => loadAnalytics(selectedRange, selectedNode, selectedDomain)}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
			</button>

			<a href={securityLink} class="btn btn-sm btn-primary">
				<ShieldAlert class="h-3.5 w-3.5" />
				<span>Security Center</span>
				<ArrowRight class="h-3.5 w-3.5" />
			</a>
		{/snippet}
	</PageHeader>

	<!-- Diagnostic 5xx Spike Callout -->
	{#if agg.totalReq >= 20 && agg.error5xxPct >= 1}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<div class="flex items-center gap-2.5">
				<AlertTriangle class="h-4 w-4 shrink-0" />
				<span>
					<strong>Elevated 5xx error rate ({agg.error5xxPct.toFixed(1)}% · {formatNumber(agg.req5xx)} responses).</strong>
					Seeing 502 or 504 errors? Check Backend Origin reachability, TLS/SNI settings, and proxy timeout.
				</span>
			</div>
			<div class="flex items-center gap-2">
				<a href="/origins" class="btn btn-sm btn-secondary">Backend Origins</a>
				<a href="/settings" class="btn btn-sm btn-secondary">Proxy Timeout</a>
			</div>
		</div>
	{/if}

	<!-- 4 Primary Hero KPIs -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
		<StatCard
			label="Total Requests"
			value={formatNumber(agg.totalReq)}
			sub="Out: {formatBytes(agg.bytesOut)} · In: {formatBytes(agg.bytesIn)}"
		/>
		<StatCard
			label="Cache Hit Rate"
			value="{agg.hitRate}%"
			sub="Origin load saved: {agg.originSavedPct}% · Bypass: {formatNumber(agg.cacheBypasses)}"
			tone={agg.hitRate >= 50 ? 'success' : 'default'}
		/>
		<StatCard
			label="Threats & Challenges"
			value={formatNumber(agg.totalMitigated)}
			sub="WAF {formatNumber(agg.wafBlocks)} · Drop {formatNumber(agg.shieldDrops)} · 429 {formatNumber(agg.shieldRateLimits)} · Check {formatNumber(agg.shieldChallenges)}"
			tone={agg.totalMitigated > 0 ? 'warning' : 'default'}
			href={securityLink}
		/>
		<StatCard
			label="Verified Access"
			value={formatNumber(agg.totalVerified)}
			sub="Logged-in bypass {formatNumber(agg.shieldAuthBypasses)} · Checks passed {formatNumber(agg.shieldPowPassed)}"
			tone="success"
			href={securityLink}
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
					<ShieldAlert
						class="h-4 w-4"
						style="color: {securityChartMode === 'threats'
							? 'var(--danger-text)'
							: 'var(--success-text)'};"
					/>
					<span>
						{securityChartMode === 'threats'
							? 'Security Threats & Blocks'
							: 'Verified & Allowed Access'}
					</span>
				</h2>
				<div
					class="inline-flex rounded-lg border p-0.5 text-xs"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<button
						type="button"
						class="rounded-md px-2.5 py-1 font-medium transition-colors"
						style={securityChartMode === 'threats'
							? 'background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);'
							: 'color: var(--text-muted);'}
						onclick={() => (securityChartMode = 'threats')}
					>
						Threats ({formatNumber(agg.totalMitigated)})
					</button>
					<button
						type="button"
						class="rounded-md px-2.5 py-1 font-medium transition-colors"
						style={securityChartMode === 'verified'
							? 'background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);'
							: 'color: var(--text-muted);'}
						onclick={() => (securityChartMode = 'verified')}
					>
						Verified ({formatNumber(agg.totalVerified)})
					</button>
				</div>
			</div>
			<div class="card-body">
				<SvgChart
					type="stacked-bar"
					title={securityChartMode === 'threats'
						? 'Blocked and challenged threats over time'
						: 'Logged-in session bypasses and passed browser checks over time'}
					labels={chartLabels}
					series={securityChartMode === 'threats' ? threatSeries : verifiedSeries}
				/>
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Bandwidth (Egress vs Ingress)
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

		<div class="card">
			<div class="card-header">
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Edge Cache Mix
				</h2>
				<span class="text-xs" style="color: var(--text-muted);">
					{agg.hitRate}% hit rate
				</span>
			</div>
			<div class="card-body">
				<SvgChart
					type="donut"
					title="Edge cache hit, miss, and bypass ratio"
					slices={cacheSlices}
				/>
			</div>
		</div>
	</div>

	<!-- Tabbed Traffic Breakdown -->
	<div class="card overflow-hidden">
		<div class="px-4 pt-2">
			<SectionTabs
				tabs={breakdownTabs}
				activeId={breakdownTab}
				ariaLabel="Traffic breakdown tabs"
				onSelect={(id) => (breakdownTab = id as typeof breakdownTab)}
			/>
		</div>

		{#if breakdownTab === 'paths'}
			{#if agg.topPaths.length === 0}
				<EmptyState
					title="No path telemetry yet"
					description="Normalized top request paths will appear here as HTTP traffic arrives."
				/>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr
								class="border-b uppercase"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2">Path</th>
								<th class="px-4 py-2 text-right">Requests</th>
								<th class="px-4 py-2 text-right">Blocked</th>
								<th class="px-4 py-2 text-right">Challenged</th>
								<th class="px-4 py-2 text-right">Security</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each agg.topPaths as p (p.path)}
								<tr class="hover:bg-[var(--bg-hover)]">
									<td class="px-4 py-2 font-mono" style="color: var(--text-primary);">{p.path}</td>
									<td class="px-4 py-2 text-right font-mono font-medium">
										{formatNumber(p.requests)}
									</td>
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
									<td class="px-4 py-2 text-right">
										<a
											href="/security?{new URLSearchParams({
												...(selectedDomain ? { domain: selectedDomain } : {}),
												q: p.path
											}).toString()}"
											class="inline-flex items-center gap-1 font-medium hover:underline"
											style="color: var(--accent-text);"
										>
											<span>Inspect</span>
											<ArrowRight class="h-3 w-3" />
										</a>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{:else if breakdownTab === 'domains'}
			<div class="card-body">
				{#if agg.topDomains.length === 0}
					<EmptyState
						title="No site breakdown yet"
						description="Requests by website will populate as traffic flows through the edge."
					/>
				{:else}
					{@const maxDom = agg.topDomains[0][1] || 1}
					<div class="space-y-3">
						{#each agg.topDomains as [domain, count]}
							<div>
								<div class="mb-1 flex items-center justify-between gap-3 text-xs">
									<div class="flex items-center gap-3">
										<a
											href="/domains/{enc(domain)}"
											class="font-mono font-medium hover:underline"
											style="color: var(--accent-text);"
										>
											{domain}
										</a>
										<a
											href="/security?domain={enc(domain)}"
											class="text-[11px] hover:underline"
											style="color: var(--text-muted);"
										>
											Inspect in Security →
										</a>
									</div>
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
		{:else if breakdownTab === 'countries'}
			<div class="card-body">
				{#if agg.topCountries.length === 0}
					<EmptyState
						title="No country breakdown yet"
						description="GeoIP traffic counts will appear here once requests arrive."
					/>
				{:else}
					{@const maxCountry = agg.topCountries[0][1] || 1}
					<div class="space-y-3">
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
		{:else}
			<div class="card-body">
				<SvgChart
					type="donut"
					title="HTTP/2 vs HTTP/1.1 vs HTTP/1.0 vs HTTP/3 protocol split"
					slices={protocolSlices}
				/>
			</div>
		{/if}
	</div>
</div>
