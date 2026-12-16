<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { page } from '$app/stores';
	import {
		RefreshCw,
		BarChart3,
		ShieldAlert,
		ArrowRight,
		AlertTriangle,
		Search,
		Filter,
		ExternalLink,
		X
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
		DomainErrorStat,
		EdgeNode,
		ErrorSourceStat,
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

	const STATUS_LABELS: Record<string, string> = {
		'400': 'Bad Request',
		'401': 'Unauthorized',
		'403': 'Forbidden',
		'404': 'Not Found',
		'405': 'Method Not Allowed',
		'408': 'Request Timeout',
		'413': 'Payload Too Large',
		'418': 'Shield Challenge',
		'429': 'Rate Limited',
		'499': 'Client Closed',
		'500': 'Internal Server Error',
		'502': 'Bad Gateway',
		'503': 'Service Unavailable',
		'504': 'Gateway Timeout'
	};

	let selectedRange = $state<string>('24h');
	let selectedNode = $state<string>('all');
	let selectedDomain = $state<string>('');
	let edges = $state<EdgeNode[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);
	let data = $state<AnalyticsResponse | null>(null);
	let loadSeq = 0;

	let securityChartMode = $state<'threats' | 'verified'>('threats');
	let breakdownTab = $state<'errors' | 'paths' | 'domains' | 'countries' | 'protocols'>('errors');
	let errorStatusFilter = $state<string>('all'); // 'all' | '5xx' | '4xx' | '502' | '404' ...
	let errorSearchQuery = $state<string>('');
	let breakdownSectionEl = $state<HTMLDivElement | null>(null);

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
		const seq = ++loadSeq;
		selectedRange = rangeId;
		selectedNode = node;
		selectedDomain = domain;
		data = null;
		loading = true;
		const opt = RANGES.find((r) => r.id === rangeId) ?? RANGES[2];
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
			if (seq !== loadSeq) return;
			if (Array.isArray(resp)) {
				data = { buckets: resp };
			} else {
				data = resp ?? { buckets: [] };
			}
		} catch (err) {
			if (seq !== loadSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load analytics.');
			data = { buckets: [] };
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	async function jumpToErrors(statusFilter: string) {
		breakdownTab = 'errors';
		errorStatusFilter = statusFilter;
		await tick();
		breakdownSectionEl?.scrollIntoView({ behavior: 'smooth', block: 'start' });
	}

	onMount(async () => {
		const qNode = $page.url.searchParams.get('node');
		const qDomain = $page.url.searchParams.get('domain');
		const qTab = $page.url.searchParams.get('tab');
		const qStatus = $page.url.searchParams.get('status');
		if (qNode) selectedNode = qNode;
		if (qDomain) selectedDomain = qDomain;
		if (qTab === 'errors' || qTab === 'paths' || qTab === 'domains' || qTab === 'countries' || qTab === 'protocols') {
			breakdownTab = qTab;
		}
		if (qStatus) errorStatusFilter = qStatus;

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

	interface AggregatedDomainError {
		domain: string;
		requests: number;
		err_4xx: number;
		err_5xx: number;
		totalErrors: number;
		errorRatePct: number;
		statusCodes: Record<string, number>;
		topCodes: Array<[string, number]>;
	}

	let agg = $derived.by(() => {
		let totalReq = 0;
		let req4xx = 0;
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
		const statusCodesMap: Record<string, number> = { ...(data?.status_codes ?? {}) };
		const pathsMap = new Map<string, PathStat>();
		const domainErrMap = new Map<string, DomainErrorStat>();
		const errSourcesMap = new Map<string, { domain: string; path: string; status_code: number; count: number; nodes: Set<string> }>();

		const hasTopDomains = Object.keys(domainsMap).length > 0;
		const hasTopCountries = Object.keys(countriesMap).length > 0;
		const hasTopProtocols = Object.keys(protocolsMap).length > 0;
		const hasTopStatusCodes = Object.keys(statusCodesMap).length > 0;

		for (const p of data?.paths ?? []) {
			pathsMap.set(p.path, { ...p });
		}
		const hasTopPaths = pathsMap.size > 0;

		if (data?.domain_errors) {
			for (const [dom, st] of Object.entries(data.domain_errors)) {
				domainErrMap.set(dom, {
					requests: st.requests ?? 0,
					err_4xx: st.err_4xx ?? 0,
					err_5xx: st.err_5xx ?? 0,
					status_codes: { ...(st.status_codes ?? {}) }
				});
			}
		}
		const hasTopDomainErrors = domainErrMap.size > 0;

		for (const src of data?.error_sources ?? []) {
			const k = `${src.domain}|${src.path}|${src.status_code}`;
			errSourcesMap.set(k, {
				domain: src.domain,
				path: src.path,
				status_code: src.status_code,
				count: src.count,
				nodes: new Set(src.nodes ?? [])
			});
		}
		const hasTopErrorSources = errSourcesMap.size > 0;

		for (const b of buckets) {
			for (const c of b.requests ?? []) totalReq += c;
			req4xx += b.requests?.[2] ?? 0;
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
			if (!hasTopStatusCodes && b.status_codes) {
				for (const [code, cnt] of Object.entries(b.status_codes)) {
					statusCodesMap[code] = (statusCodesMap[code] ?? 0) + cnt;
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
			if (!hasTopDomainErrors && b.domain_errors) {
				for (const [dom, st] of Object.entries(b.domain_errors)) {
					let cur = domainErrMap.get(dom);
					if (!cur) {
						cur = { requests: 0, err_4xx: 0, err_5xx: 0, status_codes: {} };
						domainErrMap.set(dom, cur);
					}
					cur.requests += st.requests ?? 0;
					cur.err_4xx += st.err_4xx ?? 0;
					cur.err_5xx += st.err_5xx ?? 0;
					if (st.status_codes) {
						cur.status_codes = cur.status_codes ?? {};
						for (const [code, cnt] of Object.entries(st.status_codes)) {
							cur.status_codes[code] = (cur.status_codes[code] ?? 0) + cnt;
						}
					}
				}
			}
			if (!hasTopErrorSources && b.error_sources) {
				for (const src of b.error_sources) {
					const k = `${src.domain}|${src.path}|${src.status_code}`;
					let cur = errSourcesMap.get(k);
					if (!cur) {
						cur = {
							domain: src.domain,
							path: src.path,
							status_code: src.status_code,
							count: 0,
							nodes: new Set<string>()
						};
						errSourcesMap.set(k, cur);
					}
					cur.count += src.count;
					for (const n of src.nodes ?? []) {
						if (n) cur.nodes.add(n);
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
		const totalErrors = req4xx + req5xx;

		// Exact error status codes (>= 400) sorted by count desc
		const errorStatusCodes = Object.entries(statusCodesMap)
			.filter(([code, cnt]) => Number(code) >= 400 && cnt > 0)
			.sort((a, b) => b[1] - a[1]);

		const statusCodes5xx = errorStatusCodes.filter(([code]) => Number(code) >= 500 && Number(code) < 600);
		const statusCodes4xx = errorStatusCodes.filter(([code]) => Number(code) >= 400 && Number(code) < 500);
		const allStatusCodes = Object.entries(statusCodesMap)
			.filter(([, cnt]) => cnt > 0)
			.sort((a, b) => Number(a[0]) - Number(b[0]));

		// Non-security 4xx (especially 404s)
		const count404 = statusCodesMap['404'] ?? 0;
		const nonShield4xx = Math.max(
			0,
			req4xx - wafBlocks - shieldDrops - shieldRateLimits - shieldChallenges
		);
		const error4xxNonSecPct = totalReq > 0 ? (nonShield4xx / totalReq) * 100 : 0;
		const error404Pct = totalReq > 0 ? (count404 / totalReq) * 100 : 0;

		// Per-domain error stats
		const domainErrors: AggregatedDomainError[] = Array.from(domainErrMap.entries())
			.map(([domain, st]) => {
				const domTotal = Math.max(st.requests, domainsMap[domain] ?? 0, st.err_4xx + st.err_5xx);
				const totErr = st.err_4xx + st.err_5xx;
				const topCodes = Object.entries(st.status_codes ?? {})
					.filter(([c, v]) => Number(c) >= 400 && v > 0)
					.sort((a, b) => b[1] - a[1]);
				return {
					domain,
					requests: domTotal,
					err_4xx: st.err_4xx,
					err_5xx: st.err_5xx,
					totalErrors: totErr,
					errorRatePct: domTotal > 0 ? (totErr / domTotal) * 100 : 0,
					statusCodes: st.status_codes ?? {},
					topCodes
				};
			})
			.filter((d) => d.totalErrors > 0)
			.sort((a, b) => b.err_5xx - a.err_5xx || b.err_4xx - a.err_4xx);

		const errorSources: ErrorSourceStat[] = Array.from(errSourcesMap.values())
			.map((s) => ({
				domain: s.domain,
				path: s.path,
				status_code: s.status_code,
				count: s.count,
				nodes: Array.from(s.nodes).sort()
			}))
			.sort((a, b) => b.count - a.count);

		const top5xxDomain = domainErrors.filter((d) => d.err_5xx > 0).sort((a, b) => b.err_5xx - a.err_5xx)[0] ?? null;
		const top404Domain =
			domainErrors
				.filter((d) => (d.statusCodes['404'] ?? 0) > 0)
				.sort((a, b) => (b.statusCodes['404'] ?? 0) - (a.statusCodes['404'] ?? 0))[0] ??
			domainErrors.filter((d) => d.err_4xx > 0).sort((a, b) => b.err_4xx - a.err_4xx)[0] ??
			null;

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
			req4xx,
			req5xx,
			totalErrors,
			error5xxPct,
			count404,
			nonShield4xx,
			error4xxNonSecPct,
			error404Pct,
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
			topPaths,
			errorStatusCodes,
			statusCodes5xx,
			statusCodes4xx,
			allStatusCodes,
			domainErrors,
			errorSources,
			top5xxDomain,
			top404Domain
		};
	});

	// Smart status-specific diagnostic text for the 5xx banner
	let diagnostic5xx = $derived.by(() => {
		const domCode = agg.statusCodes5xx[0]?.[0] ?? '';
		const domCount = agg.statusCodes5xx[0]?.[1] ?? 0;
		const topDom = agg.top5xxDomain?.domain ?? '';

		let advice =
			'Inspect the Errors & Status Codes breakdown below to see exact status codes, sites, edge nodes, and paths.';
		let showOriginLinks = false;

		if (domCode === '502' || domCode === '504') {
			advice =
				'502/504 errors mean the Backend Origin was unreachable, timed out, or failed TLS/SNI verification.';
			showOriginLinks = true;
		} else if (domCode === '500') {
			advice =
				'500 errors were returned directly by your backend application — check your origin server application logs.';
		} else if (domCode === '503') {
			advice =
				'503 errors indicate backend overload, maintenance mode, or draining edge/origin capacity.';
			showOriginLinks = true;
		}

		return { domCode, domCount, topDom, advice, showOriginLinks };
	});

	// Filtered domain errors & error sources for the Errors & Status Codes tab
	let filteredDomainErrors = $derived.by(() => {
		const q = errorSearchQuery.trim().toLowerCase();
		return agg.domainErrors.filter((d) => {
			if (q && !d.domain.toLowerCase().includes(q)) return false;
			if (errorStatusFilter === 'all') return d.totalErrors > 0;
			if (errorStatusFilter === '5xx') return d.err_5xx > 0;
			if (errorStatusFilter === '4xx') return d.err_4xx > 0;
			return (d.statusCodes[errorStatusFilter] ?? 0) > 0;
		});
	});

	let filteredErrorSources = $derived.by(() => {
		const q = errorSearchQuery.trim().toLowerCase();
		return agg.errorSources.filter((src) => {
			if (errorStatusFilter === '5xx' && (src.status_code < 500 || src.status_code >= 600)) return false;
			if (errorStatusFilter === '4xx' && (src.status_code < 400 || src.status_code >= 500)) return false;
			if (
				errorStatusFilter !== 'all' &&
				errorStatusFilter !== '5xx' &&
				errorStatusFilter !== '4xx' &&
				String(src.status_code) !== errorStatusFilter
			) {
				return false;
			}
			if (q) {
				const hay = `${src.domain} ${src.path} ${src.status_code} ${(src.nodes ?? []).join(' ')}`.toLowerCase();
				if (!hay.includes(q)) return false;
			}
			return true;
		});
	});

	function statusBadgeVariant(code: number | string): 'danger' | 'warning' | 'success' | 'neutral' {
		const n = Number(code);
		if (n >= 500) return 'danger';
		if (n >= 400) return 'warning';
		if (n >= 200 && n < 300) return 'success';
		return 'neutral';
	}

	let chartLabels = $derived(buckets.map((b) => formatBucketLabel(b.timestamp, selectedRange)));

	let statusSeries = $derived([
		{ name: '2xx OK', color: '#22c55e', values: buckets.map((b) => b.requests?.[0] ?? 0) },
		{ name: '3xx Redirect', color: '#3b82f6', values: buckets.map((b) => b.requests?.[1] ?? 0) },
		{ name: '4xx Client', color: '#f59e0b', values: buckets.map((b) => b.requests?.[2] ?? 0) },
		{ name: '5xx Server', color: '#ef4444', values: buckets.map((b) => b.requests?.[3] ?? 0) }
	]);

	// Separated: Security Threats & Blocks ONLY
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
		{
			id: 'errors',
			label: 'Errors & Status Codes',
			badge: agg.totalErrors > 0 ? formatNumber(agg.totalErrors) : undefined
		},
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
		subtitle="HTTP status codes, error drill-down by site/path/node, edge cache savings, bandwidth, and security actions."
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

	<!-- Smart, Specific Diagnostic 5xx Banner -->
	{#if !loading && agg.totalReq >= 20 && agg.error5xxPct >= 1}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
			role="alert"
		>
			<div class="flex items-start gap-2.5">
				<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
				<div class="space-y-0.5">
					<div>
						<strong>
							Elevated 5xx error rate ({agg.error5xxPct.toFixed(1)}% · {formatNumber(agg.req5xx)} responses)
						</strong>
						{#if diagnostic5xx.domCode}
							— mostly <strong class="font-mono">{diagnostic5xx.domCode}</strong>
							({formatNumber(diagnostic5xx.domCount)})
						{/if}
						{#if diagnostic5xx.topDom && !selectedDomain}
							on <strong class="font-mono">{diagnostic5xx.topDom}</strong>
						{/if}
					</div>
					<div style="color: var(--text-secondary);">
						{diagnostic5xx.advice}
					</div>
				</div>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => jumpToErrors(diagnostic5xx.domCode || '5xx')}
				>
					<span>Inspect {diagnostic5xx.domCode || '5xx'} Breakdown</span>
				</button>
				{#if diagnostic5xx.topDom && !selectedDomain}
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => loadAnalytics(selectedRange, selectedNode, diagnostic5xx.topDom)}
					>
						<Filter class="h-3 w-3" />
						<span class="font-mono">{diagnostic5xx.topDom}</span>
					</button>
				{/if}
				{#if diagnostic5xx.showOriginLinks}
					<a href="/origins" class="btn btn-sm btn-ghost">Origins</a>
					<a href="/settings" class="btn btn-sm btn-ghost">Timeouts</a>
				{/if}
			</div>
		</div>
	{/if}

	<!-- Smart Elevated 4xx / 404 Callout (excludes Shield/WAF blocks) -->
	{#if !loading && agg.totalReq >= 20 && agg.nonShield4xx >= 10 && (agg.error404Pct >= 5 || agg.error4xxNonSecPct >= 10)}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="status"
		>
			<div class="flex items-start gap-2.5">
				<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
				<div>
					{#if agg.count404 > 0 && agg.error404Pct >= 5}
						<strong>
							Elevated 404 Not Found rate ({agg.error404Pct.toFixed(1)}% · {formatNumber(agg.count404)} responses)
						</strong>
					{:else}
						<strong>
							Elevated non-security 4xx rate ({agg.error4xxNonSecPct.toFixed(1)}% · {formatNumber(agg.nonShield4xx)} responses)
						</strong>
					{/if}
					{#if agg.top404Domain && !selectedDomain}
						— highest on <strong class="font-mono">{agg.top404Domain.domain}</strong>
					{/if}
				</div>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => jumpToErrors(agg.count404 > 0 ? '404' : '4xx')}
				>
					<span>Inspect {agg.count404 > 0 ? '404 Paths' : '4xx Breakdown'}</span>
				</button>
				{#if agg.top404Domain && !selectedDomain}
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => loadAnalytics(selectedRange, selectedNode, agg.top404Domain!.domain)}
					>
						<Filter class="h-3 w-3" />
						<span class="font-mono">{agg.top404Domain.domain}</span>
					</button>
				{/if}
			</div>
		</div>
	{/if}

	<!-- Active Domain Filter Pill -->
	{#if selectedDomain}
		<div class="flex items-center gap-2 text-xs">
			<span style="color: var(--text-muted);">Filtered to site:</span>
			<span
				class="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono font-medium"
				style="background: var(--accent-muted); border-color: var(--accent); color: var(--accent-text);"
			>
				<span>{selectedDomain}</span>
				<button
					type="button"
					aria-label="Clear site filter"
					onclick={() => loadAnalytics(selectedRange, selectedNode, '')}
				>
					<X class="h-3 w-3" />
				</button>
			</span>
			<a href="/domains/{enc(selectedDomain)}" class="hover:underline" style="color: var(--accent-text);">
				Open site config →
			</a>
		</div>
	{/if}

	{#if loading}
		<!-- Immediate Loading Skeleton (never displays previous site/node/range stats) -->
		<div
			class="flex items-center gap-2.5 rounded-xl border px-4 py-3 text-xs font-medium"
			style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
			role="status"
			aria-live="polite"
		>
			<RefreshCw class="h-3.5 w-3.5 shrink-0 animate-spin" style="color: var(--accent-text);" />
			<span>
				Loading analytics for
				<strong class="font-mono" style="color: var(--text-primary);">{selectedDomain || 'all sites'}</strong>
				{#if selectedNode !== 'all'}
					on <strong class="font-mono" style="color: var(--text-primary);">{selectedNode}</strong>
				{/if}
				({selectedRange})…
			</span>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
			{#each Array.from({ length: 4 }) as _, idx (idx)}
				<div class="card space-y-2.5 p-4">
					<div class="h-3 w-24 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					<div class="h-7 w-28 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					<div class="h-3 w-40 animate-pulse rounded" style="background: var(--bg-raised);"></div>
				</div>
			{/each}
		</div>

		<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
			{#each Array.from({ length: 4 }) as _, idx (idx)}
				<div class="card p-5">
					<div class="mb-4 h-4 w-44 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					<div class="h-44 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
				</div>
			{/each}
		</div>
	{:else}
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
				{#if agg.totalErrors > 0}
					<button
						type="button"
						class="text-xs font-medium hover:underline"
						style="color: var(--accent-text);"
						onclick={() => jumpToErrors(agg.req5xx > 0 ? '5xx' : '4xx')}
					>
						Drill down errors →
					</button>
				{/if}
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

	<!-- Tabbed Traffic & Error Drill-Down -->
	<div bind:this={breakdownSectionEl} id="breakdown-section" class="card overflow-hidden">
		<div class="px-4 pt-2">
			<SectionTabs
				tabs={breakdownTabs}
				activeId={breakdownTab}
				ariaLabel="Traffic and error breakdown tabs"
				onSelect={(id) => (breakdownTab = id as typeof breakdownTab)}
			/>
		</div>

		{#if breakdownTab === 'errors'}
			<div class="space-y-5 p-4">
				<!-- Exact Status Code Filter Pills + Search -->
				<div class="flex flex-wrap items-center justify-between gap-3">
					<div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by HTTP status code">
						<button
							type="button"
							class="rounded-full border px-2.5 py-1 text-xs font-medium transition-colors"
							style={errorStatusFilter === 'all'
								? 'background: var(--accent-muted); border-color: var(--accent); color: var(--accent-text);'
								: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
							onclick={() => (errorStatusFilter = 'all')}
						>
							All 4xx/5xx ({formatNumber(agg.totalErrors)})
						</button>
						<button
							type="button"
							class="rounded-full border px-2.5 py-1 text-xs font-medium transition-colors"
							style={errorStatusFilter === '5xx'
								? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
								: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
							onclick={() => (errorStatusFilter = '5xx')}
						>
							5xx ({formatNumber(agg.req5xx)})
						</button>
						<button
							type="button"
							class="rounded-full border px-2.5 py-1 text-xs font-medium transition-colors"
							style={errorStatusFilter === '4xx'
								? 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);'
								: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
							onclick={() => (errorStatusFilter = '4xx')}
						>
							4xx ({formatNumber(agg.req4xx)})
						</button>

						{#each agg.errorStatusCodes as [code, cnt] (`code-${code}`)}
							{@const is5xx = Number(code) >= 500}
							{@const active = errorStatusFilter === code}
							<button
								type="button"
								title={STATUS_LABELS[code] ?? `HTTP ${code}`}
								class="rounded-full border px-2.5 py-1 font-mono text-xs font-medium transition-colors"
								style={active
									? is5xx
										? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
										: 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);'
									: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
								onclick={() => (errorStatusFilter = active ? 'all' : code)}
							>
								{code} · {formatNumber(cnt)}
							</button>
						{/each}
					</div>

					<div class="relative w-full sm:w-64">
						<Search
							class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
							style="color: var(--text-muted);"
						/>
						<input
							type="search"
							class="input !py-1.5 !pl-8 !text-xs"
							placeholder="Filter site, path, or node…"
							aria-label="Filter error sources"
							bind:value={errorSearchQuery}
						/>
					</div>
				</div>

				<!-- All Observed Status Codes Strip -->
				{#if agg.allStatusCodes.length > 0}
					<div
						class="flex flex-wrap items-center gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<span class="font-medium" style="color: var(--text-muted);">All status codes:</span>
						{#each agg.allStatusCodes as [code, cnt] (`all-${code}`)}
							<Badge variant={statusBadgeVariant(code)} mono>
								{code}: {formatNumber(cnt)}
							</Badge>
						{/each}
					</div>
				{/if}

				<!-- Top Failing Sites -->
				<div class="space-y-2">
					<div class="flex items-center justify-between">
						<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
							Top Failing Sites ({filteredDomainErrors.length})
						</h3>
					</div>

					{#if filteredDomainErrors.length === 0}
						<div
							class="rounded-lg border px-4 py-6 text-center text-xs"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
						>
							{#if agg.totalErrors > 0 && agg.domainErrors.length === 0}
								Per-site exact error breakdown populates automatically as new traffic arrives.
							{:else}
								No failing sites match the selected status filter.
							{/if}
						</div>
					{:else}
						<div class="overflow-x-auto rounded-lg border" style="border-color: var(--border);">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
										<th class="px-3.5 py-2">Site</th>
										<th class="px-3.5 py-2 text-right">Error Rate</th>
										<th class="px-3.5 py-2 text-right">5xx</th>
										<th class="px-3.5 py-2 text-right">4xx</th>
										<th class="px-3.5 py-2">Top Status Codes</th>
										<th class="px-3.5 py-2 text-right">Actions</th>
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#each filteredDomainErrors as row, idx (`${row.domain}-${idx}`)}
										<tr class="hover:bg-[var(--bg-hover)]">
											<td class="px-3.5 py-2 font-mono font-semibold" style="color: var(--text-primary);">
												{row.domain}
											</td>
											<td class="px-3.5 py-2 text-right font-mono">
												<Badge variant={row.err_5xx > 0 ? 'danger' : 'warning'} mono>
													{row.errorRatePct.toFixed(1)}%
												</Badge>
											</td>
											<td class="px-3.5 py-2 text-right font-mono">
												{#if row.err_5xx > 0}
													<span class="font-semibold" style="color: var(--danger-text);">
														{formatNumber(row.err_5xx)}
													</span>
												{:else}
													<span style="color: var(--text-muted);">0</span>
												{/if}
											</td>
											<td class="px-3.5 py-2 text-right font-mono">
												{#if row.err_4xx > 0}
													<span class="font-semibold" style="color: var(--warning-text);">
														{formatNumber(row.err_4xx)}
													</span>
												{:else}
													<span style="color: var(--text-muted);">0</span>
												{/if}
											</td>
											<td class="px-3.5 py-2">
												<div class="flex flex-wrap gap-1">
													{#each row.topCodes.slice(0, 5) as [c, n] (`${row.domain}-${c}`)}
														<button
															type="button"
															onclick={() => (errorStatusFilter = c)}
															title="Filter errors to HTTP {c}"
														>
															<Badge variant={statusBadgeVariant(c)} mono>
																{c}: {formatNumber(n)}
															</Badge>
														</button>
													{/each}
												</div>
											</td>
											<td class="px-3.5 py-2 text-right">
												<div class="inline-flex items-center gap-1.5">
													{#if selectedDomain !== row.domain}
														<button
															type="button"
															class="btn btn-sm btn-secondary"
															onclick={() => loadAnalytics(selectedRange, selectedNode, row.domain)}
														>
															<Filter class="h-3 w-3" />
															<span>Filter</span>
														</button>
													{/if}
													<a href="/domains/{enc(row.domain)}" class="btn btn-sm btn-ghost">
														<span>Site</span>
														<ExternalLink class="h-3 w-3" />
													</a>
												</div>
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</div>

				<!-- Top Error Sources (Site + Path + Exact Status Code + Edge Nodes) -->
				<div class="space-y-2">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Top Error Sources by Path &amp; Edge Node ({filteredErrorSources.length})
					</h3>

					{#if filteredErrorSources.length === 0}
						<div
							class="rounded-lg border px-4 py-6 text-center text-xs"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
						>
							{#if agg.totalErrors > 0 && agg.errorSources.length === 0}
								Detailed per-path and per-node error telemetry populates automatically as new requests arrive.
							{:else}
								No error paths match the current status or search filter.
							{/if}
						</div>
					{:else}
						<div class="overflow-x-auto rounded-lg border" style="border-color: var(--border);">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
										<th class="px-3.5 py-2">Status</th>
										<th class="px-3.5 py-2">Site &amp; Path</th>
										<th class="px-3.5 py-2">Edge Nodes</th>
										<th class="px-3.5 py-2 text-right">Count</th>
										<th class="px-3.5 py-2 text-right">Actions</th>
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#each filteredErrorSources as src, idx (`${src.domain}|${src.path}|${src.status_code}-${idx}`)}
										<tr class="hover:bg-[var(--bg-hover)]">
											<td class="whitespace-nowrap px-3.5 py-2">
												<Badge variant={statusBadgeVariant(src.status_code)} mono>
													{src.status_code}
													{#if STATUS_LABELS[String(src.status_code)]}
														· {STATUS_LABELS[String(src.status_code)]}
													{/if}
												</Badge>
											</td>
											<td class="max-w-md truncate px-3.5 py-2 font-mono" title="{src.domain}{src.path}">
												<span class="font-semibold" style="color: var(--text-primary);">{src.domain}</span>
												<span style="color: var(--text-secondary);">{src.path}</span>
											</td>
											<td class="px-3.5 py-2">
												<div class="flex flex-wrap gap-1">
													{#if src.nodes && src.nodes.length > 0}
														{#each src.nodes as n, ni (`${n}-${ni}`)}
															<button
																type="button"
																onclick={() => loadAnalytics(selectedRange, n, selectedDomain)}
																title="Filter analytics to node {n}"
															>
																<Badge variant="neutral" mono>{n}</Badge>
															</button>
														{/each}
													{:else}
														<span style="color: var(--text-muted);">—</span>
													{/if}
												</div>
											</td>
											<td class="px-3.5 py-2 text-right font-mono font-semibold" style="color: var(--text-primary);">
												{formatNumber(src.count)}
											</td>
											<td class="px-3.5 py-2 text-right">
												<div class="inline-flex items-center gap-2">
													{#if selectedDomain !== src.domain}
														<button
															type="button"
															class="font-medium hover:underline"
															style="color: var(--text-secondary);"
															onclick={() => loadAnalytics(selectedRange, selectedNode, src.domain)}
														>
															Filter site
														</button>
													{/if}
													<a
														href="/security?{new URLSearchParams({
															domain: src.domain,
															q: src.path
														}).toString()}"
														class="inline-flex items-center gap-1 font-medium hover:underline"
														style="color: var(--accent-text);"
													>
														<span>Security</span>
														<ArrowRight class="h-3 w-3" />
													</a>
												</div>
											</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{/if}
				</div>
			</div>
		{:else if breakdownTab === 'paths'}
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
							{#each agg.topPaths as p, idx (`${p.path}-${idx}`)}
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
										<button
											type="button"
											class="text-[11px] hover:underline"
											style="color: var(--text-muted);"
											onclick={() => loadAnalytics(selectedRange, selectedNode, domain)}
										>
											Filter here
										</button>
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
	{/if}
</div>
