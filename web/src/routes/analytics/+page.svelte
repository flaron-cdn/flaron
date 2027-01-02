<script lang="ts">
	import { onMount, tick } from 'svelte';
	import { page } from '$app/stores';
	import {
		RefreshCw,
		BarChart3,
		Shield,
		ShieldAlert,
		ArrowRight,
		AlertTriangle,
		Search,
		Filter,
		ExternalLink,
		X,
		Download,
		Users,
		HardDrive,
		Zap,
		Gauge,
		Globe,
		ChevronDown,
		ChevronUp
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { formatBytes, formatNodeRegion, formatNumber } from '$lib/format';
	import { nodeColor } from '$lib/theme.svelte';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		DonutChart,
		EmptyState,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		StatCard,
		SvgChart,
		ToggleSwitch,
		WorldLatencyMap,
		type ColumnDef,
		type DonutChartItem,
		type MapMetricMode,
		type SelectOption,
		type SectionTabItem
	} from '$lib/components';
	import { toastStore } from '$lib/toast.svelte';
	import type {
		ASNStat,
		AnalyticsCountryStat,
		AnalyticsDomainSummary,
		AnalyticsNodeSummary,
		AnalyticsReport,
		AnalyticsSummary,
		DomainConfig,
		EdgeNode,
		ErrorSourceStat,
		FleetSpeedReport,
		PathStat,
		SpeedCountryEntry
	} from '$lib/types';

	interface RangeOption {
		id: string;
		label: string;
		seconds: number;
	}

	const RANGES: RangeOption[] = [
		{ id: '1h', label: '1h', seconds: 3600 },
		{ id: '6h', label: '6h', seconds: 6 * 3600 },
		{ id: '24h', label: '24h', seconds: 24 * 3600 },
		{ id: '7d', label: '7d', seconds: 7 * 86400 },
		{ id: '30d', label: '30d', seconds: 30 * 86400 },
		{ id: '1y', label: '1y', seconds: 365 * 86400 }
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
		'451': 'Unavailable For Legal Reasons',
		'499': 'Client Closed',
		'500': 'Internal Server Error',
		'502': 'Bad Gateway',
		'503': 'Service Unavailable',
		'504': 'Gateway Timeout'
	};

	const CONTINENT_META: Record<string, { name: string; color: string }> = {
		EU: { name: 'Europe', color: '#2563eb' },
		NA: { name: 'North America', color: '#059669' },
		AS: { name: 'Asia', color: '#d97706' },
		OC: { name: 'Oceania', color: '#7c3aed' },
		SA: { name: 'South America', color: '#db2777' },
		AF: { name: 'Africa', color: '#0891b2' },
		AN: { name: 'Antarctica', color: '#64748b' },
		XX: { name: 'Unknown', color: '#94a3b8' }
	};

	const EMPTY_SUMMARY: AnalyticsSummary = {
		total_requests: 0,
		requests_by_class: [0, 0, 0, 0],
		unique_visitors: 0,
		unique_visitors_multi_day: false,
		bytes_in: 0,
		bytes_out: 0,
		bytes_saved: 0,
		bytes_saved_ram: 0,
		bytes_saved_comet: 0,
		bandwidth_saved_pct: 0,
		cache_hits: 0,
		cache_misses: 0,
		cache_bypasses: 0,
		comet_hits: 0,
		comet_peer_hits: 0,
		comet_misses: 0,
		cache_hit_pct: 0,
		ram_hit_pct: 0,
		comet_hit_pct: 0,
		waf_blocks: 0,
		shield_drops: 0,
		shield_ratelimits: 0,
		shield_challenges: 0,
		err_4xx: 0,
		err_4xx_non_418: 0,
		err_5xx: 0,
		error_rate_pct: 0,
		latency_p50_ms: 0,
		latency_p95_ms: 0,
		latency_p99_ms: 0,
		active_nodes: 0,
		total_nodes: 0
	};

	type BreakdownTab = 'domains' | 'nodes' | 'errors' | 'geo' | 'paths' | 'performance';
	type ChartMode = 'requests' | 'bandwidth' | 'latency' | 'security';
	type DomainRow = AnalyticsDomainSummary & Record<string, unknown>;
	type NodeRow = AnalyticsNodeSummary & Record<string, unknown>;
	type PathRow = PathStat & Record<string, unknown>;

	let selectedRange = $state<string>('24h');
	let selectedNode = $state<string>('all');
	let selectedDomain = $state<string>('');
	let edges = $state<EdgeNode[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);
	let report = $state<AnalyticsReport | null>(null);
	let loadSeq = 0;

	let chartMode = $state<ChartMode>('requests');
	let breakdownTab = $state<BreakdownTab>('domains');
	let exclude418 = $state(true);
	let errorStatusFilter = $state<string>('all');
	let errorSearchQuery = $state<string>('');
	let breakdownSectionEl = $state<HTMLDivElement | null>(null);

	// Export popover state
	let exportMenuOpen = $state(false);
	let exporting = $state(false);
	let exportMenuEl = $state<HTMLDivElement | null>(null);

	// Geo & Global Reach state
	let speedReport = $state<FleetSpeedReport | null>(null);
	let speedLoading = $state(false);
	let speedError = $state('');
	let speedLoadedDomain = $state<string | null>(null);
	let speedLoadSeq = 0;
	let mapMode = $state<MapMetricMode>('edge_latency');
	let mapModeUserSet = $state(false);
	let selectedCountry = $state('');
	let countrySearch = $state('');
	let countrySortKey = $state<
		'country' | 'requests' | 'serving_pop' | 'rum_rtt' | 'edge_miss' | 'rum_load' | 'diagnosis'
	>('requests');
	let countrySortDir = $state<'asc' | 'desc'>('desc');
	let matrixOpen = $state(false);
	let matrixSearch = $state('');
	let matrixContinent = $state('');
	let matrixGapsOnly = $state(false);

	function formatMs(val: number | undefined | null): string {
		if (val === undefined || val === null || val <= 0 || Number.isNaN(val)) return '—';
		if (val >= 1000) return `${(val / 1000).toFixed(2)}s`;
		if (val < 10) return `${val.toFixed(1)}ms`;
		return `${Math.round(val)}ms`;
	}

	async function loadSpeedProbes(dom = selectedDomain) {
		const seq = ++speedLoadSeq;
		const cleanDom = (dom ?? '').trim();
		speedLoading = true;
		speedError = '';
		try {
			const qs = cleanDom ? `?domain=${enc(cleanDom)}` : '';
			const res = await api.get<FleetSpeedReport>(`/api/v1/probes/speed${qs}`);
			if (seq !== speedLoadSeq) return;
			speedReport = res ?? null;
			speedLoadedDomain = cleanDom;
		} catch (err) {
			if (seq !== speedLoadSeq) return;
			speedReport = null;
			speedLoadedDomain = cleanDom;
			speedError =
				err instanceof ApiError ? err.message : 'Failed to load fleet reach probe results.';
		} finally {
			if (seq === speedLoadSeq) {
				speedLoading = false;
			}
		}
	}

	let prevSpeedDomain = $state<string | null>(null);
	$effect(() => {
		const dom = (selectedDomain ?? '').trim();
		if (prevSpeedDomain !== null && prevSpeedDomain !== dom) {
			speedError = '';
			speedLoadedDomain = null;
		}
		prevSpeedDomain = dom;
		if (breakdownTab === 'geo' && speedLoadedDomain !== dom && !speedLoading && !speedError) {
			loadSpeedProbes(dom);
		}
	});

	const regionNames =
		typeof Intl !== 'undefined' && typeof Intl.DisplayNames !== 'undefined'
			? new Intl.DisplayNames(['en'], { type: 'region' })
			: null;

	function countryDisplayName(code: string): string {
		const upper = code.trim().toUpperCase();
		if (!upper || upper === 'XX' || upper === 'ZZ') return 'Unknown';
		try {
			return regionNames?.of(upper) ?? upper;
		} catch {
			return upper;
		}
	}

	function formatBucketLabel(ts: number | string, rangeId: string): string {
		const d = typeof ts === 'number' ? new Date(ts > 1e12 ? ts : ts * 1000) : new Date(ts);
		if (Number.isNaN(d.getTime())) return String(ts);
		if (rangeId === '1h' || rangeId === '6h' || rangeId === '24h') {
			return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
		}
		return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
	}

	function buildQueryParams(rangeId: string, node: string, domain: string): URLSearchParams {
		const opt = RANGES.find((r) => r.id === rangeId) ?? RANGES[2];
		const to = Math.floor(Date.now() / 1000);
		const from = to - opt.seconds;
		const params = new URLSearchParams({
			from: String(from),
			to: String(to),
			node: node || 'all'
		});
		if (domain) params.set('domain', domain);
		return params;
	}

	async function loadAnalytics(
		rangeId = selectedRange,
		node = selectedNode,
		domain = selectedDomain
	) {
		const seq = ++loadSeq;
		selectedRange = rangeId;
		selectedNode = node || 'all';
		selectedDomain = domain;
		report = null;
		loading = true;
		try {
			const params = buildQueryParams(selectedRange, selectedNode, selectedDomain);
			const resp = await api.get<AnalyticsReport>(`/api/v1/analytics/report?${params.toString()}`);
			if (seq !== loadSeq) return;
			report = resp ?? null;
		} catch (err) {
			if (seq !== loadSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load analytics report.');
			report = null;
		} finally {
			if (seq === loadSeq) {
				loading = false;
			}
		}
	}

	function exportSectionForTab(tab: BreakdownTab): string {
		if (tab === 'domains') return 'domains';
		if (tab === 'nodes') return 'nodes';
		if (tab === 'errors') return 'errors';
		if (tab === 'geo') return 'countries';
		if (tab === 'paths') return 'paths';
		return 'summary';
	}

	async function handleExport(format: 'csv' | 'json', sectionOverride?: string) {
		exportMenuOpen = false;
		exporting = true;
		try {
			const params = buildQueryParams(selectedRange, selectedNode, selectedDomain);
			const section = sectionOverride ?? exportSectionForTab(breakdownTab);
			params.set('format', format);
			if (format === 'csv') params.set('section', section);

			const res = await fetch(`/api/v1/analytics/export?${params.toString()}`, {
				credentials: 'same-origin'
			});
			if (!res.ok) {
				throw new Error(`Export failed (${res.status})`);
			}
			const blob = await res.blob();
			const disp = res.headers.get('content-disposition') ?? '';
			const match = disp.match(/filename="?([^"]+)"?/i);
			const filename =
				match?.[1] ??
				`flaron-analytics-${section}-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}.${format}`;
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = filename;
			document.body.appendChild(a);
			a.click();
			a.remove();
			URL.revokeObjectURL(url);
			toastStore.success(`Downloaded ${filename}`);
		} catch (err) {
			toastStore.error(err instanceof Error ? err.message : 'Failed to export analytics report.');
		} finally {
			exporting = false;
		}
	}

	async function jumpToErrors(statusFilter: string) {
		breakdownTab = 'errors';
		errorStatusFilter = statusFilter;
		await tick();
		breakdownSectionEl?.scrollIntoView({ behavior: 'smooth', block: 'start' });
	}

	function handleWindowClick(e: MouseEvent) {
		if (exportMenuOpen && exportMenuEl && !exportMenuEl.contains(e.target as Node)) {
			exportMenuOpen = false;
		}
	}

	function handleWindowKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape' && exportMenuOpen) {
			exportMenuOpen = false;
		}
	}

	onMount(() => {
		const qNode = $page.url.searchParams.get('node');
		const qDomain = $page.url.searchParams.get('domain');
		const qTab = $page.url.searchParams.get('tab');
		const qStatus = $page.url.searchParams.get('status');
		if (qNode) selectedNode = qNode;
		if (qDomain) selectedDomain = qDomain;
		if (
			qTab === 'domains' ||
			qTab === 'nodes' ||
			qTab === 'errors' ||
			qTab === 'geo' ||
			qTab === 'paths' ||
			qTab === 'performance'
		) {
			breakdownTab = qTab;
		} else if (qTab === 'countries') {
			breakdownTab = 'geo';
		} else if (qTab === 'protocols') {
			breakdownTab = 'performance';
		}
		if (qStatus) errorStatusFilter = qStatus;

		(async () => {
			const [edgeRes, domRes] = await Promise.allSettled([
				api.get<EdgeNode[]>('/api/v1/edges'),
				api.get<DomainConfig[]>('/api/v1/domains')
			]);
			if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
			if (domRes.status === 'fulfilled') domains = Array.isArray(domRes.value) ? domRes.value : [];
			await loadAnalytics(selectedRange, selectedNode, selectedDomain);
		})();
	});

	let nodeOptions = $derived<SelectOption[]>([
		{ value: 'all', label: 'All Edge Nodes (Fleet)' },
		...edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: formatNodeRegion(e)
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

	let summary = $derived<AnalyticsSummary>(report?.summary ?? EMPTY_SUMMARY);
	let buckets = $derived(report?.buckets ?? []);
	let nodeRows = $derived<NodeRow[]>((report?.nodes ?? []).map((n) => ({ ...n })));
	let domainRows = $derived<DomainRow[]>((report?.domains ?? []).map((d) => ({ ...d })));
	let countryRows = $derived(report?.countries ?? []);
	let continentRows = $derived(report?.continents ?? []);
	let asnRows = $derived<ASNStat[]>(report?.asns ?? []);
	let pathRows = $derived<PathRow[]>((report?.paths ?? []).map((p) => ({ ...p })));
	let latencyBins = $derived(report?.latency_histogram ?? []);
	let peerErrors = $derived(report?.peer_errors ?? []);

	let rangeSeconds = $derived(
		RANGES.find((r) => r.id === selectedRange)?.seconds ?? 24 * 3600
	);
	let avgRps = $derived(rangeSeconds > 0 ? summary.total_requests / rangeSeconds : 0);
	let avgRpsLabel = $derived(
		avgRps >= 100
			? `${Math.round(avgRps).toLocaleString()}/s`
			: avgRps >= 1
				? `${avgRps.toFixed(1)}/s`
				: `${avgRps.toFixed(2)}/s`
	);

	let ramEvaluated = $derived(summary.cache_hits + summary.cache_misses);
	let cometEvaluated = $derived(summary.comet_hits + summary.comet_peer_hits + summary.comet_misses);
	let cacheEvaluated = $derived(ramEvaluated + cometEvaluated);

	let error5xxPct = $derived(
		summary.total_requests > 0 ? (summary.err_5xx / summary.total_requests) * 100 : 0
	);
	let count404 = $derived(report?.status_codes?.['404'] ?? 0);
	let error404Pct = $derived(
		summary.total_requests > 0 ? (count404 / summary.total_requests) * 100 : 0
	);
	let error4xxNon418Pct = $derived(
		summary.total_requests > 0 ? (summary.err_4xx_non_418 / summary.total_requests) * 100 : 0
	);

	let statusCodes5xx = $derived(
		Object.entries(report?.status_codes ?? {})
			.filter(([c, v]) => Number(c) >= 500 && Number(c) < 600 && v > 0)
			.sort((a, b) => b[1] - a[1])
	);

	let errorStatusCodes = $derived(
		Object.entries(report?.status_codes ?? {})
			.filter(([c, v]) => {
				const n = Number(c);
				if (n < 400 || v <= 0) return false;
				if (exclude418 && n === 418) return false;
				return true;
			})
			.sort((a, b) => b[1] - a[1])
	);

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

	let domainErrors = $derived.by((): AggregatedDomainError[] => {
		const out: AggregatedDomainError[] = [];
		for (const [domain, st] of Object.entries(report?.domain_errors ?? {})) {
			const codes = st.status_codes ?? {};
			const count418 = exclude418 ? (codes['418'] ?? 0) : 0;
			const err4xx = Math.max(0, (st.err_4xx ?? 0) - count418);
			const err5xx = st.err_5xx ?? 0;
			const totErr = err4xx + err5xx;
			if (totErr <= 0) continue;
			const topCodes = Object.entries(codes)
				.filter(([c, v]) => {
					const n = Number(c);
					if (n < 400 || v <= 0) return false;
					if (exclude418 && n === 418) return false;
					return true;
				})
				.sort((a, b) => b[1] - a[1]);
			const reqs = Math.max(st.requests ?? 0, totErr);
			out.push({
				domain,
				requests: reqs,
				err_4xx: err4xx,
				err_5xx: err5xx,
				totalErrors: totErr,
				errorRatePct: reqs > 0 ? (totErr / reqs) * 100 : 0,
				statusCodes: codes,
				topCodes
			});
		}
		return out.sort((a, b) => b.err_5xx - a.err_5xx || b.err_4xx - a.err_4xx);
	});

	let top5xxDomain = $derived(
		domainErrors.filter((d) => d.err_5xx > 0).sort((a, b) => b.err_5xx - a.err_5xx)[0] ?? null
	);

	let top404Domain = $derived(
		domainErrors
			.filter((d) => (d.statusCodes['404'] ?? 0) > 0)
			.sort((a, b) => (b.statusCodes['404'] ?? 0) - (a.statusCodes['404'] ?? 0))[0] ??
			domainErrors.filter((d) => d.err_4xx > 0).sort((a, b) => b.err_4xx - a.err_4xx)[0] ??
			null
	);

	let diagnostic5xx = $derived.by(() => {
		const domCode = statusCodes5xx[0]?.[0] ?? '';
		const domCount = statusCodes5xx[0]?.[1] ?? 0;
		const topDom = top5xxDomain?.domain ?? '';
		let advice =
			'Inspect the Errors & Status Codes tab below to see exact status codes, sites, edge nodes, and paths.';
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

	let filteredDomainErrors = $derived.by(() => {
		const q = errorSearchQuery.trim().toLowerCase();
		return domainErrors.filter((d) => {
			if (q && !d.domain.toLowerCase().includes(q)) return false;
			if (errorStatusFilter === 'all') return d.totalErrors > 0;
			if (errorStatusFilter === '5xx') return d.err_5xx > 0;
			if (errorStatusFilter === '4xx') return d.err_4xx > 0;
			return (d.statusCodes[errorStatusFilter] ?? 0) > 0;
		});
	});

	let filteredErrorSources = $derived.by((): ErrorSourceStat[] => {
		const q = errorSearchQuery.trim().toLowerCase();
		return (report?.error_sources ?? []).filter((src) => {
			if (exclude418 && src.status_code === 418) return false;
			if (errorStatusFilter === '5xx' && (src.status_code < 500 || src.status_code >= 600))
				return false;
			if (errorStatusFilter === '4xx' && (src.status_code < 400 || src.status_code >= 500))
				return false;
			if (
				errorStatusFilter !== 'all' &&
				errorStatusFilter !== '5xx' &&
				errorStatusFilter !== '4xx' &&
				String(src.status_code) !== errorStatusFilter
			) {
				return false;
			}
			if (q) {
				const hay =
					`${src.domain} ${src.path} ${src.status_code} ${(src.nodes ?? []).join(' ')}`.toLowerCase();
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

	// Time-series chart data
	let chartLabels = $derived(buckets.map((b) => formatBucketLabel(b.timestamp, selectedRange)));

	let statusSeries = $derived([
		{ name: '2xx OK', color: '#22c55e', values: buckets.map((b) => b.requests?.[0] ?? 0) },
		{ name: '3xx Redirect', color: '#3b82f6', values: buckets.map((b) => b.requests?.[1] ?? 0) },
		{ name: '4xx Client', color: '#f59e0b', values: buckets.map((b) => b.requests?.[2] ?? 0) },
		{ name: '5xx Server', color: '#ef4444', values: buckets.map((b) => b.requests?.[3] ?? 0) }
	]);

	let bandwidthSeries = $derived([
		{ name: 'Total Egress', color: '#38bdf8', values: buckets.map((b) => b.bytes_out ?? 0) },
		{ name: 'Saved by Cache', color: '#22c55e', values: buckets.map((b) => b.bytes_saved ?? 0) },
		{ name: 'Ingress', color: '#a78bfa', values: buckets.map((b) => b.bytes_in ?? 0) }
	]);

	let latencySeries = $derived([
		{ name: 'p50 Median', color: '#22c55e', values: buckets.map((b) => b.latency_p50_ms ?? 0) },
		{ name: 'p95 Tail', color: '#f59e0b', values: buckets.map((b) => b.latency_p95_ms ?? 0) },
		{ name: 'p99 Tail', color: '#ef4444', values: buckets.map((b) => b.latency_p99_ms ?? 0) }
	]);

	let securitySeries = $derived([
		{ name: 'WAF Blocks', color: '#ef4444', values: buckets.map((b) => b.waf_blocks ?? 0) },
		{ name: 'Shield Drops', color: '#f97316', values: buckets.map((b) => b.shield_drops ?? 0) },
		{ name: '429 Rate Limits', color: '#f59e0b', values: buckets.map((b) => b.shield_ratelimits ?? 0) },
		{ name: 'Challenges', color: '#a855f7', values: buckets.map((b) => b.shield_challenges ?? 0) }
	]);

	// DonutChart datasets
	let nodeDonutItems = $derived<DonutChartItem[]>(
		nodeRows.map((n) => ({
			id: n.node_id,
			label: n.node_id,
			value: n.requests,
			color: nodeColor(n.node_id),
			sublabel: formatNodeRegion(n)
		}))
	);

	let cacheDonutItems = $derived<DonutChartItem[]>([
		{ id: 'ram_hit', label: 'RAM Hit', value: summary.cache_hits, color: '#22c55e' },
		{ id: 'comet_hit', label: 'Comet Disk Hit', value: summary.comet_hits, color: '#0ea5e9' },
		{ id: 'comet_peer', label: 'Comet Peer Hit', value: summary.comet_peer_hits, color: '#8b5cf6' },
		{
			id: 'miss',
			label: 'Origin Miss',
			value: summary.cache_misses + summary.comet_misses,
			color: '#f59e0b'
		},
		{ id: 'bypass', label: 'Bypass', value: summary.cache_bypasses, color: '#64748b' }
	]);

	let protocolDonutItems = $derived<DonutChartItem[]>([
		{ id: 'h3', label: 'HTTP/3 (QUIC)', value: report?.protocols?.['h3'] ?? 0, color: '#22c55e' },
		{ id: 'h2', label: 'HTTP/2', value: report?.protocols?.['h2'] ?? 0, color: '#38bdf8' },
		{ id: 'http11', label: 'HTTP/1.1', value: report?.protocols?.['http11'] ?? 0, color: '#f59e0b' },
		{ id: 'http10', label: 'HTTP/1.0', value: report?.protocols?.['http10'] ?? 0, color: '#ef4444' }
	]);

	let tlsDonutItems = $derived<DonutChartItem[]>([
		{ id: 'tls13', label: 'TLS 1.3', value: report?.tls_versions?.['tls13'] ?? 0, color: '#22c55e' },
		{ id: 'tls12', label: 'TLS 1.2', value: report?.tls_versions?.['tls12'] ?? 0, color: '#38bdf8' },
		{ id: 'plain', label: 'Plain HTTP', value: report?.tls_versions?.['plain'] ?? 0, color: '#f59e0b' }
	]);

	let maxLatencyBinCount = $derived(
		Math.max(1, ...latencyBins.map((b) => b.count))
	);

	let non418TotalErrors = $derived(summary.err_5xx + summary.err_4xx_non_418);

	let securityLink = $derived.by(() => {
		const p = new URLSearchParams();
		if (selectedNode && selectedNode !== 'all') p.set('node', selectedNode);
		if (selectedDomain) p.set('domain', selectedDomain);
		const qs = p.toString();
		return qs ? `/security?${qs}` : '/security';
	});

	let breakdownTabs = $derived<SectionTabItem[]>([
		{ id: 'domains', label: 'Top Sites', badge: domainRows.length || undefined },
		{ id: 'nodes', label: 'Edge Nodes', badge: nodeRows.length || undefined },
		{
			id: 'errors',
			label: 'Errors & Status Codes',
			badge: non418TotalErrors > 0 ? formatNumber(non418TotalErrors) : undefined
		},
		{
			id: 'geo',
			label: 'Geo & Global Reach',
			badge: countryRows.length || speedReport?.countries?.length || undefined
		},
		{ id: 'paths', label: 'Top Paths', badge: pathRows.length || undefined },
		{ id: 'performance', label: 'Performance & Protocols' }
	]);

	// Smart default map mode until the operator explicitly picks one.
	$effect(() => {
		if (mapModeUserSet || loading) return;
		if ((summary.rum_samples ?? 0) > 0) {
			mapMode = 'rum_rtt';
		} else if (countryRows.length > 0) {
			mapMode = 'edge_latency';
		} else if ((speedReport?.countries?.length ?? 0) > 0) {
			mapMode = 'fleet_reach';
		}
	});

	const MAP_MODES: Array<{ id: MapMetricMode; label: string; subtitle: string }> = [
		{
			id: 'rum_rtt',
			label: 'Visitor Ping (RUM)',
			subtitle: 'Real browser round-trip ping measured via same-origin /.edge/probe.js.'
		},
		{
			id: 'rum_load',
			label: 'Page Load (RUM)',
			subtitle: 'End-to-end browser page load timing measured from real visitors.'
		},
		{
			id: 'edge_latency',
			label: 'Edge Latency',
			subtitle: 'Server-side request handling latency grouped by visitor country.'
		},
		{
			id: 'fleet_reach',
			label: 'Fleet Reach',
			subtitle: 'Best measured latency from active edge PoPs to targets in each country.'
		}
	];

	let activeMapModeMeta = $derived(
		MAP_MODES.find((m) => m.id === mapMode) ?? MAP_MODES[2]
	);

	let speedByCode = $derived.by(() => {
		const m = new Map<string, SpeedCountryEntry>();
		for (const c of speedReport?.countries ?? []) {
			if (c.code) m.set(c.code.trim().toUpperCase(), c);
		}
		return m;
	});

	let speedEdges = $derived((speedReport?.edges ?? []).map((e) => e.edge).sort());

	let fleetGapCount = $derived.by(() => {
		if (speedReport?.summary?.coverage_gaps !== undefined) {
			return speedReport.summary.coverage_gaps;
		}
		let gaps = 0;
		for (const c of speedReport?.countries ?? []) {
			if ((c.reachable_edges ?? 0) === 0 || !c.best_latency_ms || c.best_latency_ms > 150) {
				gaps += 1;
			}
		}
		return gaps;
	});

	type DiagnosisSeverity = 'danger' | 'warning' | 'healthy' | 'neutral';
	interface CountryDiagnosis {
		label: string;
		severity: DiagnosisSeverity;
		rank: number;
		tooltip: string;
	}

	type EnrichedCountryRow = AnalyticsCountryStat & {
		best_edge?: string;
		best_latency_ms?: number;
		diagnosis: CountryDiagnosis;
		worst_p95: number;
	};

	function diagnoseCountry(
		c: AnalyticsCountryStat & { best_latency_ms?: number }
	): CountryDiagnosis {
		const rtt50 = c.rtt_p50_ms ?? 0;
		const rtt95 = c.rtt_p95_ms ?? 0;
		const rumSamples = c.rum_samples ?? 0;
		const bestLat = c.best_latency_ms ?? 0;
		const hit50 = c.hit_latency_p50_ms ?? 0;
		const miss50 = c.miss_latency_p50_ms ?? 0;
		const miss95 = c.miss_latency_p95_ms ?? 0;
		const edge50 = c.latency_p50_ms ?? 0;
		const edge95 = c.latency_p95_ms ?? 0;
		const load50 = c.load_p50_ms ?? 0;
		const load95 = c.load_p95_ms ?? 0;

		if (rtt50 >= 150 || rtt95 >= 250 || (rumSamples === 0 && bestLat > 150)) {
			const isDanger = rtt50 >= 250 || rtt95 >= 400 || bestLat > 250;
			return {
				label: 'High edge ping',
				severity: isDanger ? 'danger' : 'warning',
				rank: isDanger ? 3 : 2,
				tooltip: 'High visitor-to-edge network latency.'
			};
		}
		if (
			miss50 >= 350 ||
			miss95 >= 800 ||
			(hit50 > 0 && miss50 >= hit50 * 4 && miss50 >= 200) ||
			(miss50 === 0 && edge95 >= 500)
		) {
			const isDanger = miss50 >= 800 || miss95 >= 1500;
			return {
				label: 'Origin / cache miss',
				severity: isDanger ? 'danger' : 'warning',
				rank: isDanger ? 3 : 2,
				tooltip: 'Cache misses are waiting slowly on origin responses.'
			};
		}
		if (load50 >= 2500 || load95 >= 5000) {
			const isDanger = load50 >= 4000;
			return {
				label: 'Heavy page load',
				severity: isDanger ? 'danger' : 'warning',
				rank: isDanger ? 3 : 2,
				tooltip: 'Edge and origin are fast, but browser full page load is slow.'
			};
		}
		if (
			rtt50 > 0 ||
			rtt95 > 0 ||
			edge50 > 0 ||
			edge95 > 0 ||
			hit50 > 0 ||
			miss50 > 0 ||
			load50 > 0 ||
			bestLat > 0
		) {
			return {
				label: 'Healthy',
				severity: 'healthy',
				rank: 1,
				tooltip: 'Visitor ping, edge latency, and page load are within healthy thresholds.'
			};
		}
		return {
			label: 'No latency data',
			severity: 'neutral',
			rank: 0,
			tooltip: 'No latency samples recorded for this country in the selected window.'
		};
	}

	function diagnosisPillStyle(sev: DiagnosisSeverity): string {
		if (sev === 'danger') {
			return 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);';
		}
		if (sev === 'warning') {
			return 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);';
		}
		if (sev === 'healthy') {
			return 'background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);';
		}
		return 'background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);';
	}

	let mergedCountryRows = $derived.by(() => {
		const rows: EnrichedCountryRow[] = [];
		for (const c of countryRows) {
			const sp = speedByCode.get(c.country.trim().toUpperCase());
			const enriched = {
				...c,
				best_edge: sp?.best_edge,
				best_latency_ms: sp?.best_latency_ms
			};
			const diagnosis = diagnoseCountry(enriched);
			const worst_p95 = Math.max(
				c.miss_latency_p95_ms ?? 0,
				c.latency_p95_ms ?? 0,
				c.rtt_p95_ms ?? 0,
				(c.load_p95_ms ?? 0) / 10
			);
			rows.push({
				...enriched,
				diagnosis,
				worst_p95
			});
		}
		return rows;
	});

	let slowestRegions = $derived.by(() => {
		const active = mergedCountryRows.filter((c) => c.requests > 0);
		if (active.length === 0) return [] as EnrichedCountryRow[];
		const heavy = active.filter((c) => c.share_pct >= 1.0);
		const pool = heavy.length >= 3 ? heavy : active;
		return [...pool]
			.sort(
				(a, b) =>
					b.diagnosis.rank - a.diagnosis.rank ||
					b.worst_p95 - a.worst_p95 ||
					b.requests - a.requests
			)
			.slice(0, 3);
	});

	function formatServingNodes(c: AnalyticsCountryStat, limit = 2): string {
		const nodes = c.serving_nodes ?? [];
		if (nodes.length === 0) return '';
		return nodes
			.slice(0, limit)
			.map((n) => `${n.node_id} ${Math.round(n.share_pct)}%`)
			.join(' · ');
	}

	function toggleCountrySort(key: typeof countrySortKey) {
		if (countrySortKey === key) {
			countrySortDir = countrySortDir === 'asc' ? 'desc' : 'asc';
		} else {
			countrySortKey = key;
			countrySortDir = key === 'country' || key === 'serving_pop' ? 'asc' : 'desc';
		}
	}

	let filteredCountryRows = $derived.by(() => {
		const q = countrySearch.trim().toLowerCase();
		const sel = selectedCountry.trim().toUpperCase();
		const out = mergedCountryRows.filter((c) => {
			if (sel && c.country.trim().toUpperCase() !== sel) return false;
			if (!q) return true;
			const name = countryDisplayName(c.country).toLowerCase();
			const pops = (c.serving_nodes ?? []).map((n) => n.node_id.toLowerCase()).join(' ');
			return (
				c.country.toLowerCase().includes(q) ||
				name.includes(q) ||
				(c.continent ?? '').toLowerCase().includes(q) ||
				(c.best_edge ?? '').toLowerCase().includes(q) ||
				pops.includes(q) ||
				c.diagnosis.label.toLowerCase().includes(q)
			);
		});
		const dir = countrySortDir === 'asc' ? 1 : -1;
		out.sort((a, b) => {
			switch (countrySortKey) {
				case 'country':
					return countryDisplayName(a.country).localeCompare(countryDisplayName(b.country)) * dir;
				case 'serving_pop': {
					const aPop = a.serving_nodes?.[0]?.node_id ?? a.best_edge ?? '';
					const bPop = b.serving_nodes?.[0]?.node_id ?? b.best_edge ?? '';
					return aPop.localeCompare(bPop) * dir;
				}
				case 'rum_rtt':
					return ((a.rtt_p50_ms ?? 0) - (b.rtt_p50_ms ?? 0)) * dir;
				case 'edge_miss': {
					const aVal = a.miss_latency_p50_ms ?? a.latency_p95_ms ?? a.latency_p50_ms ?? 0;
					const bVal = b.miss_latency_p50_ms ?? b.latency_p95_ms ?? b.latency_p50_ms ?? 0;
					return (aVal - bVal) * dir;
				}
				case 'rum_load':
					return ((a.load_p50_ms ?? 0) - (b.load_p50_ms ?? 0)) * dir;
				case 'diagnosis':
					return (a.diagnosis.rank - b.diagnosis.rank || a.worst_p95 - b.worst_p95) * dir;
				default:
					return (a.requests - b.requests) * dir;
			}
		});
		return out;
	});

	let sovereigntyDomain = $derived(speedReport?.domain || selectedDomain);
	let sovereigntyHref = $derived(
		sovereigntyDomain ? `/domains/${enc(sovereigntyDomain)}?tab=routing` : '/domains'
	);
	let excludedEdgesList = $derived(
		speedReport?.sovereignty_applied ? (speedReport.excluded_edges ?? []) : []
	);

	let matrixContinentOptions = $derived.by<SelectOption[]>(() => {
		const set = new Set<string>();
		for (const c of speedReport?.countries ?? []) {
			if (c.continent) set.add(c.continent);
		}
		return [
			{ value: '', label: 'All Continents' },
			...Array.from(set)
				.sort()
				.map((code) => ({
					value: code,
					label: CONTINENT_META[code]?.name ?? code
				}))
		];
	});

	let filteredMatrixCountries = $derived.by(() => {
		const q = matrixSearch.trim().toLowerCase();
		return (speedReport?.countries ?? []).filter((c) => {
			if (matrixContinent && c.continent !== matrixContinent) return false;
			if (matrixGapsOnly) {
				const isGap =
					(c.reachable_edges ?? 0) === 0 || !c.best_latency_ms || c.best_latency_ms > 150;
				if (!isGap) return false;
			}
			if (!q) return true;
			return (
				c.code.toLowerCase().includes(q) ||
				c.name.toLowerCase().includes(q) ||
				(c.capital ?? '').toLowerCase().includes(q) ||
				(c.best_edge ?? '').toLowerCase().includes(q)
			);
		});
	});

	function heatCellStyle(ms: number | undefined, isBest: boolean): string {
		if (ms === undefined || ms <= 0 || Number.isNaN(ms)) {
			return 'background: var(--danger-bg); color: var(--danger-text); border-color: transparent;';
		}
		let bg = 'var(--danger-bg)';
		let fg = 'var(--danger-text)';
		if (ms < 50) {
			bg = 'var(--success-bg)';
			fg = 'var(--success-text)';
		} else if (ms < 120) {
			bg = 'var(--accent-muted)';
			fg = 'var(--accent-text)';
		} else if (ms < 250) {
			bg = 'var(--warning-bg)';
			fg = 'var(--warning-text)';
		}
		const border = isBest ? 'var(--accent-text)' : 'transparent';
		return `background: ${bg}; color: ${fg}; border-color: ${border};`;
	}

	let rumSetupHref = $derived(
		selectedDomain ? `/domains/${enc(selectedDomain)}?tab=routing` : '/domains'
	);

	const domainColumns: ColumnDef<DomainRow>[] = [
		{ key: 'domain', label: 'Site', sortable: true },
		{ key: 'requests', label: 'Requests', sortable: true, align: 'right' },
		{ key: 'unique_visitors', label: 'Unique Visitors', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'bytes_out', label: 'Bandwidth', sortable: true, align: 'right' },
		{ key: 'cache_hit_pct', label: 'Cache Hit %', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'error_rate_pct', label: 'Error %', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'latency_p95_ms', label: 'p95 Latency', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const nodeColumns: ColumnDef<NodeRow>[] = [
		{ key: 'node_id', label: 'Edge Node', sortable: true },
		{ key: 'requests', label: 'Requests & Share', sortable: true },
		{ key: 'unique_visitors', label: 'Uniques', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'bytes_out', label: 'Bandwidth', sortable: true, align: 'right' },
		{ key: 'bytes_saved', label: 'Saved', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'cache_hit_pct', label: 'Cache Hit %', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'err_5xx', label: '4xx / 5xx', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'latency_p95_ms', label: 'p50 / p95', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const pathColumns: ColumnDef<PathRow>[] = [
		{ key: 'path', label: 'Path', sortable: true },
		{ key: 'requests', label: 'Requests', sortable: true, align: 'right' },
		{ key: 'cache_hit_pct', label: 'Cache Hit %', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'blocked', label: 'Blocked', sortable: true, align: 'right', hideOnMobile: true },
		{ key: 'challenged', label: 'Challenged', sortable: true, align: 'right', hideOnMobile: true }
	];

	function handleNodeSliceSelect(id: string) {
		if (id === '__other__') {
			breakdownTab = 'nodes';
			breakdownSectionEl?.scrollIntoView({ behavior: 'smooth', block: 'start' });
			return;
		}
		const next = selectedNode === id ? 'all' : id;
		loadAnalytics(selectedRange, next, selectedDomain);
	}
</script>

<svelte:window onclick={handleWindowClick} onkeydown={handleWindowKeydown} />

<svelte:head>
	<title>Traffic &amp; Analytics · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Traffic & Analytics"
		subtitle="Fleet-wide request volume, privacy-preserving unique visitors, RAM & Comet cache offload, PoP utilisation, latency, and error drill-downs."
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
				class="btn btn-sm btn-secondary rounded-[3px]!"
				aria-label="Refresh analytics"
				disabled={loading}
				onclick={() => {
					loadAnalytics(selectedRange, selectedNode, selectedDomain);
					if (breakdownTab === 'geo') loadSpeedProbes();
				}}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading || (breakdownTab === 'geo' && speedLoading) ? 'animate-spin' : ''}" />
			</button>

			<!-- Export Popover Menu -->
			<div class="relative" bind:this={exportMenuEl}>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					aria-haspopup="menu"
					aria-expanded={exportMenuOpen}
					disabled={exporting || loading}
					onclick={() => (exportMenuOpen = !exportMenuOpen)}
				>
					<Download class="h-3.5 w-3.5" />
					<span>{exporting ? 'Exporting…' : 'Export'}</span>
					<ChevronDown class="h-3 w-3 opacity-70" />
				</button>
				{#if exportMenuOpen}
					<div
						class="absolute right-0 z-30 mt-1.5 w-56 rounded-xl border p-1.5 shadow-lg"
						style="background: var(--bg-surface); border-color: var(--border-strong);"
						role="menu"
					>
						<button
							type="button"
							role="menuitem"
							class="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs hover:opacity-90"
							style="color: var(--text-primary);"
							onclick={() => handleExport('csv')}
						>
							<span>Download CSV (Active Tab)</span>
							<Badge variant="neutral" mono>{exportSectionForTab(breakdownTab)}</Badge>
						</button>
						<button
							type="button"
							role="menuitem"
							class="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs hover:opacity-90"
							style="color: var(--text-primary);"
							onclick={() => handleExport('csv', 'summary')}
						>
							<span>Download CSV (Summary)</span>
							<Badge variant="neutral" mono>summary</Badge>
						</button>
						<div class="my-1 border-t" style="border-color: var(--border);"></div>
						<button
							type="button"
							role="menuitem"
							class="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs hover:opacity-90"
							style="color: var(--text-primary);"
							onclick={() => handleExport('json')}
						>
							<span>Download Full JSON Report</span>
							<Badge variant="neutral" mono>.json</Badge>
						</button>
					</div>
				{/if}
			</div>

			<a href={securityLink} class="btn btn-sm btn-primary">
				<ShieldAlert class="h-3.5 w-3.5" />
				<span>Security Center</span>
				<ArrowRight class="h-3.5 w-3.5" />
			</a>
		{/snippet}
	</PageHeader>

	<!-- Active Scope Chips -->
	{#if selectedNode !== 'all' || selectedDomain}
		<div class="flex flex-wrap items-center gap-2 text-xs">
			<span style="color: var(--text-muted);">Active scope:</span>
			{#if selectedNode !== 'all'}
				<span
					class="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono font-medium"
					style="background: var(--accent-muted); border-color: var(--accent); color: var(--accent-text);"
				>
					<span class="h-2 w-2 rounded-full" style="background: {nodeColor(selectedNode)};"></span>
					<span>PoP: {selectedNode}</span>
					<button
						type="button"
						aria-label="Clear edge node filter"
						onclick={() => loadAnalytics(selectedRange, 'all', selectedDomain)}
					>
						<X class="h-3 w-3" />
					</button>
				</span>
			{/if}
			{#if selectedDomain}
				<span
					class="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono font-medium"
					style="background: var(--accent-muted); border-color: var(--accent); color: var(--accent-text);"
				>
					<span>Site: {selectedDomain}</span>
					<button
						type="button"
						aria-label="Clear site filter"
						onclick={() => loadAnalytics(selectedRange, selectedNode, '')}
					>
						<X class="h-3 w-3" />
					</button>
				</span>
			{/if}
			{#if selectedNode !== 'all' && selectedDomain}
				<button
					type="button"
					class="btn btn-sm btn-ghost"
					onclick={() => loadAnalytics(selectedRange, 'all', '')}
				>
					Clear all
				</button>
			{/if}
		</div>
	{/if}

	<!-- Partial Fleet Telemetry Banner -->
	{#if !loading && peerErrors.length > 0}
		<div
			class="flex items-start gap-2.5 rounded-xl border px-4 py-2.5 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
			<div>
				<strong>Partial fleet telemetry:</strong>
				{peerErrors.map((pe) => `${pe.node_id} (${pe.error})`).join('; ')}
			</div>
		</div>
	{/if}

	<!-- Smart Diagnostic 5xx Banner -->
	{#if !loading && summary.total_requests >= 20 && error5xxPct >= 1}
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
							Elevated 5xx error rate ({error5xxPct.toFixed(1)}% · {formatNumber(summary.err_5xx)} responses)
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

	<!-- Smart Elevated 4xx / 404 Callout (excludes Shield 418s) -->
	{#if !loading && summary.total_requests >= 20 && summary.err_4xx_non_418 >= 10 && (error404Pct >= 5 || error4xxNon418Pct >= 10)}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="status"
		>
			<div class="flex items-start gap-2.5">
				<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
				<div>
					{#if count404 > 0 && error404Pct >= 5}
						<strong>
							Elevated 404 Not Found rate ({error404Pct.toFixed(1)}% · {formatNumber(count404)} responses)
						</strong>
					{:else}
						<strong>
							Elevated non-418 4xx rate ({error4xxNon418Pct.toFixed(1)}% · {formatNumber(summary.err_4xx_non_418)} responses)
						</strong>
					{/if}
					{#if top404Domain && !selectedDomain}
						— highest on <strong class="font-mono">{top404Domain.domain}</strong>
					{/if}
				</div>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => jumpToErrors(count404 > 0 ? '404' : '4xx')}
				>
					<span>Inspect {count404 > 0 ? '404 Paths' : '4xx Breakdown'}</span>
				</button>
				{#if top404Domain && !selectedDomain}
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => loadAnalytics(selectedRange, selectedNode, top404Domain.domain)}
					>
						<Filter class="h-3 w-3" />
						<span class="font-mono">{top404Domain.domain}</span>
					</button>
				{/if}
			</div>
		</div>
	{/if}

	<!-- Hero KPI Strip (5 Calm StatCards) -->
	<div class="grid grid-cols-2 gap-4 md:grid-cols-3 lg:grid-cols-5">
		<StatCard
			label="Total Requests"
			value={loading ? '…' : formatNumber(summary.total_requests)}
			sub={loading
				? ''
				: `${avgRpsLabel} avg · ${summary.active_nodes}/${summary.total_nodes || edges.length} PoPs`}
		>
			{#snippet icon()}<BarChart3 class="h-4 w-4" />{/snippet}
		</StatCard>

		<StatCard
			label="Unique Visitors"
			value={loading ? '…' : formatNumber(summary.unique_visitors)}
			sub={loading
				? ''
				: summary.unique_visitors_multi_day
					? 'Daily uniques sum · Zero IP PII'
					: 'Daily deduplicated · Zero IP PII'}
		>
			{#snippet icon()}<Users class="h-4 w-4" />{/snippet}
		</StatCard>

		<StatCard
			label="Bandwidth & Offload"
			value={loading ? '…' : formatBytes(summary.bytes_out)}
			sub={loading
				? ''
				: `${summary.bandwidth_saved_pct.toFixed(1)}% saved (${formatBytes(summary.bytes_saved)})`}
			tone={!loading && summary.bandwidth_saved_pct >= 50 ? 'success' : 'default'}
		>
			{#snippet icon()}<HardDrive class="h-4 w-4" />{/snippet}
		</StatCard>

		<StatCard
			label="Cache Hit Ratio"
			value={loading ? '…' : cacheEvaluated > 0 ? `${summary.cache_hit_pct.toFixed(1)}%` : '—'}
			sub={loading
				? ''
				: `RAM ${ramEvaluated > 0 ? `${summary.ram_hit_pct.toFixed(0)}%` : '—'} · Comet ${cometEvaluated > 0 ? `${summary.comet_hit_pct.toFixed(0)}%` : '—'}`}
			tone={!loading && cacheEvaluated > 0 && summary.cache_hit_pct >= 60 ? 'success' : 'default'}
		>
			{#snippet icon()}<Zap class="h-4 w-4" />{/snippet}
		</StatCard>

		<button
			type="button"
			class="text-left transition-opacity hover:opacity-90"
			onclick={() => jumpToErrors(summary.err_5xx > 0 ? '5xx' : 'all')}
		>
			<StatCard
				label="Latency & Errors"
				value={loading ? '…' : `${summary.latency_p50_ms} / ${summary.latency_p95_ms} ms`}
				sub={loading
					? ''
					: `${summary.error_rate_pct.toFixed(1)}% non-418 err · ${formatNumber(summary.err_5xx)} 5xx`}
				tone={!loading && error5xxPct >= 1 ? 'danger' : !loading && summary.error_rate_pct >= 5 ? 'warning' : 'default'}
			>
				{#snippet icon()}<Gauge class="h-4 w-4" />{/snippet}
			</StatCard>
		</button>
	</div>

	<!-- Primary Visual Row (8 Left: Traffic Over Time / 4 Right: Edge Node Utilisation) -->
	<div class="grid grid-cols-1 gap-6 lg:grid-cols-12">
		<div class="card lg:col-span-8">
			<div class="card-header flex-wrap gap-2">
				<div>
					<h2 class="text-sm font-semibold">Traffic Over Time</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						{#if chartMode === 'requests'}
							HTTP response volume grouped by status class (2xx / 3xx / 4xx / 5xx).
						{:else if chartMode === 'bandwidth'}
							Total egress bandwidth vs bytes served directly from RAM &amp; Comet edge caches.
						{:else if chartMode === 'latency'}
							Edge response latency percentiles (p50 median, p95 tail, p99 tail).
						{:else}
							Firewall (WAF) blocks, Shield drops, rate limits, and browser checks.
						{/if}
					</p>
				</div>
				<div
					class="inline-flex rounded-lg border p-0.5 text-xs"
					style="background: var(--bg-raised); border-color: var(--border);"
					role="tablist"
					aria-label="Chart metric"
				>
					{#each [
						{ id: 'requests', label: 'Requests & Status' },
						{ id: 'bandwidth', label: 'Bandwidth & Saved' },
						{ id: 'latency', label: 'Latency' },
						{ id: 'security', label: 'Security' }
					] as m (m.id)}
						<button
							type="button"
							role="tab"
							aria-selected={chartMode === m.id}
							class="rounded-md px-2.5 py-1 font-medium transition-colors"
							style={chartMode === m.id
								? 'background: var(--bg-surface); color: var(--text-primary);'
								: 'color: var(--text-muted);'}
							onclick={() => (chartMode = m.id as ChartMode)}
						>
							{m.label}
						</button>
					{/each}
				</div>
			</div>
			<div class="card-body">
				{#if loading}
					<div class="h-60 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
				{:else if buckets.length === 0}
					<EmptyState
						title="No traffic recorded in this window"
						description="Try expanding the time range or clearing node/site filters."
					/>
				{:else if chartMode === 'requests'}
					<SvgChart
						type="stacked-bar"
						title="Requests by status class"
						labels={chartLabels}
						series={statusSeries}
						height={240}
					/>
				{:else if chartMode === 'bandwidth'}
					<SvgChart
						type="area"
						title="Bandwidth and cache savings"
						labels={chartLabels}
						series={bandwidthSeries}
						valueFormatter={formatBytes}
						height={240}
					/>
				{:else if chartMode === 'latency'}
					<SvgChart
						type="line"
						title="Latency percentiles (ms)"
						labels={chartLabels}
						series={latencySeries}
						valueFormatter={(v) => `${Math.round(v)}ms`}
						height={240}
					/>
				{:else}
					<SvgChart
						type="stacked-bar"
						title="Security actions"
						labels={chartLabels}
						series={securitySeries}
						height={240}
					/>
				{/if}
			</div>
		</div>

		<div class="card lg:col-span-4">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold">Edge Node Utilisation</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Click any PoP slice to filter this report.
					</p>
				</div>
			</div>
			<div class="card-body">
				{#if loading}
					<div class="h-60 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
				{:else}
					<DonutChart
						items={nodeDonutItems}
						title="Edge Node Utilisation"
						centerLabel="Requests"
						selectedId={selectedNode !== 'all' ? selectedNode : null}
						maxSlices={6}
						layout="column"
						size={164}
						emptyText="No node distribution data yet"
						onSelect={handleNodeSliceSelect}
					/>
				{/if}
			</div>
		</div>
	</div>

	<!-- Actionable 6-Tab Breakdown Workspace -->
	<div class="space-y-4" bind:this={breakdownSectionEl}>
		<SectionTabs
			tabs={breakdownTabs}
			activeId={breakdownTab}
			ariaLabel="Analytics breakdown sections"
			onSelect={(id) => (breakdownTab = id as BreakdownTab)}
		/>

		<!-- TAB 1: Top Sites (Vhosts) -->
		{#if breakdownTab === 'domains'}
			<DataTable
				rows={domainRows}
				columns={domainColumns}
				rowKey={(r) => r.domain}
				defaultSort="requests"
				defaultDir="desc"
				searchPlaceholder="Filter sites by hostname…"
				searchText={(r) => r.domain}
				{loading}
				emptyTitle="No site traffic in this window"
				emptyDescription="Per-site breakdown populates automatically as requests arrive."
			>
				{#snippet rowSnippet(row)}
					{@const rowCacheEval =
						row.cache_hits + row.cache_misses + row.comet_hits + row.comet_peer_hits + row.comet_misses}
					<td class="px-4 py-3 font-mono text-xs font-semibold">{row.domain}</td>
					<td class="px-4 py-3 text-right font-mono text-xs">
						<div>{formatNumber(row.requests)}</div>
						<div class="text-[11px]" style="color: var(--text-muted);">{row.share_pct.toFixed(1)}%</div>
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						{formatNumber(row.unique_visitors)}
					</td>
					<td class="px-4 py-3 text-right font-mono text-xs">
						<div>{formatBytes(row.bytes_out)}</div>
						{#if row.bytes_saved > 0}
							<div class="text-[11px]" style="color: var(--success-text);">
								{formatBytes(row.bytes_saved)} saved
							</div>
						{/if}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						{#if rowCacheEval > 0}
							<Badge variant={row.cache_hit_pct >= 60 ? 'success' : 'neutral'} mono>
								{row.cache_hit_pct.toFixed(1)}%
							</Badge>
						{:else}
							<span style="color: var(--text-muted);">—</span>
						{/if}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						<Badge
							variant={row.err_5xx > 0 ? 'danger' : row.error_rate_pct >= 5 ? 'warning' : 'neutral'}
							mono
						>
							{row.error_rate_pct.toFixed(1)}%
						</Badge>
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell" style="color: var(--text-secondary);">
						{row.latency_p95_ms}ms
					</td>
					<td class="px-4 py-3 text-right">
						<div class="inline-flex items-center gap-1">
							<button
								type="button"
								class="btn btn-sm btn-ghost"
								onclick={() =>
									loadAnalytics(
										selectedRange,
										selectedNode,
										selectedDomain === row.domain ? '' : row.domain
									)}
							>
								<Filter class="h-3.5 w-3.5" />
								{selectedDomain === row.domain ? 'Clear' : 'Filter'}
							</button>
							<a href="/domains/{enc(row.domain)}" class="btn btn-sm btn-ghost">
								<ExternalLink class="h-3.5 w-3.5" />
							</a>
						</div>
					</td>
				{/snippet}
			</DataTable>

		<!-- TAB 2: Edge Nodes (PoPs) -->
		{:else if breakdownTab === 'nodes'}
			<DataTable
				rows={nodeRows}
				columns={nodeColumns}
				rowKey={(r) => r.node_id}
				defaultSort="requests"
				defaultDir="desc"
				searchPlaceholder="Filter edge nodes by ID, location, country, or continent…"
				searchText={(r) => [r.node_id, r.location ?? '', r.country ?? '', r.continent ?? ''].join(' ')}
				{loading}
				emptyTitle="No edge node data in this window"
			>
				{#snippet rowSnippet(row)}
					{@const rowCacheEval =
						row.cache_hits + row.cache_misses + row.comet_hits + row.comet_peer_hits + row.comet_misses}
					<td class="px-4 py-3">
						<div class="flex items-center gap-2">
							<span class="h-2.5 w-2.5 shrink-0 rounded-full" style="background: {nodeColor(row.node_id)};"></span>
							<div>
								<div class="font-mono text-xs font-semibold">{row.node_id}</div>
								<div class="text-[11px]" style="color: var(--text-muted);">{formatNodeRegion(row)}</div>
							</div>
						</div>
					</td>
					<td class="px-4 py-3">
						<div class="flex items-center gap-2 font-mono text-xs">
							<span class="font-semibold">{formatNumber(row.requests)}</span>
							<span style="color: var(--text-muted);">({row.share_pct.toFixed(1)}%)</span>
						</div>
						<div class="mt-1 h-1.5 w-28 overflow-hidden rounded-full" style="background: var(--bg-inset);">
							<div
								class="h-full rounded-full"
								style="width: {Math.min(100, row.share_pct)}%; background: {nodeColor(row.node_id)};"
							></div>
						</div>
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						{formatNumber(row.unique_visitors)}
					</td>
					<td class="px-4 py-3 text-right font-mono text-xs">{formatBytes(row.bytes_out)}</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell" style="color: var(--success-text);">
						{formatBytes(row.bytes_saved)}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						{rowCacheEval > 0 ? `${row.cache_hit_pct.toFixed(1)}%` : '—'}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						<span style="color: var(--warning-text);">{formatNumber(row.err_4xx)}</span>
						<span style="color: var(--text-muted);"> / </span>
						<span style="color: {row.err_5xx > 0 ? 'var(--danger-text)' : 'var(--text-muted)'};">
							{formatNumber(row.err_5xx)}
						</span>
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell" style="color: var(--text-secondary);">
						{row.latency_p50_ms} / {row.latency_p95_ms} ms
					</td>
					<td class="px-4 py-3 text-right">
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							onclick={() =>
								loadAnalytics(
									selectedRange,
									selectedNode === row.node_id ? 'all' : row.node_id,
									selectedDomain
								)}
						>
							<Filter class="h-3.5 w-3.5" />
							{selectedNode === row.node_id ? 'Clear' : 'Filter PoP'}
						</button>
					</td>
				{/snippet}
			</DataTable>

		<!-- TAB 3: Errors & Status Codes -->
		{:else if breakdownTab === 'errors'}
			<div class="space-y-4">
				<div class="card">
					<div class="card-body flex flex-wrap items-center justify-between gap-3">
						<div class="flex flex-wrap items-center gap-1.5">
							{#each [
								{ id: 'all', label: 'All Errors' },
								{ id: '5xx', label: `5xx (${formatNumber(summary.err_5xx)})` },
								{
									id: '4xx',
									label: `4xx (${formatNumber(exclude418 ? summary.err_4xx_non_418 : summary.err_4xx)})`
								},
								...errorStatusCodes.slice(0, 6).map(([code, cnt]) => ({
									id: code,
									label: `${code} ${STATUS_LABELS[code] ?? ''} (${formatNumber(cnt)})`.trim()
								}))
							] as chip (chip.id)}
								<button
									type="button"
									class="rounded-full border px-2.5 py-1 font-mono text-xs font-medium transition-colors"
									style={errorStatusFilter === chip.id
										? 'background: var(--accent); border-color: var(--accent); color: var(--on-accent);'
										: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
									onclick={() => (errorStatusFilter = chip.id)}
								>
									{chip.label}
								</button>
							{/each}
						</div>

						<div class="flex flex-wrap items-center gap-3">
							<ToggleSwitch
								id="analytics-exclude-418"
								label="Exclude Shield 418 Challenges"
								compact
								bind:checked={exclude418}
							/>
							<div class="relative w-56">
								<Search class="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5" style="color: var(--text-muted);" />
								<input
									type="search"
									class="input !pl-8 text-xs"
									placeholder="Filter by site, path, or node…"
									bind:value={errorSearchQuery}
								/>
							</div>
						</div>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
					<!-- Domain Error Table -->
					<div class="card overflow-hidden">
						<div class="card-header">
							<h3 class="text-sm font-semibold">Errors by Site ({filteredDomainErrors.length})</h3>
						</div>
						<div class="overflow-x-auto">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase tracking-wider"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
										<th class="px-4 py-2">Site</th>
										<th class="px-4 py-2 text-right">5xx</th>
										<th class="px-4 py-2 text-right">4xx</th>
										<th class="px-4 py-2 text-right">Rate</th>
										<th class="px-4 py-2">Top Codes</th>
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#if filteredDomainErrors.length === 0}
										<tr>
											<td colspan="5" class="px-4 py-6 text-center" style="color: var(--text-muted);">
												No matching site errors in this window.
											</td>
										</tr>
									{:else}
										{#each filteredDomainErrors.slice(0, 20) as de (de.domain)}
											<tr>
												<td class="px-4 py-2.5">
													<button
														type="button"
														class="font-mono font-semibold hover:underline"
														style="color: var(--accent-text);"
														onclick={() => loadAnalytics(selectedRange, selectedNode, de.domain)}
													>
														{de.domain}
													</button>
												</td>
												<td class="px-4 py-2.5 text-right font-mono" style="color: {de.err_5xx > 0 ? 'var(--danger-text)' : 'var(--text-muted)'};">
													{formatNumber(de.err_5xx)}
												</td>
												<td class="px-4 py-2.5 text-right font-mono" style="color: var(--warning-text);">
													{formatNumber(de.err_4xx)}
												</td>
												<td class="px-4 py-2.5 text-right font-mono">{de.errorRatePct.toFixed(1)}%</td>
												<td class="px-4 py-2.5">
													<div class="flex flex-wrap gap-1">
														{#each de.topCodes.slice(0, 3) as [c, cnt] (c)}
															<Badge variant={statusBadgeVariant(c)} mono>{c}:{formatNumber(cnt)}</Badge>
														{/each}
													</div>
												</td>
											</tr>
										{/each}
									{/if}
								</tbody>
							</table>
						</div>
					</div>

					<!-- Error Sources Drill-Down -->
					<div class="card overflow-hidden">
						<div class="card-header">
							<h3 class="text-sm font-semibold">Error Sources ({filteredErrorSources.length})</h3>
						</div>
						<div class="overflow-x-auto">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase tracking-wider"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
										<th class="px-4 py-2">Status</th>
										<th class="px-4 py-2">Site &amp; Path</th>
										<th class="px-4 py-2">Nodes</th>
										<th class="px-4 py-2 text-right">Count</th>
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#if filteredErrorSources.length === 0}
										<tr>
											<td colspan="4" class="px-4 py-6 text-center" style="color: var(--text-muted);">
												No matching error sources recorded.
											</td>
										</tr>
									{:else}
										{#each filteredErrorSources.slice(0, 25) as src, idx (`${src.domain}|${src.path}|${src.status_code}|${idx}`)}
											<tr>
												<td class="px-4 py-2.5">
													<Badge variant={statusBadgeVariant(src.status_code)} mono>{src.status_code}</Badge>
												</td>
												<td class="px-4 py-2.5">
													<div class="font-mono font-semibold">{src.domain}</div>
													<div class="max-w-xs truncate font-mono text-[11px]" style="color: var(--text-muted);" title={src.path}>
														{src.path}
													</div>
												</td>
												<td class="px-4 py-2.5">
													<div class="flex flex-wrap gap-1">
														{#each (src.nodes ?? []).slice(0, 3) as nid, nidx (`${nid}-${nidx}`)}
															<Badge variant="neutral" mono>{nid}</Badge>
														{/each}
													</div>
												</td>
												<td class="px-4 py-2.5 text-right font-mono font-semibold">
													{formatNumber(src.count)}
												</td>
											</tr>
										{/each}
									{/if}
								</tbody>
							</table>
						</div>
					</div>
				</div>
			</div>

		<!-- TAB 4: Geo & Global Reach -->
		{:else if breakdownTab === 'geo'}
			<div class="space-y-6">
				{#if speedReport?.peer_errors && speedReport.peer_errors.length > 0}
					<div
						class="flex items-center gap-2 rounded-[5px] border px-3.5 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
						role="note"
					>
						<AlertTriangle class="h-3.5 w-3.5 shrink-0" />
						<span>
							Partial fleet data: {speedReport.peer_errors.length} edge PoP{speedReport.peer_errors.length === 1 ? '' : 's'} did not respond.
						</span>
					</div>
				{:else if speedError}
					<div
						class="flex items-center justify-between gap-2 rounded-[5px] border px-3.5 py-2 text-xs"
						style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
						role="alert"
					>
						<span>{speedError}</span>
						<button
							type="button"
							class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! text-xs"
							onclick={() => loadSpeedProbes()}
						>
							Retry
						</button>
					</div>
				{/if}

				{#if speedReport?.sovereignty_applied}
					<div
						class="flex flex-wrap items-center justify-between gap-2.5 rounded-[5px] border px-3.5 py-2.5 text-xs"
						style="background: var(--accent-muted); border-color: var(--accent-text); color: var(--text-primary);"
						role="note"
					>
						<div class="flex min-w-0 flex-1 items-center gap-2">
							<Shield class="h-4 w-4 shrink-0" style="color: var(--accent-text);" />
							<span class="min-w-0" title={excludedEdgesList.join(', ')}>
								Sovereignty active for <strong class="font-mono">{sovereigntyDomain}</strong>:
								<strong>{excludedEdgesList.length}</strong> PoP{excludedEdgesList.length === 1 ? '' : 's'} excluded{#if excludedEdgesList.length > 0} (<span class="font-mono">{excludedEdgesList.slice(0, 5).join(', ')}{excludedEdgesList.length > 5 ? `, +${excludedEdgesList.length - 5} more` : ''}</span>){/if}. Fleet Reach and map PoPs show compliant edges only.
							</span>
						</div>
						<a
							href={sovereigntyHref}
							class="btn btn-sm btn-secondary shrink-0 rounded-[3px]! px-2! py-1! text-xs"
						>
							<span>Edit Sovereignty</span>
							<ExternalLink class="h-3 w-3" />
						</a>
					</div>
				{/if}

				<!-- 2. 4 Summary KPI Cards -->
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<StatCard
						label="Visitor Ping (p50)"
						value={(summary.rum_samples ?? 0) > 0 ? formatMs(summary.rum_rtt_p50_ms) : '—'}
						sub={(summary.rum_samples ?? 0) > 0
							? `p95 ${formatMs(summary.rum_rtt_p95_ms)} · ${formatNumber(summary.rum_samples)} RUM samples`
							: 'Enable RUM probe on a site to measure'}
						mono={(summary.rum_samples ?? 0) > 0}
					>
						{#snippet icon()}<Zap class="h-4 w-4" />{/snippet}
					</StatCard>
					<StatCard
						label="Page Load (p50)"
						value={(summary.rum_samples ?? 0) > 0 ? formatMs(summary.rum_load_p50_ms) : '—'}
						sub={(summary.rum_samples ?? 0) > 0
							? `TTFB p50 ${formatMs(summary.rum_ttfb_p50_ms)} · Load p95 ${formatMs(summary.rum_load_p95_ms)}`
							: 'No browser timings yet'}
						mono={(summary.rum_samples ?? 0) > 0}
					>
						{#snippet icon()}<Gauge class="h-4 w-4" />{/snippet}
					</StatCard>
					<StatCard
						label="Edge Latency (p50)"
						value={formatMs(summary.latency_p50_ms)}
						sub="p95 {formatMs(summary.latency_p95_ms)} · {countryRows.length} active countr{countryRows.length === 1 ? 'y' : 'ies'}"
						mono
					>
						{#snippet icon()}<BarChart3 class="h-4 w-4" />{/snippet}
					</StatCard>
					<StatCard
						label="Fleet Reach"
						value={speedReport?.summary
							? `${speedReport.summary.reachable_countries}/${speedReport.summary.total_countries}`
							: speedLoading
								? '…'
								: '—'}
						sub={speedReport?.summary
							? `Median ${formatMs(speedReport.summary.global_median_ms)} · ${fleetGapCount} gap${fleetGapCount === 1 ? '' : 's'} (>150ms)`
							: 'Active PoP probe targets'}
						tone={speedReport?.summary ? (fleetGapCount > 0 ? 'warning' : 'success') : 'default'}
					>
						{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
					</StatCard>
				</div>

				<!-- 3. Slowest Active Regions Diagnostic Strip -->
				{#if slowestRegions.length > 0}
					<div class="space-y-2">
						<div class="flex flex-wrap items-baseline justify-between gap-2">
							<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
								Slowest Active Regions
							</h3>
							<span class="text-xs" style="color: var(--text-muted);">
								Top traffic-weighted countries — click to focus on map
							</span>
						</div>
						<div class="grid grid-cols-1 gap-3 md:grid-cols-3">
							{#each slowestRegions as r (r.country)}
								{@const isSel = selectedCountry.toUpperCase() === r.country.toUpperCase()}
								{@const popsText = formatServingNodes(r, 2)}
								{@const hasHitMiss = (r.hit_latency_p50_ms ?? 0) > 0 || (r.miss_latency_p50_ms ?? 0) > 0}
								<button
									type="button"
									class="card rounded-[5px]! p-3 text-left transition-colors hover:border-[var(--accent-text)]"
									style={isSel
										? 'background: var(--accent-muted); border-color: var(--accent-text);'
										: ''}
									aria-pressed={isSel}
									onclick={() => (selectedCountry = isSel ? '' : r.country.toUpperCase())}
								>
									<div class="flex items-start justify-between gap-2">
										<div class="min-w-0">
											<span class="truncate text-xs font-semibold" style="color: var(--text-primary);">
												{countryDisplayName(r.country)}
											</span>
											<span class="ml-1 font-mono text-[11px]" style="color: var(--text-muted);">
												({r.country})
											</span>
											<span class="ml-1.5 font-mono text-[11px]" style="color: var(--text-secondary);">
												{r.share_pct.toFixed(1)}%
											</span>
										</div>
										<span
											class="inline-flex shrink-0 items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
											style={diagnosisPillStyle(r.diagnosis.severity)}
											title={r.diagnosis.tooltip}
										>
											{r.diagnosis.label}
										</span>
									</div>
									<div class="mt-1.5 truncate font-mono text-[11px]" style="color: var(--text-muted);">
										{#if popsText}
											{popsText}
										{:else if r.best_edge}
											Best PoP: {r.best_edge}
										{:else}
											Serving PoP unknown
										{/if}
									</div>
									<div class="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
										<span>
											<span style="color: var(--text-muted);">Ping</span>
											<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
												{(r.rum_samples ?? 0) > 0 ? formatMs(r.rtt_p50_ms) : '—'}
											</span>
										</span>
										<span>
											{#if hasHitMiss}
												<span style="color: var(--text-muted);">Hit/Miss</span>
												<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
													{formatMs(r.hit_latency_p50_ms)}/{formatMs(r.miss_latency_p50_ms)}
												</span>
											{:else}
												<span style="color: var(--text-muted);">Edge p95</span>
												<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
													{formatMs(r.latency_p95_ms)}
												</span>
											{/if}
										</span>
										<span>
											<span style="color: var(--text-muted);">Load</span>
											<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
												{(r.rum_samples ?? 0) > 0 ? formatMs(r.load_p50_ms) : '—'}
											</span>
										</span>
									</div>
								</button>
							{/each}
						</div>
					</div>
				{/if}

				<!-- 4. Interactive World Latency Map Card -->
				<div class="card rounded-[5px]!">
					<div class="card-header gap-3">
						<div class="min-w-0">
							<h3 class="text-sm font-semibold" style="color: var(--text-primary);">
								Global Latency &amp; Fleet Reach
							</h3>
							<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
								{activeMapModeMeta.subtitle}
							</p>
						</div>
						<div
							class="flex flex-wrap items-center gap-0.5 rounded-[3px] border p-0.5"
							style="background: var(--bg-raised); border-color: var(--border);"
							role="tablist"
							aria-label="Map latency metric"
						>
							{#each MAP_MODES as m (m.id)}
								{@const active = mapMode === m.id}
								<button
									type="button"
									role="tab"
									aria-selected={active}
									class="rounded-[3px] px-2.5 py-1 text-xs font-medium transition-colors"
									style={active
										? 'background: var(--accent); color: var(--on-accent);'
										: 'color: var(--text-secondary);'}
									onclick={() => {
										mapModeUserSet = true;
										mapMode = m.id;
									}}
								>
									{m.label}
								</button>
							{/each}
						</div>
					</div>
					<div class="card-body space-y-3">
						{#if (summary.rum_samples ?? 0) === 0 && (mapMode === 'rum_rtt' || mapMode === 'rum_load')}
							<div
								class="flex flex-wrap items-center justify-between gap-3 rounded-[5px] border px-3.5 py-2.5 text-xs"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
								role="note"
							>
								<p class="min-w-0 flex-1 leading-relaxed">
									No browser RUM timings recorded in this window yet. Turn on Real-User Latency Probe (RUM) under a site's Routing &amp; Origin tab to collect same-origin <code class="font-mono">/.edge/probe.js</code> visitor ping and page-load timings — Edge Latency and Fleet Reach remain live.
								</p>
								<div class="flex shrink-0 flex-wrap items-center gap-2">
									<a href={rumSetupHref} class="btn btn-sm btn-primary rounded-[3px]! px-2! py-1! text-xs">
										<span>Configure RUM Probe</span>
										<ExternalLink class="h-3 w-3" />
									</a>
									<button
										type="button"
										class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! text-xs"
										onclick={() => {
											mapModeUserSet = true;
											mapMode = countryRows.length > 0 ? 'edge_latency' : 'fleet_reach';
										}}
									>
										View {countryRows.length > 0 ? 'Edge Latency' : 'Fleet Reach'}
									</button>
								</div>
							</div>
						{/if}

						<WorldLatencyMap
							countries={countryRows}
							{speedReport}
							{edges}
							excludedEdges={excludedEdgesList}
							mode={mapMode}
							{selectedCountry}
							onSelectCountry={(code) => (selectedCountry = code)}
							countryNameFn={countryDisplayName}
						/>
					</div>
				</div>

				<!-- 3. Continent Share Bar -->
				<div class="card rounded-[5px]!">
					<div class="card-header">
						<h3 class="flex items-center gap-2 text-sm font-semibold">
							<Globe class="h-4 w-4" />
							Visitor Traffic by Continent
						</h3>
					</div>
					<div class="card-body space-y-3">
						{#if continentRows.length === 0}
							<p class="text-xs" style="color: var(--text-muted);">
								No geographic visitor breakdown recorded in this window.
							</p>
						{:else}
							<div class="flex h-3 w-full overflow-hidden rounded-[3px]" style="background: var(--bg-inset);">
								{#each continentRows as c (c.continent)}
									{@const meta = CONTINENT_META[c.continent] ?? CONTINENT_META.XX}
									<div
										style="width: {c.share_pct}%; background: {meta.color};"
										title="{meta.name}: {formatNumber(c.requests)} ({c.share_pct.toFixed(1)}%)"
									></div>
								{/each}
							</div>
							<div class="flex flex-wrap gap-3 text-xs">
								{#each continentRows as c (c.continent)}
									{@const meta = CONTINENT_META[c.continent] ?? CONTINENT_META.XX}
									<div class="inline-flex items-center gap-1.5">
										<span class="h-2.5 w-2.5 rounded-full" style="background: {meta.color};"></span>
										<span class="font-medium">{meta.name}</span>
										<span class="font-mono" style="color: var(--text-muted);">
											{formatNumber(c.requests)} ({c.share_pct.toFixed(1)}%)
										</span>
									</div>
								{/each}
							</div>
						{/if}
					</div>
				</div>

				<!-- 6. Countries — Visitor Experience & Routing Table -->
				<div class="card overflow-hidden rounded-[5px]!">
					<div class="card-header gap-3">
						<h3 class="text-sm font-semibold">
							Countries — Visitor Experience &amp; Routing ({filteredCountryRows.length})
						</h3>
						<div class="flex flex-wrap items-center gap-2">
							{#if selectedCountry}
								<button
									type="button"
									class="inline-flex items-center gap-1 rounded-[3px] border px-2 py-1 text-xs font-medium"
									style="background: var(--accent-muted); border-color: var(--accent-text); color: var(--accent-text);"
									onclick={() => (selectedCountry = '')}
								>
									<span>{countryDisplayName(selectedCountry)} ({selectedCountry})</span>
									<X class="h-3 w-3" />
								</button>
							{/if}
							<div class="relative w-52">
								<Search
									class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
									style="color: var(--text-muted);"
								/>
								<input
									type="text"
									class="input rounded-[3px]! py-1! pl-8! text-xs"
									placeholder="Filter country, PoP, diagnosis…"
									aria-label="Filter countries"
									bind:value={countrySearch}
								/>
							</div>
						</div>
					</div>
					<div class="overflow-x-auto">
						<table class="w-full border-collapse text-left text-xs">
							<thead>
								<tr
									class="border-b uppercase tracking-wider"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
								>
									<th class="px-4 py-2">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('country')}>
											Country
											{#if countrySortKey === 'country'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
									<th class="px-4 py-2 text-right">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('requests')}>
											Traffic
											{#if countrySortKey === 'requests'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
									<th class="hidden px-4 py-2 md:table-cell">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('serving_pop')}>
											Serving PoP(s)
											{#if countrySortKey === 'serving_pop'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
									<th class="hidden px-4 py-2 text-right lg:table-cell">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('rum_rtt')}>
											Visitor Ping
											{#if countrySortKey === 'rum_rtt'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
									<th class="px-4 py-2 text-right">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('edge_miss')}>
											Edge Hit / Miss (p50)
											{#if countrySortKey === 'edge_miss'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
									<th class="hidden px-4 py-2 text-right xl:table-cell">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('rum_load')}>
											Page Load / TTFB
											{#if countrySortKey === 'rum_load'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
									<th class="px-4 py-2 text-right">
										<button type="button" class="inline-flex items-center gap-1 font-semibold uppercase" onclick={() => toggleCountrySort('diagnosis')}>
											Diagnosis
											{#if countrySortKey === 'diagnosis'}
												{#if countrySortDir === 'asc'}<ChevronUp class="h-3 w-3" />{:else}<ChevronDown class="h-3 w-3" />{/if}
											{/if}
										</button>
									</th>
								</tr>
							</thead>
							<tbody class="divide-y" style="border-color: var(--border);">
								{#if filteredCountryRows.length === 0}
									<tr>
										<td colspan="7" class="px-4 py-6 text-center" style="color: var(--text-muted);">
											No country data recorded.
										</td>
									</tr>
								{:else}
									{#each filteredCountryRows as c (c.country)}
										{@const isSel = selectedCountry.toUpperCase() === c.country.toUpperCase()}
										{@const allNodes = c.serving_nodes ?? []}
										{@const topPops = formatServingNodes(c, 2)}
										{@const hasHitMiss = (c.hit_latency_p50_ms ?? 0) > 0 || (c.miss_latency_p50_ms ?? 0) > 0}
										<tr
											class="cursor-pointer transition-colors hover:bg-[var(--bg-hover)]"
											style={isSel ? 'background: var(--accent-muted);' : ''}
											onclick={() => (selectedCountry = isSel ? '' : c.country.toUpperCase())}
										>
											<td class="px-4 py-2.5">
												<div class="flex flex-wrap items-center gap-1.5">
													<span class="font-mono font-semibold">{c.country}</span>
													<span style="color: var(--text-secondary);">
														{countryDisplayName(c.country)}
													</span>
													{#if c.continent}
														<span
															class="rounded-[3px] border px-1 py-0 font-mono text-[10px]"
															style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
														>
															{c.continent}
														</span>
													{/if}
												</div>
											</td>
											<td class="px-4 py-2.5 text-right">
												<div class="font-mono font-semibold">{formatNumber(c.requests)}</div>
												<div class="font-mono text-[11px]" style="color: var(--text-muted);">
													{c.share_pct.toFixed(1)}%
												</div>
											</td>
											<td class="hidden px-4 py-2.5 md:table-cell">
												{#if topPops}
													<div
														class="font-mono text-[11px]"
														title={allNodes.map((n) => `${n.node_id}: ${formatNumber(n.requests)} (${n.share_pct.toFixed(1)}%)`).join(', ')}
													>
														<span>{topPops}</span>
														{#if allNodes.length > 2}
															<span class="ml-1" style="color: var(--text-muted);">+{allNodes.length - 2}</span>
														{/if}
													</div>
												{:else if c.best_edge}
													<span class="font-mono text-[11px]" style="color: var(--text-muted);">
														Best: {c.best_edge}
													</span>
												{:else}
													<span style="color: var(--text-muted);">—</span>
												{/if}
											</td>
											<td class="hidden px-4 py-2.5 text-right lg:table-cell">
												{#if (c.rum_samples ?? 0) > 0}
													<div class="font-mono">
														<span>{formatMs(c.rtt_p50_ms)}</span>
														<span class="ml-1 text-[11px]" style="color: var(--text-muted);">
															/ {formatMs(c.rtt_p95_ms)}
														</span>
													</div>
													<div class="font-mono text-[10px]" style="color: var(--text-muted);">
														{formatNumber(c.rum_samples)} RUM
													</div>
												{:else}
													<span class="font-mono" style="color: var(--text-muted);">—</span>
												{/if}
											</td>
											<td class="px-4 py-2.5 text-right">
												{#if hasHitMiss}
													<div class="font-mono whitespace-nowrap">
														<span style="color: var(--text-muted);">Hit</span>
														<span class="ml-0.5 font-medium">{formatMs(c.hit_latency_p50_ms)}</span>
														<span class="mx-1" style="color: var(--text-muted);">·</span>
														<span style="color: var(--text-muted);">Miss</span>
														<span class="ml-0.5 font-medium">{formatMs(c.miss_latency_p50_ms)}</span>
													</div>
													<div class="font-mono text-[10px]" style="color: var(--text-muted);">
														p50 {formatMs(c.latency_p50_ms)} / p95 {formatMs(c.latency_p95_ms)}
													</div>
												{:else}
													<div class="font-mono whitespace-nowrap">
														<span>{formatMs(c.latency_p50_ms)}</span>
														<span class="ml-1 text-[11px]" style="color: var(--text-muted);">
															/ {formatMs(c.latency_p95_ms)}
														</span>
													</div>
												{/if}
											</td>
											<td class="hidden px-4 py-2.5 text-right xl:table-cell">
												{#if (c.rum_samples ?? 0) > 0}
													<div class="font-mono">{formatMs(c.load_p50_ms)}</div>
													{#if c.ttfb_p50_ms && c.ttfb_p50_ms > 0}
														<div class="font-mono text-[10px]" style="color: var(--text-muted);">
															TTFB {formatMs(c.ttfb_p50_ms)}
														</div>
													{/if}
												{:else}
													<span class="font-mono" style="color: var(--text-muted);">—</span>
												{/if}
											</td>
											<td class="px-4 py-2.5 text-right">
												<span
													class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
													style={diagnosisPillStyle(c.diagnosis.severity)}
													title={c.diagnosis.tooltip}
												>
													{c.diagnosis.label}
												</span>
											</td>
										</tr>
									{/each}
								{/if}
							</tbody>
						</table>
					</div>
				</div>

				<!-- 7. Active Fleet Reach Matrix (CollapsibleSection) -->
				<CollapsibleSection
					title="Active Fleet Reach Matrix"
					subtitle={speedReport?.sovereignty_applied
						? `Live latency measured from each edge PoP to global targets across countries. Filtered to compliant PoPs for ${sovereigntyDomain}.`
						: 'Live latency measured from each edge PoP to global targets across countries.'}
					summary={speedReport?.summary
						? `${speedReport.summary.reachable_countries}/${speedReport.summary.total_countries} countries · ${speedReport.summary.reporting_edges} PoPs · ${fleetGapCount} gaps`
						: speedLoading
							? 'Loading…'
							: 'Unavailable'}
					summaryTone={speedReport?.summary ? (fleetGapCount > 0 ? 'warning' : 'success') : 'neutral'}
					bind:open={matrixOpen}
				>
					<div class="space-y-3">
						<div class="flex flex-wrap items-center gap-2">
							<div class="relative w-56">
								<Search
									class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
									style="color: var(--text-muted);"
								/>
								<input
									type="text"
									class="input rounded-[3px]! py-1! pl-8! text-xs"
									placeholder="Search country, capital, or PoP…"
									aria-label="Search fleet reach matrix"
									bind:value={matrixSearch}
								/>
							</div>

							<div class="w-44">
								<FilterableSelect
									size="sm"
									options={matrixContinentOptions}
									bind:value={matrixContinent}
									ariaLabel="Filter matrix by continent"
								/>
							</div>

							<button
								type="button"
								aria-pressed={matrixGapsOnly}
								class="inline-flex items-center gap-1.5 rounded-[3px] border px-2.5 py-1.5 text-xs font-medium transition-colors"
								style={matrixGapsOnly
									? 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);'
									: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
								onclick={() => (matrixGapsOnly = !matrixGapsOnly)}
							>
								<span>Coverage gaps (&gt;150ms / unreachable)</span>
								<span
									class="rounded-[3px] px-1.5 py-0.5 font-mono text-[10px]"
									style="background: var(--bg-surface); color: var(--text-primary);"
								>
									{fleetGapCount}
								</span>
							</button>
						</div>

						{#if speedLoading && !speedReport}
							<div class="h-32 animate-pulse rounded-[5px]" style="background: var(--bg-raised);"></div>
						{:else if filteredMatrixCountries.length === 0}
							<p class="py-6 text-center text-xs" style="color: var(--text-muted);">
								No matching countries in fleet reach results.
							</p>
						{:else}
							<div class="overflow-x-auto rounded-[5px] border" style="border-color: var(--border);">
								<table class="w-full border-collapse text-left text-xs">
									<thead>
										<tr
											class="border-b uppercase tracking-wider"
											style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
										>
											<th
												class="sticky left-0 z-10 px-3 py-2"
												style="background: var(--bg-raised);"
											>
												Country
											</th>
											<th class="px-3 py-2 whitespace-nowrap">Best PoP</th>
											{#each speedEdges as edgeId (edgeId)}
												<th class="px-2 py-2 text-center font-mono whitespace-nowrap">
													{edgeId}
												</th>
											{/each}
										</tr>
									</thead>
									<tbody class="divide-y" style="border-color: var(--border);">
										{#each filteredMatrixCountries as entry (entry.code)}
											<tr>
												<td
													class="sticky left-0 z-10 px-3 py-2 whitespace-nowrap"
													style="background: var(--bg-surface);"
												>
													<span class="font-mono font-semibold">{entry.code}</span>
													<span class="ml-1.5" style="color: var(--text-secondary);">
														{entry.name}
													</span>
												</td>
												<td class="px-3 py-2 font-mono whitespace-nowrap">
													{#if entry.best_edge}
														<span class="font-semibold">{entry.best_edge}</span>
														<span class="ml-1 text-[11px]" style="color: var(--text-muted);">
															{formatMs(entry.best_latency_ms)}
														</span>
													{:else}
														<span style="color: var(--danger-text);">Unreachable</span>
													{/if}
												</td>
												{#each speedEdges as edgeId (edgeId)}
													{@const sample = entry.by_edge?.[edgeId]}
													{@const ms = sample && sample.latency_ms > 0 ? sample.latency_ms : undefined}
													{@const isBest = Boolean(entry.best_edge && entry.best_edge === edgeId && ms !== undefined)}
													<td class="px-1.5 py-1.5 text-center">
														<span
															class="inline-flex min-w-[50px] justify-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[11px] {isBest ? 'font-bold' : ''}"
															style={heatCellStyle(ms, isBest)}
														>
															{ms !== undefined ? formatMs(ms) : '—'}
														</span>
													</td>
												{/each}
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					</div>
				</CollapsibleSection>

				<!-- 6. Top Networks / ASNs -->
				<div class="card overflow-hidden rounded-[5px]!">
					<div class="card-header">
						<h3 class="text-sm font-semibold">Top Networks / ASNs ({asnRows.length})</h3>
					</div>
					<div class="overflow-x-auto">
						<table class="w-full border-collapse text-left text-xs">
							<thead>
								<tr
									class="border-b uppercase tracking-wider"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
								>
									<th class="px-4 py-2">ASN &amp; Organization</th>
									<th class="px-4 py-2 text-right">Requests</th>
									<th class="px-4 py-2 text-right">Blocked</th>
									<th class="px-4 py-2 text-right">Actions</th>
								</tr>
							</thead>
							<tbody class="divide-y" style="border-color: var(--border);">
								{#if asnRows.length === 0}
									<tr>
										<td colspan="4" class="px-4 py-6 text-center" style="color: var(--text-muted);">
											No ASN telemetry recorded in this window.
										</td>
									</tr>
								{:else}
									{#each asnRows.slice(0, 25) as a (a.asn)}
										<tr>
											<td class="px-4 py-2.5">
												<div class="font-mono font-semibold">{a.asn}</div>
												{#if a.org}
													<div class="max-w-xs truncate text-[11px]" style="color: var(--text-muted);">
														{a.org}
													</div>
												{/if}
											</td>
											<td class="px-4 py-2.5 text-right font-mono font-semibold">
												{formatNumber(a.requests)}
											</td>
											<td class="px-4 py-2.5 text-right font-mono" style="color: {(a.blocked ?? 0) > 0 ? 'var(--danger-text)' : 'var(--text-muted)'};">
												{formatNumber(a.blocked ?? 0)}
											</td>
											<td class="px-4 py-2.5 text-right">
												<a
													href="/security?asn={enc(a.asn)}"
													class="btn btn-sm btn-ghost rounded-[3px]!"
												>
													Mitigate
													<ArrowRight class="h-3 w-3" />
												</a>
											</td>
										</tr>
									{/each}
								{/if}
							</tbody>
						</table>
					</div>
				</div>
			</div>

		<!-- TAB 5: Top Paths -->
		{:else if breakdownTab === 'paths'}
			<DataTable
				rows={pathRows}
				columns={pathColumns}
				rowKey={(r) => r.path}
				defaultSort="requests"
				defaultDir="desc"
				searchPlaceholder="Filter paths…"
				searchText={(r) => r.path}
				{loading}
				emptyTitle="No top paths recorded in this window"
			>
				{#snippet rowSnippet(row)}
					<td class="max-w-md truncate px-4 py-3 font-mono text-xs font-medium" title={row.path}>
						{row.path}
					</td>
					<td class="px-4 py-3 text-right font-mono text-xs font-semibold">
						{formatNumber(row.requests)}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell">
						{row.cache_hit_pct !== undefined && row.cache_hit_pct > 0
							? `${row.cache_hit_pct.toFixed(1)}%`
							: '—'}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell" style="color: {(row.blocked ?? 0) > 0 ? 'var(--danger-text)' : 'var(--text-muted)'};">
						{formatNumber(row.blocked ?? 0)}
					</td>
					<td class="hidden px-4 py-3 text-right font-mono text-xs md:table-cell" style="color: {(row.challenged ?? 0) > 0 ? 'var(--warning-text)' : 'var(--text-muted)'};">
						{formatNumber(row.challenged ?? 0)}
					</td>
				{/snippet}
			</DataTable>

		<!-- TAB 6: Performance & Protocols -->
		{:else if breakdownTab === 'performance'}
			<div class="space-y-6">
				<!-- Latency Percentiles + Log2 Histogram -->
				<div class="card">
					<div class="card-header">
						<div>
							<h3 class="text-sm font-semibold">Latency Distribution</h3>
							<p class="text-xs" style="color: var(--text-muted);">
								Fleet-merged log2 request duration histogram across all reporting PoPs.
							</p>
						</div>
						<div class="flex flex-wrap items-center gap-2">
							<Badge variant="success" mono>p50: {summary.latency_p50_ms}ms</Badge>
							<Badge variant="warning" mono>p95: {summary.latency_p95_ms}ms</Badge>
							<Badge variant="danger" mono>p99: {summary.latency_p99_ms}ms</Badge>
						</div>
					</div>
					<div class="card-body">
						{#if latencyBins.length === 0 || latencyBins.every((b) => b.count === 0)}
							<p class="text-xs" style="color: var(--text-muted);">
								No request latency histogram samples recorded in this window.
							</p>
						{:else}
							<div class="space-y-1.5">
								{#each latencyBins.filter((b) => b.count > 0) as bin (bin.label)}
									{@const pct = Math.max(1, Math.round((bin.count / maxLatencyBinCount) * 100))}
									<div class="grid grid-cols-12 items-center gap-2 text-xs">
										<div class="col-span-3 font-mono sm:col-span-2" style="color: var(--text-secondary);">
											{bin.label}
										</div>
										<div class="col-span-7 sm:col-span-8">
											<div class="h-2.5 w-full overflow-hidden rounded-full" style="background: var(--bg-inset);">
												<div
													class="h-full rounded-full"
													style="width: {pct}%; background: {bin.le_ms <= 50 ? '#22c55e' : bin.le_ms <= 300 ? '#38bdf8' : bin.le_ms <= 1000 ? '#f59e0b' : '#ef4444'};"
												></div>
											</div>
										</div>
										<div class="col-span-2 text-right font-mono" style="color: var(--text-muted);">
											{formatNumber(bin.count)}
										</div>
									</div>
								{/each}
							</div>
						{/if}
					</div>
				</div>

				<!-- 3 DonutChart Cards: Cache Split, HTTP Protocols, TLS Versions -->
				<div class="grid grid-cols-1 gap-6 md:grid-cols-3">
					<div class="card">
						<div class="card-header">
							<h3 class="text-sm font-semibold">Cache Split (RAM + Comet)</h3>
						</div>
						<div class="card-body">
							<DonutChart
								items={cacheDonutItems}
								title="Cache Split"
								centerLabel="Responses"
								layout="column"
								size={152}
								emptyText="No cache data yet"
							/>
						</div>
					</div>

					<div class="card">
						<div class="card-header">
							<h3 class="text-sm font-semibold">HTTP Protocols</h3>
						</div>
						<div class="card-body">
							<DonutChart
								items={protocolDonutItems}
								title="HTTP Protocols"
								centerLabel="Requests"
								layout="column"
								size={152}
								emptyText="No protocol data yet"
							/>
						</div>
					</div>

					<div class="card">
						<div class="card-header">
							<h3 class="text-sm font-semibold">TLS Versions</h3>
						</div>
						<div class="card-body">
							<DonutChart
								items={tlsDonutItems}
								title="TLS Versions"
								centerLabel="Handshakes"
								layout="column"
								size={152}
								emptyText="No TLS version data yet"
							/>
						</div>
					</div>
				</div>
			</div>
		{/if}
	</div>
</div>
