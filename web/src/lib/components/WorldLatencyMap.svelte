<script lang="ts">
	import { X } from 'lucide-svelte';
	import { CHART_PALETTE } from './DonutChart.svelte';
	import {
		EQUAL_EARTH_SCALE,
		EQUAL_EARTH_X_ORIGIN,
		EQUAL_EARTH_Y_ORIGIN,
		WORLD_MAP_PATHS,
		WORLD_MAP_VIEWBOX
	} from '$lib/data/worldMapPaths';
	import type { AnalyticsCountryStat, EdgeNode, FleetSpeedReport, SpeedCountryEntry } from '$lib/types';

	export type MapMetricMode = 'rum_rtt' | 'rum_load' | 'edge_latency' | 'fleet_reach';

	interface Props {
		countries: AnalyticsCountryStat[];
		speedReport?: FleetSpeedReport | null;
		edges?: EdgeNode[];
		excludedEdges?: string[];
		mode: MapMetricMode;
		selectedCountry?: string;
		onSelectCountry?: (code: string) => void;
		countryNameFn?: (code: string) => string;
	}

	let {
		countries,
		speedReport = null,
		edges = [],
		excludedEdges = [],
		mode,
		selectedCountry = '',
		onSelectCountry,
		countryNameFn
	}: Props = $props();

	// Equal Earth projection (Savric, Patterson & Jenny 2018)
	const EE_A1 = 1.340264;
	const EE_A2 = -0.081106;
	const EE_A3 = 0.000893;
	const EE_A4 = 0.003796;
	const EE_M = Math.sqrt(3) / 2;

	function latLonToSvg(latDeg: number, lonDeg: number): { x: number; y: number } {
		const latRad = (Math.max(-89.99, Math.min(89.99, latDeg)) * Math.PI) / 180;
		const lonRad = (Math.max(-180, Math.min(180, lonDeg)) * Math.PI) / 180;
		const theta = Math.asin(Math.max(-1, Math.min(1, EE_M * Math.sin(latRad))));
		const t2 = theta * theta;
		const t6 = t2 * t2 * t2;
		const xEE =
			(2 * Math.sqrt(3) * lonRad * Math.cos(theta)) /
			(3 * (EE_A1 + 3 * EE_A2 * t2 + t6 * (7 * EE_A3 + 9 * EE_A4 * t2)));
		const yEE = theta * (EE_A1 + EE_A2 * t2 + t6 * (EE_A3 + EE_A4 * t2));
		return {
			x: EQUAL_EARTH_X_ORIGIN + EQUAL_EARTH_SCALE * xEE,
			y: EQUAL_EARTH_Y_ORIGIN - EQUAL_EARTH_SCALE * yEE
		};
	}

	const LAT_MIN = -60;
	const LAT_MAX = 84;
	const GRAT_PARALLELS = [-30, 0, 30, 60];
	const GRAT_MERIDIANS = [-120, -60, 0, 60, 120];

	function buildMeridianPath(lonDeg: number): string {
		const pts: string[] = [];
		for (let lat = LAT_MIN; lat <= LAT_MAX; lat += 4) {
			const p = latLonToSvg(lat, lonDeg);
			pts.push(`${pts.length === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`);
		}
		const end = latLonToSvg(LAT_MAX, lonDeg);
		pts.push(`L${end.x.toFixed(1)},${end.y.toFixed(1)}`);
		return pts.join('');
	}

	function buildParallelPath(latDeg: number): string {
		const l = latLonToSvg(latDeg, -180);
		const r = latLonToSvg(latDeg, 180);
		return `M${l.x.toFixed(1)},${l.y.toFixed(1)}L${r.x.toFixed(1)},${r.y.toFixed(1)}`;
	}

	const GLOBE_OUTLINE_PATH = (() => {
		const pts: string[] = [];
		for (let lat = LAT_MIN; lat <= LAT_MAX; lat += 3) {
			const p = latLonToSvg(lat, -180);
			pts.push(`${pts.length === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`);
		}
		const topLeft = latLonToSvg(LAT_MAX, -180);
		const topRight = latLonToSvg(LAT_MAX, 180);
		pts.push(`L${topLeft.x.toFixed(1)},${topLeft.y.toFixed(1)}`);
		pts.push(`L${topRight.x.toFixed(1)},${topRight.y.toFixed(1)}`);
		for (let lat = LAT_MAX; lat >= LAT_MIN; lat -= 3) {
			const p = latLonToSvg(lat, 180);
			pts.push(`L${p.x.toFixed(1)},${p.y.toFixed(1)}`);
		}
		const botRight = latLonToSvg(LAT_MIN, 180);
		pts.push(`L${botRight.x.toFixed(1)},${botRight.y.toFixed(1)}Z`);
		return pts.join('');
	})();

	const PARALLEL_PATHS = GRAT_PARALLELS.map((lat) => ({ lat, d: buildParallelPath(lat) }));
	const MERIDIAN_PATHS = GRAT_MERIDIANS.map((lon) => ({ lon, d: buildMeridianPath(lon) }));

	// Fallback ISO-2 centroids [lat, lon] when probe results lack coordinates
	const COUNTRY_CENTROIDS: Record<string, [number, number]> = {
		AD: [42.5, 1.5], AE: [24.0, 54.0], AF: [33.9, 67.7], AL: [41.1, 20.1],
		AM: [40.1, 45.0], AO: [-11.2, 17.9], AR: [-38.4, -63.6], AT: [47.5, 14.5],
		AU: [-25.3, 133.8], AZ: [40.1, 47.6], BA: [43.9, 17.7], BD: [23.7, 90.4],
		BE: [50.5, 4.5], BG: [42.7, 25.5], BH: [26.0, 50.5], BO: [-16.3, -63.6],
		BR: [-14.2, -51.9], CA: [56.1, -106.3], CH: [46.8, 8.2], CL: [-35.7, -71.5],
		CN: [35.9, 104.2], CO: [4.6, -74.3], CR: [9.7, -83.8], CY: [35.1, 33.4],
		CZ: [49.8, 15.5], DE: [51.2, 10.4], DK: [56.3, 9.5], DO: [18.7, -70.2],
		DZ: [28.0, 1.7], EC: [-1.8, -78.2], EE: [58.6, 25.0], EG: [26.8, 30.8],
		ES: [40.5, -3.7], ET: [9.1, 40.5], FI: [61.9, 25.7], FR: [46.2, 2.2],
		GB: [55.4, -3.4], GE: [42.3, 43.4], GH: [7.9, -1.0], GR: [39.1, 21.8],
		HK: [22.3, 114.2], HR: [45.1, 15.2], HU: [47.2, 19.5], ID: [-0.8, 113.9],
		IE: [53.4, -8.2], IL: [31.0, 34.8], IN: [20.6, 79.0], IQ: [33.2, 43.7],
		IS: [64.9, -19.0], IT: [41.9, 12.6], JO: [30.6, 36.2], JP: [36.2, 138.3],
		KE: [-0.02, 37.9], KH: [12.6, 105.0], KR: [35.9, 127.8], KW: [29.3, 47.5],
		KZ: [48.0, 66.9], LB: [33.9, 35.9], LK: [7.9, 80.8], LT: [55.2, 23.9],
		LU: [49.8, 6.1], LV: [56.9, 24.6], MA: [31.8, -7.1], MD: [47.4, 28.4],
		MX: [23.6, -102.5], MY: [4.2, 101.9], NG: [9.1, 8.7], NL: [52.1, 5.3],
		NO: [60.5, 8.5], NZ: [-40.9, 174.9], OM: [21.5, 55.9], PA: [8.5, -80.8],
		PE: [-9.2, -75.0], PH: [12.9, 121.8], PK: [30.4, 69.3], PL: [51.9, 19.1],
		PT: [39.4, -8.2], QA: [25.4, 51.2], RO: [45.9, 24.9], RS: [44.0, 21.0],
		RU: [61.5, 105.3], SA: [23.9, 45.1], SE: [60.1, 18.6], SG: [1.35, 103.8],
		SI: [46.2, 15.0], SK: [48.7, 19.7], TH: [15.9, 100.9], TN: [33.9, 9.5],
		TR: [38.9, 35.2], TW: [23.7, 120.9], TZ: [-6.4, 34.9], UA: [48.4, 31.2],
		US: [37.1, -95.7], UY: [-32.5, -55.8], UZ: [41.4, 64.6], VN: [14.1, 108.3],
		ZA: [-30.6, 22.9]
	};

	const ALL_ISO_CODES = Object.keys(WORLD_MAP_PATHS);

	function formatMs(val: number | undefined | null): string {
		if (val === undefined || val === null || val <= 0 || Number.isNaN(val)) return '—';
		if (val >= 1000) return `${(val / 1000).toFixed(2)}s`;
		if (val < 10) return `${val.toFixed(1)}ms`;
		return `${Math.round(val)}ms`;
	}

	function colorForLatency(ms: number | undefined | null, metric: MapMetricMode): string {
		if (ms === undefined || ms === null || ms <= 0 || Number.isNaN(ms)) {
			return 'var(--bg-raised)';
		}
		if (metric === 'rum_load') {
			if (ms < 1000) return 'var(--success)';
			if (ms < 2500) return 'var(--accent)';
			if (ms < 4000) return 'var(--warning)';
			return 'var(--danger)';
		}
		if (ms < 50) return 'var(--success)';
		if (ms < 120) return 'var(--accent)';
		if (ms < 250) return 'var(--warning)';
		return 'var(--danger)';
	}

	function labelForCountry(code: string, speedEntry?: SpeedCountryEntry): string {
		if (countryNameFn) return countryNameFn(code);
		return speedEntry?.name || code;
	}

	interface CountryMetric {
		code: string;
		name: string;
		requests: number;
		rumSamples: number;
		activeValue: number | undefined;
		activeP95: number | undefined;
		edgeP50: number | undefined;
		edgeP95: number | undefined;
		hitP50: number | undefined;
		hitP95: number | undefined;
		missP50: number | undefined;
		missP95: number | undefined;
		servingNodes: Array<{ node_id: string; requests: number; share_pct: number }>;
		rttP50: number | undefined;
		rttP95: number | undefined;
		loadP50: number | undefined;
		loadP95: number | undefined;
		ttfbP50: number | undefined;
		bestEdge: string;
		bestLatency: number | undefined;
		reachableEdges: number;
		unreachable: boolean;
		hasData: boolean;
		fill: string;
		x: number | null;
		y: number | null;
	}

	interface PopPin {
		id: string;
		location: string;
		x: number;
		y: number;
		medianMs: number | undefined;
		reachable: number;
		total: number;
		color: string;
	}

	let showPops = $state(true);
	let fleetColorBy = $state<'latency' | 'best_pop'>('latency');
	let hoverState = $state<
		| { kind: 'country'; code: string; x: number; y: number }
		| { kind: 'pop'; pop: PopPin }
		| null
	>(null);
	let focusedCountry = $state('');
	let focusedPop = $state('');

	let speedByCode = $derived.by(() => {
		const map = new Map<string, SpeedCountryEntry>();
		for (const c of speedReport?.countries ?? []) {
			if (c.code) map.set(c.code.trim().toUpperCase(), c);
		}
		return map;
	});

	let trafficByCode = $derived.by(() => {
		const map = new Map<string, AnalyticsCountryStat>();
		for (const c of countries) {
			if (c.country) map.set(c.country.trim().toUpperCase(), c);
		}
		return map;
	});

	let excludedEdgeSet = $derived.by(() => {
		const s = new Set<string>();
		for (const id of excludedEdges) {
			if (id) s.add(id);
		}
		if (speedReport?.sovereignty_applied) {
			for (const id of speedReport.excluded_edges ?? []) {
				if (id) s.add(id);
			}
		}
		return s;
	});

	let edgeColorMap = $derived.by(() => {
		const ids = Array.from(
			new Set([
				...(speedReport?.edges ?? []).map((e) => e.edge),
				...edges.map((e) => e.id)
			])
		)
			.filter((id) => !excludedEdgeSet.has(id))
			.sort();
		const m = new Map<string, string>();
		ids.forEach((id, i) => {
			m.set(id, CHART_PALETTE[i % CHART_PALETTE.length]);
		});
		return m;
	});

	let countryMetrics = $derived.by(() => {
		const map = new Map<string, CountryMetric>();
		const allCodes = new Set<string>(ALL_ISO_CODES);
		for (const c of countries) {
			const up = c.country?.trim().toUpperCase();
			if (up && up !== 'XX' && up !== 'ZZ') allCodes.add(up);
		}
		for (const s of speedReport?.countries ?? []) {
			const up = s.code?.trim().toUpperCase();
			if (up && up !== 'XX' && up !== 'ZZ') allCodes.add(up);
		}

		for (const code of allCodes) {
			const tr = trafficByCode.get(code);
			const sp = speedByCode.get(code);
			const reqs = tr?.requests ?? 0;
			const rumSamples = tr?.rum_samples ?? 0;
			const reachableEdges = sp?.reachable_edges ?? 0;
			const bestLat = sp?.best_latency_ms && sp.best_latency_ms > 0 ? sp.best_latency_ms : undefined;
			const bestEdge = sp?.best_edge ?? '';
			const unreachable = mode === 'fleet_reach' && Boolean(sp) && (reachableEdges === 0 || !bestLat);

			let activeValue: number | undefined;
			let activeP95: number | undefined;
			if (mode === 'rum_rtt') {
				activeValue = tr?.rtt_p50_ms;
				activeP95 = tr?.rtt_p95_ms;
			} else if (mode === 'rum_load') {
				activeValue = tr?.load_p50_ms;
				activeP95 = tr?.load_p95_ms;
			} else if (mode === 'edge_latency') {
				activeValue = tr?.latency_p50_ms;
				activeP95 = tr?.latency_p95_ms;
			} else {
				activeValue = bestLat;
			}

			let fill = 'var(--bg-raised)';
			let hasData = false;
			if (mode === 'fleet_reach' && fleetColorBy === 'best_pop') {
				if (bestEdge) {
					fill = edgeColorMap.get(bestEdge) ?? 'var(--accent)';
					hasData = true;
				} else if (unreachable) {
					fill = 'var(--danger)';
					hasData = true;
				}
			} else if (unreachable) {
				fill = 'var(--danger)';
				hasData = true;
			} else if (activeValue && activeValue > 0) {
				fill = colorForLatency(activeValue, mode);
				hasData = true;
			}

			const coords: [number, number] | undefined =
				sp?.lat && sp?.lon && (sp.lat !== 0 || sp.lon !== 0)
					? [sp.lat, sp.lon]
					: COUNTRY_CENTROIDS[code];
			const pt = coords ? latLonToSvg(coords[0], coords[1]) : null;

			map.set(code, {
				code,
				name: labelForCountry(code, sp),
				requests: reqs,
				rumSamples,
				activeValue,
				activeP95,
				edgeP50: tr?.latency_p50_ms,
				edgeP95: tr?.latency_p95_ms,
				hitP50: tr?.hit_latency_p50_ms,
				hitP95: tr?.hit_latency_p95_ms,
				missP50: tr?.miss_latency_p50_ms,
				missP95: tr?.miss_latency_p95_ms,
				servingNodes: tr?.serving_nodes ?? [],
				rttP50: tr?.rtt_p50_ms,
				rttP95: tr?.rtt_p95_ms,
				loadP50: tr?.load_p50_ms,
				loadP95: tr?.load_p95_ms,
				ttfbP50: tr?.ttfb_p50_ms,
				bestEdge,
				bestLatency: bestLat,
				reachableEdges,
				unreachable,
				hasData,
				fill,
				x: pt ? pt.x : null,
				y: pt ? pt.y : null
			});
		}
		return map;
	});

	let activeDots = $derived.by(() => {
		const out: CountryMetric[] = [];
		for (const m of countryMetrics.values()) {
			if (!m.hasData || m.x === null || m.y === null) continue;
			out.push(m);
		}
		return out;
	});

	let popPins = $derived.by((): PopPin[] => {
		const edgeMeta = new Map(edges.map((e) => [e.id, e]));
		const raw: Array<PopPin & { key: string }> = [];
		const seen = new Set<string>();

		for (const e of speedReport?.edges ?? []) {
			if (excludedEdgeSet.has(e.edge)) continue;
			const meta = edgeMeta.get(e.edge);
			const cc = (meta?.country ?? '').trim().toUpperCase();
			const coords = COUNTRY_CENTROIDS[cc];
			if (!coords) continue;
			const pt = latLonToSvg(coords[0], coords[1]);
			seen.add(e.edge);
			raw.push({
				id: e.edge,
				location: meta?.location || cc || e.edge,
				x: pt.x,
				y: pt.y,
				medianMs: e.median_latency_ms,
				reachable: e.reachable,
				total: e.total,
				color: edgeColorMap.get(e.edge) ?? 'var(--accent-text)',
				key: `${Math.round(pt.x / 3)}:${Math.round(pt.y / 3)}`
			});
		}
		for (const e of edges) {
			if (seen.has(e.id) || excludedEdgeSet.has(e.id)) continue;
			const cc = (e.country ?? '').trim().toUpperCase();
			const coords = COUNTRY_CENTROIDS[cc];
			if (!coords) continue;
			const pt = latLonToSvg(coords[0], coords[1]);
			raw.push({
				id: e.id,
				location: e.location || cc || e.id,
				x: pt.x,
				y: pt.y,
				medianMs: undefined,
				reachable: 0,
				total: 0,
				color: edgeColorMap.get(e.id) ?? 'var(--accent-text)',
				key: `${Math.round(pt.x / 3)}:${Math.round(pt.y / 3)}`
			});
		}

		// Apply deterministic ±7 / radial offset when >1 PoP shares coordinates in 1000x480 space
		const groups = new Map<string, typeof raw>();
		for (const p of raw) {
			const arr = groups.get(p.key) ?? [];
			arr.push(p);
			groups.set(p.key, arr);
		}
		const result: PopPin[] = [];
		for (const arr of groups.values()) {
			arr.sort((a, b) => a.id.localeCompare(b.id));
			arr.forEach((p, idx) => {
				if (arr.length === 1) {
					result.push({ id: p.id, location: p.location, x: p.x, y: p.y, medianMs: p.medianMs, reachable: p.reachable, total: p.total, color: p.color });
				} else if (arr.length === 2) {
					const dx = idx === 0 ? -7 : 7;
					result.push({ id: p.id, location: p.location, x: p.x + dx, y: p.y, medianMs: p.medianMs, reachable: p.reachable, total: p.total, color: p.color });
				} else {
					const angle = (idx / arr.length) * Math.PI * 2;
					result.push({
						id: p.id,
						location: p.location,
						x: p.x + Math.cos(angle) * 8.5,
						y: p.y + Math.sin(angle) * 8.5,
						medianMs: p.medianMs,
						reachable: p.reachable,
						total: p.total,
						color: p.color
					});
				}
			});
		}
		return result;
	});

	let selectedMetric = $derived(
		selectedCountry ? countryMetrics.get(selectedCountry.toUpperCase()) ?? null : null
	);

	let hoveredCountryMetric = $derived(
		hoverState?.kind === 'country' ? countryMetrics.get(hoverState.code) ?? null : null
	);

	let legendItems = $derived.by(() => {
		if (mode === 'fleet_reach' && fleetColorBy === 'best_pop') {
			return Array.from(edgeColorMap.entries()).map(([id, color]) => ({
				label: id,
				color
			}));
		}
		if (mode === 'rum_load') {
			return [
				{ label: '<1s', color: 'var(--success)' },
				{ label: '1–2.5s', color: 'var(--accent)' },
				{ label: '2.5–4s', color: 'var(--warning)' },
				{ label: '>4s', color: 'var(--danger)' },
				{ label: 'No data', color: 'var(--bg-raised)' }
			];
		}
		return [
			{ label: '<50ms', color: 'var(--success)' },
			{ label: '50–120ms', color: 'var(--accent)' },
			{ label: '120–250ms', color: 'var(--warning)' },
			{ label: mode === 'fleet_reach' ? '>250ms / Unreachable' : '>250ms', color: 'var(--danger)' },
			{ label: 'No data', color: 'var(--bg-raised)' }
		];
	});

	let tooltipStyle = $derived.by(() => {
		if (!hoverState) return '';
		const sx = hoverState.kind === 'country' ? hoverState.x : hoverState.pop.x;
		const sy = hoverState.kind === 'country' ? hoverState.y : hoverState.pop.y;
		const px = Math.max(0, Math.min(100, (sx / 1000) * 100));
		const py = Math.max(0, Math.min(100, (sy / 480) * 100));
		const parts: string[] = [];
		if (px > 72) {
			parts.push(`right: ${Math.max(2, 100 - px + 2)}%`);
		} else {
			parts.push(`left: ${Math.max(2, px + 2)}%`);
		}
		if (py > 68) {
			parts.push(`bottom: ${Math.max(2, 100 - py + 2)}%`);
		} else {
			parts.push(`top: ${Math.max(2, py + 2)}%`);
		}
		return parts.join('; ');
	});

	function activeMetricLabel(m: MapMetricMode): string {
		if (m === 'rum_rtt') return 'Visitor Ping';
		if (m === 'rum_load') return 'Page Load';
		if (m === 'edge_latency') return 'Edge Latency';
		return 'Best Fleet Reach';
	}

	function handleSelectCountry(code: string) {
		onSelectCountry?.(selectedCountry.toUpperCase() === code ? '' : code);
	}

	function hoverCountry(m: CountryMetric) {
		hoverState = { kind: 'country', code: m.code, x: m.x ?? 500, y: m.y ?? 240 };
	}
</script>

<div class="space-y-3">
	{#if mode === 'fleet_reach'}
		<div class="flex flex-wrap items-center justify-end gap-2 text-xs">
			<span style="color: var(--text-muted);">Color by:</span>
			<div
				class="inline-flex rounded-[3px] border p-0.5"
				style="background: var(--bg-raised); border-color: var(--border);"
				role="tablist"
				aria-label="Fleet Reach coloring mode"
			>
				<button
					type="button"
					role="tab"
					aria-selected={fleetColorBy === 'latency'}
					class="rounded-[3px] px-2 py-0.5 text-xs font-medium transition-colors"
					style={fleetColorBy === 'latency'
						? 'background: var(--accent); color: var(--on-accent);'
						: 'color: var(--text-secondary);'}
					onclick={() => (fleetColorBy = 'latency')}
				>
					Latency
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={fleetColorBy === 'best_pop'}
					class="rounded-[3px] px-2 py-0.5 text-xs font-medium transition-colors"
					style={fleetColorBy === 'best_pop'
						? 'background: var(--accent); color: var(--on-accent);'
						: 'color: var(--text-secondary);'}
					onclick={() => (fleetColorBy = 'best_pop')}
				>
					Best PoP
				</button>
			</div>
		</div>
	{/if}

	<div
		class="relative w-full overflow-hidden rounded-[5px] border"
		style="background: var(--bg-inset); border-color: var(--border);"
	>
		<svg
			viewBox={WORLD_MAP_VIEWBOX}
			class="block h-auto max-h-[460px] w-full select-none"
			role="img"
			aria-label="Equal Earth world choropleth map showing {activeDots.length} countries with data and {showPops ? popPins.length : 0} edge PoPs"
		>
			<!-- Equal Earth Globe Outline & Subtle Graticule -->
			<g aria-hidden="true">
				<path
					d={GLOBE_OUTLINE_PATH}
					fill="var(--bg-surface)"
					fill-opacity="0.45"
					stroke="var(--border)"
					stroke-opacity="0.65"
					stroke-width="0.9"
				/>
				{#each PARALLEL_PATHS as p (p.lat)}
					<path
						d={p.d}
						fill="none"
						stroke="var(--border)"
						stroke-opacity="0.35"
						stroke-width="0.6"
					/>
				{/each}
				{#each MERIDIAN_PATHS as m (m.lon)}
					<path
						d={m.d}
						fill="none"
						stroke="var(--border)"
						stroke-opacity="0.35"
						stroke-width="0.6"
					/>
				{/each}
			</g>

			<!-- 219-Country Equal Earth Choropleth Silhouettes -->
			<g>
				{#each ALL_ISO_CODES as code (code)}
					{@const m = countryMetrics.get(code)}
					{@const isSelected = selectedCountry.toUpperCase() === code}
					{@const isHighlighted = isSelected || focusedCountry === code || (hoverState?.kind === 'country' && hoverState.code === code)}
					<path
						d={WORLD_MAP_PATHS[code]}
						fill={m?.fill ?? 'var(--bg-raised)'}
						fill-opacity={m?.hasData ? (isHighlighted ? '1' : '0.88') : '1'}
						stroke={isSelected ? 'var(--text-primary)' : isHighlighted ? 'var(--accent-text)' : 'var(--bg-surface)'}
						stroke-width={isSelected ? '1.4' : isHighlighted ? '1.1' : '0.5'}
						stroke-linejoin="round"
						role="button"
						tabindex="0"
						aria-label="{m?.name ?? code} ({code}): {activeMetricLabel(mode)} {m?.unreachable ? 'unreachable' : formatMs(m?.activeValue)}"
						class="cursor-pointer transition-opacity duration-150"
						onclick={() => handleSelectCountry(code)}
						onkeydown={(e) => {
							if (e.key === 'Enter' || e.key === ' ') {
								e.preventDefault();
								handleSelectCountry(code);
							} else if (e.key === 'Escape') {
								hoverState = null;
							}
						}}
						onmouseenter={() => m && hoverCountry(m)}
						onmouseleave={() => (hoverState = null)}
						onfocus={() => {
							focusedCountry = code;
							if (m) hoverCountry(m);
						}}
						onblur={() => {
							if (focusedCountry === code) focusedCountry = '';
							hoverState = null;
						}}
					/>
				{/each}
			</g>

			<!-- Small capital / country indicator dots for fast scanning & islands -->
			<g aria-hidden="true">
				{#each activeDots as dot (dot.code)}
					<circle
						cx={dot.x}
						cy={dot.y}
						r={selectedCountry.toUpperCase() === dot.code ? 3.5 : 2.3}
						fill={dot.fill}
						stroke="var(--bg-surface)"
						stroke-width="0.8"
						class="pointer-events-none"
					/>
				{/each}
			</g>

			<!-- Edge PoP Diamonds with deterministic offset when sharing a country -->
			{#if showPops}
				<g>
					{#each popPins as pop (pop.id)}
						{@const isPopActive = focusedPop === pop.id || (hoverState?.kind === 'pop' && hoverState.pop.id === pop.id)}
						<g
							transform="translate({pop.x}, {pop.y})"
							role="button"
							tabindex="0"
							aria-label="Edge PoP {pop.id} ({pop.location}){pop.total > 0 ? `: median ${formatMs(pop.medianMs)}, ${pop.reachable}/${pop.total} countries` : ''}"
							class="cursor-pointer"
							onclick={() => (hoverState = hoverState?.kind === 'pop' && hoverState.pop.id === pop.id ? null : { kind: 'pop', pop })}
							onkeydown={(e) => {
								if (e.key === 'Enter' || e.key === ' ') {
									e.preventDefault();
									hoverState = hoverState?.kind === 'pop' && hoverState.pop.id === pop.id ? null : { kind: 'pop', pop };
								} else if (e.key === 'Escape') {
									hoverState = null;
								}
							}}
							onmouseenter={() => (hoverState = { kind: 'pop', pop })}
							onmouseleave={() => (hoverState = null)}
							onfocus={() => {
								focusedPop = pop.id;
								hoverState = { kind: 'pop', pop };
							}}
							onblur={() => {
								if (focusedPop === pop.id) focusedPop = '';
								hoverState = null;
							}}
						>
							{#if isPopActive}
								<rect
									x="-6"
									y="-6"
									width="12"
									height="12"
									transform="rotate(45)"
									fill="none"
									stroke="var(--text-primary)"
									stroke-width="1.4"
								/>
							{/if}
							<rect
								x="-3.8"
								y="-3.8"
								width="7.6"
								height="7.6"
								transform="rotate(45)"
								fill={mode === 'fleet_reach' && fleetColorBy === 'best_pop' ? pop.color : 'var(--accent-text)'}
								stroke="var(--bg-surface)"
								stroke-width="1.1"
							/>
						</g>
					{/each}
				</g>
			{/if}
		</svg>

		<!-- Floating Tooltip -->
		{#if hoverState}
			<div
				class="pointer-events-none absolute z-20 min-w-[185px] max-w-[250px] rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-md); color: var(--text-primary); {tooltipStyle}"
				role="tooltip"
			>
				{#if hoverState.kind === 'country' && hoveredCountryMetric}
					{@const p = hoveredCountryMetric}
					<div class="flex items-center justify-between gap-2 font-semibold">
						<span class="truncate">{p.name}</span>
						<span class="font-mono text-[11px]" style="color: var(--text-muted);">{p.code}</span>
					</div>
					<div class="mt-1.5 space-y-0.5 text-[11px]">
						<div class="flex justify-between gap-3">
							<span style="color: var(--text-muted);">{activeMetricLabel(mode)}:</span>
							<span class="font-mono font-semibold">
								{p.unreachable ? 'Unreachable' : formatMs(p.activeValue)}
								{#if p.activeP95 && p.activeP95 > 0}
									<span style="color: var(--text-muted);"> / p95 {formatMs(p.activeP95)}</span>
								{/if}
							</span>
						</div>
						<div class="flex justify-between gap-3">
							<span style="color: var(--text-muted);">Requests:</span>
							<span class="font-mono">{p.requests.toLocaleString()}</span>
						</div>
						{#if p.servingNodes.length > 0}
							<div class="flex justify-between gap-3">
								<span style="color: var(--text-muted);">Served By:</span>
								<span class="truncate font-mono">
									{p.servingNodes
										.slice(0, 2)
										.map((n) => `${n.node_id} ${Math.round(n.share_pct)}%`)
										.join(' · ')}
								</span>
							</div>
						{/if}
						{#if (p.hitP50 ?? 0) > 0 || (p.missP50 ?? 0) > 0}
							<div class="flex justify-between gap-3">
								<span style="color: var(--text-muted);">Hit / Miss:</span>
								<span class="font-mono">{formatMs(p.hitP50)} / {formatMs(p.missP50)}</span>
							</div>
						{/if}
						{#if p.rumSamples > 0}
							<div class="flex justify-between gap-3">
								<span style="color: var(--text-muted);">RUM Samples:</span>
								<span class="font-mono">{p.rumSamples.toLocaleString()}</span>
							</div>
						{/if}
						{#if p.bestEdge}
							<div class="flex justify-between gap-3">
								<span style="color: var(--text-muted);">Best PoP:</span>
								<span class="font-mono">{p.bestEdge} ({formatMs(p.bestLatency)})</span>
							</div>
						{/if}
					</div>
				{:else if hoverState.kind === 'pop'}
					{@const pop = hoverState.pop}
					<div class="font-mono text-xs font-semibold">{pop.id}</div>
					<div class="text-[11px]" style="color: var(--text-muted);">{pop.location}</div>
					{#if pop.total > 0}
						<div class="mt-1.5 space-y-0.5 text-[11px]">
							<div class="flex justify-between gap-3">
								<span style="color: var(--text-muted);">Reachable:</span>
								<span class="font-mono">{pop.reachable}/{pop.total} countries</span>
							</div>
							<div class="flex justify-between gap-3">
								<span style="color: var(--text-muted);">Median Latency:</span>
								<span class="font-mono font-semibold">{formatMs(pop.medianMs)}</span>
							</div>
						</div>
					{/if}
				{/if}
			</div>
		{/if}
	</div>

	<!-- Legend & Edge PoP Toggle -->
	<div class="flex flex-wrap items-center justify-between gap-2 text-xs">
		<div class="flex flex-wrap items-center gap-x-3 gap-y-1.5">
			{#each legendItems as item (item.label)}
				<span class="inline-flex items-center gap-1.5" style="color: var(--text-secondary);">
					<span
						class="h-2.5 w-2.5 rounded-[3px] border"
						style="background: {item.color}; border-color: var(--border-strong);"
					></span>
					<span class={mode === 'fleet_reach' && fleetColorBy === 'best_pop' ? 'font-mono text-[11px]' : ''}>
						{item.label}
					</span>
				</span>
			{/each}
			<span class="inline-flex items-center gap-1.5" style="color: var(--text-secondary);">
				<span
					class="inline-block h-2.5 w-2.5 rotate-45 border"
					style="background: var(--accent-text); border-color: var(--bg-surface);"
				></span>
				<span>Edge PoP</span>
			</span>
		</div>

		<button
			type="button"
			aria-pressed={showPops}
			class="rounded-[3px] border px-2.5 py-1 text-xs font-medium transition-colors"
			style={showPops
				? 'background: var(--accent-muted); border-color: var(--accent-text); color: var(--accent-text);'
				: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
			onclick={() => (showPops = !showPops)}
		>
			Show Edge PoPs ({popPins.length})
		</button>
	</div>

	<!-- Selected Country Detail Bar -->
	{#if selectedMetric}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-[5px] border px-3.5 py-2.5 text-xs"
			style="background: var(--bg-raised); border-color: var(--border-strong);"
		>
			<div class="flex flex-wrap items-center gap-x-5 gap-y-2">
				<div>
					<span class="font-semibold" style="color: var(--text-primary);">{selectedMetric.name}</span>
					<span class="ml-1 font-mono" style="color: var(--text-muted);">{selectedMetric.code}</span>
				</div>
				<div>
					<span style="color: var(--text-muted);">Visitor Ping:</span>
					<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
						{formatMs(selectedMetric.rttP50)}
					</span>
				</div>
				<div>
					<span style="color: var(--text-muted);">Page Load:</span>
					<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
						{formatMs(selectedMetric.loadP50)}
					</span>
				</div>
				<div>
					<span style="color: var(--text-muted);">Edge Latency:</span>
					<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
						{formatMs(selectedMetric.edgeP50)}
					</span>
				</div>
				{#if selectedMetric.servingNodes.length > 0}
					<div>
						<span style="color: var(--text-muted);">Served By:</span>
						<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
							{selectedMetric.servingNodes
								.slice(0, 3)
								.map((n) => `${n.node_id} ${Math.round(n.share_pct)}%`)
								.join(' · ')}
						</span>
					</div>
				{/if}
				{#if (selectedMetric.hitP50 ?? 0) > 0 || (selectedMetric.missP50 ?? 0) > 0}
					<div>
						<span style="color: var(--text-muted);">Hit / Miss:</span>
						<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
							{formatMs(selectedMetric.hitP50)} / {formatMs(selectedMetric.missP50)}
						</span>
					</div>
				{/if}
				<div>
					<span style="color: var(--text-muted);">Best PoP:</span>
					<span class="ml-1 font-mono font-semibold" style="color: var(--text-primary);">
						{selectedMetric.bestEdge
							? `${selectedMetric.bestEdge} (${formatMs(selectedMetric.bestLatency)})`
							: '—'}
					</span>
				</div>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! text-xs"
				onclick={() => onSelectCountry?.('')}
			>
				<X class="h-3 w-3" />
				<span>Clear</span>
			</button>
		</div>
	{/if}
</div>
