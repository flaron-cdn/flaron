<script lang="ts" module>
	export interface ChartSeries {
		name: string;
		color: string;
		values: number[];
	}

	export interface DonutSlice {
		label: string;
		value: number;
		color: string;
	}
</script>

<script lang="ts">
	import { formatNumber } from '$lib/format';

	interface Props {
		type: 'line' | 'area' | 'stacked-bar' | 'donut';
		title?: string;
		labels?: string[];
		series?: ChartSeries[];
		slices?: DonutSlice[];
		height?: number;
		valueFormatter?: (v: number) => string;
	}

	let {
		type,
		title = 'Chart',
		labels = [],
		series = [],
		slices = [],
		height = 220,
		valueFormatter = formatNumber
	}: Props = $props();

	let hoverIdx = $state<number | null>(null);

	const W = 640;
	const H = $derived(height);
	const padL = 52;
	const padR = 16;
	const padT = 16;
	const padB = 28;
	const plotW = W - padL - padR;
	const plotH = $derived(Math.max(60, H - padT - padB));

	let pointCount = $derived(Math.max(labels.length, ...series.map((s) => s.values.length), 0));

	let maxVal = $derived.by(() => {
		if (pointCount === 0) return 1;
		if (type === 'stacked-bar') {
			let m = 0;
			for (let i = 0; i < pointCount; i++) {
				let sum = 0;
				for (const s of series) sum += s.values[i] ?? 0;
				if (sum > m) m = sum;
			}
			return Math.max(1, m);
		}
		let m = 0;
		for (const s of series) {
			for (const v of s.values) {
				if (v > m) m = v;
			}
		}
		return Math.max(1, m);
	});

	function xAt(i: number): number {
		if (pointCount <= 1) return padL + plotW / 2;
		return padL + (i / (pointCount - 1)) * plotW;
	}

	function yAt(v: number): number {
		return padT + plotH - (v / maxVal) * plotH;
	}

	function linePath(values: number[]): string {
		if (values.length === 0) return '';
		return values.map((v, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(' ');
	}

	function areaPath(values: number[]): string {
		if (values.length === 0) return '';
		const baseY = (padT + plotH).toFixed(1);
		return `${linePath(values)} L${xAt(values.length - 1).toFixed(1)},${baseY} L${xAt(0).toFixed(1)},${baseY} Z`;
	}

	let donutTotal = $derived(slices.reduce((acc, s) => acc + Math.max(0, s.value), 0));
	let donutSegments = $derived.by(() => {
		const total = donutTotal;
		if (total <= 0) return [];
		const r = 64;
		const C = 2 * Math.PI * r;
		let offset = 0;
		return slices
			.filter((s) => s.value > 0)
			.map((s) => {
				const frac = s.value / total;
				const len = frac * C;
				const seg = { ...s, frac, dasharray: `${len} ${C - len}`, dashoffset: -offset };
				offset += len;
				return seg;
			});
	});
</script>

{#if type === 'donut'}
	<div class="flex flex-col items-center gap-4 sm:flex-row sm:items-center">
		<svg
			viewBox="0 0 160 160"
			class="h-40 w-40 shrink-0"
			role="img"
			aria-label={title}
		>
			<circle
				cx="80"
				cy="80"
				r="64"
				fill="none"
				stroke="var(--bg-raised)"
				stroke-width="20"
			/>
			{#each donutSegments as seg}
				<circle
					cx="80"
					cy="80"
					r="64"
					fill="none"
					stroke={seg.color}
					stroke-width="20"
					stroke-dasharray={seg.dasharray}
					stroke-dashoffset={seg.dashoffset}
					transform="rotate(-90 80 80)"
				>
					<title>{seg.label}: {valueFormatter(seg.value)} ({(seg.frac * 100).toFixed(1)}%)</title>
				</circle>
			{/each}
			<text
				x="80"
				y="77"
				text-anchor="middle"
				font-size="16"
				font-weight="700"
				fill="var(--text-primary)"
			>
				{valueFormatter(donutTotal)}
			</text>
			<text x="80" y="94" text-anchor="middle" font-size="10" fill="var(--text-muted)">
				Total
			</text>
		</svg>
		<div class="flex flex-1 flex-col gap-2 text-xs">
			{#each slices as s}
				{@const pct = donutTotal > 0 ? ((s.value / donutTotal) * 100).toFixed(1) : '0.0'}
				<div class="flex items-center justify-between gap-3">
					<div class="flex items-center gap-2">
						<span class="h-2.5 w-2.5 rounded-sm shrink-0" style="background: {s.color};"></span>
						<span style="color: var(--text-secondary);">{s.label}</span>
					</div>
					<span class="font-mono font-medium" style="color: var(--text-primary);">
						{valueFormatter(s.value)} <span style="color: var(--text-muted);">({pct}%)</span>
					</span>
				</div>
			{/each}
		</div>
	</div>
{:else}
	<div class="relative">
		{#if series.length > 0}
			<div class="mb-2 flex flex-wrap items-center gap-3 text-xs">
				{#each series as s}
					<div class="flex items-center gap-1.5">
						<span class="h-2.5 w-2.5 rounded-sm" style="background: {s.color};"></span>
						<span style="color: var(--text-secondary);">{s.name}</span>
					</div>
				{/each}
			</div>
		{/if}

		{#if pointCount === 0}
			<div
				class="flex items-center justify-center rounded-lg border text-xs"
				style="height: {height}px; border-color: var(--border); color: var(--text-muted);"
			>
				No data points in selected range
			</div>
		{:else}
			<svg
				viewBox="0 0 {W} {H}"
				class="w-full overflow-visible"
				role="img"
				aria-label={title}
				onmouseleave={() => (hoverIdx = null)}
			>
				<!-- Horizontal grid lines -->
				{#each [0, 0.25, 0.5, 0.75, 1] as frac}
					{@const gy = padT + plotH * (1 - frac)}
					<line
						x1={padL}
						y1={gy}
						x2={W - padR}
						y2={gy}
						stroke="var(--border)"
						stroke-dasharray={frac === 0 ? undefined : '3 3'}
					/>
					<text
						x={padL - 8}
						y={gy + 3}
						text-anchor="end"
						font-size="10"
						fill="var(--text-muted)"
					>
						{valueFormatter(maxVal * frac)}
					</text>
				{/each}

				<!-- Data visualization -->
				{#if type === 'stacked-bar'}
					{@const slotW = plotW / Math.max(1, pointCount)}
					{@const barW = Math.max(3, Math.min(28, slotW * 0.72))}
					{#each Array.from({ length: pointCount }, (_, i) => i) as i}
						{@const bx = padL + i * slotW + (slotW - barW) / 2}
						{#each series as s, si}
							{@const prevSum = series.slice(0, si).reduce((a, prev) => a + (prev.values[i] ?? 0), 0)}
							{@const val = s.values[i] ?? 0}
							{@const yTop = yAt(prevSum + val)}
							{@const yBot = yAt(prevSum)}
							{#if val > 0}
								<rect
									x={bx}
									y={yTop}
									width={barW}
									height={Math.max(1, yBot - yTop)}
									rx="1.5"
									fill={s.color}
									opacity={hoverIdx === null || hoverIdx === i ? 0.92 : 0.45}
								/>
							{/if}
						{/each}
						<!-- Interactive column hit target -->
						<rect
							role="presentation"
							x={padL + i * slotW}
							y={padT}
							width={slotW}
							height={plotH}
							fill="transparent"
							onmouseenter={() => (hoverIdx = i)}
						/>
					{/each}
				{:else}
					{#each series as s}
						{#if type === 'area'}
							<path d={areaPath(s.values)} fill={s.color} opacity="0.14" />
						{/if}
						<path
							d={linePath(s.values)}
							fill="none"
							stroke={s.color}
							stroke-width="2"
							stroke-linejoin="round"
							stroke-linecap="round"
						/>
					{/each}
					{#if hoverIdx !== null}
						<line
							x1={xAt(hoverIdx)}
							y1={padT}
							x2={xAt(hoverIdx)}
							y2={padT + plotH}
							stroke="var(--border-strong)"
							stroke-dasharray="3 3"
						/>
						{#each series as s}
							{@const v = s.values[hoverIdx] ?? 0}
							<circle cx={xAt(hoverIdx)} cy={yAt(v)} r="3.5" fill={s.color} stroke="var(--bg-surface)" stroke-width="1.5" />
						{/each}
					{/if}
					{#each Array.from({ length: pointCount }, (_, i) => i) as i}
						{@const sliceW = plotW / Math.max(1, pointCount)}
						<rect
							role="presentation"
							x={xAt(i) - sliceW / 2}
							y={padT}
							width={sliceW}
							height={plotH}
							fill="transparent"
							onmouseenter={() => (hoverIdx = i)}
						/>
					{/each}
				{/if}

				<!-- X axis labels (sampled to avoid overlap) -->
				{#each labels as lbl, i}
					{@const step = Math.max(1, Math.ceil(labels.length / 6))}
					{#if i % step === 0 || i === labels.length - 1}
						<text
							x={type === 'stacked-bar'
								? padL + (i + 0.5) * (plotW / Math.max(1, pointCount))
								: xAt(i)}
							y={H - 6}
							text-anchor="middle"
							font-size="10"
							fill="var(--text-muted)"
						>
							{lbl}
						</text>
					{/if}
				{/each}
			</svg>

			<!-- Hover readout pill -->
			{#if hoverIdx !== null}
				<div
					class="mt-1.5 flex flex-wrap items-center gap-3 rounded-md border px-2.5 py-1.5 text-xs"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<span class="font-mono font-semibold" style="color: var(--text-primary);">
						{labels[hoverIdx] ?? `#${hoverIdx + 1}`}
					</span>
					{#each series as s}
						<span class="inline-flex items-center gap-1">
							<span class="h-2 w-2 rounded-full" style="background: {s.color};"></span>
							<span style="color: var(--text-muted);">{s.name}:</span>
							<span class="font-mono font-medium" style="color: var(--text-primary);">
								{valueFormatter(s.values[hoverIdx] ?? 0)}
							</span>
						</span>
					{/each}
				</div>
			{/if}
		{/if}
	</div>
{/if}
