<script lang="ts" module>
	export interface DonutChartItem {
		id: string;
		label: string;
		value: number;
		color?: string;
		sublabel?: string;
	}

	export const CHART_PALETTE = [
		'#2563eb',
		'#059669',
		'#d97706',
		'#7c3aed',
		'#db2777',
		'#0891b2',
		'#ea580c',
		'#4f46e5',
		'#0d9488',
		'#65a30d'
	] as const;

	export function deterministicPaletteColor(key: string): string {
		let h = 2166136261;
		for (let i = 0; i < key.length; i++) {
			h ^= key.charCodeAt(i);
			h = Math.imul(h, 16777619);
		}
		return CHART_PALETTE[(h >>> 0) % CHART_PALETTE.length];
	}
</script>

<script lang="ts">
	import { formatNumber } from '$lib/format';

	interface Props {
		items: DonutChartItem[];
		title?: string;
		centerLabel?: string;
		selectedId?: string | null;
		maxSlices?: number;
		size?: number;
		layout?: 'row' | 'column';
		valueFormatter?: (v: number) => string;
		emptyText?: string;
		onSelect?: (id: string) => void;
	}

	let {
		items,
		title = 'Distribution',
		centerLabel = 'Total',
		selectedId = null,
		maxSlices = 6,
		size = 168,
		layout = 'row',
		valueFormatter = formatNumber,
		emptyText = 'No data in selected range',
		onSelect
	}: Props = $props();

	let hoverId = $state<string | null>(null);

	interface ResolvedSlice extends DonutChartItem {
		color: string;
		frac: number;
		pct: number;
		dasharray: string;
		dashoffset: number;
		isOther?: boolean;
	}

	const RADIUS = 62;
	const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

	let positiveItems = $derived(
		(items ?? [])
			.filter((it) => Number.isFinite(it.value) && it.value > 0)
			.map((it, idx) => ({
				...it,
				color: it.color || CHART_PALETTE[idx % CHART_PALETTE.length]
			}))
	);

	let total = $derived(positiveItems.reduce((acc, it) => acc + it.value, 0));

	let displayItems = $derived.by(() => {
		if (positiveItems.length <= maxSlices || maxSlices < 2) {
			return positiveItems.map((it) => ({ ...it, isOther: false }));
		}
		const sorted = [...positiveItems].sort((a, b) => b.value - a.value);
		let top = sorted.slice(0, maxSlices - 1);
		let rest = sorted.slice(maxSlices - 1);

		// Never hide the currently selected item inside "Other"
		if (selectedId && !top.some((x) => x.id === selectedId)) {
			const selIdx = rest.findIndex((x) => x.id === selectedId);
			if (selIdx >= 0) {
				const [sel] = rest.splice(selIdx, 1);
				const displaced = top.pop();
				if (displaced) rest.unshift(displaced);
				top = [...top, sel];
			}
		}

		const otherVal = rest.reduce((acc, it) => acc + it.value, 0);
		const out = top.map((it) => ({ ...it, isOther: false }));
		if (otherVal > 0) {
			out.push({
				id: '__other__',
				label: `Other (${rest.length})`,
				value: otherVal,
				color: '#64748b',
				sublabel: undefined,
				isOther: true
			});
		}
		return out;
	});

	let segments = $derived.by<ResolvedSlice[]>(() => {
		if (total <= 0) return [];
		let offset = 0;
		return displayItems.map((it) => {
			const frac = it.value / total;
			const len = frac * CIRCUMFERENCE;
			const seg: ResolvedSlice = {
				...it,
				frac,
				pct: frac * 100,
				dasharray: `${len} ${Math.max(0, CIRCUMFERENCE - len)}`,
				dashoffset: -offset
			};
			offset += len;
			return seg;
		});
	});

	let activeFocusId = $derived(hoverId ?? (selectedId || null));

	let focusedSegment = $derived(
		activeFocusId ? (segments.find((s) => s.id === activeFocusId) ?? null) : null
	);

	function canSelect(seg: ResolvedSlice): boolean {
		return Boolean(onSelect && !seg.isOther);
	}

	function handleSliceClick(seg: ResolvedSlice) {
		if (canSelect(seg)) {
			onSelect?.(seg.id);
		}
	}

	function handleSliceKeydown(e: KeyboardEvent, seg: ResolvedSlice) {
		if ((e.key === 'Enter' || e.key === ' ') && canSelect(seg)) {
			e.preventDefault();
			onSelect?.(seg.id);
		}
	}

	function truncateLabel(s: string, max = 14): string {
		if (s.length <= max) return s;
		return `${s.slice(0, max - 1)}…`;
	}
</script>

{#if total <= 0}
	<div
		class="flex min-h-[140px] items-center justify-center rounded-lg border text-xs"
		style="border-color: var(--border); color: var(--text-muted);"
	>
		{emptyText}
	</div>
{:else}
	<div
		class={layout === 'column'
			? 'flex flex-col items-center gap-4'
			: 'flex flex-col items-center gap-4 sm:flex-row sm:items-center'}
	>
		<svg
			viewBox="0 0 160 160"
			style="width: {size}px; height: {size}px;"
			class="shrink-0 overflow-visible"
			role="img"
			aria-label={title}
			onmouseleave={() => (hoverId = null)}
		>
			<circle
				cx="80"
				cy="80"
				r={RADIUS}
				fill="none"
				stroke="var(--bg-raised)"
				stroke-width="20"
			/>
			{#each segments as seg, idx (`${seg.id}__${idx}`)}
				{@const isFocused = activeFocusId === seg.id}
				{@const isDimmed = activeFocusId !== null && !isFocused}
				{@const selectable = canSelect(seg)}
				{#if selectable}
					<circle
						cx="80"
						cy="80"
						r={RADIUS}
						fill="none"
						stroke={seg.color}
						stroke-width={isFocused ? 23 : 20}
						stroke-dasharray={seg.dasharray}
						stroke-dashoffset={seg.dashoffset}
						transform="rotate(-90 80 80)"
						opacity={isDimmed ? 0.36 : 1}
						class="cursor-pointer transition-all duration-150 outline-none focus-visible:opacity-100"
						role="button"
						tabindex="0"
						aria-label="{seg.label}: {valueFormatter(seg.value)} ({seg.pct.toFixed(1)}%)"
						aria-pressed={selectedId === seg.id}
						onmouseenter={() => (hoverId = seg.id)}
						onfocus={() => (hoverId = seg.id)}
						onblur={() => (hoverId = null)}
						onclick={() => handleSliceClick(seg)}
						onkeydown={(e) => handleSliceKeydown(e, seg)}
					>
						<title>{seg.label}: {valueFormatter(seg.value)} ({seg.pct.toFixed(1)}%)</title>
					</circle>
				{:else}
					<circle
						cx="80"
						cy="80"
						r={RADIUS}
						fill="none"
						stroke={seg.color}
						stroke-width={isFocused ? 23 : 20}
						stroke-dasharray={seg.dasharray}
						stroke-dashoffset={seg.dashoffset}
						transform="rotate(-90 80 80)"
						opacity={isDimmed ? 0.36 : 1}
						class="transition-all duration-150"
						role="presentation"
						onmouseenter={() => (hoverId = seg.id)}
					>
						<title>{seg.label}: {valueFormatter(seg.value)} ({seg.pct.toFixed(1)}%)</title>
					</circle>
				{/if}
			{/each}

			{#if focusedSegment}
				<text
					x="80"
					y="72"
					text-anchor="middle"
					font-size="15"
					font-weight="700"
					fill="var(--text-primary)"
				>
					{valueFormatter(focusedSegment.value)}
				</text>
				<text
					x="80"
					y="88"
					text-anchor="middle"
					font-size="11"
					font-weight="600"
					fill="var(--accent-text)"
				>
					{focusedSegment.pct.toFixed(1)}%
				</text>
				<text x="80" y="102" text-anchor="middle" font-size="9.5" fill="var(--text-muted)">
					{truncateLabel(focusedSegment.label, 14)}
				</text>
			{:else}
				<text
					x="80"
					y="77"
					text-anchor="middle"
					font-size="16"
					font-weight="700"
					fill="var(--text-primary)"
				>
					{valueFormatter(total)}
				</text>
				<text x="80" y="94" text-anchor="middle" font-size="10" fill="var(--text-muted)">
					{centerLabel}
				</text>
			{/if}
		</svg>

		<div class="flex w-full min-w-0 flex-1 flex-col gap-1 text-xs">
			{#each segments as seg, idx (`leg-${seg.id}__${idx}`)}
				{@const isSelected = selectedId === seg.id}
				{@const isHovered = hoverId === seg.id}
				{@const selectable = canSelect(seg)}
				{#if selectable}
					<button
						type="button"
						class="flex w-full items-center justify-between gap-2.5 rounded-md px-2 py-1 text-left transition-colors"
						style={isSelected
							? 'background: var(--accent-muted); color: var(--text-primary);'
							: isHovered
								? 'background: var(--bg-raised); color: var(--text-primary);'
								: 'color: var(--text-secondary);'}
						aria-pressed={isSelected}
						onmouseenter={() => (hoverId = seg.id)}
						onmouseleave={() => (hoverId = null)}
						onfocus={() => (hoverId = seg.id)}
						onblur={() => (hoverId = null)}
						onclick={() => handleSliceClick(seg)}
					>
						<span class="flex min-w-0 items-center gap-2">
							<span class="h-2.5 w-2.5 shrink-0 rounded-sm" style="background: {seg.color};"></span>
							<span class="truncate font-medium" style="color: var(--text-primary);">{seg.label}</span>
							{#if seg.sublabel}
								<span class="hidden truncate text-[11px] xl:inline" style="color: var(--text-muted);">
									{seg.sublabel}
								</span>
							{/if}
						</span>
						<span class="shrink-0 font-mono font-medium" style="color: var(--text-primary);">
							{valueFormatter(seg.value)}
							<span style="color: var(--text-muted);">({seg.pct.toFixed(1)}%)</span>
						</span>
					</button>
				{:else}
					<div
						class="flex w-full items-center justify-between gap-2.5 rounded-md px-2 py-1"
						style={isHovered ? 'background: var(--bg-raised);' : ''}
						role="presentation"
						onmouseenter={() => (hoverId = seg.id)}
						onmouseleave={() => (hoverId = null)}
					>
						<span class="flex min-w-0 items-center gap-2">
							<span class="h-2.5 w-2.5 shrink-0 rounded-sm" style="background: {seg.color};"></span>
							<span class="truncate" style="color: var(--text-secondary);">{seg.label}</span>
						</span>
						<span class="shrink-0 font-mono font-medium" style="color: var(--text-primary);">
							{valueFormatter(seg.value)}
							<span style="color: var(--text-muted);">({seg.pct.toFixed(1)}%)</span>
						</span>
					</div>
				{/if}
			{/each}
		</div>
	</div>
{/if}
