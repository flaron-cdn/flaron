<script lang="ts">
	import { untrack } from 'svelte';
	import FilterableSelect, { type SelectOption } from './FilterableSelect.svelte';

	type DurationUnit = 's' | 'm' | 'h' | 'd';

	interface Props {
		value?: number;
		id?: string;
		label?: string;
		hint?: string;
		disabled?: boolean;
		defaultUnit?: DurationUnit;
		min?: number;
		max?: number;
		onchange?: (seconds: number) => void;
	}

	let {
		value = $bindable(0),
		id,
		label = '',
		hint = '',
		disabled = false,
		defaultUnit = 's',
		min = 0,
		max,
		onchange
	}: Props = $props();

	const MULT: Record<DurationUnit, number> = {
		s: 1,
		m: 60,
		h: 3600,
		d: 86400
	};

	const UNIT_OPTIONS: SelectOption[] = [
		{ value: 's', label: 'Seconds', badge: 's' },
		{ value: 'm', label: 'Minutes', badge: 'm' },
		{ value: 'h', label: 'Hours', badge: 'h' },
		{ value: 'd', label: 'Days', badge: 'd' }
	];

	function bestUnitFor(secs: number, fallback: DurationUnit): DurationUnit {
		if (!secs || secs <= 0) return fallback;
		if (secs % MULT.d === 0) return 'd';
		if (secs % MULT.h === 0) return 'h';
		if (secs % MULT.m === 0) return 'm';
		return 's';
	}

	let unit = $state<DurationUnit>(untrack(() => bestUnitFor(value, defaultUnit)));
	let displayVal = $state<string>(
		untrack(() => {
			if (!value) return '0';
			const u = bestUnitFor(value, defaultUnit);
			return String(value / MULT[u]);
		})
	);
	let lastSyncedValue = untrack(() => value);

	$effect(() => {
		const v = value;
		if (v !== lastSyncedValue) {
			untrack(() => {
				lastSyncedValue = v;
				const u = bestUnitFor(v, defaultUnit);
				unit = u;
				displayVal = v ? String(v / MULT[u]) : '0';
			});
		}
	});

	function emitFrom(numStr: string, u: DurationUnit) {
		const parsed = Number(numStr);
		let secs = Number.isFinite(parsed) && parsed >= 0 ? Math.round(parsed * MULT[u]) : 0;
		secs = Math.max(min, secs);
		if (max !== undefined) secs = Math.min(max, secs);
		lastSyncedValue = secs;
		value = secs;
		onchange?.(secs);
	}

	function onInput(e: Event) {
		const target = e.currentTarget as HTMLInputElement;
		displayVal = target.value;
		emitFrom(target.value, unit);
	}

	function onUnitChange(nextUnit: string) {
		const u = (nextUnit as DurationUnit) || defaultUnit;
		unit = u;
		emitFrom(displayVal, u);
	}
</script>

<div>
	{#if label}
		<label class="label" for={id}>{label}</label>
	{/if}
	<div class="flex items-stretch gap-2">
		<input
			{id}
			type="number"
			class="input flex-1 font-mono"
			min={0}
			step="any"
			{disabled}
			value={displayVal}
			oninput={onInput}
		/>
		<div class="w-32 shrink-0">
			<FilterableSelect
				value={unit}
				options={UNIT_OPTIONS}
				{disabled}
				ariaLabel={label ? `${label} unit` : 'Duration unit'}
				onchange={onUnitChange}
			/>
		</div>
	</div>
	{#if hint || (value > 0 && unit !== 's')}
		<p class="field-hint">
			{#if hint}
				{hint}
			{/if}
			{#if value > 0 && unit !== 's'}
				{#if hint} · {/if}<span class="font-mono">{value.toLocaleString()}s</span>
			{/if}
		</p>
	{/if}
</div>
