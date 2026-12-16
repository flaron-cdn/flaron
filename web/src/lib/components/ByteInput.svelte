<script lang="ts">
	import { untrack } from 'svelte';
	import FilterableSelect, { type SelectOption } from './FilterableSelect.svelte';

	type ByteUnit = 'B' | 'KiB' | 'MiB' | 'GiB';

	interface Props {
		value?: number;
		id?: string;
		label?: string;
		hint?: string;
		disabled?: boolean;
		defaultUnit?: ByteUnit;
		allowZeroDefault?: boolean;
		min?: number;
		onchange?: (bytes: number) => void;
	}

	let {
		value = $bindable(0),
		id,
		label = '',
		hint = '',
		disabled = false,
		defaultUnit = 'MiB',
		allowZeroDefault = true,
		min = 0,
		onchange
	}: Props = $props();

	const MULT: Record<ByteUnit, number> = {
		B: 1,
		KiB: 1024,
		MiB: 1024 * 1024,
		GiB: 1024 * 1024 * 1024
	};

	const UNIT_OPTIONS: SelectOption[] = [
		{ value: 'B', label: 'B', description: 'Bytes' },
		{ value: 'KiB', label: 'KiB', description: '1,024 bytes' },
		{ value: 'MiB', label: 'MiB', description: '1,048,576 bytes' },
		{ value: 'GiB', label: 'GiB', description: '1,073,741,824 bytes' }
	];

	function bestUnitFor(bytes: number, fallback: ByteUnit): ByteUnit {
		if (!bytes || bytes <= 0) return fallback;
		if (bytes % MULT.GiB === 0) return 'GiB';
		if (bytes % MULT.MiB === 0) return 'MiB';
		if (bytes % MULT.KiB === 0) return 'KiB';
		return 'B';
	}

	let unit = $state<ByteUnit>(untrack(() => bestUnitFor(value, defaultUnit)));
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

	function emitFrom(numStr: string, u: ByteUnit) {
		const parsed = Number(numStr);
		const safe = Number.isFinite(parsed) && parsed >= 0 ? Math.round(parsed * MULT[u]) : 0;
		const clamped = Math.max(min, safe);
		lastSyncedValue = clamped;
		value = clamped;
		onchange?.(clamped);
	}

	function onInput(e: Event) {
		const target = e.currentTarget as HTMLInputElement;
		displayVal = target.value;
		emitFrom(target.value, unit);
	}

	function onUnitChange(nextUnit: string) {
		const u = (nextUnit as ByteUnit) || defaultUnit;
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
		<div class="w-28 shrink-0">
			<FilterableSelect
				value={unit}
				options={UNIT_OPTIONS}
				{disabled}
				ariaLabel={label ? `${label} unit` : 'Size unit'}
				onchange={onUnitChange}
			/>
		</div>
	</div>
	{#if hint || (value > 0 && unit !== 'B') || (allowZeroDefault && value === 0)}
		<p class="field-hint">
			{#if hint}
				{hint}
			{/if}
			{#if value > 0 && unit !== 'B'}
				{#if hint} · {/if}<span class="font-mono">{value.toLocaleString()} bytes</span>
			{:else if allowZeroDefault && value === 0 && !hint}
				0 uses the default limit.
			{/if}
		</p>
	{/if}
</div>
