<script lang="ts" module>
	let nextMultiUid = 0;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Check, ChevronDown, Plus, Search, X } from 'lucide-svelte';
	import type { SelectOption } from './FilterableSelect.svelte';

	interface Props {
		selected?: string[];
		options: SelectOption[];
		id?: string;
		placeholder?: string;
		searchPlaceholder?: string;
		emptyLabel?: string;
		emptyOptionsText?: string;
		disabled?: boolean;
		allowCustom?: boolean;
		mono?: boolean;
		ariaLabel?: string;
		class?: string;
		onchange?: (selected: string[]) => void;
	}

	let {
		selected = $bindable<string[]>([]),
		options,
		id,
		placeholder = 'Select items…',
		searchPlaceholder = 'Filter options…',
		emptyLabel = '',
		emptyOptionsText = 'No matching options',
		disabled = false,
		allowCustom = false,
		mono = false,
		ariaLabel,
		class: className = '',
		onchange
	}: Props = $props();

	const uid = `fms-${++nextMultiUid}`;
	const listboxId = `${uid}-listbox`;

	let open = $state(false);
	let query = $state('');
	let activeIndex = $state(0);

	let containerEl = $state<HTMLDivElement | null>(null);
	let triggerEl = $state<HTMLDivElement | null>(null);
	let popoverEl = $state<HTMLDivElement | null>(null);
	let searchEl = $state<HTMLInputElement | null>(null);
	let listEl = $state<HTMLDivElement | null>(null);
	let posStyle = $state('');

	let optionMap = $derived(new Map(options.map((o) => [o.value, o])));

	let filteredOptions = $derived.by<Array<{ option: SelectOption; isCustom?: boolean }>>(() => {
		const q = query.trim().toLowerCase();
		const matched: Array<{ option: SelectOption; isCustom?: boolean }> = [];
		for (const opt of options) {
			if (!q) {
				matched.push({ option: opt });
				continue;
			}
			const hay = `${opt.label} ${opt.value} ${opt.description ?? ''} ${opt.group ?? ''}`.toLowerCase();
			if (hay.includes(q)) {
				matched.push({ option: opt });
			}
		}
		const trimmed = query.trim();
		if (
			allowCustom &&
			trimmed.length > 0 &&
			!options.some((o) => o.value === trimmed) &&
			!selected.includes(trimmed)
		) {
			matched.push({
				option: {
					value: trimmed,
					label: `Add "${trimmed}"`,
					description: 'Custom value'
				},
				isCustom: true
			});
		}
		return matched;
	});

	let activeOptionId = $derived(
		open && filteredOptions[activeIndex] ? `${uid}-opt-${activeIndex}` : undefined
	);

	function computePosition() {
		if (!containerEl) return;
		const rect = containerEl.getBoundingClientRect();
		const margin = 8;
		const preferredMaxHeight = 290;
		const spaceBelow = window.innerHeight - rect.bottom - margin;
		const spaceAbove = rect.top - margin;
		const openAbove = spaceBelow < 220 && spaceAbove > spaceBelow;

		const width = Math.min(window.innerWidth - margin * 2, Math.max(rect.width, 240));
		let left = rect.left;
		if (left + width > window.innerWidth - margin) {
			left = Math.max(margin, window.innerWidth - margin - width);
		}
		const availHeight = Math.max(140, Math.min(preferredMaxHeight, openAbove ? spaceAbove - 4 : spaceBelow - 4));
		if (openAbove) {
			const bottom = window.innerHeight - rect.top + 4;
			posStyle = `position:fixed; left:${Math.round(left)}px; bottom:${Math.round(bottom)}px; width:${Math.round(width)}px; max-height:${Math.round(availHeight)}px; z-index:560;`;
		} else {
			const top = rect.bottom + 4;
			posStyle = `position:fixed; left:${Math.round(left)}px; top:${Math.round(top)}px; width:${Math.round(width)}px; max-height:${Math.round(availHeight)}px; z-index:560;`;
		}
	}

	async function openMenu() {
		if (disabled) return;
		query = '';
		activeIndex = 0;
		computePosition();
		open = true;
		await tick();
		computePosition();
		searchEl?.focus();
	}

	function closeMenu(returnFocus = false) {
		open = false;
		query = '';
		if (returnFocus) {
			triggerEl?.focus();
		}
	}

	function toggleValue(val: string, isCustom = false) {
		if (disabled) return;
		let next: string[];
		if (selected.includes(val)) {
			next = selected.filter((v) => v !== val);
		} else {
			next = [...selected, val];
		}
		selected = next;
		onchange?.(next);
		if (isCustom) {
			query = '';
		}
		tick().then(() => computePosition());
	}

	function removeValue(val: string, e?: MouseEvent) {
		e?.stopPropagation();
		if (disabled) return;
		const next = selected.filter((v) => v !== val);
		selected = next;
		onchange?.(next);
		if (open) tick().then(() => computePosition());
	}

	function clearAll(e: MouseEvent) {
		e.stopPropagation();
		if (disabled) return;
		selected = [];
		onchange?.([]);
		if (open) tick().then(() => computePosition());
	}

	function moveActive(delta: number) {
		const len = filteredOptions.length;
		if (len === 0) return;
		activeIndex = (activeIndex + delta + len) % len;
		tick().then(() => {
			const el = listEl?.querySelector(`[id="${uid}-opt-${activeIndex}"]`) as HTMLElement | null;
			el?.scrollIntoView({ block: 'nearest' });
		});
	}

	function onSearchKeydown(e: KeyboardEvent) {
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			moveActive(1);
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			moveActive(-1);
		} else if (e.key === 'Enter') {
			e.preventDefault();
			const entry = filteredOptions[activeIndex];
			if (entry && !entry.option.disabled) {
				toggleValue(entry.option.value, entry.isCustom);
			}
		} else if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			closeMenu(true);
		}
	}

	$effect(() => {
		if (!open) return;
		const onDocDown = (e: MouseEvent) => {
			const target = e.target as Node | null;
			if (!target) return;
			if (containerEl?.contains(target) || popoverEl?.contains(target)) return;
			closeMenu();
		};
		const onScrollOrResize = (e: Event) => {
			if (popoverEl && e.target instanceof Node && popoverEl.contains(e.target)) return;
			computePosition();
		};
		document.addEventListener('mousedown', onDocDown, true);
		window.addEventListener('scroll', onScrollOrResize, true);
		window.addEventListener('resize', onScrollOrResize);
		return () => {
			document.removeEventListener('mousedown', onDocDown, true);
			window.removeEventListener('scroll', onScrollOrResize, true);
			window.removeEventListener('resize', onScrollOrResize);
		};
	});

	$effect(() => {
		query;
		if (open) activeIndex = 0;
	});
</script>

<div bind:this={containerEl} class="relative w-full {className}">
	<div
		bind:this={triggerEl}
		{id}
		role="combobox"
		tabindex={disabled ? -1 : 0}
		aria-expanded={open}
		aria-haspopup="listbox"
		aria-controls={listboxId}
		aria-label={ariaLabel}
		onclick={() => (open ? closeMenu() : openMenu())}
		onkeydown={(e) => {
			if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown') {
				e.preventDefault();
				openMenu();
			}
		}}
		class="flex min-h-[38px] w-full flex-wrap items-center justify-between gap-1.5 rounded-lg border px-2.5 py-1.5 text-sm transition-colors {disabled
			? 'cursor-not-allowed opacity-55'
			: 'cursor-pointer'}"
		style="background: var(--bg-inset); border-color: {open
			? 'var(--accent-text)'
			: 'var(--border-strong)'}; box-shadow: {open ? '0 0 0 2px var(--accent-muted)' : 'none'};"
	>
		<div class="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
			{#if selected.length === 0}
				<span class="px-0.5 text-sm" style="color: var(--text-muted);">
					{emptyLabel || placeholder}
				</span>
			{:else}
				{#each selected as val, idx (`${val}-${idx}`)}
					{@const opt = optionMap.get(val)}
					<span
						class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium {mono
							? 'font-mono'
							: ''}"
						style="background: var(--bg-raised); border-color: var(--border-strong); color: var(--text-primary);"
					>
						<span>{opt ? opt.label : val}</span>
						{#if !disabled}
							<button
								type="button"
								class="rounded p-0.5 hover:bg-[var(--bg-hover)]"
								style="color: var(--text-muted);"
								aria-label="Remove {opt ? opt.label : val}"
								onclick={(e) => removeValue(val, e)}
							>
								<X class="h-3 w-3" />
							</button>
						{/if}
					</span>
				{/each}
			{/if}
		</div>

		<div class="flex shrink-0 items-center gap-1">
			{#if selected.length > 0 && !disabled}
				<button
					type="button"
					class="rounded p-0.5 hover:bg-[var(--bg-hover)]"
					style="color: var(--text-muted);"
					aria-label="Clear all selected items"
					onclick={clearAll}
				>
					<X class="h-3.5 w-3.5" />
				</button>
			{/if}
			<ChevronDown
				class="h-4 w-4 transition-transform duration-150 {open ? 'rotate-180' : ''}"
				style="color: var(--text-muted);"
			/>
		</div>
	</div>

	{#if open}
		<div
			bind:this={popoverEl}
			style="{posStyle} background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"
			class="flex flex-col overflow-hidden rounded-xl border"
		>
			<div class="relative border-b p-2" style="border-color: var(--border);">
				<Search
					class="pointer-events-none absolute left-4 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
					style="color: var(--text-muted);"
				/>
				<input
					bind:this={searchEl}
					type="text"
					role="combobox"
					aria-expanded="true"
					aria-autocomplete="list"
					aria-controls={listboxId}
					aria-activedescendant={activeOptionId}
					aria-label={searchPlaceholder}
					class="w-full rounded-md border py-1.5 pl-7 pr-7 text-xs focus:outline-none"
					style="background: var(--bg-inset); border-color: var(--border); color: var(--text-primary);"
					placeholder={searchPlaceholder}
					bind:value={query}
					onkeydown={onSearchKeydown}
				/>
				{#if query}
					<button
						type="button"
						class="absolute right-3.5 top-1/2 -translate-y-1/2 rounded p-0.5"
						style="color: var(--text-muted);"
						aria-label="Clear filter"
						onclick={() => {
							query = '';
							searchEl?.focus();
						}}
					>
						<X class="h-3 w-3" />
					</button>
				{/if}
			</div>

			<div
				bind:this={listEl}
				id={listboxId}
				role="listbox"
				aria-multiselectable="true"
				class="flex-1 overflow-y-auto p-1"
			>
				{#if filteredOptions.length === 0}
					<div class="px-3 py-5 text-center text-xs" style="color: var(--text-muted);">
						{emptyOptionsText}
					</div>
				{:else}
					{#each filteredOptions as entry, idx (`${entry.option.value}-${idx}`)}
						{@const isSelected = selected.includes(entry.option.value)}
						{@const isActive = idx === activeIndex}
						<div
							id="{uid}-opt-{idx}"
							role="option"
							tabindex="-1"
							aria-selected={isSelected}
							aria-disabled={entry.option.disabled || undefined}
							onmouseenter={() => {
								if (!entry.option.disabled) activeIndex = idx;
							}}
							onmousedown={(e) => {
								e.preventDefault();
								if (!entry.option.disabled) toggleValue(entry.option.value, entry.isCustom);
							}}
							class="flex cursor-pointer items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-xs transition-colors"
							style="background: {isActive ? 'var(--bg-hover)' : 'transparent'}; color: var(--text-primary);"
						>
							<div class="flex min-w-0 flex-1 items-start gap-2">
								<span
									class="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border"
									style="background: {isSelected ? 'var(--accent)' : 'var(--bg-inset)'}; border-color: {isSelected
										? 'var(--accent)'
										: 'var(--border-strong)'}; color: var(--on-accent);"
								>
									{#if entry.isCustom}
										<Plus class="h-3 w-3" style="color: var(--accent-text);" />
									{:else if isSelected}
										<Check class="h-3 w-3" />
									{/if}
								</span>
								<div class="min-w-0 flex-1">
									<div class="truncate font-medium {mono ? 'font-mono' : ''}">
										{entry.option.label}
									</div>
									{#if entry.option.description}
										<div class="truncate text-[11px]" style="color: var(--text-muted);">
											{entry.option.description}
										</div>
									{/if}
								</div>
							</div>
							{#if entry.option.badge}
								<span
									class="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
									style="background: var(--bg-raised); color: var(--text-muted);"
								>
									{entry.option.badge}
								</span>
							{/if}
						</div>
					{/each}
				{/if}
			</div>

			<div
				class="flex items-center justify-between border-t px-3 py-1.5 text-[11px]"
				style="border-color: var(--border); background: var(--bg-raised); color: var(--text-muted);"
			>
				<span>{selected.length} selected</span>
				<button
					type="button"
					class="font-medium hover:underline"
					style="color: var(--accent-text);"
					onclick={() => closeMenu(true)}
				>
					Done
				</button>
			</div>
		</div>
	{/if}
</div>
