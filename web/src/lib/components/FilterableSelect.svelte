<script lang="ts" module>
	export interface SelectOption {
		value: string;
		label: string;
		description?: string;
		badge?: string;
		group?: string;
		disabled?: boolean;
	}

	let nextSelectUid = 0;
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { ChevronDown, Check, Search, X } from 'lucide-svelte';

	interface Props {
		value?: string;
		options: SelectOption[];
		id?: string;
		placeholder?: string;
		searchPlaceholder?: string;
		emptyText?: string;
		disabled?: boolean;
		clearable?: boolean;
		allowCustom?: boolean;
		customLabel?: string | ((query: string) => string);
		size?: 'sm' | 'md';
		mono?: boolean;
		ariaLabel?: string;
		class?: string;
		onchange?: (value: string) => void;
	}

	let {
		value = $bindable(''),
		options,
		id,
		placeholder = 'Select…',
		searchPlaceholder = 'Type to filter…',
		emptyText = 'No matching options',
		disabled = false,
		clearable = false,
		allowCustom = false,
		customLabel = (q: string) => `Use "${q}"`,
		size = 'md',
		mono = false,
		ariaLabel,
		class: className = '',
		onchange
	}: Props = $props();

	const uid = `fs-${++nextSelectUid}`;
	const listboxId = `${uid}-listbox`;
	const searchId = `${uid}-search`;

	let open = $state(false);
	let query = $state('');
	let activeIndex = $state(0);

	let triggerEl = $state<HTMLButtonElement | null>(null);
	let popoverEl = $state<HTMLDivElement | null>(null);
	let searchEl = $state<HTMLInputElement | null>(null);
	let listEl = $state<HTMLDivElement | null>(null);

	let posStyle = $state('');

	let selectedOption = $derived(options.find((o) => o.value === value) ?? null);

	interface FlatEntry {
		option: SelectOption;
		isCustom?: boolean;
	}

	let filteredEntries = $derived.by<FlatEntry[]>(() => {
		const q = query.trim().toLowerCase();
		const matched: FlatEntry[] = [];
		for (const opt of options) {
			if (!q) {
				matched.push({ option: opt });
				continue;
			}
			const hay = `${opt.label} ${opt.value} ${opt.description ?? ''} ${opt.group ?? ''} ${opt.badge ?? ''}`.toLowerCase();
			if (hay.includes(q)) {
				matched.push({ option: opt });
			}
		}

		const trimmed = query.trim();
		if (
			allowCustom &&
			trimmed.length > 0 &&
			!options.some((o) => o.value === trimmed || o.label.toLowerCase() === trimmed.toLowerCase())
		) {
			const resolvedLabel =
				typeof customLabel === 'function' ? customLabel(trimmed) : `${customLabel}: "${trimmed}"`;
			matched.push({
				option: {
					value: trimmed,
					label: resolvedLabel,
					description: 'Custom value'
				},
				isCustom: true
			});
		}
		return matched;
	});

	let hasGroups = $derived(filteredEntries.some((e) => Boolean(e.option.group)));

	interface DisplayGroup {
		group: string;
		items: Array<{ entry: FlatEntry; flatIndex: number }>;
	}

	let groupedEntries = $derived.by<DisplayGroup[]>(() => {
		if (!hasGroups) {
			return [
				{
					group: '',
					items: filteredEntries.map((entry, idx) => ({ entry, flatIndex: idx }))
				}
			];
		}
		const map = new Map<string, Array<{ entry: FlatEntry; flatIndex: number }>>();
		filteredEntries.forEach((entry, idx) => {
			const g = entry.option.group ?? '';
			const arr = map.get(g) ?? [];
			arr.push({ entry, flatIndex: idx });
			map.set(g, arr);
		});
		return Array.from(map.entries()).map(([group, items]) => ({ group, items }));
	});

	let activeOptionId = $derived(
		open && filteredEntries[activeIndex] ? `${uid}-opt-${activeIndex}` : undefined
	);

	function computePosition() {
		if (!triggerEl) return;
		const rect = triggerEl.getBoundingClientRect();
		const margin = 8;
		const preferredMaxHeight = 290;
		const spaceBelow = window.innerHeight - rect.bottom - margin;
		const spaceAbove = rect.top - margin;
		const openAbove = spaceBelow < 220 && spaceAbove > spaceBelow;

		const minWidth = Math.max(rect.width, 180);
		const maxWidth = Math.min(window.innerWidth - margin * 2, Math.max(minWidth, 360));
		const width = Math.min(maxWidth, Math.max(rect.width, minWidth));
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
		const currentIdx = options.findIndex((o) => o.value === value && !o.disabled);
		activeIndex = currentIdx >= 0 ? currentIdx : 0;
		computePosition();
		open = true;
		await tick();
		computePosition();
		searchEl?.focus();
		scrollActiveIntoView();
	}

	function closeMenu(returnFocus = false) {
		open = false;
		query = '';
		if (returnFocus) {
			triggerEl?.focus();
		}
	}

	function toggleMenu() {
		if (open) {
			closeMenu(true);
		} else {
			openMenu();
		}
	}

	function selectEntry(entry: FlatEntry) {
		if (entry.option.disabled) return;
		value = entry.option.value;
		onchange?.(entry.option.value);
		closeMenu(true);
	}

	function clearValue(e: MouseEvent) {
		e.stopPropagation();
		if (disabled) return;
		value = '';
		onchange?.('');
	}

	function moveActive(delta: number) {
		const len = filteredEntries.length;
		if (len === 0) return;
		let next = activeIndex;
		for (let i = 0; i < len; i++) {
			next = (next + delta + len) % len;
			if (!filteredEntries[next].option.disabled) {
				activeIndex = next;
				scrollActiveIntoView();
				return;
			}
		}
	}

	function moveEdge(toEnd: boolean) {
		const len = filteredEntries.length;
		if (len === 0) return;
		if (toEnd) {
			for (let i = len - 1; i >= 0; i--) {
				if (!filteredEntries[i].option.disabled) {
					activeIndex = i;
					scrollActiveIntoView();
					return;
				}
			}
		} else {
			for (let i = 0; i < len; i++) {
				if (!filteredEntries[i].option.disabled) {
					activeIndex = i;
					scrollActiveIntoView();
					return;
				}
			}
		}
	}

	function scrollActiveIntoView() {
		tick().then(() => {
			if (!listEl) return;
			const activeEl = listEl.querySelector(`[id="${uid}-opt-${activeIndex}"]`) as HTMLElement | null;
			activeEl?.scrollIntoView({ block: 'nearest' });
		});
	}

	function onTriggerKeydown(e: KeyboardEvent) {
		if (disabled) return;
		if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
			e.preventDefault();
			openMenu();
		} else if (e.key === 'Backspace' && clearable && value) {
			e.preventDefault();
			value = '';
			onchange?.('');
		}
	}

	function onSearchKeydown(e: KeyboardEvent) {
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			moveActive(1);
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			moveActive(-1);
		} else if (e.key === 'Home') {
			e.preventDefault();
			moveEdge(false);
		} else if (e.key === 'End') {
			e.preventDefault();
			moveEdge(true);
		} else if (e.key === 'Enter') {
			e.preventDefault();
			const entry = filteredEntries[activeIndex];
			if (entry) selectEntry(entry);
		} else if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			closeMenu(true);
		} else if (e.key === 'Tab') {
			closeMenu(false);
		}
	}

	$effect(() => {
		if (!open) return;
		const onDocPointerDown = (e: MouseEvent) => {
			const target = e.target as Node | null;
			if (!target) return;
			if (triggerEl?.contains(target) || popoverEl?.contains(target)) return;
			closeMenu(false);
		};
		const onScrollOrResize = (e: Event) => {
			if (popoverEl && e.target instanceof Node && popoverEl.contains(e.target)) return;
			computePosition();
		};
		document.addEventListener('mousedown', onDocPointerDown, true);
		window.addEventListener('scroll', onScrollOrResize, true);
		window.addEventListener('resize', onScrollOrResize);
		return () => {
			document.removeEventListener('mousedown', onDocPointerDown, true);
			window.removeEventListener('scroll', onScrollOrResize, true);
			window.removeEventListener('resize', onScrollOrResize);
		};
	});

	$effect(() => {
		query;
		if (open) {
			const firstEnabled = filteredEntries.findIndex((e) => !e.option.disabled);
			activeIndex = firstEnabled >= 0 ? firstEnabled : 0;
		}
	});
</script>

<div class="relative inline-block w-full {className}">
	<button
		bind:this={triggerEl}
		type="button"
		{id}
		{disabled}
		role="combobox"
		aria-expanded={open}
		aria-haspopup="listbox"
		aria-controls={listboxId}
		aria-label={ariaLabel}
		onclick={toggleMenu}
		onkeydown={onTriggerKeydown}
		class="flex w-full items-center justify-between gap-2 rounded-lg border text-left transition-colors {size ===
		'sm'
			? 'px-2.5 py-1.5 text-xs'
			: 'px-3 py-2 text-sm'} {disabled ? 'cursor-not-allowed opacity-55' : 'cursor-pointer'}"
		style="background: var(--bg-inset); border-color: {open
			? 'var(--accent-text)'
			: 'var(--border-strong)'}; color: {selectedOption || value
			? 'var(--text-primary)'
			: 'var(--text-muted)'}; box-shadow: {open ? '0 0 0 2px var(--accent-muted)' : 'none'};"
	>
		<span class="min-w-0 flex-1 truncate {mono ? 'font-mono' : ''}">
			{#if selectedOption}
				{selectedOption.label}
			{:else if value}
				{value}
			{:else}
				{placeholder}
			{/if}
		</span>
		<span class="flex shrink-0 items-center gap-1">
			{#if clearable && value && !disabled}
				<span
					role="button"
					tabindex="-1"
					aria-label="Clear selection"
					class="rounded p-0.5 hover:bg-[var(--bg-hover)]"
					style="color: var(--text-muted);"
					onclick={clearValue}
					onkeydown={(e) => {
						if (e.key === 'Enter' || e.key === ' ') {
							e.preventDefault();
							value = '';
							onchange?.('');
						}
					}}
				>
					<X class="h-3.5 w-3.5" />
				</span>
			{/if}
			<ChevronDown
				class="h-4 w-4 transition-transform duration-150 {open ? 'rotate-180' : ''}"
				style="color: var(--text-muted);"
			/>
		</span>
	</button>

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
					id={searchId}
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
				class="flex-1 overflow-y-auto p-1"
			>
				{#if filteredEntries.length === 0}
					<div class="px-3 py-5 text-center text-xs" style="color: var(--text-muted);">
						{emptyText}
					</div>
				{:else}
					{#each groupedEntries as grp (grp.group)}
						{#if grp.group}
							<div
								class="px-2.5 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider"
								style="color: var(--text-muted);"
							>
								{grp.group}
							</div>
						{/if}
						{#each grp.items as { entry, flatIndex } (`${entry.option.value}-${flatIndex}`)}
							{@const isSelected = entry.option.value === value}
							{@const isActive = flatIndex === activeIndex}
							<div
								id="{uid}-opt-{flatIndex}"
								role="option"
								tabindex="-1"
								aria-selected={isSelected}
								aria-disabled={entry.option.disabled || undefined}
								onmouseenter={() => {
									if (!entry.option.disabled) activeIndex = flatIndex;
								}}
								onmousedown={(e) => {
									e.preventDefault();
									selectEntry(entry);
								}}
								class="flex cursor-pointer items-start justify-between gap-2 rounded-lg px-2.5 py-2 text-xs transition-colors {entry
									.option.disabled
									? 'cursor-not-allowed opacity-45'
									: ''}"
								style="background: {isActive
									? 'var(--bg-hover)'
									: isSelected
										? 'var(--accent-muted)'
										: 'transparent'}; color: {isSelected
									? 'var(--accent-text)'
									: 'var(--text-primary)'};"
							>
								<div class="min-w-0 flex-1">
									<div class="flex items-center gap-1.5">
										<span class="truncate font-medium {mono ? 'font-mono' : ''}">
											{entry.option.label}
										</span>
										{#if entry.option.badge}
											<span
												class="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium"
												style="background: var(--bg-raised); color: var(--text-muted);"
											>
												{entry.option.badge}
											</span>
										{/if}
									</div>
									{#if entry.option.description}
										<div class="mt-0.5 truncate text-[11px]" style="color: var(--text-muted);">
											{entry.option.description}
										</div>
									{/if}
								</div>
								{#if isSelected}
									<Check class="mt-0.5 h-3.5 w-3.5 shrink-0" style="color: var(--accent-text);" />
								{/if}
							</div>
						{/each}
					{/each}
				{/if}
			</div>
		</div>
	{/if}
</div>
