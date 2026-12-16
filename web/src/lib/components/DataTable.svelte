<script lang="ts" module>
	export interface ColumnDef<Row> {
		key: string;
		label: string;
		sortable?: boolean;
		align?: 'left' | 'right' | 'center';
		sortValue?: (row: Row) => string | number;
		hideOnMobile?: boolean;
	}

	export interface FacetChip<Row> {
		id: string;
		label: string;
		predicate: (row: Row) => boolean;
	}
</script>

<script lang="ts" generics="T extends Record<string, unknown>">
	import type { Snippet } from 'svelte';
	import { Search, ChevronUp, ChevronDown, ChevronLeft, ChevronRight, X } from 'lucide-svelte';
	import EmptyState from './EmptyState.svelte';
	import FilterableSelect, { type SelectOption } from './FilterableSelect.svelte';

	interface Props {
		rows: T[];
		columns: ColumnDef<T>[];
		rowKey: (row: T) => string;
		searchText?: (row: T) => string;
		searchPlaceholder?: string;
		facets?: FacetChip<T>[];
		defaultSort?: string;
		defaultDir?: 'asc' | 'desc';
		pageSize?: number;
		selectable?: boolean;
		selectedKeys?: string[];
		loading?: boolean;
		emptyTitle?: string;
		emptyDescription?: string;
		emptyAction?: Snippet;
		rowSnippet: Snippet<[T]>;
		toolbarExtra?: Snippet;
		bulkActions?: Snippet<[string[], () => void]>;
	}

	let {
		rows,
		columns,
		rowKey,
		searchText,
		searchPlaceholder = 'Search…',
		facets = [],
		defaultSort = '',
		defaultDir = 'asc',
		pageSize = 25,
		selectable = false,
		selectedKeys = $bindable<string[]>([]),
		loading = false,
		emptyTitle = 'No items found',
		emptyDescription = '',
		emptyAction,
		rowSnippet,
		toolbarExtra,
		bulkActions
	}: Props = $props();

	let query = $state('');
	let activeFacet = $state<string>('');
	let userSortCol = $state<string | null>(null);
	let userSortDir = $state<'asc' | 'desc' | null>(null);
	let currentPage = $state(1);
	let userPerPage = $state<number | null>(null);

	let sortCol = $derived(userSortCol ?? defaultSort);
	let sortDir = $derived(userSortDir ?? defaultDir);
	let perPage = $derived(userPerPage ?? pageSize);

	const perPageOptions: SelectOption[] = [
		{ value: '10', label: '10' },
		{ value: '25', label: '25' },
		{ value: '50', label: '50' },
		{ value: '100', label: '100' }
	];

	let filteredRows = $derived.by(() => {
		const q = query.trim().toLowerCase();
		const facetObj = facets.find((f) => f.id === activeFacet);
		let out = rows.filter((r) => {
			if (facetObj && !facetObj.predicate(r)) return false;
			if (!q) return true;
			const haystack = searchText ? searchText(r) : JSON.stringify(r);
			return haystack.toLowerCase().includes(q);
		});

		if (sortCol) {
			const col = columns.find((c) => c.key === sortCol);
			out = [...out].sort((a, b) => {
				const av = col?.sortValue ? col.sortValue(a) : (a[sortCol] as string | number | undefined) ?? '';
				const bv = col?.sortValue ? col.sortValue(b) : (b[sortCol] as string | number | undefined) ?? '';
				let cmp = 0;
				if (typeof av === 'number' && typeof bv === 'number') {
					cmp = av - bv;
				} else {
					cmp = String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: 'base' });
				}
				return sortDir === 'desc' ? -cmp : cmp;
			});
		}
		return out;
	});

	let totalPages = $derived(Math.max(1, Math.ceil(filteredRows.length / perPage)));
	let safePage = $derived(Math.min(currentPage, totalPages));
	let pagedRows = $derived(filteredRows.slice((safePage - 1) * perPage, safePage * perPage));

	// Deduplicate keys per render so Svelte's keyed {#each} can never throw each_key_duplicate
	let pagedItems = $derived.by(() => {
		const counts = new Map<string, number>();
		return pagedRows.map((row) => {
			const raw = String(rowKey(row) ?? '');
			const n = (counts.get(raw) ?? 0) + 1;
			counts.set(raw, n);
			const uniqueKey = n === 1 ? raw : `${raw}__dup#${n}`;
			return { row, key: raw, uniqueKey };
		});
	});

	let pageRowKeys = $derived(Array.from(new Set(pagedItems.map((i) => i.key))));
	let allPageSelected = $derived(
		pageRowKeys.length > 0 && pageRowKeys.every((k) => selectedKeys.includes(k))
	);

	function toggleSort(key: string) {
		if (sortCol === key) {
			userSortDir = sortDir === 'asc' ? 'desc' : 'asc';
		} else {
			userSortCol = key;
			userSortDir = 'asc';
		}
	}

	function toggleSelectAll() {
		if (allPageSelected) {
			selectedKeys = selectedKeys.filter((k) => !pageRowKeys.includes(k));
		} else {
			const merged = new Set([...selectedKeys, ...pageRowKeys]);
			selectedKeys = Array.from(merged);
		}
	}

	function toggleSelectRow(key: string) {
		if (selectedKeys.includes(key)) {
			selectedKeys = selectedKeys.filter((k) => k !== key);
		} else {
			selectedKeys = [...selectedKeys, key];
		}
	}

	function clearSelection() {
		selectedKeys = [];
	}

	$effect(() => {
		query;
		activeFacet;
		currentPage = 1;
	});
</script>

<div class="card overflow-hidden">
	<!-- Toolbar -->
	<div
		class="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3"
		style="border-color: var(--border);"
	>
		<div class="flex min-w-0 flex-1 flex-wrap items-center gap-2">
			<div class="relative w-full sm:w-64">
				<Search
					class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2"
					style="color: var(--text-muted);"
				/>
				<input
					type="search"
					class="input !pl-8 !pr-7"
					placeholder={searchPlaceholder}
					aria-label={searchPlaceholder}
					bind:value={query}
				/>
				{#if query}
					<button
						type="button"
						class="absolute right-2 top-1/2 -translate-y-1/2 rounded p-0.5"
						style="color: var(--text-muted);"
						aria-label="Clear search"
						onclick={() => (query = '')}
					>
						<X class="h-3.5 w-3.5" />
					</button>
				{/if}
			</div>

			{#if facets.length > 0}
				<div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter">
					<button
						type="button"
						class="rounded-full border px-2.5 py-1 text-xs font-medium transition-colors"
						style={activeFacet === ''
							? 'background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent);'
							: 'background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border);'}
						onclick={() => (activeFacet = '')}
					>
						All ({rows.length})
					</button>
					{#each facets as facet (facet.id)}
						{@const count = rows.filter(facet.predicate).length}
						<button
							type="button"
							class="rounded-full border px-2.5 py-1 text-xs font-medium transition-colors"
							style={activeFacet === facet.id
								? 'background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent);'
								: 'background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border);'}
							onclick={() => (activeFacet = activeFacet === facet.id ? '' : facet.id)}
						>
							{facet.label} ({count})
						</button>
					{/each}
				</div>
			{/if}
		</div>

		<div class="flex items-center gap-2">
			<span class="text-xs font-medium" style="color: var(--text-muted);">
				{filteredRows.length === rows.length
					? `${rows.length} total`
					: `${filteredRows.length} of ${rows.length}`}
			</span>
			{#if toolbarExtra}
				{@render toolbarExtra()}
			{/if}
		</div>
	</div>

	<!-- Bulk Action Bar -->
	{#if selectable && selectedKeys.length > 0 && bulkActions}
		<div
			class="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5"
			style="background: var(--accent-muted); border-color: var(--border);"
		>
			<div class="flex items-center gap-2 text-xs font-semibold" style="color: var(--accent-text);">
				<span>{selectedKeys.length} selected</span>
				<button type="button" class="underline" onclick={clearSelection}>Clear</button>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				{@render bulkActions(selectedKeys, clearSelection)}
			</div>
		</div>
	{/if}

	<!-- Table -->
	<div class="overflow-x-auto">
		<table class="w-full border-collapse text-left text-sm">
			<thead>
				<tr
					class="border-b text-xs font-semibold uppercase tracking-wider"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
				>
					{#if selectable}
						<th class="w-10 px-4 py-2.5">
							<input
								type="checkbox"
								aria-label="Select all on page"
								checked={allPageSelected}
								onchange={toggleSelectAll}
							/>
						</th>
					{/if}
					{#each columns as col (col.key)}
						<th
							class="px-4 py-2.5 {col.hideOnMobile ? 'hidden md:table-cell' : ''} {col.align ===
							'right'
								? 'text-right'
								: col.align === 'center'
									? 'text-center'
									: ''}"
						>
							{#if col.sortable}
								<button
									type="button"
									class="inline-flex items-center gap-1 font-semibold uppercase tracking-wider hover:opacity-80"
									onclick={() => toggleSort(col.key)}
								>
									<span>{col.label}</span>
									{#if sortCol === col.key}
										{#if sortDir === 'asc'}
											<ChevronUp class="h-3.5 w-3.5" />
										{:else}
											<ChevronDown class="h-3.5 w-3.5" />
										{/if}
									{/if}
								</button>
							{:else}
								{col.label}
							{/if}
						</th>
					{/each}
				</tr>
			</thead>
			<tbody class="divide-y" style="border-color: var(--border);">
				{#if loading}
					{#each Array.from({ length: 5 }) as _}
						<tr>
							<td colspan={columns.length + (selectable ? 1 : 0)} class="px-4 py-3">
								<div
									class="h-5 w-full animate-pulse rounded"
									style="background: var(--bg-raised);"
								></div>
							</td>
						</tr>
					{/each}
				{:else if pagedRows.length === 0}
					<tr>
						<td colspan={columns.length + (selectable ? 1 : 0)}>
							<EmptyState
								title={query || activeFacet ? 'No matching items' : emptyTitle}
								description={query || activeFacet
									? 'Try adjusting your search or clearing active filters.'
									: emptyDescription}
								action={query || activeFacet ? undefined : emptyAction}
							/>
						</td>
					</tr>
				{:else}
					{#each pagedItems as item (item.uniqueKey)}
						{@const k = item.key}
						<tr
							class="transition-colors hover:bg-[var(--bg-hover)]"
							style="border-color: var(--border);"
						>
							{#if selectable}
								<td class="w-10 px-4 py-2.5">
									<input
										type="checkbox"
										aria-label="Select row {k}"
										checked={selectedKeys.includes(k)}
										onchange={() => toggleSelectRow(k)}
									/>
								</td>
							{/if}
							{@render rowSnippet(item.row)}
						</tr>
					{/each}
				{/if}
			</tbody>
		</table>
	</div>

	<!-- Pagination (hidden when all filtered rows fit on 1 page) -->
	{#if !loading && (totalPages > 1 || safePage > 1)}
		<div
			class="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-2.5 text-xs"
			style="border-color: var(--border); background: var(--bg-raised); color: var(--text-muted);"
		>
			<div class="flex items-center gap-2">
				<span>Rows per page</span>
				<div class="w-20">
					<FilterableSelect
						size="sm"
						value={String(perPage)}
						options={perPageOptions}
						ariaLabel="Rows per page"
						onchange={(val) => {
							userPerPage = Number(val) || 25;
							currentPage = 1;
						}}
					/>
				</div>
			</div>

			<div class="flex items-center gap-2">
				<span>
					{(safePage - 1) * perPage + 1}–{Math.min(safePage * perPage, filteredRows.length)} of {filteredRows.length}
				</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary !px-2"
					aria-label="Previous page"
					disabled={safePage <= 1}
					onclick={() => (currentPage = Math.max(1, safePage - 1))}
				>
					<ChevronLeft class="h-3.5 w-3.5" />
				</button>
				<span class="font-mono">{safePage} / {totalPages}</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary !px-2"
					aria-label="Next page"
					disabled={safePage >= totalPages}
					onclick={() => (currentPage = Math.min(totalPages, safePage + 1))}
				>
					<ChevronRight class="h-3.5 w-3.5" />
				</button>
			</div>
		</div>
	{/if}
</div>
