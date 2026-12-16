<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ScrollText,
		Search,
		RefreshCw,
		ChevronLeft,
		ChevronRight,
		X,
		SlidersHorizontal,
		Eye
	} from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { formatDateTime } from '$lib/format';
	import {
		Badge,
		EmptyState,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		SlideOver
	} from '$lib/components';
	import type { SectionTabItem, SelectOption } from '$lib/components';
	import type { AuditEntry, AuditResponse } from '$lib/types';

	const ADMIN_TABS: SectionTabItem[] = [
		{ id: 'settings', label: 'Cluster Settings', href: '/settings' },
		{ id: 'users', label: 'Users & API Keys', href: '/users' },
		{ id: 'audit', label: 'Audit Log', href: '/audit' }
	];

	const RESULT_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All Results' },
		{ value: 'success', label: 'Success' },
		{ value: 'failed', label: 'Failed' }
	];

	const PAGE_SIZE_OPTIONS: SelectOption[] = [
		{ value: '25', label: '25 rows' },
		{ value: '50', label: '50 rows' },
		{ value: '100', label: '100 rows' }
	];

	let entries = $state<AuditEntry[]>([]);
	let total = $state(0);
	let limitStr = $state('50');
	let offset = $state(0);
	let loading = $state(true);

	// Filters
	let actor = $state('');
	let action = $state('');
	let resource = $state('');
	let result = $state('');
	let fromDate = $state('');
	let toDate = $state('');
	let showAdvancedFilters = $state(false);

	// Detail drawer
	let inspected = $state<AuditEntry | null>(null);

	let limit = $derived(Number(limitStr) || 50);

	async function loadAudit(resetOffset = false) {
		if (resetOffset) offset = 0;
		loading = true;
		try {
			const params = new URLSearchParams();
			if (actor.trim()) params.set('actor', actor.trim());
			if (action.trim()) params.set('action', action.trim());
			if (resource.trim()) params.set('resource', resource.trim());
			if (result) params.set('result', result);
			if (fromDate) params.set('from', new Date(fromDate).toISOString());
			if (toDate) params.set('to', new Date(toDate).toISOString());
			params.set('limit', String(limit));
			params.set('offset', String(offset));

			const resp = await api.get<AuditResponse>(`/api/v1/audit?${params.toString()}`);
			entries = resp.entries ?? [];
			total = resp.total ?? 0;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load audit log');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAudit(true);
	});

	function clearFilters() {
		actor = '';
		action = '';
		resource = '';
		result = '';
		fromDate = '';
		toDate = '';
		loadAudit(true);
	}

	let currentPage = $derived(Math.floor(offset / limit) + 1);
	let totalPages = $derived(Math.max(1, Math.ceil(total / limit)));
	let advancedFilterCount = $derived(
		[action, resource, fromDate, toDate].filter((v) => v.trim() !== '').length
	);
	let hasActiveFilters = $derived(
		Boolean(actor || action || resource || result || fromDate || toDate)
	);
</script>

<svelte:head>
	<title>Audit Log · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Settings & Access"
		subtitle="Persistent log of administrative sign-ins, configuration updates, and cluster operations."
	>
		{#snippet actions()}
			<button
				type="button"
				class="btn btn-secondary"
				disabled={loading}
				onclick={() => loadAudit(false)}
			>
				<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={ADMIN_TABS} activeId="audit" ariaLabel="Settings and Access sections" />

	<!-- Compact Filter Toolbar -->
	<form
		class="card space-y-3 p-4"
		onsubmit={(e) => {
			e.preventDefault();
			loadAudit(true);
		}}
	>
		<div class="flex flex-wrap items-center gap-2.5">
			<div class="relative min-w-[200px] flex-1">
				<Search
					class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2"
					style="color: var(--text-muted);"
				/>
				<label class="sr-only" for="af-actor">Filter by actor or key ID</label>
				<input
					id="af-actor"
					class="input !pl-8 font-mono text-xs"
					placeholder="Filter by actor username or key ID…"
					bind:value={actor}
				/>
			</div>

			<div class="w-40">
				<FilterableSelect
					id="af-result"
					ariaLabel="Filter by result"
					size="sm"
					options={RESULT_OPTIONS}
					bind:value={result}
					onchange={() => loadAudit(true)}
				/>
			</div>

			<button
				type="button"
				class="btn btn-sm btn-secondary"
				aria-expanded={showAdvancedFilters}
				onclick={() => (showAdvancedFilters = !showAdvancedFilters)}
			>
				<SlidersHorizontal class="h-3.5 w-3.5" />
				More Filters{advancedFilterCount > 0 ? ` (${advancedFilterCount})` : ''}
			</button>

			<button type="submit" class="btn btn-sm btn-primary">
				<Search class="h-3.5 w-3.5" />
				Search
			</button>

			{#if hasActiveFilters}
				<button type="button" class="btn btn-sm btn-ghost" onclick={clearFilters}>
					<X class="h-3.5 w-3.5" />
					Clear
				</button>
			{/if}

			<span class="ml-auto text-xs font-medium" style="color: var(--text-muted);">
				{total.toLocaleString()} event(s)
			</span>
		</div>

		{#if showAdvancedFilters}
			<div
				class="grid grid-cols-1 gap-3 border-t pt-3 sm:grid-cols-2 lg:grid-cols-4"
				style="border-color: var(--border);"
			>
				<div>
					<label class="label" for="af-action">Action</label>
					<input
						id="af-action"
						class="input font-mono text-xs"
						placeholder="PUT /api/v1/domains"
						bind:value={action}
					/>
				</div>
				<div>
					<label class="label" for="af-resource">Resource Path</label>
					<input
						id="af-resource"
						class="input font-mono text-xs"
						placeholder="/api/v1/waf"
						bind:value={resource}
					/>
				</div>
				<div>
					<label class="label" for="af-from">From (local time)</label>
					<input id="af-from" type="datetime-local" class="input text-xs" bind:value={fromDate} />
				</div>
				<div>
					<label class="label" for="af-to">To (local time)</label>
					<input id="af-to" type="datetime-local" class="input text-xs" bind:value={toDate} />
				</div>
			</div>
		{/if}
	</form>

	<!-- Table -->
	<div class="card overflow-hidden">
		<div class="overflow-x-auto">
			<table class="w-full border-collapse text-left text-xs">
				<thead>
					<tr
						class="border-b uppercase tracking-wider"
						style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
					>
						<th class="px-4 py-2.5">Timestamp</th>
						<th class="px-4 py-2.5">Actor</th>
						<th class="px-4 py-2.5">Action</th>
						<th class="hidden px-4 py-2.5 md:table-cell">Resource</th>
						<th class="px-4 py-2.5">Result</th>
						<th class="hidden px-4 py-2.5 lg:table-cell">Source IP</th>
						<th class="px-4 py-2.5 text-right">Inspect</th>
					</tr>
				</thead>
				<tbody class="divide-y" style="border-color: var(--border);">
					{#if loading}
						{#each [1, 2, 3, 4, 5] as _}
							<tr>
								<td colspan="7" class="px-4 py-3">
									<div class="h-4 animate-pulse rounded" style="background: var(--bg-raised);"></div>
								</td>
							</tr>
						{/each}
					{:else if entries.length === 0}
						<tr>
							<td colspan="7">
								<EmptyState
									title="No audit events found"
									description={hasActiveFilters
										? 'Try widening your date range or clearing filters.'
										: 'Administrative actions will appear here automatically.'}
								>
									{#snippet icon()}<ScrollText class="h-6 w-6" />{/snippet}
								</EmptyState>
							</td>
						</tr>
					{:else}
						{#each entries as entry, idx (entry.id ?? `${entry.timestamp}-${idx}`)}
							{@const actorName = entry.actor || entry.user || 'anonymous'}
							{@const okResult = entry.result === 'success'}
							<tr
								class="cursor-pointer transition-colors hover:bg-[var(--bg-hover)]"
								onclick={() => (inspected = entry)}
							>
								<td class="whitespace-nowrap px-4 py-2.5" style="color: var(--text-secondary);">
									{formatDateTime(entry.timestamp)}
								</td>
								<td class="px-4 py-2.5">
									<span class="font-mono font-semibold">{actorName}</span>
									{#if entry.key_id}
										<div class="font-mono text-[11px]" style="color: var(--text-muted);">
											key:{entry.key_id}
										</div>
									{/if}
								</td>
								<td class="px-4 py-2.5 font-mono">{entry.action}</td>
								<td
									class="hidden max-w-xs truncate px-4 py-2.5 font-mono md:table-cell"
									style="color: var(--text-secondary);"
								>
									{entry.resource || '—'}
								</td>
								<td class="px-4 py-2.5">
									<Badge variant={okResult ? 'success' : 'danger'} dot>
										{entry.result}
									</Badge>
								</td>
								<td class="hidden px-4 py-2.5 font-mono lg:table-cell" style="color: var(--text-muted);">
									{entry.source_ip || '—'}
								</td>
								<td class="px-4 py-2.5 text-right">
									<button
										type="button"
										class="btn btn-sm btn-ghost"
										aria-label="Inspect audit event"
										onclick={(e) => {
											e.stopPropagation();
											inspected = entry;
										}}
									>
										<Eye class="h-3.5 w-3.5" />
									</button>
								</td>
							</tr>
						{/each}
					{/if}
				</tbody>
			</table>
		</div>

		{#if !loading && totalPages > 1}
			<div
				class="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-2.5 text-xs"
				style="border-color: var(--border); background: var(--bg-raised); color: var(--text-muted);"
			>
				<div class="flex items-center gap-2">
					<span>Page size</span>
					<div class="w-28">
						<FilterableSelect
							ariaLabel="Audit rows per page"
							size="sm"
							options={PAGE_SIZE_OPTIONS}
							bind:value={limitStr}
							onchange={() => loadAudit(true)}
						/>
					</div>
				</div>

				<div class="flex items-center gap-2">
					<span>
						{offset + 1}–{Math.min(offset + entries.length, total)} of {total.toLocaleString()}
					</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary !px-2"
						aria-label="Previous page"
						disabled={offset <= 0}
						onclick={() => {
							offset = Math.max(0, offset - limit);
							loadAudit(false);
						}}
					>
						<ChevronLeft class="h-3.5 w-3.5" />
					</button>
					<span class="font-mono">{currentPage} / {totalPages}</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary !px-2"
						aria-label="Next page"
						disabled={offset + limit >= total}
						onclick={() => {
							offset += limit;
							loadAudit(false);
						}}
					>
						<ChevronRight class="h-3.5 w-3.5" />
					</button>
				</div>
			</div>
		{/if}
	</div>
</div>

<!-- Audit Event Detail SlideOver -->
<SlideOver
	open={Boolean(inspected)}
	title="Audit Event Details"
	subtitle={inspected ? formatDateTime(inspected.timestamp) : ''}
	onClose={() => (inspected = null)}
>
	{#if inspected}
		<dl class="space-y-3 text-xs">
			<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
				<dt style="color: var(--text-muted);">Result</dt>
				<dd>
					<Badge variant={inspected.result === 'success' ? 'success' : 'danger'} dot>
						{inspected.result}
					</Badge>
				</dd>
			</div>
			<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
				<dt style="color: var(--text-muted);">Actor</dt>
				<dd class="font-mono font-semibold">{inspected.actor || inspected.user || 'anonymous'}</dd>
			</div>
			{#if inspected.key_id}
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">API Key ID</dt>
					<dd class="font-mono">{inspected.key_id}</dd>
				</div>
			{/if}
			<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
				<dt style="color: var(--text-muted);">Source IP</dt>
				<dd class="font-mono">{inspected.source_ip || '—'}</dd>
			</div>
			<div class="border-b pb-2" style="border-color: var(--border);">
				<dt class="mb-1" style="color: var(--text-muted);">Action</dt>
				<dd class="break-all font-mono font-semibold">{inspected.action}</dd>
			</div>
			<div class="border-b pb-2" style="border-color: var(--border);">
				<dt class="mb-1" style="color: var(--text-muted);">Resource</dt>
				<dd class="break-all font-mono">{inspected.resource || '—'}</dd>
			</div>
			{#if inspected.detail}
				<div>
					<dt class="mb-1" style="color: var(--text-muted);">Detail</dt>
					<dd
						class="break-all rounded-lg border p-2.5 font-mono"
						style="background: var(--bg-inset); border-color: var(--border);"
					>
						{inspected.detail}
					</dd>
				</div>
			{/if}
		</dl>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (inspected = null)}>
			Close
		</button>
	{/snippet}
</SlideOver>
