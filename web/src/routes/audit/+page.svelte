<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ScrollText,
		Search,
		RefreshCw,
		ChevronLeft,
		ChevronRight,
		X
	} from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { formatDateTime } from '$lib/format';
	import { Badge, EmptyState } from '$lib/components';
	import type { AuditEntry, AuditResponse } from '$lib/types';

	let entries = $state<AuditEntry[]>([]);
	let total = $state(0);
	let limit = $state(50);
	let offset = $state(0);
	let loading = $state(true);

	// Filters
	let actor = $state('');
	let action = $state('');
	let resource = $state('');
	let result = $state<'' | 'success' | 'failed'>('');
	let fromDate = $state('');
	let toDate = $state('');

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
	let hasActiveFilters = $derived(
		Boolean(actor || action || resource || result || fromDate || toDate)
	);
</script>

<svelte:head>
	<title>Audit Log · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Audit Log</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Persistent, tamper-evident log of administrative logins, CRUD mutations, and cluster operations.
			</p>
		</div>
		<button type="button" class="btn btn-secondary" disabled={loading} onclick={() => loadAudit(false)}>
			<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
			Refresh
		</button>
	</div>

	<!-- Filter Bar -->
	<form
		class="card p-4 space-y-3"
		onsubmit={(e) => {
			e.preventDefault();
			loadAudit(true);
		}}
	>
		<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
			<div>
				<label class="label" for="af-actor">Actor / Key ID</label>
				<input
					id="af-actor"
					class="input font-mono text-xs"
					placeholder="admin or key_..."
					bind:value={actor}
				/>
			</div>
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
				<label class="label" for="af-resource">Resource</label>
				<input
					id="af-resource"
					class="input font-mono text-xs"
					placeholder="/api/v1/waf"
					bind:value={resource}
				/>
			</div>
			<div>
				<label class="label" for="af-result">Result</label>
				<select id="af-result" class="select text-xs" bind:value={result}>
					<option value="">All results</option>
					<option value="success">Success</option>
					<option value="failed">Failed</option>
				</select>
			</div>
			<div>
				<label class="label" for="af-from">From (local)</label>
				<input id="af-from" type="datetime-local" class="input text-xs" bind:value={fromDate} />
			</div>
			<div>
				<label class="label" for="af-to">To (local)</label>
				<input id="af-to" type="datetime-local" class="input text-xs" bind:value={toDate} />
			</div>
		</div>

		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="flex items-center gap-2">
				<button type="submit" class="btn btn-sm btn-primary">
					<Search class="h-3.5 w-3.5" />
					Apply Filters
				</button>
				{#if hasActiveFilters}
					<button type="button" class="btn btn-sm btn-ghost" onclick={clearFilters}>
						<X class="h-3.5 w-3.5" />
						Clear Filters
					</button>
				{/if}
			</div>
			<span class="text-xs font-medium" style="color: var(--text-muted);">
				{total.toLocaleString()} matching event(s)
			</span>
		</div>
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
						<th class="hidden px-4 py-2.5 xl:table-cell">Detail</th>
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
										: 'Admin actions will appear here automatically.'}
								>
									{#snippet icon()}<ScrollText class="h-6 w-6" />{/snippet}
								</EmptyState>
							</td>
						</tr>
					{:else}
						{#each entries as entry, idx (entry.id ?? `${entry.timestamp}-${idx}`)}
							{@const actorName = entry.actor || entry.user || 'anonymous'}
							{@const okResult = entry.result === 'success'}
							<tr class="hover:bg-[var(--bg-hover)]">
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
								<td class="hidden max-w-xs truncate px-4 py-2.5 font-mono md:table-cell" style="color: var(--text-secondary);">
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
								<td class="hidden px-4 py-2.5 xl:table-cell" style="color: var(--text-muted);">
									{entry.detail || '—'}
								</td>
							</tr>
						{/each}
					{/if}
				</tbody>
			</table>
		</div>

		{#if !loading && total > 0}
			<div
				class="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-2.5 text-xs"
				style="border-color: var(--border); background: var(--bg-raised); color: var(--text-muted);"
			>
				<div class="flex items-center gap-2">
					<span>Page size</span>
					<select
						class="select !w-auto !py-1 !text-xs"
						aria-label="Audit rows per page"
						value={limit}
						onchange={(e) => {
							limit = Number((e.currentTarget as HTMLSelectElement).value);
							loadAudit(true);
						}}
					>
						<option value={25}>25</option>
						<option value={50}>50</option>
						<option value={100}>100</option>
					</select>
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
