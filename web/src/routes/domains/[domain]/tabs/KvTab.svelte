<script lang="ts">
	import { onMount } from 'svelte';
	import { Trash2, Eye, RefreshCw, Search, HardDrive, Share2 } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime } from '$lib/format';
	import { Badge, EmptyState, SectionTabs, SlideOver, type SectionTabItem } from '$lib/components';
	import type { PlasmaKeyDetail, PlasmaKeyItem, SparkKeyDetail, SparkKeyItem } from '$lib/types';

	interface Props {
		domainName: string;
	}

	let { domainName }: Props = $props();

	let activeStore = $state<'spark' | 'plasma'>('spark');
	let sparkKeys = $state<SparkKeyItem[]>([]);
	let plasmaKeys = $state<PlasmaKeyItem[]>([]);
	let sparkLoading = $state(true);
	let plasmaLoading = $state(true);
	let sparkQuery = $state('');
	let plasmaQuery = $state('');
	let sparkError = $state('');
	let plasmaError = $state('');

	let sparkDetail = $state<SparkKeyDetail | null>(null);
	let plasmaDetail = $state<PlasmaKeyDetail | null>(null);

	async function loadSpark() {
		sparkLoading = true;
		sparkError = '';
		try {
			const res = await api.get<SparkKeyItem[] | { keys?: SparkKeyItem[] }>(
				`/api/v1/domains/${enc(domainName)}/spark/keys`
			);
			sparkKeys = Array.isArray(res) ? res : (res?.keys ?? []);
		} catch (err) {
			sparkError = err instanceof ApiError ? err.message : 'Local Edge KV (Spark) unavailable.';
			sparkKeys = [];
		} finally {
			sparkLoading = false;
		}
	}

	async function loadPlasma() {
		plasmaLoading = true;
		plasmaError = '';
		try {
			const res = await api.get<PlasmaKeyItem[] | { keys?: PlasmaKeyItem[] }>(
				`/api/v1/domains/${enc(domainName)}/plasma/keys`
			);
			plasmaKeys = Array.isArray(res) ? res : (res?.keys ?? []);
		} catch (err) {
			plasmaError = err instanceof ApiError ? err.message : 'Global Synced KV (Plasma) unavailable.';
			plasmaKeys = [];
		} finally {
			plasmaLoading = false;
		}
	}

	onMount(() => {
		loadSpark();
		loadPlasma();
	});

	let filteredSpark = $derived(
		sparkKeys.filter((k) => !sparkQuery.trim() || k.key.toLowerCase().includes(sparkQuery.trim().toLowerCase()))
	);
	let filteredPlasma = $derived(
		plasmaKeys.filter((k) => !plasmaQuery.trim() || k.key.toLowerCase().includes(plasmaQuery.trim().toLowerCase()))
	);

	let storeTabs = $derived<SectionTabItem[]>([
		{ id: 'spark', label: 'Local Edge KV (Spark)', badge: sparkKeys.length },
		{ id: 'plasma', label: 'Global Synced KV (Plasma)', badge: plasmaKeys.length }
	]);

	async function inspectSpark(key: string) {
		try {
			sparkDetail = await api.get<SparkKeyDetail>(
				`/api/v1/domains/${enc(domainName)}/spark/keys/${enc(key)}`
			);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to inspect Spark key.');
		}
	}

	async function deleteSpark(key: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Local KV Key',
			message: `Delete local Spark key "${key}" from this edge node?`,
			confirmLabel: 'Delete Key',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/spark/keys/${enc(key)}`);
			toastStore.success(`Deleted Spark key "${key}".`);
			if (sparkDetail?.key === key) sparkDetail = null;
			await loadSpark();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete Spark key.');
		}
	}

	async function inspectPlasma(key: string) {
		try {
			plasmaDetail = await api.get<PlasmaKeyDetail>(
				`/api/v1/domains/${enc(domainName)}/plasma/keys/${enc(key)}`
			);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to inspect Plasma key.');
		}
	}

	async function deletePlasma(key: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Global Synced KV Key',
			message: `Delete cluster-synced Plasma key "${key}" across all edge nodes?`,
			confirmLabel: 'Delete Key',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/plasma/keys/${enc(key)}`);
			toastStore.success(`Deleted Plasma key "${key}".`);
			if (plasmaDetail?.key === key) plasmaDetail = null;
			await loadPlasma();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete Plasma key.');
		}
	}
</script>

<div class="space-y-4">
	<div
		class="rounded-xl border px-4 py-2.5 text-xs"
		style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
	>
		<strong>Edge KV Inspector (Read &amp; Delete only):</strong> Values are written at runtime by your Edge Functions (Flares) and Edge Rules (Aurora). Inspect keys, TTLs, and counters or clear stale entries below.
	</div>

	<div class="card overflow-hidden">
		<div class="px-4 pt-2">
			<SectionTabs
				tabs={storeTabs}
				activeId={activeStore}
				ariaLabel="Edge KV store type"
				onSelect={(id) => (activeStore = id as 'spark' | 'plasma')}
			/>
		</div>

		{#if activeStore === 'spark'}
			<div class="card-header">
				<div>
					<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
						<HardDrive class="h-4 w-4" style="color: var(--accent-text);" />
						<span>Local Edge KV (Spark)</span>
					</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Fast key-value entries stored locally on the serving edge node (not synced across nodes).
					</p>
				</div>
				<div class="flex items-center gap-2">
					<div class="relative w-52">
						<Search
							class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
							style="color: var(--text-muted);"
						/>
						<input
							type="search"
							class="input !py-1 !pl-8 !text-xs"
							placeholder="Filter Spark keys…"
							aria-label="Filter Spark keys"
							bind:value={sparkQuery}
						/>
					</div>
					<button type="button" class="btn btn-sm btn-secondary" onclick={loadSpark} disabled={sparkLoading}>
						<RefreshCw class="h-3.5 w-3.5 {sparkLoading ? 'animate-spin' : ''}" />
					</button>
				</div>
			</div>

			{#if sparkError}
				<div class="p-4 text-xs" style="color: var(--warning-text);">{sparkError}</div>
			{:else if !sparkLoading && filteredSpark.length === 0}
				<EmptyState
					title="No Local KV (Spark) keys"
					description="Keys written by Edge Functions to Spark KV on this node will appear here."
				/>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-sm">
						<thead>
							<tr
								class="border-b text-xs uppercase"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2">Key</th>
								<th class="px-4 py-2">Size</th>
								<th class="px-4 py-2">TTL Remaining</th>
								<th class="px-4 py-2 text-right">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each filteredSpark as item, idx (`${item.key}-${idx}`)}
								<tr class="hover:bg-[var(--bg-hover)]">
									<td class="px-4 py-2 font-mono text-xs" style="color: var(--text-primary);">{item.key}</td>
									<td class="px-4 py-2 font-mono text-xs" style="color: var(--text-secondary);">
										{formatBytes(item.value_size)}
									</td>
									<td class="px-4 py-2 font-mono text-xs" style="color: var(--text-secondary);">
										{item.ttl_remaining > 0 ? `${item.ttl_remaining}s` : 'No expiry'}
									</td>
									<td class="px-4 py-2 text-right">
										<div class="inline-flex items-center gap-1">
											<button type="button" class="btn btn-sm btn-secondary" onclick={() => inspectSpark(item.key)}>
												<Eye class="h-3.5 w-3.5" /> Inspect
											</button>
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost"
												aria-label="Delete Spark key {item.key}"
												onclick={() => deleteSpark(item.key)}
											>
												<Trash2 class="h-3.5 w-3.5" />
											</button>
										</div>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{:else}
			<div class="card-header">
				<div>
					<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
						<Share2 class="h-4 w-4" style="color: var(--success-text);" />
						<span>Global Synced KV (Plasma)</span>
					</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Eventually-consistent values and distributed counters automatically synced across all edge nodes.
					</p>
				</div>
				<div class="flex items-center gap-2">
					<div class="relative w-52">
						<Search
							class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
							style="color: var(--text-muted);"
						/>
						<input
							type="search"
							class="input !py-1 !pl-8 !text-xs"
							placeholder="Filter Plasma keys…"
							aria-label="Filter Plasma keys"
							bind:value={plasmaQuery}
						/>
					</div>
					<button type="button" class="btn btn-sm btn-secondary" onclick={loadPlasma} disabled={plasmaLoading}>
						<RefreshCw class="h-3.5 w-3.5 {plasmaLoading ? 'animate-spin' : ''}" />
					</button>
				</div>
			</div>

			{#if plasmaError}
				<div class="p-4 text-xs" style="color: var(--warning-text);">{plasmaError}</div>
			{:else if !plasmaLoading && filteredPlasma.length === 0}
				<EmptyState
					title="No Global Synced KV (Plasma) keys"
					description="Keys and counters written to Plasma KV by your Edge Functions will replicate here."
				/>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-sm">
						<thead>
							<tr
								class="border-b text-xs uppercase"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2">Key</th>
								<th class="px-4 py-2 text-right">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each filteredPlasma as item, idx (`${item.key}-${idx}`)}
								<tr class="hover:bg-[var(--bg-hover)]">
									<td class="px-4 py-2 font-mono text-xs" style="color: var(--text-primary);">{item.key}</td>
									<td class="px-4 py-2 text-right">
										<div class="inline-flex items-center gap-1">
											<button type="button" class="btn btn-sm btn-secondary" onclick={() => inspectPlasma(item.key)}>
												<Eye class="h-3.5 w-3.5" /> Inspect
											</button>
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost"
												aria-label="Delete Plasma key {item.key}"
												onclick={() => deletePlasma(item.key)}
											>
												<Trash2 class="h-3.5 w-3.5" />
											</button>
										</div>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/if}
	</div>
</div>

<!-- Spark Detail SlideOver -->
<SlideOver
	open={sparkDetail !== null}
	title={sparkDetail?.key ?? 'Local KV Key'}
	subtitle="Local Edge KV (Spark) entry — read-only"
	onClose={() => (sparkDetail = null)}
>
	{#if sparkDetail}
		<div class="space-y-4">
			<div class="flex flex-wrap gap-2">
				<Badge variant="neutral" mono>Size: {formatBytes(sparkDetail.value_size)}</Badge>
				<Badge variant="neutral" mono>
					TTL: {sparkDetail.ttl_remaining > 0 ? `${sparkDetail.ttl_remaining}s` : 'None'}
				</Badge>
			</div>
			<div>
				<span class="label">Value</span>
				<pre
					class="max-h-96 overflow-auto rounded-lg border p-3 font-mono text-xs whitespace-pre-wrap break-all"
					style="background: var(--bg-inset); border-color: var(--border); color: var(--text-primary);"
				>{sparkDetail.value}</pre>
			</div>
		</div>
	{/if}
	{#snippet footer()}
		{#if sparkDetail}
			<button
				type="button"
				class="btn btn-sm btn-danger"
				onclick={() => sparkDetail && deleteSpark(sparkDetail.key)}
			>
				<Trash2 class="h-3.5 w-3.5" /> Delete Key
			</button>
		{/if}
		<button type="button" class="btn btn-sm btn-secondary" onclick={() => (sparkDetail = null)}>
			Close
		</button>
	{/snippet}
</SlideOver>

<!-- Plasma Detail SlideOver -->
<SlideOver
	open={plasmaDetail !== null}
	title={plasmaDetail?.key ?? 'Global KV Key'}
	subtitle="Global Synced KV (Plasma) entry — read-only"
	onClose={() => (plasmaDetail = null)}
>
	{#if plasmaDetail}
		<div class="space-y-4">
			<div class="flex flex-wrap gap-2">
				<Badge variant="primary" mono>Type: {plasmaDetail.type}</Badge>
				{#if plasmaDetail.base_node}
					<Badge variant="neutral" mono>Origin Node: {plasmaDetail.base_node}</Badge>
				{/if}
				{#if plasmaDetail.updated_at}
					<Badge variant="neutral">Updated: {formatDateTime(plasmaDetail.updated_at)}</Badge>
				{/if}
			</div>

			{#if plasmaDetail.counter_value !== undefined}
				<div>
					<span class="label">Counter Value</span>
					<div class="font-mono text-2xl font-bold" style="color: var(--text-primary);">
						{plasmaDetail.counter_value}
					</div>
				</div>
			{/if}

			{#if plasmaDetail.value !== undefined}
				<div>
					<span class="label">Value</span>
					<pre
						class="max-h-96 overflow-auto rounded-lg border p-3 font-mono text-xs whitespace-pre-wrap break-all"
						style="background: var(--bg-inset); border-color: var(--border); color: var(--text-primary);"
					>{plasmaDetail.value}</pre>
				</div>
			{/if}

			{#if plasmaDetail.p_counters || plasmaDetail.n_counters}
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<span class="label">Increment Counters (P)</span>
						<pre
							class="rounded-lg border p-2.5 font-mono text-xs"
							style="background: var(--bg-inset); border-color: var(--border);"
						>{JSON.stringify(plasmaDetail.p_counters ?? {}, null, 2)}</pre>
					</div>
					<div>
						<span class="label">Decrement Counters (N)</span>
						<pre
							class="rounded-lg border p-2.5 font-mono text-xs"
							style="background: var(--bg-inset); border-color: var(--border);"
						>{JSON.stringify(plasmaDetail.n_counters ?? {}, null, 2)}</pre>
					</div>
				</div>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		{#if plasmaDetail}
			<button
				type="button"
				class="btn btn-sm btn-danger"
				onclick={() => plasmaDetail && deletePlasma(plasmaDetail.key)}
			>
				<Trash2 class="h-3.5 w-3.5" /> Delete Key
			</button>
		{/if}
		<button type="button" class="btn btn-sm btn-secondary" onclick={() => (plasmaDetail = null)}>
			Close
		</button>
	{/snippet}
</SlideOver>
