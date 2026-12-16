<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Save, Trash2, Search, Eye, RefreshCw, ShieldAlert } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime } from '$lib/format';
	import {
		Badge,
		ByteInput,
		DirtyGuard,
		FilterableMultiSelect,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		SlideOver,
		ToggleSwitch
	} from '$lib/components';
	import type { SectionTabItem, SelectOption } from '$lib/components';
	import type { EdgeNode } from '$lib/types';

	const REPL_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All Nodes (all)', description: 'Replicate objects across every selected node' },
		{ value: 'two', label: 'Two Copies (two)', description: 'Maintain at least 2 durable copies' },
		{ value: 'one', label: 'Single Copy (one)', description: 'Store 1 copy with no replication' }
	];

	interface BucketDetail {
		id: string;
		name: string;
		backend_type: string;
		node_ids?: string[];
		url?: string;
		endpoint?: string;
		bucket?: string;
		region?: string;
		access_key_id?: string;
		has_secret?: boolean;
		kek_hint?: string;
		path_style?: boolean;
		replication?: { level?: string; min_copies?: number };
		max_object_bytes?: number;
		created_at?: string;
		updated_at?: string;
	}

	interface ObjectItem {
		key: string;
		bucket_id?: string;
		size: number;
		content_type?: string;
		etag?: string;
		content_hash?: string;
		created_at?: string;
		updated_at?: string;
		custom_metadata?: Record<string, string>;
	}

	let bucketId = $derived(decodeURIComponent(page.params.id ?? ''));
	let bucket = $state<BucketDetail | null>(null);
	let edges = $state<EdgeNode[]>([]);
	let loading = $state(true);
	let notFound = $state(false);
	let saving = $state(false);
	let activeTab = $state<'objects' | 'config'>('objects');

	// Config form state
	let bName = $state('');
	let bNodeIds = $state<string[]>([]);
	let bReplLevel = $state('two');
	let bMinCopies = $state(2);
	let bMaxObjectBytes = $state(0);
	let bUrl = $state('');
	let bEndpoint = $state('');
	let bRemoteBucket = $state('');
	let bRegion = $state('');
	let bPathStyle = $state(false);
	let bAccessKeyId = $state('');
	let bNewSecret = $state('');
	let bKekHint = $state('');
	let initialSnapshot = $state('');

	// Object Inspector state (STRICTLY Read + Delete only)
	let objects = $state<ObjectItem[]>([]);
	let nextCursor = $state('');
	let prefixFilter = $state('');
	let loadingObjects = $state(false);
	let inspected = $state<ObjectItem | null>(null);
	let inspectingLoading = $state(false);

	let nodeOptions = $derived<SelectOption[]>(
		Array.from(new Set([...edges.map((e) => e.id), ...bNodeIds])).map((id) => {
			const edge = edges.find((e) => e.id === id);
			return {
				value: id,
				label: id,
				description: edge ? [edge.location, edge.country].filter(Boolean).join(' · ') : undefined
			};
		})
	);

	let detailTabs = $derived<SectionTabItem[]>([
		{ id: 'objects', label: 'Object Inspector (Read & Delete)', badge: objects.length || undefined },
		{ id: 'config', label: 'Bucket Settings' }
	]);

	function buildUpdatePayload() {
		const payload: Record<string, unknown> = {
			name: bName.trim(),
			max_object_bytes: Number(bMaxObjectBytes) || 0,
			replication: {
				level: bReplLevel,
				min_copies: Number(bMinCopies) || 1
			}
		};
		if (bucket?.backend_type === 'internal') {
			payload.node_ids = bNodeIds;
		} else if (bucket?.backend_type === 'webdav') {
			payload.url = bUrl.trim();
			payload.access_key_id = bAccessKeyId.trim();
			payload.kek_hint = bKekHint.trim();
			if (bNewSecret) payload.secret = bNewSecret;
		} else if (bucket?.backend_type === 's3') {
			payload.endpoint = bEndpoint.trim();
			payload.bucket = bRemoteBucket.trim();
			payload.region = bRegion.trim();
			payload.path_style = bPathStyle;
			payload.access_key_id = bAccessKeyId.trim();
			payload.kek_hint = bKekHint.trim();
			if (bNewSecret) payload.secret = bNewSecret;
		}
		return payload;
	}

	let dirty = $derived(
		initialSnapshot !== '' && JSON.stringify(buildUpdatePayload()) !== initialSnapshot
	);

	function applyBucket(b: BucketDetail) {
		bucket = b;
		bName = b.name ?? '';
		bNodeIds = [...(b.node_ids ?? [])];
		bReplLevel = b.replication?.level || 'two';
		bMinCopies = b.replication?.min_copies ?? 1;
		bMaxObjectBytes = b.max_object_bytes ?? 0;
		bUrl = b.url ?? '';
		bEndpoint = b.endpoint ?? '';
		bRemoteBucket = b.bucket ?? '';
		bRegion = b.region ?? '';
		bPathStyle = Boolean(b.path_style);
		bAccessKeyId = b.access_key_id ?? '';
		bNewSecret = '';
		bKekHint = b.kek_hint ?? '';
		initialSnapshot = JSON.stringify(buildUpdatePayload());
	}

	async function loadBucket() {
		loading = true;
		notFound = false;
		try {
			const [b, edgeList] = await Promise.all([
				api.get<BucketDetail>(`/api/v1/quasar/buckets/${enc(bucketId)}`),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[])
			]);
			edges = edgeList ?? [];
			applyBucket(b);
			await loadObjects(true);
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				notFound = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load bucket');
			}
		} finally {
			loading = false;
		}
	}

	async function loadObjects(reset = true) {
		loadingObjects = true;
		try {
			const params = new URLSearchParams();
			if (prefixFilter.trim()) params.set('prefix', prefixFilter.trim());
			if (!reset && nextCursor) params.set('cursor', nextCursor);
			params.set('limit', '50');
			const resp = await api.get<{ objects: ObjectItem[]; next_cursor?: string }>(
				`/api/v1/quasar/buckets/${enc(bucketId)}/objects?${params.toString()}`
			);
			objects = reset ? (resp.objects ?? []) : [...objects, ...(resp.objects ?? [])];
			nextCursor = resp.next_cursor ?? '';
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to list objects');
		} finally {
			loadingObjects = false;
		}
	}

	onMount(() => {
		loadBucket();
	});

	async function inspectObject(obj: ObjectItem) {
		inspected = obj;
		inspectingLoading = true;
		try {
			const encodedKey = obj.key
				.split('/')
				.map((s) => encodeURIComponent(s))
				.join('/');
			inspected = await api.get<ObjectItem>(
				`/api/v1/quasar/buckets/${enc(bucketId)}/objects/${encodedKey}`
			);
		} catch {
			// keep list summary if detail lookup fails
		} finally {
			inspectingLoading = false;
		}
	}

	async function handleDeleteObject(obj: ObjectItem) {
		const ok = await confirmStore.ask({
			title: `Delete object "${obj.key}"?`,
			message: `Permanently delete ${obj.key} (${formatBytes(obj.size)}) from bucket "${bucketId}"?`,
			confirmLabel: 'Delete Object',
			danger: true
		});
		if (!ok) return;

		try {
			const encodedKey = obj.key
				.split('/')
				.map((s) => encodeURIComponent(s))
				.join('/');
			await api.del(`/api/v1/quasar/buckets/${enc(bucketId)}/objects/${encodedKey}`);
			toastStore.success(`Deleted object "${obj.key}".`);
			if (inspected?.key === obj.key) inspected = null;
			await loadObjects(true);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete object');
		}
	}

	async function handleSaveBucket() {
		saving = true;
		try {
			const updated = await api.put<BucketDetail>(
				`/api/v1/quasar/buckets/${enc(bucketId)}`,
				buildUpdatePayload()
			);
			applyBucket(updated);
			toastStore.success(`Storage bucket "${bucketId}" updated.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update bucket');
		} finally {
			saving = false;
		}
	}

	async function handleDeleteBucket() {
		const ok = await confirmStore.ask({
			title: `Delete bucket "${bucketId}"?`,
			message: 'This removes the bucket configuration from the cluster.',
			confirmLabel: 'Delete Bucket',
			danger: true,
			requireText: bucketId
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/quasar/buckets/${enc(bucketId)}`);
			initialSnapshot = '';
			toastStore.success(`Deleted bucket "${bucketId}".`);
			await goto('/quasar');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete bucket');
		}
	}
</script>

<svelte:head>
	<title>{bucketId} · Object Storage · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title={bucketId}
		monoTitle
		subtitle="{bucket?.name || 'Object Storage Bucket'} · Created {formatDateTime(bucket?.created_at)}"
		breadcrumbs={[
			{ label: 'Object Storage', href: '/quasar' },
			{ label: bucketId }
		]}
	>
		{#snippet badges()}
			{#if bucket}
				<Badge variant="neutral" mono>{bucket.backend_type}</Badge>
			{/if}
		{/snippet}
		{#snippet actions()}
			{#if authStore.isAdmin && bucket}
				<button type="button" class="btn btn-danger-ghost" onclick={handleDeleteBucket}>
					<Trash2 class="h-4 w-4" />
					Delete Bucket
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="card p-6">
			<div class="h-40 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound || !bucket}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">Bucket "{bucketId}" was not found.</p>
			<a href="/quasar" class="btn btn-secondary mt-4">Back to Object Storage</a>
		</div>
	{:else}
		<SectionTabs
			tabs={detailTabs}
			activeId={activeTab}
			ariaLabel="Bucket workspace tabs"
			onSelect={(id) => (activeTab = id as typeof activeTab)}
		/>

		{#if activeTab === 'objects'}
			<div
				class="flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs"
				style="border-color: var(--border); background: var(--bg-raised); color: var(--text-secondary);"
			>
				<ShieldAlert class="h-4 w-4 shrink-0" style="color: var(--accent-text);" />
				<span>
					Data-plane safety mode: Objects can be inspected and deleted here, but cannot be uploaded or created from the Admin UI.
				</span>
			</div>

			<div class="card overflow-hidden">
				<form
					class="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3"
					style="border-color: var(--border);"
					onsubmit={(e) => {
						e.preventDefault();
						loadObjects(true);
					}}
				>
					<div class="flex min-w-0 flex-1 items-center gap-2">
						<div class="relative w-full max-w-sm">
							<Search
								class="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2"
								style="color: var(--text-muted);"
							/>
							<label class="sr-only" for="obj-prefix">Filter by key prefix</label>
							<input
								id="obj-prefix"
								class="input !pl-8 font-mono text-xs"
								placeholder="Filter by key prefix (e.g. uploads/2026/)…"
								bind:value={prefixFilter}
							/>
						</div>
						<button type="submit" class="btn btn-sm btn-secondary">Filter</button>
					</div>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						disabled={loadingObjects}
						onclick={() => loadObjects(true)}
					>
						<RefreshCw class="h-3.5 w-3.5 {loadingObjects ? 'animate-spin' : ''}" />
						Refresh
					</button>
				</form>

				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-sm">
						<thead>
							<tr
								class="border-b text-xs uppercase tracking-wider"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2.5">Object Key</th>
								<th class="px-4 py-2.5">Content-Type</th>
								<th class="px-4 py-2.5 text-right">Size</th>
								<th class="hidden px-4 py-2.5 md:table-cell">Hash / ETag</th>
								<th class="hidden px-4 py-2.5 md:table-cell">Created</th>
								<th class="px-4 py-2.5 text-right">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#if loadingObjects && objects.length === 0}
								<tr>
									<td colspan="6" class="px-4 py-6 text-center text-xs" style="color: var(--text-muted);">
										Loading objects…
									</td>
								</tr>
							{:else if objects.length === 0}
								<tr>
									<td colspan="6" class="px-4 py-8 text-center text-sm" style="color: var(--text-muted);">
										No objects found{prefixFilter ? ` matching prefix "${prefixFilter}"` : ''}.
									</td>
								</tr>
							{:else}
								{#each objects as obj, idx (`${obj.key}-${idx}`)}
									<tr class="hover:bg-[var(--bg-hover)]">
										<td class="px-4 py-2.5 font-mono text-xs font-medium">{obj.key}</td>
										<td class="px-4 py-2.5 text-xs" style="color: var(--text-secondary);">
											{obj.content_type || '—'}
										</td>
										<td class="px-4 py-2.5 text-right font-mono text-xs">
											{formatBytes(obj.size)}
										</td>
										<td class="hidden px-4 py-2.5 font-mono text-xs md:table-cell" style="color: var(--text-muted);">
											{(obj.content_hash || obj.etag || '—').slice(0, 18)}
										</td>
										<td class="hidden px-4 py-2.5 text-xs md:table-cell" style="color: var(--text-muted);">
											{formatDateTime(obj.created_at)}
										</td>
										<td class="px-4 py-2.5 text-right">
											<div class="inline-flex items-center gap-1">
												<button
													type="button"
													class="btn btn-sm btn-ghost"
													onclick={() => inspectObject(obj)}
												>
													<Eye class="h-3.5 w-3.5" />
													Inspect
												</button>
												{#if authStore.isAdmin}
													<button
														type="button"
														class="btn btn-sm btn-danger-ghost"
														aria-label="Delete object {obj.key}"
														onclick={() => handleDeleteObject(obj)}
													>
														<Trash2 class="h-3.5 w-3.5" />
													</button>
												{/if}
											</div>
										</td>
									</tr>
								{/each}
							{/if}
						</tbody>
					</table>
				</div>

				{#if nextCursor}
					<div class="border-t px-4 py-3 text-center" style="border-color: var(--border);">
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							disabled={loadingObjects}
							onclick={() => loadObjects(false)}
						>
							Load More Objects
						</button>
					</div>
				{/if}
			</div>
		{:else}
			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold">Bucket Configuration</h2>
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-primary"
							disabled={saving || !dirty}
							onclick={handleSaveBucket}
						>
							<Save class="h-3.5 w-3.5" />
							{saving ? 'Saving…' : 'Save Changes'}
						</button>
					{/if}
				</div>
				<div class="card-body space-y-4">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="bd-name">Display Name</label>
							<input id="bd-name" class="input" disabled={!authStore.isAdmin} bind:value={bName} />
						</div>
						<ByteInput
							id="bd-maxobj"
							label="Max Object Size"
							defaultUnit="MiB"
							allowZeroDefault
							disabled={!authStore.isAdmin}
							bind:value={bMaxObjectBytes}
						/>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="bd-repl">Replication Level</label>
							<FilterableSelect
								id="bd-repl"
								options={REPL_OPTIONS}
								disabled={!authStore.isAdmin}
								bind:value={bReplLevel}
							/>
						</div>
						<div>
							<label class="label" for="bd-minc">Minimum Copies</label>
							<input
								id="bd-minc"
								type="number"
								min="1"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								bind:value={bMinCopies}
							/>
						</div>
					</div>

					{#if bucket.backend_type === 'internal'}
						<div>
							<label class="label" for="bd-nodes">Assigned Edge Nodes</label>
							<FilterableMultiSelect
								id="bd-nodes"
								mono
								allowCustom
								placeholder="Select edge nodes (leave empty to use all nodes)…"
								options={nodeOptions}
								disabled={!authStore.isAdmin}
								bind:selected={bNodeIds}
							/>
						</div>
					{:else if bucket.backend_type === 'webdav'}
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div class="sm:col-span-2">
								<label class="label" for="bd-url">WebDAV URL</label>
								<input
									id="bd-url"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bUrl}
								/>
							</div>
							<div>
								<label class="label" for="bd-ak">Access Key / Username</label>
								<input
									id="bd-ak"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bAccessKeyId}
								/>
							</div>
							<div>
								<label class="label" for="bd-sec">
									Rotate Secret {bucket.has_secret ? '(leave blank to keep current)' : ''}
								</label>
								<input
									id="bd-sec"
									type="password"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bNewSecret}
								/>
							</div>
							<div>
								<label class="label" for="bd-kek">Key-Encryption-Key Hint</label>
								<input
									id="bd-kek"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bKekHint}
								/>
							</div>
						</div>
					{:else}
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
							<div>
								<label class="label" for="bd-ep">S3 Endpoint</label>
								<input
									id="bd-ep"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bEndpoint}
								/>
							</div>
							<div>
								<label class="label" for="bd-rb">Remote Bucket</label>
								<input
									id="bd-rb"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bRemoteBucket}
								/>
							</div>
							<div>
								<label class="label" for="bd-reg">Region</label>
								<input
									id="bd-reg"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bRegion}
								/>
							</div>
							<div>
								<label class="label" for="bd-s3-ak">Access Key ID</label>
								<input
									id="bd-s3-ak"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bAccessKeyId}
								/>
							</div>
							<div>
								<label class="label" for="bd-s3-sec">
									Rotate Secret {bucket.has_secret ? '(leave blank to keep current)' : ''}
								</label>
								<input
									id="bd-s3-sec"
									type="password"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bNewSecret}
								/>
							</div>
							<div>
								<label class="label" for="bd-s3-kek">Key-Encryption-Key Hint</label>
								<input
									id="bd-s3-kek"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={bKekHint}
								/>
							</div>
						</div>
						<ToggleSwitch
							label="Use Path-Style S3 URLs"
							description="Send bucket names in the URL path instead of the subdomain."
							disabled={!authStore.isAdmin}
							compact
							bind:checked={bPathStyle}
						/>
					{/if}
				</div>
			</div>

			<DirtyGuard
				{dirty}
				{saving}
				onSave={handleSaveBucket}
				onReset={() => bucket && applyBucket(bucket)}
			/>
		{/if}
	{/if}
</div>

<SlideOver
	open={Boolean(inspected)}
	title="Object Metadata"
	subtitle={inspected?.key ?? ''}
	onClose={() => (inspected = null)}
>
	{#if inspected}
		<div class="space-y-4 text-sm">
			{#if inspectingLoading}
				<div class="text-xs" style="color: var(--text-muted);">Refreshing metadata…</div>
			{/if}

			<dl class="space-y-2.5 text-xs">
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Key</dt>
					<dd class="break-all text-right font-mono font-semibold">{inspected.key}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Size</dt>
					<dd class="font-mono">{formatBytes(inspected.size)} ({inspected.size.toLocaleString()} B)</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Content-Type</dt>
					<dd class="font-mono">{inspected.content_type || '—'}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">ETag</dt>
					<dd class="break-all font-mono">{inspected.etag || '—'}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Content Hash</dt>
					<dd class="break-all text-right font-mono">{inspected.content_hash || '—'}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Created At</dt>
					<dd>{formatDateTime(inspected.created_at)}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Updated At</dt>
					<dd>{formatDateTime(inspected.updated_at)}</dd>
				</div>
			</dl>

			{#if inspected.custom_metadata && Object.keys(inspected.custom_metadata).length > 0}
				<div>
					<h3 class="label">Custom Metadata</h3>
					<pre
						class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
						style="background: var(--bg-inset); border-color: var(--border);"
					>{JSON.stringify(inspected.custom_metadata, null, 2)}</pre>
				</div>
			{/if}
		</div>
	{/if}

	{#snippet footer()}
		{#if authStore.isAdmin && inspected}
			<button
				type="button"
				class="btn btn-danger"
				onclick={() => inspected && handleDeleteObject(inspected)}
			>
				<Trash2 class="h-4 w-4" />
				Delete Object
			</button>
		{/if}
		<button type="button" class="btn btn-secondary" onclick={() => (inspected = null)}>
			Close
		</button>
	{/snippet}
</SlideOver>
