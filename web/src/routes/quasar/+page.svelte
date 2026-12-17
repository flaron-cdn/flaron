<script lang="ts">
	import { onMount } from 'svelte';
	import { Database, Plus, Save, Trash2, ExternalLink, Settings2 } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DataTable,
		DurationInput,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		PageHeader,
		SectionTabs,
		SlideOver,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem, SelectOption } from '$lib/components';
	import type { EdgeNode, QuasarClusterConfig } from '$lib/types';

	const STORAGE_TABS: SectionTabItem[] = [
		{ id: 'quasar', label: 'Object Storage (Quasar)', href: '/quasar' },
		{ id: 'comet', label: 'Media Cache (Comet)', href: '/comet' }
	];

	interface BucketRow extends Record<string, unknown> {
		id: string;
		name: string;
		backend_type: 'internal' | 'webdav' | 's3' | string;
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

	const REPL_OPTIONS: SelectOption[] = [
		{ value: 'all', label: 'All Nodes (all)', description: 'Replicate objects across every selected node' },
		{ value: 'two', label: 'Two Copies (two)', description: 'Maintain at least 2 durable copies' },
		{ value: 'one', label: 'Single Copy (one)', description: 'Store 1 copy with no replication' }
	];

	let buckets = $state<BucketRow[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let loading = $state(true);
	let unavailable = $state(false);

	// Cluster config slide-over state
	let clusterDrawerOpen = $state(false);
	let clusterCfg = $state<QuasarClusterConfig | null>(null);
	let cfgReplLevel = $state('two');
	let cfgMaxUpload = $state(104_857_600);
	let cfgGcInterval = $state(3600);
	let savingCfg = $state(false);

	// Create bucket modal state
	let createOpen = $state(false);
	let createAdvOpen = $state(false);
	let savingBucket = $state(false);
	let formError = $state('');

	let bId = $state('');
	let bIdTouched = $state(false);
	let bName = $state('');
	let bBackend = $state<'internal' | 'webdav' | 's3'>('internal');
	let bNodeIds = $state<string[]>([]);
	let bReplLevel = $state('two');
	let bMinCopies = $state(2);
	let bMaxObjectBytes = $state(52_428_800);
	let bUrl = $state('');
	let bEndpoint = $state('');
	let bRemoteBucket = $state('');
	let bRegion = $state('us-east-1');
	let bPathStyle = $state(true);
	let bAccessKeyId = $state('');
	let bSecret = $state('');
	let bKekHint = $state('');

	let nodeOptions = $derived<SelectOption[]>(
		edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: [e.location, e.country].filter(Boolean).join(' · ') || undefined
		}))
	);

	function slugify(raw: string): string {
		return raw
			.toLowerCase()
			.replace(/[^a-z0-9-]+/g, '-')
			.replace(/^-+|-+$/g, '');
	}

	function applyClusterCfg(c: QuasarClusterConfig) {
		clusterCfg = c;
		cfgReplLevel = c.default_replication_level || 'two';
		cfgMaxUpload = c.max_upload_bytes ?? 104_857_600;
		cfgGcInterval = c.gc_interval_seconds ?? 3600;
	}

	async function loadAll() {
		loading = true;
		unavailable = false;
		try {
			const [bResp, cResp, edgeList] = await Promise.all([
				api.get<{ buckets: BucketRow[] } | BucketRow[]>('/api/v1/quasar/buckets'),
				api.get<QuasarClusterConfig>('/api/v1/quasar/config').catch(() => null),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[])
			]);
			buckets = Array.isArray(bResp) ? bResp : (bResp?.buckets ?? []);
			if (cResp) applyClusterCfg(cResp);
			edges = edgeList ?? [];
		} catch (err) {
			if (err instanceof ApiError && (err.status === 404 || err.status === 501 || err.status === 503)) {
				unavailable = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load storage buckets');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	async function handleSaveClusterConfig(e: SubmitEvent) {
		e.preventDefault();
		savingCfg = true;
		try {
			const updated = await api.put<QuasarClusterConfig>('/api/v1/quasar/config', {
				default_replication_level: cfgReplLevel,
				max_upload_bytes: Number(cfgMaxUpload) || 0,
				gc_interval_seconds: Number(cfgGcInterval) || 0
			});
			applyClusterCfg(updated);
			toastStore.success('Object storage cluster defaults saved.');
			clusterDrawerOpen = false;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save cluster defaults');
		} finally {
			savingCfg = false;
		}
	}

	function resetCreateForm() {
		bId = '';
		bIdTouched = false;
		bName = '';
		bBackend = 'internal';
		bNodeIds = [];
		bReplLevel = cfgReplLevel || 'two';
		bMinCopies = 2;
		bMaxObjectBytes = 52_428_800;
		bUrl = '';
		bEndpoint = '';
		bRemoteBucket = '';
		bRegion = 'us-east-1';
		bPathStyle = true;
		bAccessKeyId = '';
		bSecret = '';
		bKekHint = '';
		createAdvOpen = false;
		formError = '';
	}

	function openCreateModal() {
		resetCreateForm();
		createOpen = true;
	}

	async function handleCreateBucket(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const finalId = bId.trim() || slugify(bName);
		if (!finalId || !bName.trim()) {
			formError = 'Bucket name and ID are required.';
			return;
		}

		const payload: Record<string, unknown> = {
			id: finalId,
			name: bName.trim(),
			backend_type: bBackend,
			max_object_bytes: Number(bMaxObjectBytes) || 0,
			replication: {
				level: bReplLevel,
				min_copies: Number(bMinCopies) || 1
			}
		};

		if (bBackend === 'internal') {
			payload.node_ids = bNodeIds;
		} else if (bBackend === 'webdav') {
			payload.url = bUrl.trim();
			payload.access_key_id = bAccessKeyId.trim();
			payload.secret = bSecret;
			payload.kek_hint = bKekHint.trim();
		} else if (bBackend === 's3') {
			payload.endpoint = bEndpoint.trim();
			payload.bucket = bRemoteBucket.trim();
			payload.region = bRegion.trim();
			payload.path_style = bPathStyle;
			payload.access_key_id = bAccessKeyId.trim();
			payload.secret = bSecret;
			payload.kek_hint = bKekHint.trim();
		}

		savingBucket = true;
		try {
			await api.post('/api/v1/quasar/buckets', payload);
			toastStore.success(`Storage bucket "${finalId}" created.`);
			createOpen = false;
			resetCreateForm();
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to create bucket';
		} finally {
			savingBucket = false;
		}
	}

	async function handleDeleteBucket(b: BucketRow) {
		const ok = await confirmStore.ask({
			title: `Delete storage bucket "${b.id}"?`,
			message:
				'Remove this bucket configuration from the cluster. Sites bound to this bucket will lose storage access.',
			confirmLabel: 'Delete Bucket',
			danger: true,
			requireText: b.id
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/quasar/buckets/${enc(b.id)}`);
			toastStore.success(`Deleted bucket "${b.id}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete bucket');
		}
	}

	const columns: ColumnDef<BucketRow>[] = [
		{ key: 'id', label: 'Bucket ID', sortable: true },
		{ key: 'name', label: 'Display Name', sortable: true },
		{ key: 'backend_type', label: 'Backend', sortable: true },
		{ key: 'replication', label: 'Replication', hideOnMobile: true },
		{ key: 'updated_at', label: 'Updated', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<BucketRow>[] = [
		{ id: 'internal', label: 'Edge-Replicated', predicate: (r) => r.backend_type === 'internal' },
		{ id: 's3', label: 'S3-Compatible', predicate: (r) => r.backend_type === 's3' },
		{ id: 'webdav', label: 'WebDAV', predicate: (r) => r.backend_type === 'webdav' }
	];
</script>

<svelte:head>
	<title>Object Storage (Quasar) · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Storage & Media Cache"
		subtitle="Quasar stores authoritative edge-replicated, S3, or WebDAV object buckets — pair with Media Cache (Comet) for pull-through CDN caching of large media."
	>
		{#snippet actions()}
			{#if !unavailable && clusterCfg}
				<button
					type="button"
					class="btn btn-secondary"
					onclick={() => (clusterDrawerOpen = true)}
				>
					<Settings2 class="h-4 w-4" />
					Cluster Defaults
				</button>
			{/if}
			{#if authStore.isAdmin && !unavailable}
				<button type="button" class="btn btn-primary" onclick={openCreateModal}>
					<Plus class="h-4 w-4" />
					New Bucket
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={STORAGE_TABS} activeId="quasar" ariaLabel="Edge storage sections" />

	{#if unavailable}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">Object Storage (Quasar) is not enabled on this node.</p>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Enable Quasar storage in the node configuration to manage buckets and inspect stored objects.
			</p>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
			<StatCard label="Storage Buckets" value={buckets.length}>
				{#snippet icon()}<Database class="h-4 w-4" />{/snippet}
			</StatCard>
			<StatCard
				label="Edge-Replicated"
				value={buckets.filter((b) => b.backend_type === 'internal').length}
			/>
			<StatCard
				label="Max Upload Default"
				value={formatBytes(cfgMaxUpload)}
				sub="Default replication: {cfgReplLevel}"
			/>
		</div>

		<DataTable
			rows={buckets}
			{columns}
			{facets}
			rowKey={(r) => r.id}
			defaultSort="id"
			searchPlaceholder="Filter buckets by ID, name, backend, or node…"
			searchText={(r) =>
				[r.id, r.name ?? '', r.backend_type ?? '', ...(r.node_ids ?? [])].join(' ')}
			{loading}
			emptyTitle="No storage buckets configured"
			emptyDescription="Create an edge-replicated bucket or connect an S3/WebDAV backend for your applications."
		>
			{#snippet emptyAction()}
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-primary" onclick={openCreateModal}>
						<Plus class="h-4 w-4" />
						Create Your First Bucket
					</button>
				{/if}
			{/snippet}

			{#snippet rowSnippet(row)}
				<td class="px-4 py-3">
					<a
						href="/quasar/{enc(row.id)}"
						class="font-mono text-sm font-semibold hover:underline"
						style="color: var(--accent-text);"
					>
						{row.id}
					</a>
				</td>
				<td class="px-4 py-3 text-sm">{row.name}</td>
				<td class="px-4 py-3">
					<Badge variant="neutral" mono>{row.backend_type}</Badge>
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-secondary);">
					{row.replication?.level || 'default'}
					{#if row.replication?.min_copies}
						(min {row.replication.min_copies})
					{/if}
					{#if row.node_ids?.length}
						· {row.node_ids.length} nodes
					{/if}
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
					{formatDateTime(row.updated_at || row.created_at)}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						<a href="/quasar/{enc(row.id)}" class="btn btn-sm btn-ghost">
							<ExternalLink class="h-3.5 w-3.5" />
							Inspect
						</a>
						{#if authStore.isAdmin}
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								aria-label="Delete bucket {row.id}"
								onclick={() => handleDeleteBucket(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						{/if}
					</div>
				</td>
			{/snippet}
		</DataTable>
	{/if}
</div>

<!-- Cluster Defaults SlideOver -->
<SlideOver
	open={clusterDrawerOpen}
	title="Object Storage Cluster Defaults"
	subtitle="Cluster-wide default replication level, upload ceiling, and garbage collection cadence."
	onClose={() => (clusterDrawerOpen = false)}
>
	<form id="quasar-cluster-form" class="space-y-4" onsubmit={handleSaveClusterConfig}>
		<div>
			<label class="label" for="qc-repl">Default Replication Level</label>
			<FilterableSelect
				id="qc-repl"
				options={REPL_OPTIONS}
				disabled={!authStore.isAdmin}
				bind:value={cfgReplLevel}
			/>
		</div>

		<ByteInput
			id="qc-maxup"
			label="Max Upload Size"
			defaultUnit="MiB"
			allowZeroDefault
			disabled={!authStore.isAdmin}
			bind:value={cfgMaxUpload}
		/>

		<DurationInput
			id="qc-gc"
			label="Garbage Collection Interval"
			defaultUnit="h"
			min={60}
			disabled={!authStore.isAdmin}
			bind:value={cfgGcInterval}
		/>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (clusterDrawerOpen = false)}>
			Cancel
		</button>
		{#if authStore.isAdmin}
			<button type="submit" form="quasar-cluster-form" class="btn btn-primary" disabled={savingCfg}>
				<Save class="h-4 w-4" />
				{savingCfg ? 'Saving…' : 'Save Defaults'}
			</button>
		{/if}
	{/snippet}
</SlideOver>

<!-- Create Bucket Modal -->
<Modal
	open={createOpen}
	title="Create Storage Bucket"
	subtitle="Pick a storage backend and configure bucket settings."
	size="lg"
	onClose={() => (createOpen = false)}
>
	<form id="create-bucket-form" class="space-y-4" onsubmit={handleCreateBucket}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="qb-name">Display Name</label>
				<input
					id="qb-name"
					class="input"
					placeholder="Media Uploads"
					required
					bind:value={bName}
					oninput={() => {
						if (!bIdTouched) bId = slugify(bName);
					}}
				/>
			</div>
			<div>
				<label class="label" for="qb-id">Bucket ID</label>
				<input
					id="qb-id"
					class="input font-mono"
					placeholder="media-uploads"
					required
					bind:value={bId}
					oninput={() => (bIdTouched = true)}
				/>
			</div>
		</div>

		<!-- Storage Backend Cards -->
		<div>
			<span class="label">Storage Backend</span>
			<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3" role="radiogroup" aria-label="Storage backend">
				{#each [
					{ id: 'internal', title: 'Edge-Replicated', desc: 'Stored & replicated on Flaron nodes' },
					{ id: 's3', title: 'S3-Compatible', desc: 'R2, MinIO, AWS S3, or Backblaze B2' },
					{ id: 'webdav', title: 'WebDAV', desc: 'Remote WebDAV file server' }
				] as opt (opt.id)}
					<label
						class="flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-xs transition-colors"
						style={bBackend === opt.id
							? 'border-color: var(--accent); background: var(--accent-muted);'
							: 'border-color: var(--border); background: var(--bg-raised);'}
					>
						<input
							type="radio"
							name="quasar-backend"
							class="mt-0.5"
							checked={bBackend === opt.id}
							onchange={() => (bBackend = opt.id as typeof bBackend)}
						/>
						<span>
							<span class="block font-semibold" style="color: var(--text-primary);">{opt.title}</span>
							<span class="mt-0.5 block" style="color: var(--text-muted);">{opt.desc}</span>
						</span>
					</label>
				{/each}
			</div>
		</div>

		{#if bBackend === 'webdav'}
			<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
				<div>
					<label class="label" for="qb-url">WebDAV Endpoint URL</label>
					<input
						id="qb-url"
						class="input font-mono text-xs"
						placeholder="https://dav.example.com/bucket"
						required
						bind:value={bUrl}
					/>
				</div>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="qb-wd-ak">Username / Access Key</label>
						<input id="qb-wd-ak" class="input font-mono text-xs" bind:value={bAccessKeyId} />
					</div>
					<div>
						<label class="label" for="qb-wd-sec">Password / Secret</label>
						<input id="qb-wd-sec" type="password" class="input font-mono text-xs" bind:value={bSecret} />
					</div>
				</div>
			</div>
		{:else if bBackend === 's3'}
			<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div>
						<label class="label" for="qb-s3-ep">S3 Endpoint</label>
						<input
							id="qb-s3-ep"
							class="input font-mono text-xs"
							placeholder="https://s3.example.com"
							required
							bind:value={bEndpoint}
						/>
					</div>
					<div>
						<label class="label" for="qb-s3-bkt">Remote Bucket Name</label>
						<input
							id="qb-s3-bkt"
							class="input font-mono text-xs"
							placeholder="my-bucket"
							required
							bind:value={bRemoteBucket}
						/>
					</div>
					<div>
						<label class="label" for="qb-s3-reg">Region</label>
						<input id="qb-s3-reg" class="input font-mono text-xs" placeholder="us-east-1" bind:value={bRegion} />
					</div>
				</div>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="qb-s3-ak">Access Key ID</label>
						<input id="qb-s3-ak" class="input font-mono text-xs" bind:value={bAccessKeyId} />
					</div>
					<div>
						<label class="label" for="qb-s3-sec">Secret Access Key</label>
						<input id="qb-s3-sec" type="password" class="input font-mono text-xs" bind:value={bSecret} />
					</div>
				</div>
			</div>
		{/if}

		<CollapsibleSection
			title="Replication, Size Limits & Encryption"
			subtitle="Fine-tune replication policy, target nodes, object size ceiling, and credential encryption hint."
			summary="{bReplLevel} · {formatBytes(bMaxObjectBytes)}"
			bind:open={createAdvOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="qb-repl">Replication Level</label>
						<FilterableSelect id="qb-repl" options={REPL_OPTIONS} bind:value={bReplLevel} />
					</div>
					<div>
						<label class="label" for="qb-minc">Minimum Copies</label>
						<input id="qb-minc" type="number" min="1" class="input font-mono" bind:value={bMinCopies} />
					</div>
				</div>

				<ByteInput
					id="qb-maxobj"
					label="Max Object Size"
					defaultUnit="MiB"
					allowZeroDefault
					bind:value={bMaxObjectBytes}
				/>

				{#if bBackend === 'internal'}
					<div>
						<label class="label" for="qb-nodes">Target Edge Nodes (optional)</label>
						<FilterableMultiSelect
							id="qb-nodes"
							mono
							allowCustom
							placeholder="Select edge nodes (leave empty to use all nodes)…"
							options={nodeOptions}
							bind:selected={bNodeIds}
						/>
					</div>
				{:else}
					<div class="grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="qb-kek">Key-Encryption-Key Hint (optional)</label>
							<input id="qb-kek" class="input font-mono text-xs" placeholder="kek-v1" bind:value={bKekHint} />
							<p class="field-hint">Optional identifier for tracking credential encryption key rotation.</p>
						</div>
						{#if bBackend === 's3'}
							<div class="pt-4">
								<ToggleSwitch
									label="Use Path-Style S3 URLs"
									description="Required by MinIO and some S3-compatible providers."
									compact
									bind:checked={bPathStyle}
								/>
							</div>
						{/if}
					</div>
				{/if}
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (createOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="create-bucket-form" class="btn btn-primary" disabled={savingBucket}>
			{savingBucket ? 'Creating…' : 'Create Bucket'}
		</button>
	{/snippet}
</Modal>
