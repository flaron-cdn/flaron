<script lang="ts">
	import { onMount } from 'svelte';
	import { Database, Plus, Save, Trash2, ExternalLink, Settings2 } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime, splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, DirtyGuard, Modal, StatCard } from '$lib/components';
	import type { ColumnDef, FacetChip } from '$lib/components';
	import type { QuasarClusterConfig } from '$lib/types';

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

	const REPL_LEVELS = [
		{ value: 'all', label: 'all — Replicate to all selected nodes' },
		{ value: 'two', label: 'two — Maintain at least 2 copies' },
		{ value: 'one', label: 'one — Single copy (no replication)' }
	];

	let buckets = $state<BucketRow[]>([]);
	let loading = $state(true);
	let unavailable = $state(false);

	// Cluster config card state
	let clusterCfg = $state<QuasarClusterConfig | null>(null);
	let cfgReplLevel = $state('two');
	let cfgMaxUpload = $state(104_857_600);
	let cfgGcInterval = $state(3600);
	let cfgInitial = $state('');
	let savingCfg = $state(false);

	let cfgDirty = $derived(
		cfgInitial !== '' &&
			JSON.stringify({
				default_replication_level: cfgReplLevel,
				max_upload_bytes: Number(cfgMaxUpload) || 0,
				gc_interval_seconds: Number(cfgGcInterval) || 0
			}) !== cfgInitial
	);

	// Create bucket modal state
	let createOpen = $state(false);
	let savingBucket = $state(false);
	let formError = $state('');

	let bId = $state('');
	let bName = $state('');
	let bBackend = $state<'internal' | 'webdav' | 's3'>('internal');
	let bNodeIdsText = $state('');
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

	function applyClusterCfg(c: QuasarClusterConfig) {
		clusterCfg = c;
		cfgReplLevel = c.default_replication_level || 'two';
		cfgMaxUpload = c.max_upload_bytes ?? 104_857_600;
		cfgGcInterval = c.gc_interval_seconds ?? 3600;
		cfgInitial = JSON.stringify({
			default_replication_level: cfgReplLevel,
			max_upload_bytes: Number(cfgMaxUpload) || 0,
			gc_interval_seconds: Number(cfgGcInterval) || 0
		});
	}

	async function loadAll() {
		loading = true;
		unavailable = false;
		try {
			const [bResp, cResp] = await Promise.all([
				api.get<{ buckets: BucketRow[] } | BucketRow[]>('/api/v1/quasar/buckets'),
				api.get<QuasarClusterConfig>('/api/v1/quasar/config').catch(() => null)
			]);
			buckets = Array.isArray(bResp) ? bResp : (bResp?.buckets ?? []);
			if (cResp) applyClusterCfg(cResp);
		} catch (err) {
			if (err instanceof ApiError && (err.status === 404 || err.status === 501 || err.status === 503)) {
				unavailable = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Quasar buckets');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	async function handleSaveClusterConfig() {
		savingCfg = true;
		try {
			const updated = await api.put<QuasarClusterConfig>('/api/v1/quasar/config', {
				default_replication_level: cfgReplLevel,
				max_upload_bytes: Number(cfgMaxUpload) || 0,
				gc_interval_seconds: Number(cfgGcInterval) || 0
			});
			applyClusterCfg(updated);
			toastStore.success('Quasar cluster settings saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save cluster config');
		} finally {
			savingCfg = false;
		}
	}

	function resetCreateForm() {
		bId = '';
		bName = '';
		bBackend = 'internal';
		bNodeIdsText = '';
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
		formError = '';
	}

	async function handleCreateBucket(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		if (!bId.trim() || !bName.trim()) {
			formError = 'Bucket ID and name are required.';
			return;
		}

		const payload: Record<string, unknown> = {
			id: bId.trim(),
			name: bName.trim(),
			backend_type: bBackend,
			max_object_bytes: Number(bMaxObjectBytes) || 0,
			replication: {
				level: bReplLevel,
				min_copies: Number(bMinCopies) || 1
			}
		};

		if (bBackend === 'internal') {
			payload.node_ids = splitLinesOrCommas(bNodeIdsText);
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
			toastStore.success(`Bucket "${bId.trim()}" created.`);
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
			title: `Delete Quasar bucket "${b.id}"?`,
			message:
				'Remove this bucket configuration from the Raft cluster. Domains binding to this bucket will lose storage access.',
			confirmLabel: 'Delete bucket',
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
		{ id: 'internal', label: 'Internal', predicate: (r) => r.backend_type === 'internal' },
		{ id: 's3', label: 'S3', predicate: (r) => r.backend_type === 's3' },
		{ id: 'webdav', label: 'WebDAV', predicate: (r) => r.backend_type === 'webdav' }
	];
</script>

<svelte:head>
	<title>Quasar Buckets · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Quasar Object Storage</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Manage edge-replicated internal buckets, remote S3/WebDAV backends, cluster storage defaults, and read/delete object inspection.
			</p>
		</div>
		{#if authStore.isAdmin && !unavailable}
			<button
				type="button"
				class="btn btn-primary"
				onclick={() => {
					resetCreateForm();
					createOpen = true;
				}}
			>
				<Plus class="h-4 w-4" />
				New Bucket
			</button>
		{/if}
	</div>

	{#if unavailable}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">Quasar control plane is not enabled on this node.</p>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Enable Quasar storage in the node configuration to manage buckets and inspect objects.
			</p>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
			<StatCard label="Total Buckets" value={buckets.length}>
				{#snippet icon()}<Database class="h-4 w-4" />{/snippet}
			</StatCard>
			<StatCard
				label="Internal Replicated"
				value={buckets.filter((b) => b.backend_type === 'internal').length}
				tone="primary"
			/>
			<StatCard
				label="Max Upload Default"
				value={formatBytes(cfgMaxUpload)}
				sub="Cluster-wide Quasar limit"
			/>
		</div>

		{#if clusterCfg}
			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Settings2 class="h-4 w-4" />
						Quasar Cluster Settings
					</h2>
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-primary"
							disabled={savingCfg || !cfgDirty}
							onclick={handleSaveClusterConfig}
						>
							<Save class="h-3.5 w-3.5" />
							{savingCfg ? 'Saving…' : 'Save Cluster Settings'}
						</button>
					{/if}
				</div>
				<div class="card-body grid grid-cols-1 gap-4 sm:grid-cols-3">
					<div>
						<label class="label" for="qc-repl">Default Replication Level</label>
						<select
							id="qc-repl"
							class="select text-xs"
							disabled={!authStore.isAdmin}
							bind:value={cfgReplLevel}
						>
							{#each REPL_LEVELS as rl (rl.value)}
								<option value={rl.value}>{rl.label}</option>
							{/each}
						</select>
					</div>
					<div>
						<label class="label" for="qc-maxup">Max Upload Size (bytes)</label>
						<input
							id="qc-maxup"
							type="number"
							min="0"
							class="input font-mono text-xs"
							disabled={!authStore.isAdmin}
							bind:value={cfgMaxUpload}
						/>
						<p class="field-hint">{formatBytes(cfgMaxUpload)}</p>
					</div>
					<div>
						<label class="label" for="qc-gc">GC Interval (seconds)</label>
						<input
							id="qc-gc"
							type="number"
							min="60"
							class="input font-mono text-xs"
							disabled={!authStore.isAdmin}
							bind:value={cfgGcInterval}
						/>
					</div>
				</div>
			</div>
		{/if}

		<DataTable
			rows={buckets}
			{columns}
			{facets}
			rowKey={(r) => r.id}
			defaultSort="id"
			searchPlaceholder="Search buckets by ID, name, backend, or node ID…"
			searchText={(r) =>
				[r.id, r.name ?? '', r.backend_type ?? '', ...(r.node_ids ?? [])].join(' ')}
			{loading}
			emptyTitle="No Quasar buckets configured"
			emptyDescription="Create a bucket to store and replicate objects across edge nodes or remote S3/WebDAV backends."
		>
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
					<Badge
						variant={row.backend_type === 'internal' ? 'primary' : 'neutral'}
						mono
					>
						{row.backend_type}
					</Badge>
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
							Open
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

		<DirtyGuard
			dirty={cfgDirty}
			saving={savingCfg}
			message="You have unsaved Quasar cluster settings."
			onSave={handleSaveClusterConfig}
			onReset={() => clusterCfg && applyClusterCfg(clusterCfg)}
		/>
	{/if}
</div>

<Modal
	open={createOpen}
	title="Create Quasar Bucket"
	subtitle="Configure backend storage, replication policy, and encryption hints."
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
				<label class="label" for="qb-id">Bucket ID</label>
				<input id="qb-id" class="input font-mono" placeholder="media-uploads" required bind:value={bId} />
			</div>
			<div>
				<label class="label" for="qb-name">Display Name</label>
				<input id="qb-name" class="input" placeholder="Media Uploads" required bind:value={bName} />
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
			<div>
				<label class="label" for="qb-backend">Backend Type</label>
				<select id="qb-backend" class="select font-mono text-xs" bind:value={bBackend}>
					<option value="internal">internal</option>
					<option value="s3">s3</option>
					<option value="webdav">webdav</option>
				</select>
			</div>
			<div>
				<label class="label" for="qb-repl">Replication Level</label>
				<select id="qb-repl" class="select text-xs" bind:value={bReplLevel}>
					{#each REPL_LEVELS as rl (rl.value)}
						<option value={rl.value}>{rl.value}</option>
					{/each}
				</select>
			</div>
			<div>
				<label class="label" for="qb-minc">Min Copies</label>
				<input id="qb-minc" type="number" min="1" class="input font-mono" bind:value={bMinCopies} />
			</div>
		</div>

		<div>
			<label class="label" for="qb-maxobj">Max Object Size (bytes)</label>
			<input id="qb-maxobj" type="number" min="0" class="input font-mono" bind:value={bMaxObjectBytes} />
			<p class="field-hint">{formatBytes(bMaxObjectBytes)}</p>
		</div>

		{#if bBackend === 'internal'}
			<div>
				<label class="label" for="qb-nodes">Target Node IDs (optional — empty uses all cluster nodes)</label>
				<textarea
					id="qb-nodes"
					rows="2"
					class="textarea font-mono text-xs"
					placeholder="edge-us-east-1&#10;edge-eu-west-1"
					bind:value={bNodeIdsText}
				></textarea>
			</div>
		{:else if bBackend === 'webdav'}
			<div class="space-y-3 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
				<div>
					<label class="label" for="qb-url">WebDAV Endpoint URL</label>
					<input id="qb-url" class="input font-mono text-xs" placeholder="https://dav.example.com/bucket" required bind:value={bUrl} />
				</div>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div>
						<label class="label" for="qb-wd-ak">Username / Access Key</label>
						<input id="qb-wd-ak" class="input font-mono text-xs" bind:value={bAccessKeyId} />
					</div>
					<div>
						<label class="label" for="qb-wd-sec">Password / Secret</label>
						<input id="qb-wd-sec" type="password" class="input font-mono text-xs" bind:value={bSecret} />
					</div>
					<div>
						<label class="label" for="qb-wd-kek">KEK Hint</label>
						<input id="qb-wd-kek" class="input font-mono text-xs" placeholder="kms-key-v1" bind:value={bKekHint} />
					</div>
				</div>
			</div>
		{:else}
			<div class="space-y-3 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div>
						<label class="label" for="qb-s3-ep">S3 Endpoint</label>
						<input id="qb-s3-ep" class="input font-mono text-xs" placeholder="https://s3.example.com" required bind:value={bEndpoint} />
					</div>
					<div>
						<label class="label" for="qb-s3-bkt">Remote Bucket Name</label>
						<input id="qb-s3-bkt" class="input font-mono text-xs" placeholder="my-bucket" required bind:value={bRemoteBucket} />
					</div>
					<div>
						<label class="label" for="qb-s3-reg">Region</label>
						<input id="qb-s3-reg" class="input font-mono text-xs" placeholder="us-east-1" bind:value={bRegion} />
					</div>
				</div>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div>
						<label class="label" for="qb-s3-ak">Access Key ID</label>
						<input id="qb-s3-ak" class="input font-mono text-xs" bind:value={bAccessKeyId} />
					</div>
					<div>
						<label class="label" for="qb-s3-sec">Secret Access Key</label>
						<input id="qb-s3-sec" type="password" class="input font-mono text-xs" bind:value={bSecret} />
					</div>
					<div>
						<label class="label" for="qb-s3-kek">KEK Hint</label>
						<input id="qb-s3-kek" class="input font-mono text-xs" placeholder="kek-v1" bind:value={bKekHint} />
					</div>
				</div>
				<label class="inline-flex cursor-pointer items-center gap-2 text-xs font-medium">
					<input type="checkbox" bind:checked={bPathStyle} />
					Use Path-Style S3 URLs
				</label>
			</div>
		{/if}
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
