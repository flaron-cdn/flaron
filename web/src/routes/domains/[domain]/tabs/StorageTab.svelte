<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Plus, Trash2, Save, Database } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { formatBytes } from '$lib/format';
	import { DirtyGuard, EmptyState } from '$lib/components';
	import type { BucketBinding, DomainConfig, QuasarBucket } from '$lib/types';

	interface Props {
		domain: DomainConfig;
		onSaved: (updated: DomainConfig) => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { domain, onSaved, onDirtyChange }: Props = $props();

	let buckets = $state<QuasarBucket[]>([]);
	let bindings = $state<BucketBinding[]>([]);
	let saving = $state(false);
	let initialSnap = $state('');

	function normalize(list: BucketBinding[]): BucketBinding[] {
		return list.map((b) => ({
			logical_name: (b.logical_name ?? '').trim(),
			bucket_id: (b.bucket_id ?? '').trim(),
			capabilities: {
				can_read: Boolean(b.capabilities?.can_read),
				can_write: Boolean(b.capabilities?.can_write),
				can_list: Boolean(b.capabilities?.can_list),
				can_delete: Boolean(b.capabilities?.can_delete)
			},
			quota_bytes: Number(b.quota_bytes) || 0,
			max_object_size_bytes: Number(b.max_object_size_bytes) || 0
		}));
	}

	function hydrate(d: DomainConfig) {
		bindings = normalize(d.bucket_bindings ?? []);
		initialSnap = JSON.stringify(bindings);
	}

	$effect(() => {
		const d = domain;
		untrack(() => hydrate(d));
	});

	let dirty = $derived(initialSnap !== '' && JSON.stringify(normalize(bindings)) !== initialSnap);
	$effect(() => {
		onDirtyChange?.(dirty);
	});

	onMount(async () => {
		try {
			const res = await api.get<QuasarBucket[] | { buckets?: QuasarBucket[] }>('/api/v1/quasar/buckets');
			buckets = Array.isArray(res) ? res : (res?.buckets ?? []);
		} catch {
			buckets = [];
		}
	});

	function addBinding() {
		bindings = [
			...bindings,
			{
				logical_name: '',
				bucket_id: buckets[0]?.bucket_id ?? '',
				capabilities: { can_read: true, can_write: false, can_list: true, can_delete: false },
				quota_bytes: 0,
				max_object_size_bytes: 0
			}
		];
	}

	async function save() {
		const cleaned = normalize(bindings).filter((b) => b.logical_name || b.bucket_id);
		for (const b of cleaned) {
			if (!b.logical_name || !b.bucket_id) {
				toastStore.error('Every bucket binding requires both a logical name and a bucket ID.');
				return;
			}
		}
		saving = true;
		try {
			const updated = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, {
				...domain,
				bucket_bindings: cleaned
			});
			toastStore.success('Storage bucket bindings saved.');
			onSaved(updated);
			initialSnap = JSON.stringify(normalize(updated.bucket_bindings ?? []));
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save bucket bindings.');
		} finally {
			saving = false;
		}
	}
</script>

<div class="space-y-5">
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<Database class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Quasar Storage Bucket Bindings ({bindings.length})</span>
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Bind logical storage names (for <code class="font-mono">storage://&lt;name&gt;/...</code> Aurora routes &amp; Flares) to Quasar buckets with scoped capabilities and quotas.
				</p>
			</div>
			<div class="flex items-center gap-2">
				<button type="button" class="btn btn-sm btn-secondary" onclick={addBinding}>
					<Plus class="h-3.5 w-3.5" /> Add Binding
				</button>
				<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
					<Save class="h-3.5 w-3.5" />
					<span>{saving ? 'Saving…' : 'Save Bindings'}</span>
				</button>
			</div>
		</div>

		<div class="card-body space-y-4">
			{#if bindings.length === 0}
				<EmptyState
					title="No storage buckets bound"
					description="Add a bucket binding to expose a Quasar bucket to this domain's Aurora rules or Flare workers."
				>
					{#snippet icon()}<Database class="h-5 w-5" />{/snippet}
					{#snippet action()}
						<button type="button" class="btn btn-sm btn-primary" onclick={addBinding}>
							<Plus class="h-3.5 w-3.5" /> Add Binding
						</button>
					{/snippet}
				</EmptyState>
			{:else}
				{#each bindings as b, idx}
					<div
						class="space-y-3 rounded-xl border p-4"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
							<div>
								<label class="label text-xs" for="bb-name-{idx}">Logical Name</label>
								<input
									id="bb-name-{idx}"
									type="text"
									class="input font-mono"
									placeholder="media"
									bind:value={b.logical_name}
								/>
							</div>
							<div>
								<label class="label text-xs" for="bb-bucket-{idx}">Quasar Bucket ID</label>
								<input
									id="bb-bucket-{idx}"
									type="text"
									list="quasar-buckets-list"
									class="input font-mono"
									placeholder="bucket-id"
									bind:value={b.bucket_id}
								/>
							</div>
							<div>
								<label class="label text-xs" for="bb-quota-{idx}">Quota (bytes, 0 = unlimited)</label>
								<input
									id="bb-quota-{idx}"
									type="number"
									min="0"
									class="input font-mono"
									bind:value={b.quota_bytes}
								/>
								{#if (b.quota_bytes ?? 0) > 0}
									<p class="field-hint">{formatBytes(b.quota_bytes)}</p>
								{/if}
							</div>
							<div>
								<label class="label text-xs" for="bb-maxobj-{idx}">Max Object Size (bytes)</label>
								<input
									id="bb-maxobj-{idx}"
									type="number"
									min="0"
									class="input font-mono"
									bind:value={b.max_object_size_bytes}
								/>
								{#if (b.max_object_size_bytes ?? 0) > 0}
									<p class="field-hint">{formatBytes(b.max_object_size_bytes)}</p>
								{/if}
							</div>
						</div>

						<div class="flex flex-wrap items-center justify-between gap-3 pt-1">
							{#if b.capabilities}
								<div class="flex flex-wrap items-center gap-4 text-xs" style="color: var(--text-primary);">
									<label class="flex items-center gap-1.5">
										<input type="checkbox" bind:checked={b.capabilities.can_read} />
										<span>Read</span>
									</label>
									<label class="flex items-center gap-1.5">
										<input type="checkbox" bind:checked={b.capabilities.can_write} />
										<span>Write</span>
									</label>
									<label class="flex items-center gap-1.5">
										<input type="checkbox" bind:checked={b.capabilities.can_list} />
										<span>List</span>
									</label>
									<label class="flex items-center gap-1.5">
										<input type="checkbox" bind:checked={b.capabilities.can_delete} />
										<span>Delete</span>
									</label>
								</div>
							{/if}
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								onclick={() => (bindings = bindings.filter((_, i) => i !== idx))}
							>
								<Trash2 class="h-3.5 w-3.5" /> Remove Binding
							</button>
						</div>
					</div>
				{/each}
				<datalist id="quasar-buckets-list">
					{#each buckets as bk (bk.bucket_id)}
						<option value={bk.bucket_id}>{bk.name || bk.bucket_id}</option>
					{/each}
				</datalist>
			{/if}
		</div>
	</div>

	<DirtyGuard {dirty} {saving} message="Unsaved storage bucket bindings." onSave={save} onReset={() => hydrate(domain)} />
</div>
