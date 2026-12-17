<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Plus, Trash2, Save, Database, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import {
		ByteInput,
		DirtyGuard,
		EmptyState,
		FilterableSelect,
		type SelectOption
	} from '$lib/components';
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
			const res = await api.get<QuasarBucket[] | { buckets?: QuasarBucket[] }>(
				'/api/v1/quasar/buckets'
			);
			buckets = Array.isArray(res) ? res : (res?.buckets ?? []);
		} catch {
			buckets = [];
		}
	});

	function bucketIdOf(bk: QuasarBucket): string {
		return (bk.id ?? bk.bucket_id ?? '').trim();
	}

	let bucketOptions = $derived<SelectOption[]>(
		buckets
			.map((bk) => {
				const id = bucketIdOf(bk);
				const backend = bk.backend || bk.backend_type;
				return {
					value: id,
					label: bk.name ? `${bk.name} (${id})` : id,
					description: backend ? `Backend: ${backend}` : undefined
				};
			})
			.filter((opt) => opt.value !== '')
	);

	function addBinding() {
		const firstId = buckets.length > 0 ? bucketIdOf(buckets[0]) : '';
		bindings = [
			...bindings,
			{
				logical_name: '',
				bucket_id: firstId,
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
				toastStore.error('Every bucket binding requires both a logical name and a Quasar bucket.');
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
					<span>Object Storage Bindings (Quasar) ({bindings.length})</span>
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Expose Quasar buckets to this site's Edge Rules (<code class="font-mono">storage://&lt;name&gt;/...</code>) and Edge Functions with scoped permissions and size limits.
				</p>
			</div>
			<div class="flex items-center gap-2">
				<a href="/quasar" class="btn btn-sm btn-secondary">
					<span>Manage Buckets</span>
					<ExternalLink class="h-3.5 w-3.5" />
				</a>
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
					description={buckets.length === 0
						? 'Create an Object Storage (Quasar) bucket first, then bind it to this site.'
						: "Bind a Quasar bucket to serve or store files from this site's Edge Rules and Edge Functions."}
				>
					{#snippet icon()}<Database class="h-5 w-5" />{/snippet}
					{#snippet action()}
						<div class="flex flex-wrap items-center justify-center gap-2">
							{#if buckets.length === 0}
								<a href="/quasar" class="btn btn-sm btn-primary">Create a Quasar Bucket</a>
							{:else}
								<button type="button" class="btn btn-sm btn-primary" onclick={addBinding}>
									<Plus class="h-3.5 w-3.5" /> Add Binding
								</button>
							{/if}
						</div>
					{/snippet}
				</EmptyState>
			{:else}
				{#each bindings as b, idx}
					<div
						class="space-y-4 rounded-xl border p-4"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div>
								<label class="label text-xs" for="bb-name-{idx}">Logical Binding Name</label>
								<input
									id="bb-name-{idx}"
									type="text"
									class="input font-mono"
									placeholder="media"
									bind:value={b.logical_name}
								/>
								<p class="field-hint">
									Referenced as <code class="font-mono">storage://{b.logical_name || 'name'}/…</code>
								</p>
							</div>
							<div>
								<label class="label text-xs" for="bb-bucket-{idx}">Quasar Bucket</label>
								<FilterableSelect
									id="bb-bucket-{idx}"
									mono
									allowCustom
									customLabel={(q) => `Use bucket ID "${q}"`}
									placeholder="Select a Quasar bucket…"
									bind:value={b.bucket_id}
									options={bucketOptions}
								/>
							</div>
							<ByteInput
								id="bb-quota-{idx}"
								label="Storage Quota"
								bind:value={b.quota_bytes}
								defaultUnit="GiB"
								hint="0 = unlimited"
							/>
							<ByteInput
								id="bb-maxobj-{idx}"
								label="Max Object Size"
								bind:value={b.max_object_size_bytes}
								defaultUnit="MiB"
								hint="0 = bucket default"
							/>
						</div>

						<div class="flex flex-wrap items-center justify-between gap-3 border-t pt-3" style="border-color: var(--border);">
							{#if b.capabilities}
								<div class="flex flex-wrap items-center gap-4 text-xs" style="color: var(--text-primary);">
									<span class="font-medium" style="color: var(--text-muted);">Permissions:</span>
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
			{/if}
		</div>
	</div>

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved storage bucket bindings."
		onSave={save}
		onReset={() => hydrate(domain)}
	/>
</div>
