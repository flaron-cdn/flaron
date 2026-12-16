<script lang="ts">
	import { onMount } from 'svelte';
	import { KeyRound, Plus, Trash2, Copy, Check, ArrowLeft } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatRelativeTime } from '$lib/format';
	import { Badge, DataTable, Modal } from '$lib/components';
	import type { ColumnDef } from '$lib/components';
	import type { APIKey, DomainConfig } from '$lib/types';

	type KeyRow = APIKey & Record<string, unknown>;

	let keys = $state<KeyRow[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);

	let createOpen = $state(false);
	let saving = $state(false);
	let formError = $state('');
	let description = $state('');
	let selectedSites = $state<string[]>([]);

	// One-time secret reveal modal
	let revealedKey = $state<APIKey | null>(null);
	let copied = $state(false);

	async function loadAll() {
		loading = true;
		try {
			const [keyList, domList] = await Promise.all([
				api.get<APIKey[]>('/api/v1/keys'),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[])
			]);
			keys = (keyList ?? [])
				.filter((k) => (k.scopes ?? []).includes('deploy_sites'))
				.map((k) => ({ ...k }));
			domains = domList ?? [];
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load deploy keys');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function toggleSite(domain: string) {
		if (selectedSites.includes(domain)) {
			selectedSites = selectedSites.filter((s) => s !== domain);
		} else {
			selectedSites = [...selectedSites, domain];
		}
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		if (!description.trim()) {
			formError = 'Description is required.';
			return;
		}
		saving = true;
		try {
			const created = await api.post<APIKey>('/api/v1/keys', {
				description: description.trim(),
				scopes: ['deploy_sites'],
				allowed_sites: selectedSites
			});
			createOpen = false;
			description = '';
			selectedSites = [];
			revealedKey = created;
			toastStore.success('Nebula deploy key created.');
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to create deploy key';
		} finally {
			saving = false;
		}
	}

	async function handleRevoke(k: KeyRow) {
		const ok = await confirmStore.ask({
			title: `Revoke deploy key "${k.description || k.key_id}"?`,
			message: 'CI/CD pipelines using this bearer token will immediately receive 401 Unauthorized.',
			confirmLabel: 'Revoke key',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/keys/${enc(k.key_id)}`);
			toastStore.success('Deploy key revoked.');
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke key');
		}
	}

	async function copySecret(text: string) {
		await navigator.clipboard.writeText(text);
		copied = true;
		setTimeout(() => (copied = false), 1500);
	}

	const columns: ColumnDef<KeyRow>[] = [
		{ key: 'description', label: 'Key / Description', sortable: true },
		{ key: 'allowed_sites', label: 'Allowed Sites' },
		{ key: 'owner', label: 'Owner', sortable: true, hideOnMobile: true },
		{ key: 'last_used', label: 'Last Used', sortable: true, hideOnMobile: true },
		{ key: 'created_at', label: 'Created', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];
</script>

<svelte:head>
	<title>Nebula Deploy Keys · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-center gap-3">
			<a href="/nebula" class="btn btn-sm btn-secondary" aria-label="Back to Nebula sites">
				<ArrowLeft class="h-4 w-4" />
			</a>
			<div>
				<h1 class="text-2xl font-bold tracking-tight">Nebula Deploy Keys</h1>
				<p class="mt-1 text-sm" style="color: var(--text-muted);">
					Scoped CI/CD API tokens with <code>deploy_sites</code> permission restricted to specific static sites.
				</p>
			</div>
		</div>

		<button
			type="button"
			class="btn btn-primary"
			onclick={() => {
				formError = '';
				description = '';
				selectedSites = [];
				createOpen = true;
			}}
		>
			<Plus class="h-4 w-4" />
			Create Deploy Key
		</button>
	</div>

	<DataTable
		rows={keys}
		{columns}
		rowKey={(r) => r.key_id}
		defaultSort="created_at"
		defaultDir="desc"
		searchPlaceholder="Search deploy keys by description, id, owner, or site…"
		searchText={(r) =>
			[r.key_id, r.description ?? '', r.owner ?? '', ...(r.allowed_sites ?? [])].join(' ')}
		{loading}
		emptyTitle="No Nebula deploy keys"
		emptyDescription="Create a scoped deploy_sites key to automate tarball deployments from CI/CD."
	>
		{#snippet rowSnippet(row)}
			<td class="px-4 py-3">
				<div class="font-medium">{row.description || 'Unnamed deploy key'}</div>
				<div class="font-mono text-xs" style="color: var(--text-muted);">{row.key_id}</div>
			</td>
			<td class="px-4 py-3">
				{#if !row.allowed_sites?.length}
					<Badge variant="warning">All accessible sites</Badge>
				{:else}
					<div class="flex flex-wrap gap-1">
						{#each row.allowed_sites as s (s)}
							<Badge variant="primary" mono>{s}</Badge>
						{/each}
					</div>
				{/if}
			</td>
			<td class="hidden px-4 py-3 font-mono text-xs md:table-cell">{row.owner}</td>
			<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
				{formatRelativeTime(row.last_used)}
			</td>
			<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
				{formatDateTime(row.created_at)}
			</td>
			<td class="px-4 py-3 text-right">
				<button
					type="button"
					class="btn btn-sm btn-danger-ghost"
					aria-label="Revoke deploy key {row.key_id}"
					onclick={() => handleRevoke(row)}
				>
					<Trash2 class="h-3.5 w-3.5" />
					Revoke
				</button>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal
	open={createOpen}
	title="Create Nebula Deploy Key"
	subtitle="Grants the deploy_sites scope for uploading static tarballs."
	size="md"
	onClose={() => (createOpen = false)}
>
	<form id="create-deploy-key-form" class="space-y-4" onsubmit={handleCreate}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<div>
			<label class="label" for="dk-desc">Key Description</label>
			<input
				id="dk-desc"
				class="input"
				placeholder="GitHub Actions — docs.example.com"
				required
				bind:value={description}
			/>
		</div>

		<div>
			<span class="label">Allowed Sites (multi-select — leave all unchecked for all sites)</span>
			{#if domains.length === 0}
				<p class="field-hint">No proxy domains available yet.</p>
			{:else}
				<div
					class="max-h-48 space-y-1.5 overflow-y-auto rounded-lg border p-2.5"
					style="border-color: var(--border); background: var(--bg-inset);"
				>
					{#each domains as d (d.domain)}
						<label class="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-xs hover:bg-[var(--bg-hover)]">
							<input
								type="checkbox"
								checked={selectedSites.includes(d.domain)}
								onchange={() => toggleSite(d.domain)}
							/>
							<span class="font-mono">{d.domain}</span>
						</label>
					{/each}
				</div>
			{/if}
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (createOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="create-deploy-key-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Generating…' : 'Generate Key'}
		</button>
	{/snippet}
</Modal>

<Modal
	open={Boolean(revealedKey)}
	title="Copy Your Deploy Key"
	subtitle="This plaintext secret is shown only once and cannot be retrieved again."
	size="lg"
	onClose={() => (revealedKey = null)}
>
	{#if revealedKey}
		<div class="space-y-4">
			<div class="flex items-center gap-2">
				<code
					class="flex-1 break-all rounded-lg border px-3 py-2.5 font-mono text-xs"
					style="background: var(--bg-inset); border-color: var(--border-strong);"
				>
					{revealedKey.plaintext_key}
				</code>
				<button
					type="button"
					class="btn btn-primary"
					onclick={() => copySecret(revealedKey?.plaintext_key ?? '')}
				>
					{#if copied}<Check class="h-4 w-4" />{:else}<Copy class="h-4 w-4" />{/if}
					{copied ? 'Copied' : 'Copy'}
				</button>
			</div>

			<div>
				<div class="label flex items-center gap-1.5">
					<KeyRound class="h-3.5 w-3.5" />
					Example CI/CD Deploy Command
				</div>
				<pre
					class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
					style="background: var(--bg-inset); border-color: var(--border);"
				>{`tar -cf site.tar -C dist .
curl -X POST \\
  -H "Authorization: Bearer ${revealedKey.plaintext_key}" \\
  -H "Content-Type: application/x-tar" \\
  -H "X-Nebula-Version-Tag: v1.0.0" \\
  --data-binary @site.tar \\
  "https://<admin-host>/api/v1/sites/${revealedKey.allowed_sites?.[0] || 'site.example.com'}/nebula/deploy"`}</pre>
			</div>
		</div>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-primary" onclick={() => (revealedKey = null)}>
			I Have Saved This Key
		</button>
	{/snippet}
</Modal>
