<script lang="ts">
	import { onMount } from 'svelte';
	import { KeyRound, Plus, Trash2, Copy, Check } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatRelativeTime } from '$lib/format';
	import {
		Badge,
		DataTable,
		FilterableMultiSelect,
		Modal,
		PageHeader,
		SectionTabs
	} from '$lib/components';
	import type { ColumnDef, SectionTabItem, SelectOption } from '$lib/components';
	import type { APIKey, DomainConfig } from '$lib/types';

	const NEBULA_SECTION_TABS: SectionTabItem[] = [
		{ id: 'sites', label: 'Sites & Deployments', href: '/nebula' },
		{ id: 'keys', label: 'Deploy Keys', href: '/nebula/keys' }
	];

	type KeyRow = APIKey & Record<string, unknown>;

	let keys = $state<KeyRow[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);

	let createOpen = $state(false);
	let saving = $state(false);
	let formError = $state('');
	let description = $state('');
	let selectedSites = $state<string[]>([]);

	let revealedKey = $state<APIKey | null>(null);
	let copied = $state(false);

	let siteOptions = $derived<SelectOption[]>(
		domains.map((d) => ({ value: d.domain, label: d.domain }))
	);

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

	function openCreateModal() {
		formError = '';
		description = '';
		selectedSites = [];
		createOpen = true;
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
			toastStore.success('Deploy key created.');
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
			confirmLabel: 'Revoke Key',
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
	<title>Deploy Keys · Static Hosting · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Static Hosting (Nebula)"
		subtitle="Scoped CI/CD bearer tokens restricted to uploading static site bundles."
	>
		{#snippet actions()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				Create Deploy Key
			</button>
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={NEBULA_SECTION_TABS} activeId="keys" ariaLabel="Static Hosting sections" />

	<DataTable
		rows={keys}
		{columns}
		rowKey={(r) => r.key_id}
		defaultSort="created_at"
		defaultDir="desc"
		searchPlaceholder="Filter deploy keys by description, ID, owner, or site…"
		searchText={(r) =>
			[r.key_id, r.description ?? '', r.owner ?? '', ...(r.allowed_sites ?? [])].join(' ')}
		{loading}
		emptyTitle="No static deploy keys yet"
		emptyDescription="Create a scoped deploy_sites key to automate static bundle uploads from GitHub Actions or CI."
	>
		{#snippet emptyAction()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				Create Your First Deploy Key
			</button>
		{/snippet}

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
						{#each row.allowed_sites as s, idx (`${s}-${idx}`)}
							<Badge variant="neutral" mono>{s}</Badge>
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
	title="Create Static Deploy Key"
	subtitle="Generates a bearer token limited to uploading Nebula static site tarballs."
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
			<label class="label" for="dk-sites">Allowed Sites (optional)</label>
			<FilterableMultiSelect
				id="dk-sites"
				mono
				allowCustom
				placeholder="Select sites (leave empty for all accessible sites)…"
				options={siteOptions}
				bind:selected={selectedSites}
			/>
			<p class="field-hint">Restrict this key to specific domains for least-privilege CI deploys.</p>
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
	subtitle="This plaintext secret is shown only once and cannot be retrieved later."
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
