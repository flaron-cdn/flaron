<script lang="ts">
	import { onMount } from 'svelte';
	import { Network, Plus, Trash2, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal, PageHeader, SectionTabs } from '$lib/components';
	import type { ColumnDef, SectionTabItem } from '$lib/components';
	import type { NameserverGroup } from '$lib/types';

	type NSRow = NameserverGroup & Record<string, unknown>;

	let groups = $state<NSRow[]>([]);
	let loading = $state(true);

	let createOpen = $state(false);
	let saving = $state(false);
	let formError = $state('');
	let newName = $state('');
	let newNsText = $state('');

	let dnsTabs = $derived<SectionTabItem[]>([
		{ id: 'zones', label: 'DNS Zones', href: '/dns' },
		{ id: 'pools', label: 'Failover Pools', href: '/dns/pools' },
		{
			id: 'nameservers',
			label: 'Nameserver Groups',
			href: '/nameservers',
			badge: groups.length || undefined
		},
		...(authStore.isAdmin
			? [{ id: 'georouting', label: 'Geo-Routing Policy', href: '/georouting' }]
			: []),
		{ id: 'sovereignty', label: 'Edge Sovereignty', href: '/sovereignty' }
	]);

	async function loadGroups() {
		loading = true;
		try {
			const data = await api.get<NameserverGroup[]>('/api/v1/nameservers');
			groups = (data ?? []).map((g) => ({ ...g }));
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load nameserver groups');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadGroups();
	});

	function openCreateModal() {
		formError = '';
		newName = '';
		newNsText = '';
		createOpen = true;
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const name = newName.trim();
		const nameservers = splitLinesOrCommas(newNsText);
		if (!name || nameservers.length === 0) {
			formError = 'Group name and at least one nameserver hostname are required.';
			return;
		}
		saving = true;
		try {
			await api.post('/api/v1/nameservers', { name, nameservers });
			toastStore.success(`Nameserver group "${name}" created.`);
			createOpen = false;
			newName = '';
			newNsText = '';
			await loadGroups();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to create group';
		} finally {
			saving = false;
		}
	}

	async function handleDelete(g: NSRow) {
		const ok = await confirmStore.ask({
			title: `Delete nameserver group "${g.name}"?`,
			message: 'DNS zones assigned to this group must be reassigned before deleting.',
			confirmLabel: 'Delete Group',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/nameservers/${enc(g.name)}`);
			toastStore.success(`Deleted nameserver group "${g.name}".`);
			await loadGroups();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete group');
		}
	}

	const columns: ColumnDef<NSRow>[] = [
		{ key: 'name', label: 'Group Name', sortable: true },
		{
			key: 'nameservers',
			label: 'Authoritative Nameservers',
			sortValue: (r) => r.nameservers?.length ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];
</script>

<svelte:head>
	<title>Nameserver Groups · DNS & Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DNS & Routing"
		subtitle="Reusable authoritative nameserver sets shared across multiple DNS zones."
	>
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateModal}>
					<Plus class="h-4 w-4" />
					New NS Group
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={dnsTabs} activeId="nameservers" ariaLabel="DNS and Routing sections" />

	<DataTable
		rows={groups}
		{columns}
		rowKey={(r) => r.name}
		defaultSort="name"
		searchPlaceholder="Filter nameserver groups…"
		searchText={(r) => [r.name, ...(r.nameservers ?? [])].join(' ')}
		{loading}
		emptyTitle="No nameserver groups configured"
		emptyDescription="Create a reusable nameserver set so you don't have to repeat NS hostnames on every zone."
	>
		{#snippet emptyAction()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateModal}>
					<Plus class="h-4 w-4" />
					Create Nameserver Group
				</button>
			{/if}
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-3">
				<a
					href="/nameservers/{enc(row.name)}"
					class="inline-flex items-center gap-2 font-mono text-sm font-semibold hover:underline"
					style="color: var(--accent-text);"
				>
					<Network class="h-3.5 w-3.5" />
					{row.name}
				</a>
			</td>
			<td class="px-4 py-3">
				<div class="flex flex-wrap gap-1.5">
					{#each row.nameservers ?? [] as ns, idx (`${ns}-${idx}`)}
						<Badge variant="neutral" mono>{ns}</Badge>
					{/each}
				</div>
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					<a href="/nameservers/{enc(row.name)}" class="btn btn-sm btn-ghost">
						<ExternalLink class="h-3.5 w-3.5" />
						Edit
					</a>
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete group {row.name}"
							onclick={() => handleDelete(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					{/if}
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal
	open={createOpen}
	title="Create Nameserver Group"
	size="md"
	onClose={() => (createOpen = false)}
>
	<form id="create-ns-form" class="space-y-4" onsubmit={handleCreate}>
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
			<label class="label" for="ns-group-name">Group Name</label>
			<input
				id="ns-group-name"
				class="input font-mono"
				placeholder="primary-edge-ns"
				required
				bind:value={newName}
			/>
		</div>
		<div>
			<label class="label" for="ns-group-hosts">Nameserver Hostnames</label>
			<textarea
				id="ns-group-hosts"
				rows="4"
				class="textarea font-mono text-xs"
				placeholder="ns1.example.com&#10;ns2.example.com"
				required
				bind:value={newNsText}
			></textarea>
			<p class="field-hint">One FQDN per line or comma-separated.</p>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (createOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="create-ns-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Creating…' : 'Create Group'}
		</button>
	{/snippet}
</Modal>
