<script lang="ts">
	import { onMount } from 'svelte';
	import { Server, Plus, Lock, Unlock, Trash2, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		Modal,
		PageHeader,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip } from '$lib/components';
	import type { OriginServer } from '$lib/types';

	type OriginRow = OriginServer & Record<string, unknown>;

	let origins = $state<OriginRow[]>([]);
	let loading = $state(true);

	// Create modal state
	let createOpen = $state(false);
	let advancedOpen = $state(false);
	let saving = $state(false);
	let formError = $state('');
	let newName = $state('');
	let newAddress = $state('');
	let newPort = $state(443);
	let newTls = $state(true);
	let newSni = $state('');
	let newIPv4 = $state('');
	let newIPv6 = $state('');

	async function loadOrigins() {
		loading = true;
		try {
			const data = await api.get<OriginServer[]>('/api/v1/origins');
			origins = (data ?? []).map((o) => ({ ...o }));
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load origins');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadOrigins();
	});

	function resetForm() {
		newName = '';
		newAddress = '';
		newPort = 443;
		newTls = true;
		newSni = '';
		newIPv4 = '';
		newIPv6 = '';
		advancedOpen = false;
		formError = '';
	}

	function openCreateModal() {
		resetForm();
		createOpen = true;
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const name = newName.trim();
		const address = newAddress.trim();
		if (!name || !address) {
			formError = 'Origin name and server address are required.';
			return;
		}
		if (newPort < 1 || newPort > 65535) {
			formError = 'Port must be between 1 and 65535.';
			return;
		}

		saving = true;
		try {
			await api.post('/api/v1/origins', {
				name,
				address,
				port: Number(newPort) || (newTls ? 443 : 80),
				tls: newTls,
				sni_hostname: newSni.trim() || undefined,
				ipv4_addresses: splitLinesOrCommas(newIPv4),
				ipv6_addresses: splitLinesOrCommas(newIPv6)
			});
			toastStore.success(`Backend origin "${name}" created.`);
			createOpen = false;
			resetForm();
			await loadOrigins();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to create origin';
		} finally {
			saving = false;
		}
	}

	async function handleDelete(o: OriginRow) {
		const ok = await confirmStore.ask({
			title: `Delete backend origin "${o.name}"?`,
			message:
				'Sites currently pointing to this backend must be reassigned before deleting. This action cannot be undone.',
			confirmLabel: 'Delete Origin',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/origins/${enc(o.name)}`);
			toastStore.success(`Deleted backend origin "${o.name}".`);
			await loadOrigins();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete origin');
		}
	}

	const columns: ColumnDef<OriginRow>[] = [
		{ key: 'name', label: 'Origin Name', sortable: true },
		{ key: 'address', label: 'Server Address', sortable: true },
		{ key: 'tls', label: 'Transport', sortable: true, sortValue: (r) => (r.tls ? 1 : 0) },
		{
			key: 'ips',
			label: 'Static IP Pool',
			hideOnMobile: true,
			sortValue: (r) => (r.ipv4_addresses?.length ?? 0) + (r.ipv6_addresses?.length ?? 0)
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<OriginRow>[] = [
		{ id: 'tls', label: 'HTTPS / TLS', predicate: (r) => Boolean(r.tls) },
		{ id: 'plain', label: 'Plain HTTP', predicate: (r) => !r.tls },
		{
			id: 'pinned',
			label: 'Pinned IP Pool',
			predicate: (r) => (r.ipv4_addresses?.length ?? 0) + (r.ipv6_addresses?.length ?? 0) > 0
		}
	];

	let tlsCount = $derived(origins.filter((o) => o.tls).length);
	let pinnedCount = $derived(
		origins.filter((o) => (o.ipv4_addresses?.length ?? 0) + (o.ipv6_addresses?.length ?? 0) > 0)
			.length
	);

	let advancedSummary = $derived.by(() => {
		const parts: string[] = [];
		if (newSni.trim()) parts.push(`SNI: ${newSni.trim()}`);
		const v4 = splitLinesOrCommas(newIPv4).length;
		const v6 = splitLinesOrCommas(newIPv6).length;
		if (v4) parts.push(`${v4} IPv4`);
		if (v6) parts.push(`${v6} IPv6`);
		return parts.length > 0 ? parts.join(' · ') : 'Optional';
	});
</script>

<svelte:head>
	<title>Backend Origins · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Backend Origins"
		subtitle="Your upstream web servers or IPs that Flaron fetches content from when proxying visitor traffic."
	>
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateModal}>
					<Plus class="h-4 w-4" />
					Add Origin
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Backend Origins" value={origins.length}>
			{#snippet icon()}<Server class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard label="Encrypted (HTTPS)" value={tlsCount} tone="success">
			{#snippet icon()}<Lock class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard label="Pinned IP Pools" value={pinnedCount} sub="Bypassing origin DNS lookups" />
	</div>

	<DataTable
		rows={origins}
		{columns}
		{facets}
		rowKey={(r) => r.name}
		defaultSort="name"
		searchPlaceholder="Filter origins by name, host, SNI, or IP…"
		searchText={(r) =>
			[
				r.name,
				r.address,
				r.sni_hostname ?? '',
				...(r.ipv4_addresses ?? []),
				...(r.ipv6_addresses ?? [])
			].join(' ')}
		{loading}
		emptyTitle="No backend origins configured"
		emptyDescription="Add an upstream server (hostname or IP) so your proxied sites know where to fetch content."
	>
		{#snippet emptyAction()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateModal}>
					<Plus class="h-4 w-4" />
					Add Your First Origin
				</button>
			{/if}
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-3 font-medium">
				<a
					href="/origins/{enc(row.name)}"
					class="inline-flex items-center gap-1.5 font-mono text-sm font-semibold hover:underline"
					style="color: var(--accent-text);"
				>
					{row.name}
				</a>
			</td>
			<td class="px-4 py-3 font-mono text-xs" style="color: var(--text-secondary);">
				{row.address}:{row.port || (row.tls ? 443 : 80)}
			</td>
			<td class="px-4 py-3">
				<div class="flex flex-wrap items-center gap-1.5">
					{#if row.tls}
						<Badge variant="success">
							<Lock class="h-3 w-3" />
							HTTPS
						</Badge>
					{:else}
						<Badge variant="neutral">
							<Unlock class="h-3 w-3" />
							HTTP
						</Badge>
					{/if}
					{#if row.sni_hostname}
						<Badge variant="neutral" mono>SNI: {row.sni_hostname}</Badge>
					{/if}
				</div>
			</td>
			<td class="hidden px-4 py-3 md:table-cell">
				<div class="flex flex-wrap items-center gap-1.5 text-xs">
					{#if row.ipv4_addresses?.length}
						<Badge variant="neutral" mono>{row.ipv4_addresses.length} IPv4</Badge>
					{/if}
					{#if row.ipv6_addresses?.length}
						<Badge variant="neutral" mono>{row.ipv6_addresses.length} IPv6</Badge>
					{/if}
					{#if !row.ipv4_addresses?.length && !row.ipv6_addresses?.length}
						<span style="color: var(--text-muted);">DNS resolved</span>
					{/if}
				</div>
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					<a href="/origins/{enc(row.name)}" class="btn btn-sm btn-ghost">
						<ExternalLink class="h-3.5 w-3.5" />
						Edit
					</a>
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete origin {row.name}"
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
	title="Add Backend Origin"
	subtitle="Connect an upstream web server or load balancer for your proxied sites."
	size="lg"
	onClose={() => (createOpen = false)}
>
	<form id="create-origin-form" class="space-y-4" onsubmit={handleCreate}>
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
				<label class="label" for="origin-name">Origin Name</label>
				<input
					id="origin-name"
					class="input font-mono"
					placeholder="app-backend-primary"
					required
					bind:value={newName}
				/>
				<p class="field-hint">Short identifier selected when configuring sites.</p>
			</div>
			<div>
				<label class="label" for="origin-address">Server Hostname or IP</label>
				<input
					id="origin-address"
					class="input font-mono"
					placeholder="origin.example.com"
					required
					bind:value={newAddress}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="origin-port">Port</label>
				<input
					id="origin-port"
					type="number"
					min="1"
					max="65535"
					class="input font-mono"
					bind:value={newPort}
				/>
			</div>
			<div class="pt-4">
				<ToggleSwitch
					id="origin-tls"
					label="Connect over HTTPS (TLS)"
					description="Encrypt traffic between Flaron edge nodes and this backend."
					bind:checked={newTls}
					onchange={(v) => {
						if (v && newPort === 80) newPort = 443;
						if (!v && newPort === 443) newPort = 80;
					}}
				/>
			</div>
		</div>

		<CollapsibleSection
			title="Advanced Networking (SNI & Static IP Pools)"
			subtitle="Override TLS SNI verification or pin static IPv4/IPv6 addresses to skip origin DNS lookups."
			summary={advancedSummary}
			bind:open={advancedOpen}
		>
			<div class="space-y-4">
				<div>
					<label class="label" for="origin-sni">TLS SNI Hostname Override</label>
					<input
						id="origin-sni"
						class="input font-mono"
						placeholder="origin.example.com"
						disabled={!newTls}
						bind:value={newSni}
					/>
					<p class="field-hint">
						Leave blank to use the upstream address as the TLS server name.
					</p>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="origin-ipv4">Pinned IPv4 Addresses</label>
						<textarea
							id="origin-ipv4"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="192.0.2.10&#10;192.0.2.11"
							bind:value={newIPv4}
						></textarea>
						<p class="field-hint">One IPv4 per line or comma-separated.</p>
					</div>
					<div>
						<label class="label" for="origin-ipv6">Pinned IPv6 Addresses</label>
						<textarea
							id="origin-ipv6"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="2001:db8::10&#10;2001:db8::11"
							bind:value={newIPv6}
						></textarea>
						<p class="field-hint">One IPv6 per line or comma-separated.</p>
					</div>
				</div>
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (createOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="create-origin-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Creating…' : 'Create Origin'}
		</button>
	{/snippet}
</Modal>
