<script lang="ts">
	import { onMount } from 'svelte';
	import { Server, Plus, Lock, Unlock, Trash2, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal, StatCard } from '$lib/components';
	import type { ColumnDef, FacetChip } from '$lib/components';
	import type { OriginServer } from '$lib/types';

	type OriginRow = OriginServer & Record<string, unknown>;

	let origins = $state<OriginRow[]>([]);
	let loading = $state(true);

	// Create modal state
	let createOpen = $state(false);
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
		formError = '';
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const name = newName.trim();
		const address = newAddress.trim();
		if (!name || !address) {
			formError = 'Name and address are required.';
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
			toastStore.success(`Origin "${name}" created.`);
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
			title: `Delete origin "${o.name}"?`,
			message:
				'Domains referencing this origin must be reassigned first. This action cannot be undone.',
			confirmLabel: 'Delete origin',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/origins/${enc(o.name)}`);
			toastStore.success(`Deleted origin "${o.name}".`);
			await loadOrigins();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete origin');
		}
	}

	const columns: ColumnDef<OriginRow>[] = [
		{ key: 'name', label: 'Origin Name', sortable: true },
		{ key: 'address', label: 'Upstream Address', sortable: true },
		{ key: 'tls', label: 'TLS / SNI', sortable: true, sortValue: (r) => (r.tls ? 1 : 0) },
		{
			key: 'ips',
			label: 'Pinned IPs',
			hideOnMobile: true,
			sortValue: (r) => (r.ipv4_addresses?.length ?? 0) + (r.ipv6_addresses?.length ?? 0)
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<OriginRow>[] = [
		{ id: 'tls', label: 'TLS Enabled', predicate: (r) => Boolean(r.tls) },
		{ id: 'plain', label: 'Plain HTTP', predicate: (r) => !r.tls },
		{
			id: 'pinned',
			label: 'Static IP Pool',
			predicate: (r) => (r.ipv4_addresses?.length ?? 0) + (r.ipv6_addresses?.length ?? 0) > 0
		}
	];

	let tlsCount = $derived(origins.filter((o) => o.tls).length);
	let pinnedCount = $derived(
		origins.filter((o) => (o.ipv4_addresses?.length ?? 0) + (o.ipv6_addresses?.length ?? 0) > 0)
			.length
	);
</script>

<svelte:head>
	<title>Origins · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight" style="color: var(--text-primary);">
				Origin Servers
			</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Manage upstream backend servers, TLS/SNI verification, and pinned IPv4/IPv6 address pools.
			</p>
		</div>
		{#if authStore.isAdmin}
			<button
				type="button"
				class="btn btn-primary"
				onclick={() => {
					resetForm();
					createOpen = true;
				}}
			>
				<Plus class="h-4 w-4" />
				New Origin
			</button>
		{/if}
	</div>

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Total Origins" value={origins.length}>
			{#snippet icon()}<Server class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard label="TLS Upstream" value={tlsCount} tone="success">
			{#snippet icon()}<Lock class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard label="Pinned IP Pools" value={pinnedCount} tone="primary" sub="Bypassing origin DNS" />
	</div>

	<DataTable
		rows={origins}
		{columns}
		{facets}
		rowKey={(r) => r.name}
		defaultSort="name"
		searchPlaceholder="Search origins by name, host, SNI, or IP…"
		searchText={(r) =>
			[
				r.name,
				r.address,
				r.sni_hostname ?? '',
				...(r.ipv4_addresses ?? []),
				...(r.ipv6_addresses ?? [])
			].join(' ')}
		{loading}
		emptyTitle="No origin servers configured"
		emptyDescription="Create an origin server to route proxy domains to your upstream infrastructure."
	>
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
							TLS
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
						<Badge variant="primary" mono>{row.ipv4_addresses.length} IPv4</Badge>
					{/if}
					{#if row.ipv6_addresses?.length}
						<Badge variant="primary" mono>{row.ipv6_addresses.length} IPv6</Badge>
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
	title="Create Origin Server"
	subtitle="Configure an upstream server target for proxy domains."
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
				<p class="field-hint">Unique identifier referenced by proxy domains.</p>
			</div>
			<div>
				<label class="label" for="origin-address">Address (Hostname or IP)</label>
				<input
					id="origin-address"
					class="input font-mono"
					placeholder="origin.example.com"
					required
					bind:value={newAddress}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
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
			<div class="flex items-end pb-2">
				<label class="inline-flex cursor-pointer items-center gap-2 text-sm font-medium">
					<input
						id="origin-tls"
						type="checkbox"
						bind:checked={newTls}
						onchange={() => {
							if (newTls && newPort === 80) newPort = 443;
							if (!newTls && newPort === 443) newPort = 80;
						}}
					/>
					Connect via TLS (HTTPS)
				</label>
			</div>
			<div>
				<label class="label" for="origin-sni">SNI Hostname (optional)</label>
				<input
					id="origin-sni"
					class="input font-mono"
					placeholder="origin.example.com"
					disabled={!newTls}
					bind:value={newSni}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="origin-ipv4">Pinned IPv4 Addresses (optional)</label>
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
				<label class="label" for="origin-ipv6">Pinned IPv6 Addresses (optional)</label>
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
