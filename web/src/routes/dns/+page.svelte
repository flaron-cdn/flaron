<script lang="ts">
	import { onMount } from 'svelte';
	import { Globe, Plus, Trash2, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal, StatCard } from '$lib/components';
	import type { ColumnDef, FacetChip } from '$lib/components';
	import type { DNSZone, NameserverGroup } from '$lib/types';

	type ZoneRow = DNSZone & Record<string, unknown>;

	let zones = $state<ZoneRow[]>([]);
	let nsGroups = $state<NameserverGroup[]>([]);
	let loading = $state(true);

	// Create zone modal
	let createOpen = $state(false);
	let saving = $state(false);
	let formError = $state('');

	let zZone = $state('');
	let zPrimaryNs = $state('');
	let zAdminEmail = $state('');
	let zRefresh = $state(3600);
	let zRetry = $state(900);
	let zExpire = $state(1209600);
	let zMinTtl = $state(300);
	let zNsGroup = $state('');
	let zNameservers = $state('');

	async function loadAll() {
		loading = true;
		try {
			const [zoneList, groupList] = await Promise.all([
				api.get<DNSZone[]>('/api/v1/dns/zones'),
				api.get<NameserverGroup[]>('/api/v1/nameservers').catch(() => [] as NameserverGroup[])
			]);
			zones = (zoneList ?? []).map((z) => ({ ...z }));
			nsGroups = groupList ?? [];
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load DNS zones');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function resetForm() {
		zZone = '';
		zPrimaryNs = '';
		zAdminEmail = '';
		zRefresh = 3600;
		zRetry = 900;
		zExpire = 1209600;
		zMinTtl = 300;
		zNsGroup = '';
		zNameservers = '';
		formError = '';
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const zone = zZone.trim().toLowerCase().replace(/\.$/, '');
		if (!zone) {
			formError = 'Zone name is required.';
			return;
		}
		saving = true;
		try {
			await api.post('/api/v1/dns/zones', {
				zone,
				primary_ns: zPrimaryNs.trim() || undefined,
				admin_email: zAdminEmail.trim() || undefined,
				refresh: Number(zRefresh) || 3600,
				retry: Number(zRetry) || 900,
				expire: Number(zExpire) || 1209600,
				min_ttl: Number(zMinTtl) || 300,
				nameserver_group: zNsGroup.trim() || undefined,
				nameservers: zNsGroup ? undefined : splitLinesOrCommas(zNameservers)
			});
			toastStore.success(`DNS zone "${zone}" created.`);
			createOpen = false;
			resetForm();
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to create zone';
		} finally {
			saving = false;
		}
	}

	async function handleDelete(z: ZoneRow) {
		const ok = await confirmStore.ask({
			title: `Delete DNS zone "${z.zone}"?`,
			message:
				'All records inside this authoritative zone will be permanently deleted across the cluster.',
			confirmLabel: 'Delete zone',
			danger: true,
			requireText: z.zone
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/dns/zones/${enc(z.zone)}`);
			toastStore.success(`Deleted zone "${z.zone}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete zone');
		}
	}

	const columns: ColumnDef<ZoneRow>[] = [
		{ key: 'zone', label: 'Zone', sortable: true },
		{ key: 'primary_ns', label: 'Primary NS', sortable: true, hideOnMobile: true },
		{ key: 'nameserver_group', label: 'Nameservers', sortable: true },
		{ key: 'serial', label: 'SOA Serial', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<ZoneRow>[] = [
		{ id: 'grouped', label: 'NS Group', predicate: (r) => Boolean(r.nameserver_group) },
		{ id: 'custom-ns', label: 'Custom NS', predicate: (r) => !r.nameserver_group }
	];
</script>

<svelte:head>
	<title>DNS Zones · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">DNS Zones</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Authoritative DNS zones, SOA parameters, and GeoDNS / DYNA record management.
			</p>
		</div>
		<button
			type="button"
			class="btn btn-primary"
			onclick={() => {
				resetForm();
				createOpen = true;
			}}
		>
			<Plus class="h-4 w-4" />
			New DNS Zone
		</button>
	</div>

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Total Zones" value={zones.length}>
			{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Using NS Group"
			value={zones.filter((z) => z.nameserver_group).length}
			tone="primary"
		/>
		<StatCard label="Nameserver Groups" value={nsGroups.length} />
	</div>

	<DataTable
		rows={zones}
		{columns}
		{facets}
		rowKey={(r) => r.zone}
		defaultSort="zone"
		searchPlaceholder="Search zones by name, primary NS, or NS group…"
		searchText={(r) =>
			[r.zone, r.primary_ns ?? '', r.nameserver_group ?? '', ...(r.nameservers ?? [])].join(' ')}
		{loading}
		emptyTitle="No DNS zones yet"
		emptyDescription="Create an authoritative DNS zone to serve A, AAAA, CNAME, MX, TXT, SRV, NS, and DYNA records."
	>
		{#snippet rowSnippet(row)}
			<td class="px-4 py-3">
				<a
					href="/dns/{enc(row.zone)}"
					class="font-mono text-sm font-semibold hover:underline"
					style="color: var(--accent-text);"
				>
					{row.zone}
				</a>
			</td>
			<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-secondary);">
				{row.primary_ns || '—'}
			</td>
			<td class="px-4 py-3">
				{#if row.nameserver_group}
					<Badge variant="primary" mono>group:{row.nameserver_group}</Badge>
				{:else if row.nameservers?.length}
					<Badge variant="neutral">{row.nameservers.length} custom NS</Badge>
				{:else}
					<span class="text-xs" style="color: var(--text-muted);">Default</span>
				{/if}
			</td>
			<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-muted);">
				{row.serial ?? '—'}
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					<a href="/dns/{enc(row.zone)}" class="btn btn-sm btn-ghost">
						<ExternalLink class="h-3.5 w-3.5" />
						Manage
					</a>
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete zone {row.zone}"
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
	title="Create DNS Zone"
	subtitle="Configure SOA settings and nameserver assignment for a new authoritative zone."
	size="lg"
	onClose={() => (createOpen = false)}
>
	<form id="create-zone-form" class="space-y-4" onsubmit={handleCreate}>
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
				<label class="label" for="z-zone">Zone Name</label>
				<input
					id="z-zone"
					class="input font-mono"
					placeholder="example.com"
					required
					bind:value={zZone}
				/>
			</div>
			<div>
				<label class="label" for="z-primary-ns">Primary NS (SOA MNAME)</label>
				<input
					id="z-primary-ns"
					class="input font-mono"
					placeholder="ns1.example.com"
					bind:value={zPrimaryNs}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="z-admin-email">Admin Email (SOA RNAME)</label>
				<input
					id="z-admin-email"
					class="input font-mono"
					placeholder="hostmaster@example.com"
					bind:value={zAdminEmail}
				/>
			</div>
			<div>
				<label class="label" for="z-ns-group">Nameserver Group (optional)</label>
				<select id="z-ns-group" class="select" bind:value={zNsGroup}>
					<option value="">None (use custom nameservers below)</option>
					{#each nsGroups as g (g.name)}
						<option value={g.name}>{g.name} ({g.nameservers.length} NS)</option>
					{/each}
				</select>
			</div>
		</div>

		{#if !zNsGroup}
			<div>
				<label class="label" for="z-nameservers">Custom Nameservers</label>
				<textarea
					id="z-nameservers"
					rows="2"
					class="textarea font-mono text-xs"
					placeholder="ns1.example.com&#10;ns2.example.com"
					bind:value={zNameservers}
				></textarea>
			</div>
		{/if}

		<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
			<div>
				<label class="label" for="z-refresh">Refresh (s)</label>
				<input id="z-refresh" type="number" class="input font-mono" bind:value={zRefresh} />
			</div>
			<div>
				<label class="label" for="z-retry">Retry (s)</label>
				<input id="z-retry" type="number" class="input font-mono" bind:value={zRetry} />
			</div>
			<div>
				<label class="label" for="z-expire">Expire (s)</label>
				<input id="z-expire" type="number" class="input font-mono" bind:value={zExpire} />
			</div>
			<div>
				<label class="label" for="z-minttl">Min TTL (s)</label>
				<input id="z-minttl" type="number" class="input font-mono" bind:value={zMinTtl} />
			</div>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (createOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="create-zone-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Creating…' : 'Create Zone'}
		</button>
	{/snippet}
</Modal>
