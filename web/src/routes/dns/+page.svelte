<script lang="ts">
	import { onMount } from 'svelte';
	import { Globe, Plus, Trash2, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		DurationInput,
		FilterableSelect,
		Modal,
		PageHeader,
		SectionTabs,
		StatCard
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem, SelectOption } from '$lib/components';
	import type { DNSZone, NameserverGroup } from '$lib/types';

	type ZoneRow = DNSZone & Record<string, unknown>;

	let zones = $state<ZoneRow[]>([]);
	let nsGroups = $state<NameserverGroup[]>([]);
	let loading = $state(true);

	// Create zone modal
	let createOpen = $state(false);
	let soaOpen = $state(false);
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

	let dnsTabs = $derived<SectionTabItem[]>([
		{ id: 'zones', label: 'DNS Zones', href: '/dns', badge: zones.length || undefined },
		{
			id: 'nameservers',
			label: 'Nameserver Groups',
			href: '/nameservers',
			badge: nsGroups.length || undefined
		},
		...(authStore.isAdmin
			? [{ id: 'georouting', label: 'Geo-Routing Policy', href: '/georouting' }]
			: [])
	]);

	let nsGroupOptions = $derived<SelectOption[]>([
		{
			value: '',
			label: 'None (use custom nameservers)',
			description: 'Specify authoritative NS hostnames manually'
		},
		...nsGroups.map((g) => ({
			value: g.name,
			label: g.name,
			description: g.nameservers.join(', '),
			badge: `${g.nameservers.length} NS`
		}))
	]);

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
		zNsGroup = nsGroups.length > 0 ? nsGroups[0].name : '';
		zNameservers = '';
		soaOpen = false;
		formError = '';
	}

	function openCreateModal() {
		resetForm();
		createOpen = true;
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
			confirmLabel: 'Delete Zone',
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
	<title>DNS & Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DNS & Routing"
		subtitle="Authoritative DNS zones, reusable nameserver groups, and smart geographic traffic routing."
	>
		{#snippet actions()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				New DNS Zone
			</button>
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={dnsTabs} activeId="zones" ariaLabel="DNS and Routing sections" />

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Authoritative Zones" value={zones.length}>
			{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Using NS Group"
			value={zones.filter((z) => z.nameserver_group).length}
			href="/nameservers"
		/>
		<StatCard label="Nameserver Groups" value={nsGroups.length} href="/nameservers" />
	</div>

	<DataTable
		rows={zones}
		{columns}
		{facets}
		rowKey={(r) => r.zone}
		defaultSort="zone"
		searchPlaceholder="Filter zones by name, primary NS, or NS group…"
		searchText={(r) =>
			[r.zone, r.primary_ns ?? '', r.nameserver_group ?? '', ...(r.nameservers ?? [])].join(' ')}
		{loading}
		emptyTitle="No DNS zones configured"
		emptyDescription="Create an authoritative DNS zone to serve standard DNS records and geo-routed DYNA records."
	>
		{#snippet emptyAction()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				Create Your First DNS Zone
			</button>
		{/snippet}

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
					<Badge variant="neutral" mono>group:{row.nameserver_group}</Badge>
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
						Records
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
	subtitle="Enter your root domain and pick a nameserver group. Standard SOA timers are pre-filled."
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
			<label class="label" for="z-ns-group">Nameserver Group</label>
			<FilterableSelect
				id="z-ns-group"
				options={nsGroupOptions}
				placeholder="Select a nameserver group…"
				bind:value={zNsGroup}
			/>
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

		<CollapsibleSection
			title="SOA Parameters & Timers (Optional)"
			subtitle="Override primary nameserver, hostmaster email, and RFC SOA refresh/retry/expire intervals."
			summary="Defaults applied"
			bind:open={soaOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="z-primary-ns">Primary Nameserver (SOA)</label>
						<input
							id="z-primary-ns"
							class="input font-mono"
							placeholder="ns1.example.com"
							bind:value={zPrimaryNs}
						/>
					</div>
					<div>
						<label class="label" for="z-admin-email">Hostmaster Email (SOA)</label>
						<input
							id="z-admin-email"
							class="input font-mono"
							placeholder="hostmaster@example.com"
							bind:value={zAdminEmail}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<DurationInput id="z-refresh" label="Refresh Interval" defaultUnit="h" bind:value={zRefresh} />
					<DurationInput id="z-retry" label="Retry Interval" defaultUnit="m" bind:value={zRetry} />
					<DurationInput id="z-expire" label="Expire Window" defaultUnit="d" bind:value={zExpire} />
					<DurationInput id="z-minttl" label="Minimum TTL" defaultUnit="m" bind:value={zMinTtl} />
				</div>
			</div>
		</CollapsibleSection>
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
