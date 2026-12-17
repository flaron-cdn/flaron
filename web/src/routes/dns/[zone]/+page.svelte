<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Plus, Trash2 } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { Badge, PageHeader, SectionTabs } from '$lib/components';
	import type { SectionTabItem } from '$lib/components';
	import type {
		DNSPool,
		DNSRecord,
		DNSToken,
		DNSZone,
		EdgeNode,
		NameserverGroup
	} from '$lib/types';

	import RecordsTab, { type CreateRecordTrigger } from './tabs/RecordsTab.svelte';
	import PoolsTab from './tabs/PoolsTab.svelte';
	import ForwardingTransfersTab from './tabs/ForwardingTransfersTab.svelte';
	import DnssecTab from './tabs/DnssecTab.svelte';
	import TokensTab from './tabs/TokensTab.svelte';

	type TabId = 'records' | 'pools' | 'transfers' | 'dnssec' | 'tokens';
	const VALID_TABS: readonly TabId[] = ['records', 'pools', 'transfers', 'dnssec', 'tokens'];

	let zoneName = $derived(decodeURIComponent(page.params.zone ?? ''));

	let activeTab = $derived.by<TabId>(() => {
		const raw = page.url.searchParams.get('tab') as TabId | null;
		return raw && VALID_TABS.includes(raw) ? raw : 'records';
	});

	let zone = $state<DNSZone | null>(null);
	let records = $state<DNSRecord[]>([]);
	let pools = $state<DNSPool[]>([]);
	let nsGroups = $state<NameserverGroup[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let activeTokensCount = $state(0);
	let dnssecEnabled = $state(false);
	let loading = $state(true);
	let notFound = $state(false);

	// Signal passed down to RecordsTab to open the Add Record modal (including Bind as POOL Record!)
	let createRecordReq = $state<CreateRecordTrigger | null>(null);
	let createNonce = 1;

	async function loadAll() {
		loading = true;
		notFound = false;
		try {
			const [z, recs, poolList, groups, edgeList, tokenList] = await Promise.all([
				api.get<DNSZone>(`/api/v1/dns/zones/${enc(zoneName)}`),
				api.get<DNSRecord[]>(`/api/v1/dns/zones/${enc(zoneName)}/records`),
				api.get<DNSPool[]>('/api/v1/dns/pools').catch(() => [] as DNSPool[]),
				api.get<NameserverGroup[]>('/api/v1/nameservers').catch(() => [] as NameserverGroup[]),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[]),
				api.get<DNSToken[]>(`/api/v1/dns/zones/${enc(zoneName)}/tokens`).catch(() => [] as DNSToken[])
			]);
			zone = z;
			dnssecEnabled = Boolean(z.dnssec_enabled);
			records = recs ?? [];
			pools = Array.isArray(poolList) ? poolList : [];
			nsGroups = groups ?? [];
			edges = edgeList ?? [];
			activeTokensCount = Array.isArray(tokenList) ? tokenList.filter((t) => t.enabled).length : 0;
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				notFound = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load zone');
			}
		} finally {
			loading = false;
		}
	}

	async function refreshPools() {
		try {
			const poolList = await api.get<DNSPool[]>('/api/v1/dns/pools');
			pools = Array.isArray(poolList) ? poolList : [];
		} catch {
			// ignore transient pool refresh errors
		}
	}

	onMount(() => {
		loadAll();
	});

	async function switchTab(next: string) {
		const tab = next as TabId;
		if (tab === activeTab || !VALID_TABS.includes(tab)) return;
		const url = new URL(page.url);
		url.searchParams.set('tab', tab);
		await goto(url.pathname + url.search, { replaceState: true, noScroll: true });
	}

	function handleZoneUpdated(updated: DNSZone) {
		zone = updated;
		if (updated.dnssec_enabled !== undefined) {
			dnssecEnabled = Boolean(updated.dnssec_enabled);
		}
	}

	async function triggerAddRecord(type = 'A', poolName = '') {
		if (activeTab !== 'records') {
			await switchTab('records');
		}
		createRecordReq = { nonce: createNonce++, type, poolName };
	}

	async function handleBindPool(poolName: string) {
		await triggerAddRecord('POOL', poolName);
	}

	async function handleDeleteZone() {
		const ok = await confirmStore.ask({
			title: `Delete zone "${zoneName}"?`,
			message: 'This deletes the zone and every DNS record inside it.',
			confirmLabel: 'Delete Zone',
			danger: true,
			requireText: zoneName
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/dns/zones/${enc(zoneName)}`);
			toastStore.success(`Deleted zone "${zoneName}".`);
			await goto('/dns');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete zone');
		}
	}

	let transfersBadge = $derived.by<string | undefined>(() => {
		if (!zone) return undefined;
		const fwdCount = (zone.forward_rules ?? []).filter((r) => r.enabled).length;
		if (zone.secondary?.enabled) return 'Sec';
		if (zone.transfer?.enabled && fwdCount > 0) return `${fwdCount}+AXFR`;
		if (zone.transfer?.enabled) return 'AXFR';
		if (fwdCount > 0) return String(fwdCount);
		return undefined;
	});

	let sectionTabs = $derived<SectionTabItem[]>([
		{ id: 'records', label: 'Records', badge: records.length || undefined },
		{ id: 'pools', label: 'Pools & Failover', badge: pools.length || undefined },
		{ id: 'transfers', label: 'Forwarding & Transfers', badge: transfersBadge },
		{ id: 'dnssec', label: 'DNSSEC', badge: dnssecEnabled ? 'ON' : undefined },
		{ id: 'tokens', label: 'DDNS & ACME Tokens', badge: activeTokensCount || undefined }
	]);
</script>

<svelte:head>
	<title>{zoneName} · DNS &amp; Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title={zoneName}
		monoTitle
		subtitle="Authoritative DNS records, health-checked failover pools, forwarding &amp; AXFR transfers, online DNSSEC, and scoped DDNS/ACME tokens."
		breadcrumbs={[
			{ label: 'DNS & Routing', href: '/dns' },
			{ label: zoneName }
		]}
	>
		{#snippet badges()}
			{#if zone?.serial}
				<Badge variant="neutral" mono>SOA #{zone.serial}</Badge>
			{/if}
			{#if dnssecEnabled}
				<Badge variant="success">DNSSEC</Badge>
			{/if}
			{#if zone?.secondary?.enabled}
				<Badge variant="warning">Secondary</Badge>
			{/if}
			{#if zone?.cname_flattening}
				<Badge variant="primary">CNAME Flatten</Badge>
			{/if}
			{#if zone?.nameserver_group}
				<Badge variant="neutral" mono>NS Group: {zone.nameserver_group}</Badge>
			{/if}
			{#if zone?.rrl_override?.enabled === 'enabled'}
				<Badge variant="neutral">RRL Override</Badge>
			{:else if zone?.rrl_override?.enabled === 'disabled'}
				<Badge variant="neutral">RRL Exempt</Badge>
			{/if}
			{#if zone?.sovereignty_group_id || (zone?.sovereignty?.mode && zone.sovereignty.mode !== 'unrestricted')}
				<Badge variant="warning">
					Sovereignty{zone.effective_sovereignty
						? `: ${zone.effective_sovereignty.compliant_count}/${zone.effective_sovereignty.total_nodes}`
						: ''}
				</Badge>
			{:else if zone?.sovereignty?.mode === 'unrestricted'}
				<Badge variant="neutral">Sovereignty: Unrestricted</Badge>
			{/if}
		{/snippet}
		{#snippet actions()}
			{#if !loading && !notFound}
				{#if activeTab === 'records'}
					<button type="button" class="btn btn-primary" onclick={() => triggerAddRecord('A')}>
						<Plus class="h-4 w-4" />
						Add Record
					</button>
				{/if}
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-danger-ghost" onclick={handleDeleteZone}>
						<Trash2 class="h-4 w-4" />
						Delete Zone
					</button>
				{/if}
			{/if}
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="card p-6">
			<div class="h-40 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound || !zone}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">DNS zone "{zoneName}" was not found.</p>
			<a href="/dns" class="btn btn-secondary mt-4">Back to DNS Zones</a>
		</div>
	{:else}
		<SectionTabs
			tabs={sectionTabs}
			activeId={activeTab}
			ariaLabel="DNS Zone sections"
			onSelect={switchTab}
		/>

		{#if activeTab === 'records'}
			<RecordsTab
				{zone}
				{records}
				{pools}
				{nsGroups}
				{edges}
				openCreateRequest={createRecordReq}
				onConsumeCreateRequest={() => (createRecordReq = null)}
				onReload={loadAll}
				onZoneUpdated={handleZoneUpdated}
				onSwitchTab={switchTab}
			/>
		{:else if activeTab === 'pools'}
			<PoolsTab
				{zoneName}
				onBindPool={handleBindPool}
				onPoolsChanged={refreshPools}
			/>
		{:else if activeTab === 'transfers'}
			<ForwardingTransfersTab
				{zone}
				onZoneUpdated={handleZoneUpdated}
				onSynced={loadAll}
			/>
		{:else if activeTab === 'dnssec'}
			<DnssecTab
				{zoneName}
				onDnssecChanged={(enabled) => {
					dnssecEnabled = enabled;
					if (zone) zone = { ...zone, dnssec_enabled: enabled };
				}}
			/>
		{:else if activeTab === 'tokens'}
			<TokensTab
				{zoneName}
				onCountChange={(count) => {
					activeTokensCount = count;
				}}
			/>
		{/if}
	{/if}
</div>
