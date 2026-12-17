<script lang="ts">
	import { authStore } from '$lib/auth.svelte';
	import { PageHeader, SectionTabs } from '$lib/components';
	import type { SectionTabItem } from '$lib/components';
	import PoolsTab from '../[zone]/tabs/PoolsTab.svelte';

	let dnsTabs = $derived<SectionTabItem[]>([
		{ id: 'zones', label: 'DNS Zones', href: '/dns' },
		{ id: 'pools', label: 'Failover Pools', href: '/dns/pools' },
		{ id: 'nameservers', label: 'Nameserver Groups', href: '/nameservers' },
		...(authStore.isAdmin
			? [{ id: 'georouting', label: 'Geo-Routing Policy', href: '/georouting' }]
			: []),
		{ id: 'sovereignty', label: 'Edge Sovereignty', href: '/sovereignty' }
	]);
</script>

<svelte:head>
	<title>Failover Pools · DNS & Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DNS & Routing"
		subtitle="Manage health-checked failover, weighted, and geo-proximity IP pools referenced by POOL DNS records."
	/>

	<SectionTabs tabs={dnsTabs} activeId="pools" ariaLabel="DNS and Routing sections" />

	<PoolsTab />
</div>
