<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { goto } from '$app/navigation';
	import {
		Trash2,
		Lock,
		Server,
		Network,
		BarChart3,
		ShieldAlert,
		Zap,
		Siren,
		ArrowUpRight,
		Cloud
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { Badge, EmptyState, PageHeader, SectionTabs, type SectionTabItem } from '$lib/components';
	import type {
		CertInfo,
		DNSZone,
		DomainConfig,
		EdgeNode,
		OriginServer,
		ShieldConfig
	} from '$lib/types';

	import RoutingTab from './tabs/RoutingTab.svelte';
	import ShieldTab from './tabs/ShieldTab.svelte';
	import CacheTab from './tabs/CacheTab.svelte';
	import WafTab from './tabs/WafTab.svelte';
	import HaloTab from './tabs/HaloTab.svelte';
	import StorageTab from './tabs/StorageTab.svelte';
	import KvTab from './tabs/KvTab.svelte';
	import SecretsTab from './tabs/SecretsTab.svelte';

	type TabId = 'routing' | 'shield' | 'cache' | 'waf' | 'halo' | 'storage' | 'kv' | 'secrets';

	const VALID_TABS: TabId[] = ['routing', 'cache', 'shield', 'waf', 'halo', 'storage', 'kv', 'secrets'];

	let domainParam = $derived(decodeURIComponent($page.params.domain ?? ''));
	let activeTab = $derived.by<TabId>(() => {
		const q = $page.url.searchParams.get('tab') as TabId | null;
		return q && VALID_TABS.includes(q) ? q : 'routing';
	});

	let domain = $state<DomainConfig | null>(null);
	let origins = $state<OriginServer[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let certInfo = $state<CertInfo | null>(null);
	let shieldInfo = $state<ShieldConfig | null>(null);
	let dnsZones = $state<DNSZone[]>([]);
	let loading = $state(true);
	let notFound = $state(false);
	let tabDirty = $state(false);

	async function loadDomain(name: string) {
		if (!name) return;
		loading = true;
		notFound = false;
		certInfo = null;
		shieldInfo = null;
		const [domRes, origRes, edgeRes, zoneRes] = await Promise.allSettled([
			api.get<DomainConfig>(`/api/v1/domains/${enc(name)}`),
			api.get<OriginServer[]>('/api/v1/origins'),
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<DNSZone[]>('/api/v1/dns/zones')
		]);
		if (domRes.status === 'fulfilled') {
			domain = domRes.value;
		} else {
			domain = null;
			if (domRes.reason instanceof ApiError && domRes.reason.status === 404) {
				notFound = true;
			} else {
				toastStore.error(
					domRes.reason instanceof ApiError ? domRes.reason.message : 'Failed to load website.'
				);
			}
		}
		if (origRes.status === 'fulfilled') origins = Array.isArray(origRes.value) ? origRes.value : [];
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		if (zoneRes.status === 'fulfilled') dnsZones = Array.isArray(zoneRes.value) ? zoneRes.value : [];

		// Only fetch optional per-domain cert / shield details when present to avoid spurious 404 console errors
		if (domain) {
			const optionalReqs: Promise<void>[] = [];
			if (domain.has_cert) {
				optionalReqs.push(
					api
						.get<CertInfo>(`/api/v1/certs/${enc(name)}`)
						.then((c) => {
							certInfo = c;
						})
						.catch(() => {
							certInfo = null;
						})
				);
			}
			if (domain.shield_enabled) {
				optionalReqs.push(
					api
						.get<ShieldConfig>(`/api/v1/domains/${enc(name)}/shield`)
						.then((s) => {
							shieldInfo = s;
						})
						.catch(() => {
							shieldInfo = null;
						})
				);
			}
			if (optionalReqs.length > 0) {
				await Promise.allSettled(optionalReqs);
			}
		}
		loading = false;
	}

	onMount(() => {
		loadDomain(domainParam);
	});

	let certDaysLeft = $derived.by<number | null>(() => {
		if (!certInfo?.not_after) return null;
		const exp = new Date(certInfo.not_after).getTime();
		if (Number.isNaN(exp)) return null;
		return Math.ceil((exp - Date.now()) / 86400000);
	});

	let matchedOrigin = $derived(
		domain?.origin ? origins.find((o) => o.name === domain!.origin) ?? null : null
	);

	let matchedZone = $derived.by<DNSZone | null>(() => {
		if (!domain) return null;
		const clean = domain.domain.toLowerCase().replace(/^\*\./, '');
		const matches = dnsZones
			.filter((z) => {
				const zn = z.zone.toLowerCase().replace(/\.$/, '');
				return clean === zn || clean.endsWith('.' + zn);
			})
			.sort((a, b) => b.zone.length - a.zone.length);
		return matches[0] ?? null;
	});

	// Visual grouping: 5 Core Site-Operator tabs | 3 Developer / Edge tabs
	let sectionTabs = $derived<SectionTabItem[]>([
		{ id: 'routing', label: 'Routing' },
		{
			id: 'cache',
			label: 'Edge Cache',
			badge: domain?.comet_profile ? 'Comet' : domain?.cache_enabled ? 'ON' : undefined
		},
		{
			id: 'shield',
			label: 'Bot Shield',
			badge: domain?.shield_enabled
				? domain.shield_mode === 'monitor'
					? 'Mon'
					: 'ON'
				: undefined
		},
		{
			id: 'waf',
			label: 'Firewall (WAF)',
			badge: domain?.waf_enabled
				? domain.waf_paranoia_level
					? `L${domain.waf_paranoia_level}`
					: 'ON'
				: undefined
		},
		{ id: 'halo', label: 'Login Gate (Halo)', badge: domain?.halo_enabled ? 'ON' : undefined },
		{ id: 'storage', label: 'Storage Bindings', dividerBefore: true },
		{ id: 'kv', label: 'Edge KV' },
		{ id: 'secrets', label: 'Secrets' }
	]);

	async function switchTab(next: string) {
		const tab = next as TabId;
		if (tab === activeTab) return;
		const url = new URL($page.url);
		url.searchParams.set('tab', tab);
		await goto(url.pathname + url.search, { replaceState: true, noScroll: true });
	}

	$effect(() => {
		activeTab;
		tabDirty = false;
	});

	async function deleteDomain() {
		if (!domain) return;
		const ok = await confirmStore.ask({
			title: 'Delete Website',
			message: `Permanently delete ${domain.domain} and all its routing, Bot Shield, and Cache settings?`,
			confirmLabel: 'Delete Website',
			danger: true,
			requireText: domain.domain
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domain.domain)}`);
			toastStore.success(`Deleted ${domain.domain}.`);
			tabDirty = false;
			await goto('/domains');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete website.');
		}
	}
</script>

<svelte:head>
	<title>{domainParam || 'Site'} · Flaron</title>
</svelte:head>

<div class="space-y-5">
	<PageHeader
		title={domainParam}
		monoTitle
		breadcrumbs={[
			{ label: 'Sites & Domains', href: '/domains' },
			{ label: domainParam }
		]}
	>
		{#snippet badges()}
			{#if domain}
				{#if shieldInfo?.under_attack}
					<Badge variant="danger" dot>Emergency Lockdown</Badge>
				{/if}
				<Badge
					variant={domain.has_cert ? (certDaysLeft !== null && certDaysLeft <= 14 ? 'warning' : 'success') : 'warning'}
					dot
				>
					{#if domain.has_cert && certDaysLeft !== null}
						TLS Valid ({certDaysLeft}d)
					{:else if domain.has_cert}
						TLS Valid
					{:else}
						TLS Pending
					{/if}
				</Badge>
				{#if domain.wildcard || domain.domain.startsWith('*.')}
					<Badge variant="neutral">Wildcard</Badge>
				{/if}
			{/if}
		{/snippet}

		{#snippet actions()}
			{#if domain}
				{#if shieldInfo?.under_attack}
					<button
						type="button"
						class="btn btn-sm btn-danger"
						onclick={() => switchTab('shield')}
					>
						<Siren class="h-3.5 w-3.5" />
						<span>Manage Lockdown</span>
					</button>
				{/if}
				<button type="button" class="btn btn-sm btn-danger-ghost" onclick={deleteDomain}>
					<Trash2 class="h-3.5 w-3.5" />
					<span>Delete Site</span>
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="card p-6">
			<div class="h-40 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound || !domain}
		<div class="card">
			<EmptyState
				title="Website not found"
				description="This site does not exist or may have been deleted."
			>
				{#snippet action()}
					<a href="/domains" class="btn btn-sm btn-primary">Return to Sites &amp; Domains</a>
				{/snippet}
			</EmptyState>
		</div>
	{:else}
		<!-- Unified Domain Health & Quick-Link Strip -->
		<div
			class="flex flex-wrap items-center gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
			style="background: var(--bg-surface); border-color: var(--border);"
		>
			<a
				href="/certs/{enc(domain.domain)}"
				class="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 transition-colors hover:border-[var(--accent-text)]"
				style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
			>
				<Lock
					class="h-3.5 w-3.5"
					style="color: {domain.has_cert ? 'var(--success-text)' : 'var(--warning-text)'};"
				/>
				<span>
					TLS:
					{#if domain.has_cert && certDaysLeft !== null}
						<strong>{certDaysLeft}d left</strong>
					{:else if domain.has_cert}
						<strong>Active</strong>
					{:else}
						<strong>Pending</strong>
					{/if}
				</span>
				<ArrowUpRight class="h-3 w-3" style="color: var(--text-muted);" />
			</a>

			{#if matchedOrigin}
				<a
					href="/origins/{enc(matchedOrigin.name)}"
					class="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 transition-colors hover:border-[var(--accent-text)]"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
				>
					<Server class="h-3.5 w-3.5" style="color: var(--text-muted);" />
					<span>
						Origin: <strong class="font-mono">{matchedOrigin.name}</strong>
						<span style="color: var(--text-muted);">
							({matchedOrigin.tls ? 'HTTPS' : 'HTTP'} :{matchedOrigin.port || (matchedOrigin.tls ? 443 : 80)})
						</span>
					</span>
					<ArrowUpRight class="h-3 w-3" style="color: var(--text-muted);" />
				</a>
			{:else if domain.redirect_to}
				<span
					class="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
				>
					Redirect {domain.redirect_status || 301} → <span class="font-mono">{domain.redirect_to}</span>
				</span>
			{:else if domain.nebula_enabled}
				<a
					href="/nebula"
					class="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 transition-colors hover:border-[var(--accent-text)]"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
				>
					<Cloud class="h-3.5 w-3.5" style="color: var(--accent-text);" />
					<span>Static Hosting (Nebula)</span>
					<ArrowUpRight class="h-3 w-3" style="color: var(--text-muted);" />
				</a>
			{/if}

			<a
				href={matchedZone ? `/dns/${enc(matchedZone.zone)}` : '/dns'}
				class="inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 transition-colors hover:border-[var(--accent-text)]"
				style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
			>
				<Network class="h-3.5 w-3.5" style="color: var(--text-muted);" />
				<span>{matchedZone ? `DNS: ${matchedZone.zone}` : 'DNS Zones'}</span>
				<ArrowUpRight class="h-3 w-3" style="color: var(--text-muted);" />
			</a>

			<div class="ml-auto flex flex-wrap items-center gap-2">
				<a
					href="/analytics?domain={enc(domain.domain)}"
					class="inline-flex items-center gap-1 rounded-lg px-2 py-1 font-medium transition-colors hover:bg-[var(--bg-hover)]"
					style="color: var(--accent-text);"
				>
					<BarChart3 class="h-3.5 w-3.5" />
					<span>Analytics</span>
				</a>
				<a
					href="/security?domain={enc(domain.domain)}"
					class="inline-flex items-center gap-1 rounded-lg px-2 py-1 font-medium transition-colors hover:bg-[var(--bg-hover)]"
					style="color: var(--accent-text);"
				>
					<ShieldAlert class="h-3.5 w-3.5" />
					<span>Security</span>
				</a>
				<a
					href="/auroras"
					class="inline-flex items-center gap-1 rounded-lg px-2 py-1 font-medium transition-colors hover:bg-[var(--bg-hover)]"
					style="color: var(--accent-text);"
				>
					<Zap class="h-3.5 w-3.5" />
					<span>Edge Rules</span>
				</a>
			</div>
		</div>

		<!-- URL-synced 8-Tab Navigation with Site-Operator | Developer Divider -->
		<SectionTabs
			tabs={sectionTabs}
			activeId={activeTab}
			ariaLabel="Site configuration sections"
			onSelect={switchTab}
		/>

		<!-- Active Tab Panel -->
		<div role="tabpanel">
			{#if activeTab === 'routing'}
				<RoutingTab
					{domain}
					{origins}
					{edges}
					onSaved={(u) => (domain = u)}
					onDirtyChange={(d) => (tabDirty = d)}
				/>
			{:else if activeTab === 'shield'}
				<ShieldTab
					domainName={domain.domain}
					onDirtyChange={(d) => (tabDirty = d)}
					onStatusChange={(en, m, ua) => {
						if (domain) domain = { ...domain, shield_enabled: en, shield_mode: m };
						if (ua !== undefined) {
							shieldInfo = { ...(shieldInfo ?? { enabled: en, mode: m }), under_attack: ua };
						}
					}}
				/>
			{:else if activeTab === 'cache'}
				<CacheTab
					{domain}
					onDomainSaved={(u) => (domain = u)}
					onDirtyChange={(d) => (tabDirty = d)}
				/>
			{:else if activeTab === 'waf'}
				<WafTab
					{domain}
					onSaved={(u) => (domain = u)}
					onDirtyChange={(d) => (tabDirty = d)}
				/>
			{:else if activeTab === 'halo'}
				<HaloTab
					domainName={domain.domain}
					onDirtyChange={(d) => (tabDirty = d)}
					onStatusChange={(en) => {
						if (domain) domain = { ...domain, halo_enabled: en };
					}}
				/>
			{:else if activeTab === 'storage'}
				<StorageTab
					{domain}
					onSaved={(u) => (domain = u)}
					onDirtyChange={(d) => (tabDirty = d)}
				/>
			{:else if activeTab === 'kv'}
				<KvTab domainName={domain.domain} />
			{:else if activeTab === 'secrets'}
				<SecretsTab domainName={domain.domain} />
			{/if}
		</div>
	{/if}
</div>
