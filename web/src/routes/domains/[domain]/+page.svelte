<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { goto } from '$app/navigation';
	import {
		ArrowLeft,
		Globe,
		Shield,
		Layers,
		ShieldCheck,
		Lock,
		Database,
		HardDrive,
		KeyRound,
		Trash2
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { Badge, EmptyState } from '$lib/components';
	import type { DomainConfig, EdgeNode, OriginServer } from '$lib/types';

	import RoutingTab from './tabs/RoutingTab.svelte';
	import ShieldTab from './tabs/ShieldTab.svelte';
	import CacheTab from './tabs/CacheTab.svelte';
	import WafTab from './tabs/WafTab.svelte';
	import HaloTab from './tabs/HaloTab.svelte';
	import StorageTab from './tabs/StorageTab.svelte';
	import KvTab from './tabs/KvTab.svelte';
	import SecretsTab from './tabs/SecretsTab.svelte';

	type TabId = 'routing' | 'shield' | 'cache' | 'waf' | 'halo' | 'storage' | 'kv' | 'secrets';

	const TABS: { id: TabId; label: string; icon: typeof Globe }[] = [
		{ id: 'routing', label: 'Routing', icon: Globe },
		{ id: 'shield', label: 'Shield', icon: Shield },
		{ id: 'cache', label: 'Cache', icon: Layers },
		{ id: 'waf', label: 'WAF', icon: ShieldCheck },
		{ id: 'halo', label: 'Halo Auth', icon: Lock },
		{ id: 'storage', label: 'Storage', icon: Database },
		{ id: 'kv', label: 'KV Inspector', icon: HardDrive },
		{ id: 'secrets', label: 'Secrets', icon: KeyRound }
	];

	let domainParam = $derived(decodeURIComponent($page.params.domain ?? ''));
	let activeTab = $derived.by<TabId>(() => {
		const q = $page.url.searchParams.get('tab') as TabId | null;
		return q && TABS.some((t) => t.id === q) ? q : 'routing';
	});

	let domain = $state<DomainConfig | null>(null);
	let origins = $state<OriginServer[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let loading = $state(true);
	let notFound = $state(false);
	let tabDirty = $state(false);

	async function loadDomain(name: string) {
		if (!name) return;
		loading = true;
		notFound = false;
		const [domRes, origRes, edgeRes] = await Promise.allSettled([
			api.get<DomainConfig>(`/api/v1/domains/${enc(name)}`),
			api.get<OriginServer[]>('/api/v1/origins'),
			api.get<EdgeNode[]>('/api/v1/edges')
		]);
		if (domRes.status === 'fulfilled') {
			domain = domRes.value;
		} else {
			domain = null;
			if (domRes.reason instanceof ApiError && domRes.reason.status === 404) {
				notFound = true;
			} else {
				toastStore.error(domRes.reason instanceof ApiError ? domRes.reason.message : 'Failed to load domain.');
			}
		}
		if (origRes.status === 'fulfilled') origins = Array.isArray(origRes.value) ? origRes.value : [];
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		loading = false;
	}

	onMount(() => {
		loadDomain(domainParam);
	});

	async function switchTab(next: TabId) {
		if (next === activeTab) return;
		if (tabDirty) {
			const ok = await confirmStore.ask({
				title: 'Discard Unsaved Changes?',
				message: 'You have unsaved edits on the current tab. Switch tabs and discard them?',
				confirmLabel: 'Discard & Switch',
				danger: true
			});
			if (!ok) return;
			tabDirty = false;
		}
		const url = new URL($page.url);
		url.searchParams.set('tab', next);
		await goto(url.pathname + url.search, { replaceState: true, noScroll: true });
	}

	async function deleteDomain() {
		if (!domain) return;
		const ok = await confirmStore.ask({
			title: 'Delete Proxy Domain',
			message: `Permanently delete ${domain.domain} and all its routing, Shield, and Cache settings?`,
			confirmLabel: 'Delete Domain',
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
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete domain.');
		}
	}
</script>

<svelte:head>
	<title>{domainParam || 'Domain'} | Flaron</title>
</svelte:head>

<div class="space-y-5">
	<!-- Breadcrumb + Header -->
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<a
				href="/domains"
				class="mb-1.5 inline-flex items-center gap-1 text-xs font-medium hover:underline"
				style="color: var(--text-muted);"
			>
				<ArrowLeft class="h-3.5 w-3.5" />
				<span>Back to Proxy Domains</span>
			</a>
			<div class="flex flex-wrap items-center gap-2.5">
				<h1 class="font-mono text-xl font-bold tracking-tight" style="color: var(--text-primary);">
					{domainParam}
				</h1>
				{#if domain}
					<Badge variant={domain.has_cert ? 'success' : 'warning'} dot>
						{domain.has_cert ? 'TLS Valid' : 'TLS Pending'}
					</Badge>
					{#if domain.shield_enabled}
						<Badge variant={domain.shield_mode === 'monitor' ? 'warning' : 'success'}>
							Shield {domain.shield_mode === 'monitor' ? '(Monitor)' : ''}
						</Badge>
					{/if}
					{#if domain.waf_enabled}
						<Badge variant="primary">WAF L{domain.waf_paranoia_level || 1}</Badge>
					{/if}
					{#if domain.cache_enabled}
						<Badge variant="success">Cache On</Badge>
					{/if}
				{/if}
			</div>
		</div>

		{#if domain}
			<button type="button" class="btn btn-sm btn-danger-ghost" onclick={deleteDomain}>
				<Trash2 class="h-3.5 w-3.5" />
				<span>Delete Domain</span>
			</button>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-40 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound || !domain}
		<div class="card">
			<EmptyState
				title="Domain not found"
				description="This proxy domain does not exist or may have been deleted."
			>
				{#snippet action()}
					<a href="/domains" class="btn btn-sm btn-primary">Return to Proxy Domains</a>
				{/snippet}
			</EmptyState>
		</div>
	{:else}
		<!-- URL-synced 8-Tab Navigation -->
		<div
			class="flex gap-1 overflow-x-auto border-b pb-px"
			style="border-color: var(--border);"
			role="tablist"
			aria-label="Domain configuration sections"
		>
			{#each TABS as tab (tab.id)}
				{@const Icon = tab.icon}
				{@const isCurrent = activeTab === tab.id}
				<button
					type="button"
					role="tab"
					aria-selected={isCurrent}
					class="inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3.5 py-2.5 text-xs font-semibold transition-colors"
					style={isCurrent
						? 'border-color: var(--accent-text); color: var(--accent-text);'
						: 'border-color: transparent; color: var(--text-muted);'}
					onclick={() => switchTab(tab.id)}
				>
					<Icon class="h-3.5 w-3.5" />
					<span>{tab.label}</span>
					{#if isCurrent && tabDirty}
						<span
							class="h-1.5 w-1.5 rounded-full"
							style="background: var(--warning-text);"
							title="Unsaved changes"
						></span>
					{/if}
				</button>
			{/each}
		</div>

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
					onStatusChange={(en, m) => {
						if (domain) domain = { ...domain, shield_enabled: en, shield_mode: m };
					}}
				/>
			{:else if activeTab === 'cache'}
				<CacheTab
					domainName={domain.domain}
					cacheEnabled={Boolean(domain.cache_enabled)}
					onDirtyChange={(d) => (tabDirty = d)}
				/>
			{:else if activeTab === 'waf'}
				<WafTab
					{domain}
					onSaved={(u) => (domain = u)}
					onDirtyChange={(d) => (tabDirty = d)}
				/>
			{:else if activeTab === 'halo'}
				<HaloTab domainName={domain.domain} onDirtyChange={(d) => (tabDirty = d)} />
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
