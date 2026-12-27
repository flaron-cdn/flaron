<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { goto } from '$app/navigation';
	import { Plus, RefreshCw, RotateCw, ShieldAlert } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { EmptyState, PageHeader, SectionTabs } from '$lib/components';
	import type { SectionTabItem } from '$lib/components';
	import type { DomainConfig, EdgeNode, SovereigntyPolicyGroup } from '$lib/types';
	import {
		unwrapList,
		type HaloDomainConfigDTO,
		type HaloEmailProviderDTO,
		type HaloRealmDTO
	} from './haloTypes';
	import RealmsTab from './tabs/RealmsTab.svelte';
	import UsersTab from './tabs/UsersTab.svelte';
	import RolesGroupsTab from './tabs/RolesGroupsTab.svelte';
	import OIDCAppsTab from './tabs/OIDCAppsTab.svelte';
	import WebhooksTab from './tabs/WebhooksTab.svelte';
	import EmailProvidersTab from './tabs/EmailProvidersTab.svelte';
	import TemplatesTab from './tabs/TemplatesTab.svelte';
	import SigningKeysTab from './tabs/SigningKeysTab.svelte';
	import AuditTab from './tabs/AuditTab.svelte';

	type HaloTabId =
		| 'realms'
		| 'users'
		| 'roles'
		| 'oidc'
		| 'webhooks'
		| 'email'
		| 'templates'
		| 'keys'
		| 'audit';

	const VALID_TABS: HaloTabId[] = [
		'realms',
		'users',
		'roles',
		'oidc',
		'webhooks',
		'email',
		'templates',
		'keys',
		'audit'
	];

	let activeTab = $state<HaloTabId>('realms');
	let loading = $state(true);
	let realms = $state<HaloRealmDTO[]>([]);
	let emailProviders = $state<HaloEmailProviderDTO[]>([]);
	let sovereigntyGroups = $state<SovereigntyPolicyGroup[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let boundDomainsByRealm = $state<Record<string, string[]>>({});
	let selectedRealmId = $state('');

	// Action trigger signals for contextual header CTA
	let createRealmSignal = $state(0);
	let createUserSignal = $state(0);
	let createOidcAppSignal = $state(0);
	let createWebhookSignal = $state(0);
	let createEmailSignal = $state(0);
	let rotateKeySignal = $state(0);

	$effect(() => {
		const raw = $page.url.searchParams.get('tab') as HaloTabId | null;
		if (raw && VALID_TABS.includes(raw) && raw !== activeTab) {
			activeTab = raw;
		}
	});

	function selectTab(id: string) {
		if (!VALID_TABS.includes(id as HaloTabId)) return;
		const next = id as HaloTabId;
		activeTab = next;
		const url = new URL($page.url);
		if (next === 'realms') url.searchParams.delete('tab');
		else url.searchParams.set('tab', next);
		goto(`${url.pathname}${url.search}`, { replaceState: true, noScroll: true, keepFocus: true });
	}

	let tabs = $derived<SectionTabItem[]>([
		{ id: 'realms', label: 'Realms', badge: realms.length },
		{ id: 'users', label: 'Users & Invites' },
		{ id: 'roles', label: 'Roles & Groups' },
		{ id: 'oidc', label: 'OIDC Apps' },
		{ id: 'webhooks', label: 'Webhooks' },
		{ id: 'email', label: 'Email Providers', badge: emailProviders.length },
		{ id: 'templates', label: 'Templates & Branding' },
		{ id: 'keys', label: 'Signing Keys & JWKS' },
		{ id: 'audit', label: 'Auth Audit Log' }
	]);

	async function loadAll() {
		if (!authStore.isAdmin) {
			loading = false;
			return;
		}
		loading = true;
		try {
			const [realmRes, epRes, domRes, grpRes, edgeRes] = await Promise.all([
				api.get<unknown>('/api/v1/halo/realms').catch(() => []),
				api.get<unknown>('/api/v1/halo/email-providers').catch(() => []),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[]),
				api.get<unknown>('/api/v1/sovereignty/groups').catch(() => []),
				api.get<unknown>('/api/v1/edges').catch(() => [])
			]);
			const rList = unwrapList<HaloRealmDTO>(realmRes, 'realms');
			const epList = unwrapList<HaloEmailProviderDTO>(epRes, 'providers');
			realms = rList;
			emailProviders = epList;
			sovereigntyGroups = unwrapList<SovereigntyPolicyGroup>(grpRes, 'groups');
			edges = unwrapList<EdgeNode>(edgeRes, 'edges');

			const map: Record<string, string[]> = {};
			for (const r of rList) {
				if (r.bound_domains?.length) {
					map[r.id] = [...r.bound_domains];
				}
			}
			// Derive bound domains from any domain summary carrying halo_realm_id if provided
			for (const d of Array.isArray(domRes) ? domRes : []) {
				const maybe = d as unknown as { domain: string; halo?: HaloDomainConfigDTO };
				const rid = maybe.halo?.realm_id;
				if (rid) {
					if (!map[rid]) map[rid] = [];
					if (!map[rid].includes(d.domain)) map[rid].push(d.domain);
				}
			}
			boundDomainsByRealm = map;

			if (!selectedRealmId || !rList.some((r) => r.id === selectedRealmId)) {
				selectedRealmId = rList[0]?.id ?? '';
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Halo configuration');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});
</script>

<svelte:head>
	<title>Identity &amp; Access (Halo) · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Identity & Access (Halo)"
		subtitle="Manage multi-domain sign-in, passkeys, MFA, and signed identity headers at the edge."
	>
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-secondary rounded-[3px]!" disabled={loading} onclick={loadAll}>
					<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
					Refresh
				</button>
				{#if activeTab === 'realms'}
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						onclick={() => (createRealmSignal += 1)}
					>
						<Plus class="h-4 w-4" />
						Create Realm
					</button>
				{:else if activeTab === 'users'}
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						disabled={!selectedRealmId}
						onclick={() => (createUserSignal += 1)}
					>
						<Plus class="h-4 w-4" />
						Invite / Add User
					</button>
				{:else if activeTab === 'oidc'}
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						disabled={!selectedRealmId}
						onclick={() => (createOidcAppSignal += 1)}
					>
						<Plus class="h-4 w-4" />
						New OIDC App
					</button>
				{:else if activeTab === 'webhooks'}
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						disabled={!selectedRealmId}
						onclick={() => (createWebhookSignal += 1)}
					>
						<Plus class="h-4 w-4" />
						Add Webhook
					</button>
				{:else if activeTab === 'email'}
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						onclick={() => (createEmailSignal += 1)}
					>
						<Plus class="h-4 w-4" />
						Add Email Provider
					</button>
				{:else if activeTab === 'keys'}
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						disabled={!selectedRealmId}
						onclick={() => (rotateKeySignal += 1)}
					>
						<RotateCw class="h-4 w-4" />
						Rotate Signing Key
					</button>
				{/if}
			{/if}
		{/snippet}
	</PageHeader>

	{#if !authStore.isAdmin}
		<div class="card rounded-[5px]! p-6">
			<EmptyState
				title="Admin access required"
				description="Managing Halo realms, users, email providers, and signing keys requires an administrator account."
			>
				{#snippet icon()}
					<ShieldAlert class="h-6 w-6" />
				{/snippet}
			</EmptyState>
		</div>
	{:else}
		<SectionTabs
			{tabs}
			activeId={activeTab}
			onSelect={selectTab}
			ariaLabel="Identity and Access sections"
		/>

		{#if activeTab === 'realms'}
			<RealmsTab
				{realms}
				{emailProviders}
				{sovereigntyGroups}
				{edges}
				{boundDomainsByRealm}
				{loading}
				createSignal={createRealmSignal}
				onRefresh={loadAll}
			/>
		{:else if activeTab === 'users'}
			<UsersTab
				{realms}
				{selectedRealmId}
				boundDomains={boundDomainsByRealm[selectedRealmId] ?? []}
				createSignal={createUserSignal}
				onSelectRealm={(id) => (selectedRealmId = id)}
				onRefresh={loadAll}
			/>
		{:else if activeTab === 'roles'}
			<RolesGroupsTab
				{realms}
				{selectedRealmId}
				onSelectRealm={(id) => (selectedRealmId = id)}
				onRefresh={loadAll}
			/>
		{:else if activeTab === 'oidc'}
			<OIDCAppsTab
				{realms}
				{selectedRealmId}
				{boundDomainsByRealm}
				createSignal={createOidcAppSignal}
				onSelectRealm={(id) => (selectedRealmId = id)}
			/>
		{:else if activeTab === 'webhooks'}
			<WebhooksTab
				{realms}
				{selectedRealmId}
				createSignal={createWebhookSignal}
				onSelectRealm={(id) => (selectedRealmId = id)}
			/>
		{:else if activeTab === 'email'}
			<EmailProvidersTab
				providers={emailProviders}
				{loading}
				createSignal={createEmailSignal}
				onRefresh={loadAll}
			/>
		{:else if activeTab === 'templates'}
			<TemplatesTab
				{realms}
				{selectedRealmId}
				onSelectRealm={(id) => (selectedRealmId = id)}
				onRefresh={loadAll}
			/>
		{:else if activeTab === 'keys'}
			<SigningKeysTab
				{realms}
				{selectedRealmId}
				{boundDomainsByRealm}
				rotateSignal={rotateKeySignal}
				onSelectRealm={(id) => (selectedRealmId = id)}
				onRefresh={loadAll}
			/>
		{:else}
			<AuditTab {realms} />
		{/if}
	{/if}
</div>
