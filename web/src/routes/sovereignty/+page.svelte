<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Shield,
		ShieldCheck,
		Plus,
		Pencil,
		Trash2,
		Save,
		Lock,
		HardDrive,
		Info,
		Globe,
		Server,
		Database
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		DirtyGuard,
		PageHeader,
		SectionTabs,
		SlideOver,
		SovereigntyPolicyEditor,
		StatCard
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem } from '$lib/components';
	import type {
		EdgeNode,
		EdgeSovereigntyPolicy,
		GlobalSettings,
		SovereigntyPolicyGroup
	} from '$lib/types';

	type GroupRow = SovereigntyPolicyGroup & Record<string, unknown>;

	let dnsTabs = $derived<SectionTabItem[]>([
		{ id: 'zones', label: 'DNS Zones', href: '/dns' },
		{ id: 'pools', label: 'Failover Pools', href: '/dns/pools' },
		{ id: 'nameservers', label: 'Nameserver Groups', href: '/nameservers' },
		...(authStore.isAdmin
			? [{ id: 'georouting', label: 'Geo-Routing Policy', href: '/georouting' }]
			: []),
		{ id: 'sovereignty', label: 'Edge Sovereignty', href: '/sovereignty' }
	]);

	let groups = $state<GroupRow[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let settings = $state<GlobalSettings | null>(null);
	let loading = $state(true);

	// Group Create / Edit SlideOver state
	let drawerOpen = $state(false);
	let editingGroup = $state<GroupRow | null>(null);
	let savingGroup = $state(false);
	let groupError = $state('');
	let gId = $state('');
	let gName = $state('');
	let gDescription = $state('');
	let gPolicy = $state<EdgeSovereigntyPolicy | null>({
		mode: 'deny',
		countries: [],
		continents: [],
		node_ids: [],
		strict_cert_residency: true,
		strict_cache_residency: true,
		blocked_http_status: 451,
		fail_closed_unknown_geo: true
	});
	let gForceEmpty = $state(false);
	let gZeroBlocked = $state(false);

	// Cluster Default Sovereignty Policy (GlobalSettings.default_sovereignty)
	let globalSectionOpen = $state(false);
	let threatModelOpen = $state(false);
	let globalPolicy = $state<EdgeSovereigntyPolicy | null>(null);
	let globalForceEmpty = $state(false);
	let globalZeroBlocked = $state(false);
	let savingGlobal = $state(false);
	let globalInitialSnapshot = $state('');

	function normalizePolicyForCompare(p: EdgeSovereigntyPolicy | null | undefined): string {
		if (!p || !p.mode) return 'null';
		return JSON.stringify({
			mode: p.mode,
			countries: [...(p.countries ?? [])].sort(),
			continents: [...(p.continents ?? [])].sort(),
			node_ids: [...(p.node_ids ?? [])].sort(),
			strict_cert_residency: Boolean(p.strict_cert_residency),
			strict_cache_residency: Boolean(p.strict_cache_residency),
			blocked_http_status: p.blocked_http_status || 451,
			fail_closed_unknown_geo: p.fail_closed_unknown_geo !== false
		});
	}

	let globalDirty = $derived(
		globalInitialSnapshot !== '' &&
			normalizePolicyForCompare(globalPolicy) !== globalInitialSnapshot
	);

	let globalSummary = $derived.by(() => {
		const p = globalPolicy;
		if (!p || !p.mode || p.mode === 'unrestricted') return 'Unrestricted (all PoPs)';
		const parts: string[] = [p.mode === 'allow' ? 'Allow Only' : 'Exclude (Deny)'];
		const cc = p.countries?.length ?? 0;
		const cont = p.continents?.length ?? 0;
		const nodes = p.node_ids?.length ?? 0;
		if (cc) parts.push(`${cc} ${cc === 1 ? 'country' : 'countries'}`);
		if (cont) parts.push(`${cont} ${cont === 1 ? 'continent' : 'continents'}`);
		if (nodes) parts.push(`${nodes} ${nodes === 1 ? 'PoP' : 'PoPs'}`);
		return parts.join(' · ');
	});

	let unknownGeoEdgesCount = $derived(
		edges.filter((e) => !e.country?.trim() && !e.continent?.trim()).length
	);

	function scopeLabel(p?: EdgeSovereigntyPolicy): string {
		if (!p) return '—';
		const parts: string[] = [];
		if (p.countries?.length) parts.push(`Countries: ${p.countries.join(', ')}`);
		if (p.continents?.length) parts.push(`Continents: ${p.continents.join(', ')}`);
		if (p.node_ids?.length) parts.push(`PoPs: ${p.node_ids.join(', ')}`);
		return parts.length > 0 ? parts.join(' · ') : 'No criteria';
	}

	function applyGlobalFromSettings(s: GlobalSettings | null) {
		settings = s;
		const def = s?.default_sovereignty;
		if (def && def.mode && def.mode !== 'unrestricted') {
			globalPolicy = {
				mode: def.mode,
				countries: [...(def.countries ?? [])],
				continents: [...(def.continents ?? [])],
				node_ids: [...(def.node_ids ?? [])],
				strict_cert_residency: Boolean(def.strict_cert_residency),
				strict_cache_residency: Boolean(def.strict_cache_residency),
				blocked_http_status: def.blocked_http_status || 451,
				fail_closed_unknown_geo: def.fail_closed_unknown_geo !== false
			};
		} else {
			globalPolicy = null;
		}
		globalForceEmpty = false;
		globalInitialSnapshot = normalizePolicyForCompare(globalPolicy);
	}

	async function loadAll() {
		loading = true;
		try {
			const [groupList, edgeList, settingsResp] = await Promise.all([
				api
					.get<SovereigntyPolicyGroup[]>('/api/v1/sovereignty/groups')
					.catch(() => [] as SovereigntyPolicyGroup[]),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[]),
				authStore.isAdmin
					? api.get<GlobalSettings>('/api/v1/settings').catch(() => null)
					: Promise.resolve(null)
			]);
			groups = (Array.isArray(groupList) ? groupList : []).map((g) => ({ ...g }));
			edges = Array.isArray(edgeList) ? edgeList : [];
			applyGlobalFromSettings(settingsResp);
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to load edge sovereignty policies'
			);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function openCreateGroup() {
		editingGroup = null;
		groupError = '';
		gId = '';
		gName = '';
		gDescription = '';
		gPolicy = {
			mode: 'deny',
			countries: [],
			continents: [],
			node_ids: [],
			strict_cert_residency: true,
			strict_cache_residency: true,
			blocked_http_status: 451,
			fail_closed_unknown_geo: true
		};
		gForceEmpty = false;
		gZeroBlocked = false;
		drawerOpen = true;
	}

	function openEditGroup(g: GroupRow) {
		editingGroup = g;
		groupError = '';
		gId = g.id;
		gName = g.name;
		gDescription = g.description ?? '';
		gPolicy = {
			mode: g.policy?.mode || 'deny',
			countries: [...(g.policy?.countries ?? [])],
			continents: [...(g.policy?.continents ?? [])],
			node_ids: [...(g.policy?.node_ids ?? [])],
			strict_cert_residency: Boolean(g.policy?.strict_cert_residency),
			strict_cache_residency: Boolean(g.policy?.strict_cache_residency),
			blocked_http_status: g.policy?.blocked_http_status || 451,
			fail_closed_unknown_geo: g.policy?.fail_closed_unknown_geo !== false
		};
		gForceEmpty = false;
		gZeroBlocked = false;
		drawerOpen = true;
	}

	async function handleSaveGroup(e: SubmitEvent) {
		e.preventDefault();
		groupError = '';

		const name = gName.trim();
		if (!name) {
			groupError = 'Policy group name is required.';
			return;
		}
		if (!gPolicy || (gPolicy.mode !== 'allow' && gPolicy.mode !== 'deny')) {
			groupError = 'Select either Allow Only or Exclude (Deny) mode for a named policy group.';
			return;
		}
		const hasCriteria =
			(gPolicy.countries?.length ?? 0) > 0 ||
			(gPolicy.continents?.length ?? 0) > 0 ||
			(gPolicy.node_ids?.length ?? 0) > 0;
		if (!hasCriteria) {
			groupError = 'Select at least one country, continent, or edge node.';
			return;
		}

		savingGroup = true;
		try {
			const payload: Record<string, unknown> = {
				name,
				description: gDescription.trim(),
				policy: gPolicy,
				force_empty_fleet: gForceEmpty || undefined
			};
			if (!editingGroup && gId.trim()) {
				payload.id = gId.trim();
			}
			if (editingGroup) {
				await api.put(`/api/v1/sovereignty/groups/${enc(editingGroup.id)}`, payload);
				toastStore.success(`Updated sovereignty group "${name}".`);
			} else {
				await api.post('/api/v1/sovereignty/groups', payload);
				toastStore.success(`Created sovereignty group "${name}".`);
			}
			drawerOpen = false;
			await loadAll();
		} catch (err) {
			groupError = err instanceof ApiError ? err.message : 'Failed to save sovereignty group';
		} finally {
			savingGroup = false;
		}
	}

	async function handleDeleteGroup(g: GroupRow) {
		const doms = g.domains ?? [];
		const zones = g.zones ?? [];
		const refs = [...zones.map((z) => `zone:${z}`), ...doms];
		const ok = await confirmStore.ask({
			title: `Delete sovereignty group "${g.name}"?`,
			message:
				refs.length > 0
					? `This group is currently referenced by ${refs.join(', ')}. Detach it from those zones/sites before deleting.`
					: `Permanently delete reusable sovereignty policy group "${g.name}"?`,
			confirmLabel: 'Delete Group',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/sovereignty/groups/${enc(g.id)}`);
			toastStore.success(`Deleted sovereignty group "${g.name}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete group');
		}
	}

	async function handleSaveGlobal() {
		if (!settings) return;
		if (globalZeroBlocked) {
			toastStore.error('Check the force-save confirmation to save a policy with 0 compliant PoPs.');
			return;
		}
		savingGlobal = true;
		try {
			const updated = await api.put<GlobalSettings>('/api/v1/settings', {
				...settings,
				default_sovereignty: globalPolicy && globalPolicy.mode ? globalPolicy : null,
				force_empty_fleet: globalForceEmpty || undefined
			});
			applyGlobalFromSettings(updated);
			toastStore.success('Cluster default sovereignty policy saved and applied across all edge nodes.');
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to update cluster default sovereignty'
			);
		} finally {
			savingGlobal = false;
		}
	}

	const columns: ColumnDef<GroupRow>[] = [
		{ key: 'name', label: 'Policy Group', sortable: true },
		{ key: 'mode', label: 'Mode & Scope', sortable: true, sortValue: (r) => r.policy?.mode ?? '' },
		{
			key: 'compliant_count',
			label: 'Compliant PoPs',
			sortable: true
		},
		{ key: 'residency', label: 'Residency', hideOnMobile: true },
		{
			key: 'used_by',
			label: 'Used By',
			sortable: true,
			sortValue: (r) => (r.zones?.length ?? 0) + (r.domains?.length ?? 0)
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<GroupRow>[] = [
		{ id: 'allow', label: 'Allow Only', predicate: (r) => r.policy?.mode === 'allow' },
		{ id: 'deny', label: 'Exclude (Deny)', predicate: (r) => r.policy?.mode === 'deny' },
		{
			id: 'in_use',
			label: 'In Use',
			predicate: (r) => (r.zones?.length ?? 0) + (r.domains?.length ?? 0) > 0
		},
		{
			id: 'strict_keys',
			label: 'Strict Key Residency',
			predicate: (r) => Boolean(r.policy?.strict_cert_residency)
		}
	];
</script>

<svelte:head>
	<title>Edge Sovereignty · DNS & Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DNS & Routing"
		subtitle="Control which geographic regions and edge PoPs may route traffic, store TLS private keys, and cache content for your zones and sites."
	>
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateGroup}>
					<Plus class="h-4 w-4" />
					New Policy Group
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={dnsTabs} activeId="sovereignty" ariaLabel="DNS and Routing sections" />

	<!-- Compact 3-card KPI Strip -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Policy Groups" value={groups.length} sub="Reusable across zones & sites">
			{#snippet icon()}<Shield class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Cluster Default"
			value={globalPolicy?.mode === 'allow'
				? 'Allow Only'
				: globalPolicy?.mode === 'deny'
					? 'Exclude (Deny)'
					: 'Unrestricted'}
			sub={globalSummary}
			tone={globalPolicy?.mode === 'allow' || globalPolicy?.mode === 'deny' ? 'warning' : 'success'}
		>
			{#snippet icon()}<ShieldCheck class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Fleet Edge PoPs"
			value={edges.length}
			sub={unknownGeoEdgesCount > 0
				? `${unknownGeoEdgesCount} PoP(s) missing geo metadata`
				: 'All PoPs have region metadata'}
			tone={unknownGeoEdgesCount > 0 ? 'warning' : 'default'}
		>
			{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<!-- Reusable Sovereignty Policy Groups Table -->
	<div class="space-y-3">
		<div>
			<h2 class="text-sm font-semibold">Reusable Sovereignty Policy Groups ({groups.length})</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Define jurisdiction policies once and attach them to entire DNS zones (inherited by all subdomains) or individual sites.
			</p>
		</div>

		<DataTable
			rows={groups}
			{columns}
			{facets}
			rowKey={(r) => r.id}
			defaultSort="name"
			searchPlaceholder="Filter groups by name, ID, country, continent, or assigned zone/site…"
			searchText={(r) =>
				[
					r.id,
					r.name,
					r.description ?? '',
					r.policy?.mode ?? '',
					...(r.policy?.countries ?? []),
					...(r.policy?.continents ?? []),
					...(r.policy?.node_ids ?? []),
					...(r.zones ?? []),
					...(r.domains ?? [])
				].join(' ')}
			{loading}
			emptyTitle="No sovereignty policy groups yet"
			emptyDescription="Create a reusable jurisdiction policy (for example, 'EU-Only (GDPR)' or 'Exclude Region') to enforce GeoDNS steering, TLS key residency, and cache boundaries."
		>
			{#snippet emptyAction()}
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-primary" onclick={openCreateGroup}>
						<Plus class="h-4 w-4" />
						Create Your First Policy Group
					</button>
				{/if}
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const zoneRefs = row.zones?.length ?? 0}
				{@const domRefs = row.domains?.length ?? 0}
				{@const totalRefs = zoneRefs + domRefs}
				{@const refList = [...(row.zones ?? []).map((z) => `zone:${z}`), ...(row.domains ?? [])]}
				<td class="px-4 py-3">
					<div class="font-semibold">{row.name}</div>
					<div class="font-mono text-xs" style="color: var(--text-muted);">{row.id}</div>
					{#if row.description}
						<div class="mt-0.5 max-w-xs truncate text-xs" style="color: var(--text-muted);">
							{row.description}
						</div>
					{/if}
				</td>
				<td class="px-4 py-3">
					<div class="space-y-1">
						<Badge variant={row.policy?.mode === 'allow' ? 'primary' : 'warning'}>
							{row.policy?.mode === 'allow' ? 'Allow Only' : 'Exclude (Deny)'}
						</Badge>
						<div class="max-w-xs truncate font-mono text-[11px]" style="color: var(--text-secondary);">
							{scopeLabel(row.policy)}
						</div>
					</div>
				</td>
				<td class="px-4 py-3">
					<Badge
						variant={row.compliant_count === 0
							? 'danger'
							: row.compliant_count === 1
								? 'warning'
								: 'success'}
						dot
						mono
					>
						{row.compliant_count} / {row.total_nodes} PoPs
					</Badge>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					<div class="flex flex-wrap gap-1">
						{#if row.policy?.strict_cert_residency}
							<Badge variant="success">
								<Lock class="h-3 w-3" />
								Keys
							</Badge>
						{/if}
						{#if row.policy?.strict_cache_residency}
							<Badge variant="neutral">
								<HardDrive class="h-3 w-3" />
								Cache
							</Badge>
						{/if}
						{#if !row.policy?.strict_cert_residency && !row.policy?.strict_cache_residency}
							<span class="text-xs" style="color: var(--text-muted);">Routing only</span>
						{/if}
					</div>
				</td>
				<td class="px-4 py-3 text-xs">
					{#if totalRefs > 0}
						<div class="flex flex-wrap items-center gap-1" title={refList.join(', ')}>
							{#if zoneRefs > 0}
								<Badge variant="primary">{zoneRefs} zone{zoneRefs === 1 ? '' : 's'}</Badge>
							{/if}
							{#if domRefs > 0}
								<Badge variant="neutral">{domRefs} site{domRefs === 1 ? '' : 's'}</Badge>
							{/if}
						</div>
					{:else}
						<span style="color: var(--text-muted);">Unused</span>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						{#if authStore.isAdmin}
							<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEditGroup(row)}>
								<Pencil class="h-3.5 w-3.5" />
								Edit
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								disabled={totalRefs > 0}
								title={totalRefs > 0
									? `Referenced by ${refList.join(', ')}. Detach before deleting.`
									: `Delete sovereignty group ${row.name}`}
								aria-label="Delete sovereignty group {row.name}"
								onclick={() => handleDeleteGroup(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						{/if}
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>

	<!-- Collapsed Cluster Default Sovereignty Policy (Admin) -->
	{#if authStore.isAdmin && settings}
		<CollapsibleSection
			title="Cluster Default Sovereignty Policy"
			subtitle="Fallback jurisdiction policy for all zones and sites that do not specify their own policy (defaults to Unrestricted)."
			summary={globalSummary}
			summaryTone={globalPolicy?.mode === 'allow' || globalPolicy?.mode === 'deny' ? 'warning' : 'neutral'}
			bind:open={globalSectionOpen}
		>
			{#snippet actions()}
				{#if globalSectionOpen}
					<button
						type="button"
						class="btn btn-sm btn-primary"
						disabled={savingGlobal || !globalDirty || globalZeroBlocked}
						onclick={handleSaveGlobal}
					>
						<Save class="h-3.5 w-3.5" />
						{savingGlobal ? 'Saving…' : 'Save Cluster Default'}
					</button>
				{/if}
			{/snippet}

			<SovereigntyPolicyEditor
				scope="global"
				bind:policy={globalPolicy}
				bind:forceEmptyFleet={globalForceEmpty}
				bind:zeroCompliantBlocked={globalZeroBlocked}
				{edges}
				idPrefix="global-sov"
			/>
		</CollapsibleSection>
	{/if}

	<!-- Collapsed Security & Threat Model Disclosure Card -->
	<CollapsibleSection
		title="Security & Threat Model"
		subtitle="Exact on-disk, TLS private key, cache, and Raft consensus guarantees enforced by Edge Sovereignty."
		summary="3-layer enforcement"
		bind:open={threatModelOpen}
	>
		<div class="grid grid-cols-1 gap-3 md:grid-cols-3">
			<div
				class="space-y-1.5 rounded-lg border p-3.5"
				style="border-color: var(--border); background: var(--bg-raised);"
			>
				<div class="flex items-center gap-2 text-xs font-semibold">
					<Server class="h-4 w-4" style="color: var(--accent-text);" />
					Visitor Traffic &amp; Payloads
				</div>
				<p class="text-xs leading-relaxed" style="color: var(--text-muted);">
					Never served on excluded PoPs. Authoritative GeoDNS steers resolvers only to compliant healthy PoPs, and direct HTTP/TLS connections to excluded PoPs are refused (<code class="font-mono">451</code> / TLS reject).
				</p>
			</div>

			<div
				class="space-y-1.5 rounded-lg border p-3.5"
				style="border-color: var(--border); background: var(--bg-raised);"
			>
				<div class="flex items-center gap-2 text-xs font-semibold">
					<Lock class="h-4 w-4" style="color: var(--success-text);" />
					TLS Private Keys &amp; Caches
				</div>
				<p class="text-xs leading-relaxed" style="color: var(--text-muted);">
					Never issued, stored, or peer-pulled on excluded PoPs when Strict Residency is enabled. ACME key generation is delegated to compliant peers and existing <code class="font-mono">.key.enc</code> files are actively scrubbed when a node is excluded.
				</p>
			</div>

			<div
				class="space-y-1.5 rounded-lg border p-3.5"
				style="border-color: var(--border); background: var(--bg-raised);"
			>
				<div class="flex items-center gap-2 text-xs font-semibold">
					<Database class="h-4 w-4" style="color: var(--warning-text);" />
					Raft Control-Plane Metadata
				</div>
				<p class="text-xs leading-relaxed" style="color: var(--text-muted);">
					Domain names, DNS records, and routing configuration remain replicated across Raft voters to maintain cluster consensus quorum. For metadata-level legal exclusion, run separate regional clusters.
				</p>
			</div>
		</div>

		<div class="mt-3 flex items-center gap-2 text-xs" style="color: var(--text-muted);">
			<Info class="h-3.5 w-3.5 shrink-0" />
			<span>
				Precedence: <strong>Site Policy</strong> → <strong>Site Policy Group</strong> → <strong>Zone Policy</strong> → <strong>Zone Policy Group</strong> → <strong>Cluster Default</strong> → <strong>Unrestricted</strong>.
			</span>
		</div>
	</CollapsibleSection>

	{#if authStore.isAdmin && settings}
		<DirtyGuard
			dirty={globalDirty}
			saving={savingGlobal}
			message="You have unsaved Cluster Default Sovereignty changes."
			onSave={handleSaveGlobal}
			onReset={() => applyGlobalFromSettings(settings)}
		/>
	{/if}
</div>

<!-- Create / Edit Policy Group SlideOver -->
<SlideOver
	open={drawerOpen}
	title={editingGroup ? `Edit Policy Group "${editingGroup.name}"` : 'New Sovereignty Policy Group'}
	subtitle="Reusable jurisdiction template attachable to DNS zones and individual sites."
	wide
	onClose={() => (drawerOpen = false)}
>
	<form id="sovereignty-group-form" class="space-y-5" onsubmit={handleSaveGroup}>
		{#if groupError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{groupError}
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="grp-name">Policy Group Name</label>
				<input
					id="grp-name"
					class="input"
					placeholder="EU-Only (GDPR) or Exclude Region"
					required
					bind:value={gName}
				/>
			</div>
			<div>
				<label class="label" for="grp-id">Slug ID {editingGroup ? '(locked)' : '(optional)'}</label>
				<input
					id="grp-id"
					class="input font-mono text-xs"
					placeholder="eu-only"
					disabled={Boolean(editingGroup)}
					bind:value={gId}
				/>
				<p class="field-hint">Auto-generated from name if left blank.</p>
			</div>
		</div>

		<div>
			<label class="label" for="grp-desc">Description (Optional)</label>
			<input
				id="grp-desc"
				class="input"
				placeholder="Restrict edge routing, TLS private keys, and media caches to compliant regions"
				bind:value={gDescription}
			/>
		</div>

		<div class="border-t pt-4" style="border-color: var(--border);">
			<SovereigntyPolicyEditor
				scope="group"
				bind:policy={gPolicy}
				bind:forceEmptyFleet={gForceEmpty}
				bind:zeroCompliantBlocked={gZeroBlocked}
				{edges}
				idPrefix="grp-sov"
			/>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (drawerOpen = false)}>
			Cancel
		</button>
		<button
			type="submit"
			form="sovereignty-group-form"
			class="btn btn-primary"
			disabled={savingGroup || gZeroBlocked}
		>
			{savingGroup ? 'Saving…' : editingGroup ? 'Save Group' : 'Create Policy Group'}
		</button>
	{/snippet}
</SlideOver>
