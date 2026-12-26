<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Shield,
		Globe,
		Layers,
		Plus,
		Pencil,
		Eye,
		Trash2,
		ChevronRight
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		DataTable,
		PageHeader,
		RateLimitTierCard,
		SectionTabs,
		SlideOver,
		StatCard,
		type ColumnDef,
		type FacetChip,
		type SectionTabItem
	} from '$lib/components';
	import type { RateLimitTier, ShieldProfile } from '$lib/types';

	type ProfileRow = ShieldProfile & Record<string, unknown>;

	let topSectionTabs = $derived<SectionTabItem[]>([
		{ id: 'security', label: 'Threats & Bot Defense', href: '/security' },
		{ id: 'profiles', label: 'Shield Profiles', href: '/security/profiles' },
		...(authStore.isAdmin
			? [{ id: 'waf', label: 'Global Firewall (WAF)', href: '/waf' }]
			: []),
		{ id: 'tor', label: 'Tor & Onion Services', href: '/tor' }
	]);

	let profiles = $state<ProfileRow[]>([]);
	let loading = $state(true);

	// Drawer state
	let drawerOpen = $state(false);
	let editingProfile = $state<ProfileRow | null>(null);
	let saving = $state(false);
	let formError = $state('');

	let pId = $state('');
	let pName = $state('');
	let pDescription = $state('');
	let pAllowCidrs = $state('');
	let pAllowUserAgents = $state('');
	let pAllowPathPrefixes = $state('');
	let pAllowPathRegexes = $state('');
	let pExtraDropUAs = $state('');
	let pExemptAcceptHeaders = $state('');
	let pTiers = $state<RateLimitTier[]>([]);
	let tiersOpen = $state(false);

	let canManage = $derived(authStore.canManage);
	let drawerReadOnly = $derived(!canManage);

	function splitLinesOnly(raw: string): string[] {
		return raw
			.split('\n')
			.map((s) => s.trim())
			.filter((s) => s.length > 0);
	}

	function normalizeSortedList(items: string[] | undefined): string[] {
		return Array.from(
			new Set((items ?? []).map((s) => s.trim()).filter((s) => s.length > 0))
		).sort();
	}

	function normalizeAsns(items: string[] | undefined): string[] {
		return Array.from(
			new Set(
				(items ?? [])
					.map((raw) => {
						const t = raw.trim().toUpperCase();
						if (!t) return '';
						const digits = t.startsWith('AS') ? t.slice(2) : t;
						return /^\d+$/.test(digits) ? `AS${digits}` : t;
					})
					.filter((s) => s.length > 0)
			)
		).sort();
	}

	function normalizeTier(t: RateLimitTier): RateLimitTier {
		const bypass = Boolean(t.bypass);
		const pv =
			t.pow_verified === 'verified' || t.pow_verified === 'unverified' ? t.pow_verified : '';
		return {
			name: (t.name ?? '').trim(),
			path_regex: (t.path_regex ?? '').trim(),
			query_regex: (t.query_regex ?? '').trim(),
			scope: t.scope || 'cluster',
			key_by: t.key_by || 'ip',
			global_rps: Number(t.global_rps) || 0,
			global_burst: Number(t.global_burst) || 0,
			per_ip_rps: Number(t.per_ip_rps) || 0,
			per_ip_burst: Number(t.per_ip_burst) || 0,
			ua_classes: normalizeSortedList(t.ua_classes),
			pow_verified: pv,
			user_agent_regex: (t.user_agent_regex ?? '').trim(),
			asns: normalizeAsns(t.asns),
			exempt_reasons: normalizeSortedList(t.exempt_reasons),
			isolated: Boolean(t.isolated && !bypass),
			bypass
		};
	}

	let attachedDomainsCount = $derived.by(() => {
		const s = new Set<string>();
		for (const p of profiles) {
			for (const d of p.domains ?? []) {
				if (d) s.add(d);
			}
		}
		return s.size;
	});

	let totalRateTiers = $derived(
		profiles.reduce((sum, p) => sum + (p.rate_limit_tiers?.length ?? 0), 0)
	);

	async function loadAll() {
		loading = true;
		try {
			const list = await api.get<ShieldProfile[]>('/api/v1/shield/profiles');
			profiles = (Array.isArray(list) ? list : []).map((p) => ({ ...p }));
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to load Shield profiles'
			);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function openCreate() {
		editingProfile = null;
		formError = '';
		pId = '';
		pName = '';
		pDescription = '';
		pAllowCidrs = '';
		pAllowUserAgents = '';
		pAllowPathPrefixes = '';
		pAllowPathRegexes = '';
		pExtraDropUAs = '';
		pExemptAcceptHeaders = '';
		pTiers = [];
		tiersOpen = false;
		drawerOpen = true;
	}

	function openEdit(p: ProfileRow) {
		editingProfile = p;
		formError = '';
		pId = p.id;
		pName = p.name;
		pDescription = p.description ?? '';
		pAllowCidrs = joinLines(p.allow_cidrs);
		pAllowUserAgents = joinLines(p.allow_user_agents);
		pAllowPathPrefixes = joinLines(p.allow_path_prefixes);
		pAllowPathRegexes = joinLines(p.allow_path_regexes);
		pExtraDropUAs = joinLines(p.extra_drop_user_agents);
		pExemptAcceptHeaders = joinLines(p.exempt_accept_headers);
		pTiers = (p.rate_limit_tiers ?? []).map((t) => normalizeTier(t));
		tiersOpen = pTiers.length > 0;
		drawerOpen = true;
	}

	const tierKeys = new WeakMap<RateLimitTier, number>();
	let nextTierKey = 1;
	function tierKey(t: RateLimitTier): number {
		let k = tierKeys.get(t);
		if (k === undefined) {
			k = nextTierKey++;
			tierKeys.set(t, k);
		}
		return k;
	}

	function addTier() {
		pTiers = [
			...pTiers,
			{
				name: '',
				path_regex: '',
				query_regex: '',
				scope: 'cluster',
				key_by: 'ip',
				global_rps: 0,
				global_burst: 0,
				per_ip_rps: 0,
				per_ip_burst: 0,
				ua_classes: [],
				pow_verified: '',
				user_agent_regex: '',
				asns: [],
				exempt_reasons: [],
				isolated: false,
				bypass: false
			}
		];
		tiersOpen = true;
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		if (drawerReadOnly) return;
		formError = '';

		const name = pName.trim();
		if (!name) {
			formError = 'Profile name is required.';
			return;
		}

		saving = true;
		try {
			const payload: Record<string, unknown> = {
				name,
				description: pDescription.trim(),
				allow_cidrs: splitLinesOrCommas(pAllowCidrs),
				allow_user_agents: splitLinesOrCommas(pAllowUserAgents),
				allow_path_prefixes: splitLinesOrCommas(pAllowPathPrefixes),
				allow_path_regexes: splitLinesOnly(pAllowPathRegexes),
				extra_drop_user_agents: splitLinesOrCommas(pExtraDropUAs),
				exempt_accept_headers: splitLinesOrCommas(pExemptAcceptHeaders),
				rate_limit_tiers: pTiers.map((t) => normalizeTier(t))
			};
			if (!editingProfile && pId.trim()) {
				payload.id = pId.trim();
			}
			if (editingProfile) {
				await api.put(`/api/v1/shield/profiles/${enc(editingProfile.id)}`, payload);
				toastStore.success(`Updated Shield profile "${name}".`);
			} else {
				await api.post('/api/v1/shield/profiles', payload);
				toastStore.success(`Created Shield profile "${name}".`);
			}
			drawerOpen = false;
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save Shield profile';
		} finally {
			saving = false;
		}
	}

	async function handleDelete(p: ProfileRow) {
		const doms = p.domains ?? [];
		if (doms.length > 0) return;

		const ok = await confirmStore.ask({
			title: `Delete Shield profile "${p.name}"?`,
			message: `Permanently delete reusable Shield profile "${p.name}"?`,
			confirmLabel: 'Delete Profile',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/shield/profiles/${enc(p.id)}`);
			toastStore.success(`Deleted Shield profile "${p.name}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete Shield profile');
		}
	}

	const columns: ColumnDef<ProfileRow>[] = [
		{ key: 'name', label: 'Profile', sortable: true },
		{ key: 'rules', label: 'Allow / Block Lists' },
		{
			key: 'tiers',
			label: 'Rate Tiers',
			sortable: true,
			hideOnMobile: true,
			sortValue: (r) => r.rate_limit_tiers?.length ?? 0
		},
		{
			key: 'used_by',
			label: 'Used By',
			sortable: true,
			sortValue: (r) => r.domains?.length ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<ProfileRow>[] = [
		{ id: 'in_use', label: 'In Use', predicate: (r) => (r.domains?.length ?? 0) > 0 },
		{ id: 'unused', label: 'Unused', predicate: (r) => (r.domains?.length ?? 0) === 0 },
		{ id: 'has_cidrs', label: 'Has CIDRs', predicate: (r) => (r.allow_cidrs?.length ?? 0) > 0 },
		{
			id: 'has_tiers',
			label: 'Has Rate Tiers',
			predicate: (r) => (r.rate_limit_tiers?.length ?? 0) > 0
		}
	];
</script>

<svelte:head>
	<title>Shield Profiles · Security Center · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Security Center"
		subtitle="Create reusable Bot Shield allowlists, blocked User-Agents, and rate-limit tiers shared across multiple sites."
	>
		{#snippet actions()}
			{#if canManage}
				<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreate}>
					<Plus class="h-4 w-4" />
					New Shield Profile
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={topSectionTabs} activeId="profiles" ariaLabel="Security sections" />

	<!-- Compact 3-card KPI Strip -->
	<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
		<StatCard label="Shield Profiles" value={profiles.length} sub="Reusable allowlist & tier templates">
			{#snippet icon()}<Shield class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Attached Sites"
			value={attachedDomainsCount}
			sub="Sites inheriting at least one profile"
			tone={attachedDomainsCount > 0 ? 'primary' : 'default'}
		>
			{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Shared Rate Tiers"
			value={totalRateTiers}
			sub="Applied after site-specific tiers"
		>
			{#snippet icon()}<Layers class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<div class="space-y-3">
		<div>
			<h2 class="text-sm font-semibold">Reusable Shield Profiles ({profiles.length})</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Attach profiles inside each site's Shield tab. Updates propagate immediately across all attached sites.
			</p>
		</div>

		<DataTable
			rows={profiles}
			{columns}
			{facets}
			rowKey={(r) => r.id}
			defaultSort="name"
			searchPlaceholder="Filter profiles by name, ID, CIDR, User-Agent, path, or attached site…"
			searchText={(r) =>
				[
					r.id,
					r.name,
					r.description ?? '',
					...(r.allow_cidrs ?? []),
					...(r.allow_user_agents ?? []),
					...(r.allow_path_prefixes ?? []),
					...(r.allow_path_regexes ?? []),
					...(r.extra_drop_user_agents ?? []),
					...(r.exempt_accept_headers ?? []),
					...(r.rate_limit_tiers ?? []).map((t) => t.name ?? ''),
					...(r.domains ?? [])
				].join(' ')}
			{loading}
			emptyTitle="No Shield profiles yet"
			emptyDescription="Create a shared profile (for example, 'Trusted Monitoring' or 'Fediverse Relays') to reuse CIDR allowlists, path regexes, and rate-limit tiers across sites."
		>
			{#snippet emptyAction()}
				{#if canManage}
					<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreate}>
						<Plus class="h-4 w-4" />
						Create Your First Profile
					</button>
				{/if}
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const cidrCount = row.allow_cidrs?.length ?? 0}
				{@const uaCount = row.allow_user_agents?.length ?? 0}
				{@const pathCount = (row.allow_path_prefixes?.length ?? 0) + (row.allow_path_regexes?.length ?? 0)}
				{@const acceptCount = row.exempt_accept_headers?.length ?? 0}
				{@const dropCount = row.extra_drop_user_agents?.length ?? 0}
				{@const tierCount = row.rate_limit_tiers?.length ?? 0}
				{@const domList = row.domains ?? []}
				{@const domRefs = domList.length}
				<td class="px-4 py-3">
					<div class="font-semibold" style="color: var(--text-primary);">{row.name}</div>
					<div class="font-mono text-xs" style="color: var(--text-muted);">{row.id}</div>
					{#if row.description}
						<div class="mt-0.5 max-w-xs truncate text-xs" style="color: var(--text-muted);">
							{row.description}
						</div>
					{/if}
				</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap gap-1">
						{#if cidrCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
								style="background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent-text);"
							>
								{cidrCount} CIDR{cidrCount === 1 ? '' : 's'}
							</span>
						{/if}
						{#if uaCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
								style="background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);"
							>
								{uaCount} UA{uaCount === 1 ? '' : 's'}
							</span>
						{/if}
						{#if pathCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
								style="background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);"
							>
								{pathCount} path{pathCount === 1 ? '' : 's'}
							</span>
						{/if}
						{#if acceptCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
								style="background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);"
							>
								{acceptCount} Accept
							</span>
						{/if}
						{#if dropCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
								style="background: var(--danger-bg); color: var(--danger-text); border-color: var(--danger-text);"
							>
								{dropCount} blocked UA{dropCount === 1 ? '' : 's'}
							</span>
						{/if}
						{#if cidrCount === 0 && uaCount === 0 && pathCount === 0 && acceptCount === 0 && dropCount === 0}
							<span class="text-xs" style="color: var(--text-muted);">No lists</span>
						{/if}
					</div>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					{#if tierCount > 0}
						<span
							class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
							style="background: var(--success-bg); color: var(--success-text); border-color: var(--success-text);"
						>
							{tierCount} tier{tierCount === 1 ? '' : 's'}
						</span>
					{:else}
						<span class="text-xs" style="color: var(--text-muted);">None</span>
					{/if}
				</td>
				<td class="px-4 py-3 text-xs">
					{#if domRefs > 0}
						<span
							class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
							style="background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);"
							title={domList.join(', ')}
						>
							{domRefs} site{domRefs === 1 ? '' : 's'}
						</span>
					{:else}
						<span style="color: var(--text-muted);">Unused</span>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						{#if canManage}
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]!"
								onclick={() => openEdit(row)}
							>
								<Pencil class="h-3.5 w-3.5" />
								Edit
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost rounded-[3px]!"
								disabled={domRefs > 0}
								title={domRefs > 0
									? `Attached to ${domList.join(', ')}. Detach before deleting.`
									: `Delete Shield profile ${row.name}`}
								aria-label="Delete Shield profile {row.name}"
								onclick={() => handleDelete(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						{:else}
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]!"
								aria-label="View Shield profile {row.name}"
								onclick={() => openEdit(row)}
							>
								<Eye class="h-3.5 w-3.5" />
								View
							</button>
						{/if}
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>
</div>

<!-- Create / Edit / View Shield Profile SlideOver -->
<SlideOver
	open={drawerOpen}
	title={editingProfile
		? drawerReadOnly
			? `View Profile "${editingProfile.name}"`
			: `Edit Profile "${editingProfile.name}"`
		: 'New Shield Profile'}
	subtitle="Shared Bot Shield allowlists, blocked User-Agents, and rate-limit tiers."
	wide
	onClose={() => (drawerOpen = false)}
>
	<form id="shield-profile-form" class="space-y-5" onsubmit={handleSave}>
		{#if formError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		{#if drawerReadOnly}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--bg-raised); border-color: var(--border-strong); color: var(--text-secondary);"
				role="note"
			>
				Read-only view. Manager or admin permission is required to modify Shield profiles.
			</div>
		{/if}

		{#if editingProfile && (editingProfile.domains?.length ?? 0) > 0}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--accent-muted); border-color: var(--accent-text); color: var(--text-primary);"
				role="note"
			>
				Changes apply immediately to <strong>{editingProfile.domains?.length}</strong> attached site{(editingProfile.domains?.length ?? 0) === 1 ? '' : 's'}:
				<span class="font-mono">{editingProfile.domains?.join(', ')}</span>.
			</div>
		{/if}

		<!-- Identity -->
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="prof-name">Profile Name</label>
				<input
					id="prof-name"
					class="input rounded-[3px]!"
					placeholder="Trusted Monitoring"
					required
					disabled={drawerReadOnly}
					bind:value={pName}
				/>
			</div>
			<div>
				<label class="label" for="prof-id">Slug ID {editingProfile ? '(locked)' : '(optional)'}</label>
				<input
					id="prof-id"
					class="input rounded-[3px]! font-mono text-xs"
					placeholder="trusted-monitoring"
					disabled={Boolean(editingProfile) || drawerReadOnly}
					bind:value={pId}
				/>
				<p class="field-hint">Auto-generated from name if left blank.</p>
			</div>
		</div>

		<div>
			<label class="label" for="prof-desc">Description (Optional)</label>
			<input
				id="prof-desc"
				class="input rounded-[3px]!"
				placeholder="Shared allowlist and tier overrides for monitoring relays"
				disabled={drawerReadOnly}
				bind:value={pDescription}
			/>
		</div>

		<!-- 6 balanced textareas -->
		<div class="grid grid-cols-1 gap-3 border-t pt-4 sm:grid-cols-2" style="border-color: var(--border);">
			<div>
				<label class="label text-xs" for="prof-allow-cidrs">Allowlisted CIDRs / IPs (one per line)</label>
				<textarea
					id="prof-allow-cidrs"
					rows="3"
					class="textarea rounded-[3px]! font-mono text-xs"
					placeholder="198.51.100.0/24&#10;2001:db8::/48"
					disabled={drawerReadOnly}
					bind:value={pAllowCidrs}
				></textarea>
			</div>
			<div>
				<label class="label text-xs" for="prof-allow-uas">Allowlisted User-Agents (one per line)</label>
				<textarea
					id="prof-allow-uas"
					rows="3"
					class="textarea rounded-[3px]! font-mono text-xs"
					placeholder="ExampleRelay/1.0"
					disabled={drawerReadOnly}
					bind:value={pAllowUserAgents}
				></textarea>
			</div>
			<div>
				<label class="label text-xs" for="prof-allow-paths">Allowlisted Path Prefixes (one per line)</label>
				<textarea
					id="prof-allow-paths"
					rows="3"
					class="textarea rounded-[3px]! font-mono text-xs"
					placeholder="/api/health&#10;/webhooks/"
					disabled={drawerReadOnly}
					bind:value={pAllowPathPrefixes}
				></textarea>
			</div>
			<div>
				<label class="label text-xs" for="prof-allow-path-regexes">Allowlisted Path Regexes (one per line)</label>
				<textarea
					id="prof-allow-path-regexes"
					rows="3"
					class="textarea rounded-[3px]! font-mono text-xs"
					placeholder="^/feeds/.*/rss$"
					disabled={drawerReadOnly}
					bind:value={pAllowPathRegexes}
				></textarea>
				<p class="field-hint">RE2 syntax. Evaluated after blocked User-Agent rules.</p>
			</div>
			<div>
				<label class="label text-xs" for="prof-drop-uas">Extra Blocked User-Agents (one per line)</label>
				<textarea
					id="prof-drop-uas"
					rows="3"
					class="textarea rounded-[3px]! font-mono text-xs"
					placeholder="BadScraper/1.0"
					disabled={drawerReadOnly}
					bind:value={pExtraDropUAs}
				></textarea>
			</div>
			<div>
				<label class="label text-xs" for="prof-exempt-accept">Exempt Accept Headers (one per line)</label>
				<textarea
					id="prof-exempt-accept"
					rows="3"
					class="textarea rounded-[3px]! font-mono text-xs"
					placeholder="application/activity+json&#10;application/ld+json"
					disabled={drawerReadOnly}
					bind:value={pExemptAcceptHeaders}
				></textarea>
			</div>
		</div>

		<!-- Collapsible Shared Rate-Limit Tiers -->
		<div
			class="rounded-[5px] border"
			style="background: var(--bg-surface); border-color: var(--border);"
		>
			<div
				class="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 {tiersOpen
					? 'border-b'
					: ''}"
				style="border-color: var(--border);"
			>
				<button
					type="button"
					class="flex min-w-0 flex-1 items-center gap-2 text-left text-xs font-semibold"
					style="color: var(--text-primary);"
					aria-expanded={tiersOpen}
					aria-controls="prof-rate-tiers"
					onclick={() => (tiersOpen = !tiersOpen)}
				>
					<ChevronRight
						class="h-3.5 w-3.5 shrink-0 transition-transform duration-150 {tiersOpen
							? 'rotate-90'
							: ''}"
						style="color: var(--text-muted);"
					/>
					<span>Shared Rate-Limit Tiers</span>
					<span
						class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
						style="background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);"
					>
						{pTiers.length}
					</span>
				</button>

				{#if canManage}
					<button type="button" class="btn btn-sm btn-secondary rounded-[3px]!" onclick={addTier}>
						<Plus class="h-3.5 w-3.5" />
						Add Tier
					</button>
				{/if}
			</div>

			{#if tiersOpen}
				<div id="prof-rate-tiers" class="space-y-3 p-3.5">
					{#if pTiers.length === 0}
						<p class="text-xs" style="color: var(--text-muted);">
							No shared rate-limit tiers configured. Site-specific tiers always take precedence over profile tiers.
						</p>
					{:else}
						<p class="text-xs" style="color: var(--text-muted);">
							Applied after any site-specific rate-limit tiers on attached sites.
						</p>
						{#each pTiers as tier, idx (tierKey(tier))}
							<RateLimitTierCard
								bind:tier={pTiers[idx]}
								index={idx}
								idPrefix="profile-tier"
								readonly={drawerReadOnly}
								onRemove={() => (pTiers = pTiers.filter((_, i) => i !== idx))}
							/>
						{/each}
					{/if}
				</div>
			{/if}
		</div>
	</form>

	{#snippet footer()}
		{#if drawerReadOnly}
			<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (drawerOpen = false)}>
				Close
			</button>
		{:else}
			<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (drawerOpen = false)}>
				Cancel
			</button>
			<button
				type="submit"
				form="shield-profile-form"
				class="btn btn-primary rounded-[3px]!"
				disabled={saving}
			>
				{saving ? 'Saving…' : editingProfile ? 'Save Profile' : 'Create Profile'}
			</button>
		{/if}
	{/snippet}
</SlideOver>
