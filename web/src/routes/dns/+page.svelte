<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Globe,
		Plus,
		Trash2,
		ExternalLink,
		ShieldCheck,
		Activity,
		Gauge,
		Save,
		RefreshCw
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatNumber, joinLines, splitLinesOrCommas } from '$lib/format';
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
	import type {
		DNSPool,
		DNSRRLConfig,
		DNSRRLStats,
		DNSZone,
		GlobalSettings,
		NameserverGroup,
		TriState
	} from '$lib/types';

	type ZoneRow = DNSZone & Record<string, unknown>;

	const RRL_STATE_OPTIONS: SelectOption[] = [
		{
			value: '',
			label: 'Default (Disabled)',
			description: 'No response rate limiting unless enabled on individual zones'
		},
		{
			value: 'enabled',
			label: 'Enabled (Cluster-Wide)',
			description: 'Rate-limit repetitive DNS responses across all edge nodes to blunt amplification'
		},
		{
			value: 'disabled',
			label: 'Disabled',
			description: 'Explicitly disable cluster default RRL'
		}
	];

	let zones = $state<ZoneRow[]>([]);
	let nsGroups = $state<NameserverGroup[]>([]);
	let pools = $state<DNSPool[]>([]);
	let globalSettings = $state<GlobalSettings | null>(null);
	let rrlStats = $state<DNSRRLStats | null>(null);
	let loading = $state(true);
	let loadingRrlStats = $state(false);

	// Cluster DNS RRL collapsible state (admin-only)
	let rrlOpen = $state(false);
	let savingRrl = $state(false);
	let rrlEnabled = $state<TriState>('');
	let rrlRps = $state(50);
	let rrlEps = $state(25);
	let rrlWindow = $state(5);
	let rrlSlipRatio = $state(2);
	let rrlV4Prefix = $state(24);
	let rrlV6Prefix = $state(56);
	let rrlExemptText = $state('');
	let rrlInitialSnap = $state('');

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
			id: 'pools',
			label: 'Failover Pools',
			href: '/dns/pools',
			badge: pools.length || undefined
		},
		{
			id: 'nameservers',
			label: 'Nameserver Groups',
			href: '/nameservers',
			badge: nsGroups.length || undefined
		},
		...(authStore.isAdmin
			? [{ id: 'georouting', label: 'Geo-Routing Policy', href: '/georouting' }]
			: []),
		{ id: 'sovereignty', label: 'Edge Sovereignty', href: '/sovereignty' }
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

	function buildRrlPayload(): DNSRRLConfig {
		return {
			enabled: rrlEnabled,
			responses_per_second: Math.max(0, Number(rrlRps) || 0),
			errors_per_second: Math.max(0, Number(rrlEps) || 0),
			window_seconds: Math.max(1, Number(rrlWindow) || 5),
			slip_ratio: Math.max(0, Number(rrlSlipRatio) || 0),
			ipv4_prefix_len: Math.min(32, Math.max(8, Number(rrlV4Prefix) || 24)),
			ipv6_prefix_len: Math.min(128, Math.max(16, Number(rrlV6Prefix) || 56)),
			exempt_cidrs: splitLinesOrCommas(rrlExemptText)
		};
	}

	function applyRrl(cfg: DNSRRLConfig | null | undefined) {
		rrlEnabled = (cfg?.enabled ?? '') as TriState;
		rrlRps = cfg?.responses_per_second ?? 50;
		rrlEps = cfg?.errors_per_second ?? 25;
		rrlWindow = cfg?.window_seconds ?? 5;
		rrlSlipRatio = cfg?.slip_ratio ?? 2;
		rrlV4Prefix = cfg?.ipv4_prefix_len ?? 24;
		rrlV6Prefix = cfg?.ipv6_prefix_len ?? 56;
		rrlExemptText = joinLines(cfg?.exempt_cidrs);
		rrlInitialSnap = JSON.stringify(buildRrlPayload());
	}

	let rrlDirty = $derived(
		rrlInitialSnap !== '' && JSON.stringify(buildRrlPayload()) !== rrlInitialSnap
	);

	let rrlActive = $derived(rrlEnabled === 'enabled');

	let rrlSummary = $derived.by(() => {
		if (!rrlActive) return 'Off';
		const slipPart = rrlSlipRatio > 0 ? `Slip 1:${rrlSlipRatio}` : 'Drop all excess';
		return `${rrlRps}/s · ${slipPart}`;
	});

	let rrlStatValue = $derived(rrlActive ? 'Active' : 'Off');

	let rrlStatSub = $derived.by(() => {
		if (rrlStats?.totals) {
			return `${formatNumber(rrlStats.totals.dropped)} dropped · ${formatNumber(rrlStats.totals.slipped)} slipped`;
		}
		return rrlActive ? `${rrlRps} resp/s limit` : 'Cluster default disabled';
	});

	let dnssecCount = $derived(zones.filter((z) => z.dnssec_enabled).length);

	let healthyPoolSummary = $derived.by(() => {
		if (pools.length === 0) return 'No failover pools yet';
		const healthy = pools.filter(
			(p) => !p.health || p.health.total_count === 0 || p.health.healthy_count > 0
		).length;
		return `${healthy}/${pools.length} healthy`;
	});

	async function loadRrlStats() {
		if (!authStore.isAdmin) return;
		loadingRrlStats = true;
		try {
			rrlStats = await api.get<DNSRRLStats>('/api/v1/dns/rrl/stats?node=all');
		} catch {
			rrlStats = null;
		} finally {
			loadingRrlStats = false;
		}
	}

	async function loadAll() {
		loading = true;
		try {
			const [zoneList, groupList, poolList, settingsRes, rrlStatsRes] = await Promise.all([
				api.get<DNSZone[]>('/api/v1/dns/zones'),
				api.get<NameserverGroup[]>('/api/v1/nameservers').catch(() => [] as NameserverGroup[]),
				api.get<DNSPool[]>('/api/v1/dns/pools').catch(() => [] as DNSPool[]),
				authStore.isAdmin
					? api.get<GlobalSettings>('/api/v1/settings').catch(() => null)
					: Promise.resolve(null),
				authStore.isAdmin
					? api.get<DNSRRLStats>('/api/v1/dns/rrl/stats?node=all').catch(() => null)
					: Promise.resolve(null)
			]);
			zones = (zoneList ?? []).map((z) => ({ ...z }));
			nsGroups = groupList ?? [];
			pools = Array.isArray(poolList) ? poolList : [];
			globalSettings = settingsRes;
			if (settingsRes) {
				applyRrl(settingsRes.dns_rrl);
			}
			rrlStats = rrlStatsRes;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load DNS zones');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	async function handleSaveRrl() {
		if (!globalSettings || !authStore.isAdmin) return;
		savingRrl = true;
		try {
			const updated = await api.put<GlobalSettings>('/api/v1/settings', {
				...globalSettings,
				dns_rrl: buildRrlPayload()
			});
			globalSettings = updated;
			applyRrl(updated.dns_rrl);
			toastStore.success('Cluster DNS Response Rate Limiting (RRL) saved.');
			loadRrlStats();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save DNS RRL settings');
		} finally {
			savingRrl = false;
		}
	}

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

	function zonePostureBadges(z: ZoneRow): Array<{ label: string; variant: 'success' | 'primary' | 'warning' | 'neutral' }> {
		const badges: Array<{ label: string; variant: 'success' | 'primary' | 'warning' | 'neutral' }> = [];
		if (z.dnssec_enabled) badges.push({ label: 'DNSSEC', variant: 'success' });
		if (z.sovereignty_group_id || (z.sovereignty?.mode && z.sovereignty.mode !== 'unrestricted')) {
			badges.push({ label: 'Sovereignty', variant: 'warning' });
		}
		if (z.secondary?.enabled) badges.push({ label: 'Secondary', variant: 'warning' });
		if (z.cname_flattening) badges.push({ label: 'Flatten', variant: 'primary' });
		if (z.rrl_override?.enabled === 'enabled') badges.push({ label: 'RRL', variant: 'neutral' });
		return badges.slice(0, 3);
	}

	const columns: ColumnDef<ZoneRow>[] = [
		{ key: 'zone', label: 'Zone', sortable: true },
		{ key: 'posture', label: 'Features', hideOnMobile: true },
		{ key: 'nameserver_group', label: 'Nameservers', sortable: true },
		{ key: 'serial', label: 'SOA Serial', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<ZoneRow>[] = [
		{ id: 'dnssec', label: 'DNSSEC Signed', predicate: (r) => Boolean(r.dnssec_enabled) },
		{ id: 'secondary', label: 'Secondary', predicate: (r) => Boolean(r.secondary?.enabled) },
		{ id: 'flatten', label: 'CNAME Flatten', predicate: (r) => Boolean(r.cname_flattening) },
		{ id: 'grouped', label: 'NS Group', predicate: (r) => Boolean(r.nameserver_group) }
	];
</script>

<svelte:head>
	<title>DNS &amp; Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="DNS & Routing"
		subtitle="Authoritative DNS zones, health-checked failover pools, DNSSEC signing, nameserver groups, and smart geographic traffic routing."
	>
		{#snippet actions()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				New DNS Zone
			</button>
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={dnsTabs} activeId="zones" ariaLabel="DNS and Routing sections" />

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
		<StatCard label="Authoritative Zones" value={zones.length}>
			{#snippet icon()}<Globe class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Failover Pools"
			value={pools.length}
			sub={healthyPoolSummary}
			href="/dns/pools"
		>
			{#snippet icon()}<Activity class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="DNSSEC Signed"
			value={dnssecCount}
			sub={zones.length > 0 ? `${dnssecCount} of ${zones.length} zones` : 'No zones yet'}
			tone={dnssecCount > 0 ? 'success' : 'default'}
		>
			{#snippet icon()}<ShieldCheck class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="DNS RRL"
			value={rrlStatValue}
			sub={rrlStatSub}
			tone={rrlActive ? 'success' : 'default'}
		>
			{#snippet icon()}<Gauge class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<DataTable
		rows={zones}
		{columns}
		{facets}
		rowKey={(r) => r.zone}
		defaultSort="zone"
		searchPlaceholder="Filter zones by name, primary NS, or NS group…"
		searchText={(r) =>
			[
				r.zone,
				r.primary_ns ?? '',
				r.nameserver_group ?? '',
				r.dnssec_enabled ? 'dnssec' : '',
				r.secondary?.enabled ? 'secondary' : '',
				r.cname_flattening ? 'flatten' : '',
				...(r.nameservers ?? [])
			].join(' ')}
		{loading}
		emptyTitle="No DNS zones configured"
		emptyDescription="Create an authoritative DNS zone to serve standard DNS records, failover pools, DNSSEC, and geo-routed DYNA records."
	>
		{#snippet emptyAction()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				Create Your First DNS Zone
			</button>
		{/snippet}

		{#snippet rowSnippet(row)}
			{@const pBadges = zonePostureBadges(row)}
			<td class="px-4 py-3">
				<a
					href="/dns/{enc(row.zone)}"
					class="font-mono text-sm font-semibold hover:underline"
					style="color: var(--accent-text);"
				>
					{row.zone}
				</a>
				{#if row.primary_ns}
					<div class="mt-0.5 font-mono text-[11px]" style="color: var(--text-muted);">
						{row.primary_ns}
					</div>
				{/if}
			</td>
			<td class="hidden px-4 py-3 md:table-cell">
				{#if pBadges.length > 0}
					<div class="flex flex-wrap items-center gap-1.5">
						{#each pBadges as badge, idx (`${badge.label}__${idx}`)}
							<Badge variant={badge.variant}>{badge.label}</Badge>
						{/each}
					</div>
				{:else}
					<span class="text-xs" style="color: var(--text-muted);">Standard</span>
				{/if}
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

	{#if authStore.isAdmin && globalSettings}
		<CollapsibleSection
			title="Cluster DNS Response Rate Limiting (RRL)"
			subtitle="Protect authoritative nameservers against DNS reflection and amplification attacks. Zones can override these defaults individually."
			summary={rrlSummary}
			bind:open={rrlOpen}
		>
			{#snippet actions()}
				{#if rrlOpen}
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						disabled={loadingRrlStats}
						onclick={loadRrlStats}
					>
						<RefreshCw class="h-3.5 w-3.5 {loadingRrlStats ? 'animate-spin' : ''}" />
						<span>Refresh Stats</span>
					</button>
					<button
						type="button"
						class="btn btn-sm btn-primary"
						disabled={savingRrl || !rrlDirty}
						onclick={handleSaveRrl}
					>
						<Save class="h-3.5 w-3.5" />
						<span>{savingRrl ? 'Saving…' : 'Save RRL'}</span>
					</button>
				{/if}
			{/snippet}

			<div class="space-y-5">
				<div class="max-w-md">
					<label class="label" for="cluster-rrl-state">Cluster Default RRL Policy</label>
					<FilterableSelect
						id="cluster-rrl-state"
						options={RRL_STATE_OPTIONS}
						bind:value={rrlEnabled}
					/>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 {!rrlActive ? 'opacity-60' : ''}">
					<div>
						<label class="label" for="cluster-rrl-rps">Responses / sec</label>
						<input
							id="cluster-rrl-rps"
							type="number"
							min="1"
							class="input font-mono"
							disabled={!rrlActive}
							bind:value={rrlRps}
						/>
						<p class="field-hint">Max identical answers per client prefix.</p>
					</div>
					<div>
						<label class="label" for="cluster-rrl-eps">Errors / sec (NXDOMAIN)</label>
						<input
							id="cluster-rrl-eps"
							type="number"
							min="1"
							class="input font-mono"
							disabled={!rrlActive}
							bind:value={rrlEps}
						/>
						<p class="field-hint">Separate budget for error responses.</p>
					</div>
					<div>
						<label class="label" for="cluster-rrl-window">Window (seconds)</label>
						<input
							id="cluster-rrl-window"
							type="number"
							min="1"
							max="60"
							class="input font-mono"
							disabled={!rrlActive}
							bind:value={rrlWindow}
						/>
						<p class="field-hint">Token bucket smoothing window.</p>
					</div>
					<div>
						<label class="label" for="cluster-rrl-slip">TC Slip Ratio (1:N)</label>
						<input
							id="cluster-rrl-slip"
							type="number"
							min="0"
							max="10"
							class="input font-mono"
							disabled={!rrlActive}
							bind:value={rrlSlipRatio}
						/>
						<p class="field-hint">2 = every 2nd excess returns TC=1; 0 = drop all.</p>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3 {!rrlActive ? 'opacity-60' : ''}">
					<div>
						<label class="label" for="cluster-rrl-v4">IPv4 Prefix Length</label>
						<input
							id="cluster-rrl-v4"
							type="number"
							min="8"
							max="32"
							class="input font-mono"
							disabled={!rrlActive}
							bind:value={rrlV4Prefix}
						/>
						<p class="field-hint">Default /24 aggregation.</p>
					</div>
					<div>
						<label class="label" for="cluster-rrl-v6">IPv6 Prefix Length</label>
						<input
							id="cluster-rrl-v6"
							type="number"
							min="16"
							max="128"
							class="input font-mono"
							disabled={!rrlActive}
							bind:value={rrlV6Prefix}
						/>
						<p class="field-hint">Default /56 aggregation.</p>
					</div>
					<div>
						<label class="label" for="cluster-rrl-exempt">Exempt CIDRs</label>
						<textarea
							id="cluster-rrl-exempt"
							rows="2"
							class="textarea font-mono text-xs"
							placeholder="192.0.2.0/24&#10;2001:db8::/32"
							disabled={!rrlActive}
							bind:value={rrlExemptText}
						></textarea>
						<p class="field-hint">Trusted resolvers never rate-limited.</p>
					</div>
				</div>

				{#if rrlStats?.nodes && rrlStats.nodes.length > 0}
					<div class="border-t pt-4" style="border-color: var(--border);">
						<div class="mb-2 flex items-center justify-between">
							<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
								Live Per-Node RRL Telemetry
							</h3>
							<span class="font-mono text-xs" style="color: var(--text-muted);">
								{formatNumber(rrlStats.totals.allowed)} allowed · {formatNumber(rrlStats.totals.slipped)} slipped · {formatNumber(rrlStats.totals.dropped)} dropped
							</span>
						</div>
						<div class="overflow-x-auto rounded-lg border" style="border-color: var(--border);">
							<table class="w-full text-left text-xs">
								<thead style="background: var(--bg-raised); color: var(--text-muted);">
									<tr>
										<th class="px-3 py-2 font-medium">Edge Node</th>
										<th class="px-3 py-2 font-medium">Status</th>
										<th class="px-3 py-2 text-right font-medium">Allowed</th>
										<th class="px-3 py-2 text-right font-medium">Slipped (TC=1)</th>
										<th class="px-3 py-2 text-right font-medium">Dropped</th>
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#each rrlStats.nodes as n, idx (`${n.node_id ?? 'node'}__${idx}`)}
										<tr>
											<td class="px-3 py-2 font-mono font-medium">{n.node_id ?? 'local'}</td>
											<td class="px-3 py-2">
												{#if n.error}
													<Badge variant="danger">Error</Badge>
												{:else}
													<Badge variant={n.enabled ? 'success' : 'neutral'}>
														{n.enabled ? 'Active' : 'Off'}
													</Badge>
												{/if}
											</td>
											<td class="px-3 py-2 text-right font-mono">{formatNumber(n.allowed)}</td>
											<td class="px-3 py-2 text-right font-mono">{formatNumber(n.slipped)}</td>
											<td class="px-3 py-2 text-right font-mono">{formatNumber(n.dropped)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					</div>
				{/if}
			</div>
		</CollapsibleSection>
	{/if}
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
