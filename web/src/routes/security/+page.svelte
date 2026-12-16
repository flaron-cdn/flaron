<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import {
		ShieldAlert,
		RefreshCw,
		Plus,
		Trash2,
		Ban,
		Bot,
		Fingerprint,
		Network,
		Cpu,
		Eye,
		Search,
		AlertTriangle
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatNumber, formatRelativeTime } from '$lib/format';
	import { Badge, EmptyState, Modal, SlideOver, StatCard, SvgChart } from '$lib/components';
	import type {
		DomainConfig,
		EdgeNode,
		MitigationRule,
		SecurityEvent,
		SecuritySummary
	} from '$lib/types';

	interface PeerError {
		node_id: string;
		error: string;
	}

	interface SummaryAPIResponse extends SecuritySummary {
		peer_errors?: PeerError[];
	}

	interface EventsAPIResponse {
		events: SecurityEvent[];
		peer_errors?: PeerError[];
	}

	interface MitigationAPIItem extends MitigationRule {
		expired?: boolean;
	}

	const RANGES = [
		{ id: '1h', label: '1h', seconds: 3600, tier: 0 },
		{ id: '6h', label: '6h', seconds: 6 * 3600, tier: 1 },
		{ id: '24h', label: '24h', seconds: 24 * 3600, tier: 1 },
		{ id: '7d', label: '7d', seconds: 7 * 86400, tier: 2 },
		{ id: '30d', label: '30d', seconds: 30 * 86400, tier: 2 }
	];

	let selectedRange = $state('24h');
	let selectedNode = $state('all');
	let selectedDomain = $state('');
	let edges = $state<EdgeNode[]>([]);
	let domains = $state<DomainConfig[]>([]);

	let loadingSummary = $state(true);
	let loadingEvents = $state(true);
	let loadingMitigations = $state(true);

	let summary = $state<SummaryAPIResponse | null>(null);
	let peerErrors = $state<PeerError[]>([]);
	let events = $state<SecurityEvent[]>([]);
	let mitigations = $state<MitigationAPIItem[]>([]);
	let includeExpired = $state(false);
	let activeEntityTab = $state<'asns' | 'ja4s' | 'subnets'>('asns');

	// Event filters
	let evAction = $state('');
	let evUaClass = $state('');
	let evAsn = $state('');
	let evCountry = $state('');
	let evJa4 = $state('');
	let evMinHeadless = $state(0);
	let evQuery = $state('');
	let evLimit = $state(100);
	let inspectedEvent = $state<SecurityEvent | null>(null);

	// Mitigation modal state (used for both one-click row mitigate & custom creation)
	let showMitigateModal = $state(false);
	let mitSaving = $state(false);
	let mitDomain = $state('');
	let mitMatchType = $state<'asn' | 'ja4' | 'subnet' | 'ip' | 'country' | 'ua_class'>('asn');
	let mitMatchValue = $state('');
	let mitAction = $state<'drop' | 'ratelimit' | 'challenge' | 'bump_pow'>('drop');
	let mitPowBonus = $state(4);
	let mitTtlChoice = $state<'3600' | '86400' | '0'>('3600');
	let mitReason = $state('');

	function getTimeRangeParams() {
		const opt = RANGES.find((r) => r.id === selectedRange) ?? RANGES[2];
		const to = Math.floor(Date.now() / 1000);
		const from = to - opt.seconds;
		return { from, to, tier: opt.tier };
	}

	async function loadSummary() {
		loadingSummary = true;
		try {
			const { from, to, tier } = getTimeRangeParams();
			const params = new URLSearchParams({
				from: String(from),
				to: String(to),
				tier: String(tier),
				node: selectedNode || 'all'
			});
			if (selectedDomain) params.set('domain', selectedDomain);
			const res = await api.get<SummaryAPIResponse>(`/api/v1/security/summary?${params.toString()}`);
			summary = res;
			peerErrors = res?.peer_errors ?? [];
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load security summary.');
			summary = null;
		} finally {
			loadingSummary = false;
		}
	}

	async function loadEvents() {
		loadingEvents = true;
		try {
			const { from, to } = getTimeRangeParams();
			const params = new URLSearchParams({
				from: String(from),
				to: String(to),
				node: selectedNode || 'all',
				limit: String(evLimit)
			});
			if (selectedDomain) params.set('domain', selectedDomain);
			if (evAction) params.set('action', evAction);
			if (evUaClass) params.set('ua_class', evUaClass);
			if (evAsn.trim()) params.set('asn', evAsn.trim());
			if (evCountry.trim()) params.set('country', evCountry.trim().toUpperCase());
			if (evJa4.trim()) params.set('ja4', evJa4.trim());
			if (evMinHeadless > 0) params.set('min_headless', String(evMinHeadless));
			if (evQuery.trim()) params.set('q', evQuery.trim());

			const res = await api.get<EventsAPIResponse | SecurityEvent[]>(
				`/api/v1/security/events?${params.toString()}`
			);
			if (Array.isArray(res)) {
				events = res;
			} else {
				events = res?.events ?? [];
				if (res?.peer_errors?.length) peerErrors = res.peer_errors;
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load security events.');
			events = [];
		} finally {
			loadingEvents = false;
		}
	}

	async function loadMitigations() {
		if (!authStore.isAdmin) {
			mitigations = [];
			loadingMitigations = false;
			return;
		}
		loadingMitigations = true;
		try {
			const params = new URLSearchParams();
			if (selectedDomain) params.set('domain', selectedDomain);
			if (includeExpired) params.set('include_expired', 'true');
			const qs = params.toString();
			const res = await api.get<MitigationAPIItem[]>(
				`/api/v1/security/mitigations${qs ? `?${qs}` : ''}`
			);
			mitigations = Array.isArray(res) ? res : [];
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load mitigations.');
			mitigations = [];
		} finally {
			loadingMitigations = false;
		}
	}

	async function reloadAll() {
		await Promise.all([loadSummary(), loadEvents(), loadMitigations()]);
	}

	onMount(async () => {
		const qNode = $page.url.searchParams.get('node');
		const qDomain = $page.url.searchParams.get('domain');
		if (qNode) selectedNode = qNode;
		if (qDomain) selectedDomain = qDomain;

		const [edgeRes, domRes] = await Promise.allSettled([
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<DomainConfig[]>('/api/v1/domains')
		]);
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		if (domRes.status === 'fulfilled') domains = Array.isArray(domRes.value) ? domRes.value : [];
		await reloadAll();
	});

	function openMitigate(
		matchType: 'asn' | 'ja4' | 'subnet' | 'ip' | 'country' | 'ua_class',
		matchValue: string,
		defaultAction: 'drop' | 'ratelimit' | 'challenge' | 'bump_pow' = 'drop',
		defaultReason = ''
	) {
		mitDomain = selectedDomain;
		mitMatchType = matchType;
		mitMatchValue = matchValue;
		mitAction = defaultAction;
		mitPowBonus = 4;
		mitTtlChoice = '3600';
		mitReason = defaultReason || `Mitigated ${matchType}:${matchValue} from Security diagnostics`;
		showMitigateModal = true;
	}

	async function submitMitigation(e: SubmitEvent) {
		e.preventDefault();
		if (!mitMatchValue.trim()) {
			toastStore.error('Match value is required.');
			return;
		}
		mitSaving = true;
		try {
			const ttlSeconds = Number(mitTtlChoice);
			const payload: Record<string, unknown> = {
				domain: mitDomain.trim(),
				match_type: mitMatchType,
				match_value: mitMatchValue.trim(),
				action: mitAction,
				reason: mitReason.trim()
			};
			if (mitAction === 'bump_pow') {
				payload.pow_bonus = Number(mitPowBonus) || 4;
			}
			if (ttlSeconds > 0) {
				payload.ttl_seconds = ttlSeconds;
			}
			await api.post('/api/v1/security/mitigations', payload);
			toastStore.success(`Created ${mitAction} mitigation for ${mitMatchType}=${mitMatchValue.trim()}.`);
			showMitigateModal = false;
			await loadMitigations();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to create mitigation.');
		} finally {
			mitSaving = false;
		}
	}

	async function revokeMitigation(rule: MitigationAPIItem) {
		const ok = await confirmStore.ask({
			title: 'Revoke Dynamic Mitigation',
			message: `Remove ${rule.action} rule for ${rule.match_type}=${rule.match_value} (${rule.domain || 'Global'})?`,
			confirmLabel: 'Revoke Rule',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/security/mitigations/${enc(rule.id)}`);
			toastStore.success(`Revoked mitigation ${rule.id}.`);
			await loadMitigations();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke mitigation.');
		}
	}

	let headlessSignalsList = $derived(
		Object.entries(summary?.headless_signals ?? {}).sort((a, b) => b[1] - a[1])
	);

	let uaClassSlices = $derived.by(() => {
		const m = summary?.ua_classes ?? {};
		return [
			{ label: 'Modern Browser', value: m['modern_browser'] ?? 0, color: '#22c55e' },
			{ label: 'Known Bot', value: m['known_bot'] ?? 0, color: '#38bdf8' },
			{ label: 'CLI / Library', value: m['cli_library'] ?? 0, color: '#a855f7' },
			{ label: 'Ancient Browser', value: m['ancient_browser'] ?? 0, color: '#f59e0b' },
			{ label: 'Spoofed', value: m['spoofed'] ?? 0, color: '#ef4444' },
			{ label: 'Empty UA', value: m['empty'] ?? 0, color: '#64748b' }
		];
	});

	function actionBadgeVariant(action: string): 'danger' | 'warning' | 'primary' | 'success' | 'neutral' {
		const a = action.toLowerCase();
		if (a.includes('drop') || a.includes('waf') || a.includes('fail')) return 'danger';
		if (a.includes('rate') || a.includes('429') || a.includes('challenge')) return 'warning';
		if (a.includes('pass') || a.includes('auth')) return 'success';
		return 'neutral';
	}
</script>

<svelte:head>
	<title>Security &amp; Bots | Flaron</title>
</svelte:head>

<div class="space-y-6">
	<!-- Header & Fleet Filters -->
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="flex items-center gap-2 text-xl font-bold tracking-tight" style="color: var(--text-primary);">
				<ShieldAlert class="h-5 w-5" style="color: var(--danger-text);" />
				<span>Security &amp; Bot Diagnostics</span>
			</h1>
			<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
				Fleet-wide ASN, JA4 TLS fingerprint, subnet, User-Agent spoof, and headless PoW diagnostics with one-click mitigations.
			</p>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<select
				class="select !w-auto !py-1.5 !text-xs font-mono"
				aria-label="Filter by node"
				bind:value={selectedNode}
				onchange={() => reloadAll()}
			>
				<option value="all">All Nodes (Fleet)</option>
				{#each edges as edge (edge.id)}
					<option value={edge.id}>{edge.id}{edge.location ? ` (${edge.location})` : ''}</option>
				{/each}
			</select>

			<select
				class="select !w-auto !py-1.5 !text-xs font-mono"
				aria-label="Filter by domain"
				bind:value={selectedDomain}
				onchange={() => reloadAll()}
			>
				<option value="">All Domains</option>
				{#each domains as d (d.domain)}
					<option value={d.domain}>{d.domain}</option>
				{/each}
			</select>

			<div
				class="inline-flex rounded-lg border p-0.5"
				style="background: var(--bg-surface); border-color: var(--border);"
				role="group"
				aria-label="Time range"
			>
				{#each RANGES as r (r.id)}
					<button
						type="button"
						class="rounded-md px-2.5 py-1 text-xs font-medium transition-colors"
						style={selectedRange === r.id
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						onclick={() => {
							selectedRange = r.id;
							reloadAll();
						}}
					>
						{r.label}
					</button>
				{/each}
			</div>

			<button type="button" class="btn btn-sm btn-secondary" onclick={reloadAll} disabled={loadingSummary}>
				<RefreshCw class="h-3.5 w-3.5 {loadingSummary ? 'animate-spin' : ''}" />
			</button>

			{#if authStore.isAdmin}
				<button
					type="button"
					class="btn btn-sm btn-primary"
					onclick={() => openMitigate('asn', '', 'drop', '')}
				>
					<Plus class="h-3.5 w-3.5" />
					<span>Add Mitigation</span>
				</button>
			{/if}
		</div>
	</div>

	{#if peerErrors.length > 0}
		<div
			class="flex flex-wrap items-center gap-2 rounded-lg border px-4 py-2.5 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="h-4 w-4 shrink-0" />
			<span>
				Partial fleet results — failed to query {peerErrors.length} node(s):
				{peerErrors.map((e) => `${e.node_id} (${e.error})`).join(', ')}
			</span>
		</div>
	{/if}

	<!-- Security KPI Strip -->
	<div class="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
		<StatCard label="Total Requests" value={formatNumber(summary?.total_requests)} />
		<StatCard
			label="WAF Blocks"
			value={formatNumber(summary?.waf_blocks)}
			tone={(summary?.waf_blocks ?? 0) > 0 ? 'danger' : 'default'}
		/>
		<StatCard
			label="Shield Drops"
			value={formatNumber(summary?.shield_drops)}
			tone={(summary?.shield_drops ?? 0) > 0 ? 'danger' : 'default'}
		/>
		<StatCard
			label="429 Rate Limits"
			value={formatNumber(summary?.shield_ratelimits)}
			tone={(summary?.shield_ratelimits ?? 0) > 0 ? 'warning' : 'default'}
		/>
		<StatCard
			label="PoW Challenges"
			value={formatNumber(summary?.shield_challenges)}
			sub="Pass {formatNumber(summary?.shield_pow_passed)} · Fail {formatNumber(summary?.shield_pow_failed)}"
		/>
		<StatCard
			label="PoW Solve (p50/p95)"
			value={summary?.pow_solve_ms_p50 ? `${summary.pow_solve_ms_p50}ms` : '—'}
			sub={summary?.pow_solve_ms_p95 ? `p95: ${summary.pow_solve_ms_p95}ms` : 'No solves yet'}
			mono
		/>
	</div>

	<!-- Headless PoW Telemetry + UA Intelligence -->
	<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<Bot class="h-4 w-4" style="color: var(--warning-text);" />
					<span>Headless PoW &amp; Bot Signal Telemetry</span>
				</h2>
				<span class="font-mono text-xs" style="color: var(--text-muted);">
					{formatNumber(summary?.shield_pow_passed)} solves · p50 {summary?.pow_solve_ms_p50 ?? 0}ms / p95 {summary?.pow_solve_ms_p95 ?? 0}ms
				</span>
			</div>
			<div class="card-body">
				{#if headlessSignalsList.length === 0}
					<EmptyState
						title="No headless signals triggered"
						description="Signals like webdriver, SwiftShader/llvmpipe WebGL, ja4_ua_mismatch, and cookie_replay appear here when detected."
					/>
				{:else}
					{@const maxSig = headlessSignalsList[0][1] || 1}
					<div class="space-y-2.5">
						{#each headlessSignalsList as [sig, count]}
							<div>
								<div class="mb-1 flex items-center justify-between text-xs">
									<span class="font-mono font-medium" style="color: var(--text-primary);">{sig}</span>
									<span class="font-mono font-semibold" style="color: var(--warning-text);">
										{formatNumber(count)}
									</span>
								</div>
								<div class="h-1.5 overflow-hidden rounded-full" style="background: var(--bg-raised);">
									<div
										class="h-full rounded-full"
										style="width: {Math.max(3, (count / maxSig) * 100)}%; background: var(--warning);"
									></div>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					User-Agent Intelligence
				</h2>
				{#if authStore.isAdmin}
					<div class="flex items-center gap-1.5">
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => openMitigate('ua_class', 'spoofed', 'drop', 'Drop spoofed User-Agent clients')}
						>
							Drop Spoofed
						</button>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => openMitigate('ua_class', 'ancient_browser', 'challenge', 'Challenge ancient browser UAs')}
						>
							Challenge Ancient
						</button>
					</div>
				{/if}
			</div>
			<div class="card-body">
				<SvgChart type="donut" title="User-Agent classification breakdown" slices={uaClassSlices} />
			</div>
		</div>
	</div>

	<!-- Top Threat Sources (ASNs / JA4s / Subnets) with One-Click Mitigate -->
	<div class="card overflow-hidden">
		<div class="card-header">
			<div class="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Top traffic sources">
				<button
					type="button"
					role="tab"
					aria-selected={activeEntityTab === 'asns'}
					class="btn btn-sm {activeEntityTab === 'asns' ? 'btn-primary' : 'btn-secondary'}"
					onclick={() => (activeEntityTab = 'asns')}
				>
					<Cpu class="h-3.5 w-3.5" />
					<span>Top ASNs ({summary?.top_asns?.length ?? 0})</span>
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={activeEntityTab === 'ja4s'}
					class="btn btn-sm {activeEntityTab === 'ja4s' ? 'btn-primary' : 'btn-secondary'}"
					onclick={() => (activeEntityTab = 'ja4s')}
				>
					<Fingerprint class="h-3.5 w-3.5" />
					<span>Top JA4 Fingerprints ({summary?.top_ja4s?.length ?? 0})</span>
				</button>
				<button
					type="button"
					role="tab"
					aria-selected={activeEntityTab === 'subnets'}
					class="btn btn-sm {activeEntityTab === 'subnets' ? 'btn-primary' : 'btn-secondary'}"
					onclick={() => (activeEntityTab = 'subnets')}
				>
					<Network class="h-3.5 w-3.5" />
					<span>Top /24 &amp; /48 Subnets ({summary?.top_subnets?.length ?? 0})</span>
				</button>
			</div>
		</div>

		{#if activeEntityTab === 'asns'}
			{#if !summary?.top_asns?.length}
				<EmptyState title="No ASN telemetry yet" description="Configure GeoLite2-ASN.mmdb or wait for traffic to populate ASN rankings." />
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr class="border-b uppercase" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);">
								<th class="px-4 py-2">ASN</th>
								<th class="px-4 py-2">Organization</th>
								<th class="px-4 py-2 text-right">Requests</th>
								<th class="px-4 py-2 text-right">Unique IPs</th>
								<th class="px-4 py-2 text-right">Blocked</th>
								<th class="px-4 py-2 text-right">Challenged</th>
								{#if authStore.isAdmin}<th class="px-4 py-2 text-right">Action</th>{/if}
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each summary.top_asns as row (row.asn)}
								<tr class="hover:bg-[var(--bg-hover)]">
									<td class="px-4 py-2 font-mono font-semibold" style="color: var(--text-primary);">{row.asn}</td>
									<td class="px-4 py-2" style="color: var(--text-secondary);">{row.org || '—'}</td>
									<td class="px-4 py-2 text-right font-mono">{formatNumber(row.requests)}</td>
									<td class="px-4 py-2 text-right font-mono">{formatNumber(row.unique_ips)}</td>
									<td class="px-4 py-2 text-right font-mono">
										{#if row.blocked}<Badge variant="danger" mono>{formatNumber(row.blocked)}</Badge>{:else}0{/if}
									</td>
									<td class="px-4 py-2 text-right font-mono">
										{#if row.challenged}<Badge variant="warning" mono>{formatNumber(row.challenged)}</Badge>{:else}0{/if}
									</td>
									{#if authStore.isAdmin}
										<td class="px-4 py-2 text-right">
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost"
												onclick={() => openMitigate('asn', row.asn, 'drop', `ASN ${row.asn} (${row.org || 'unknown'})`)}
											>
												<Ban class="h-3.5 w-3.5" /> Mitigate
											</button>
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{:else if activeEntityTab === 'ja4s'}
			{#if !summary?.top_ja4s?.length}
				<EmptyState title="No JA4 fingerprints yet" description="TLS ClientHello JA4 fingerprints will appear here as HTTPS clients connect." />
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr class="border-b uppercase" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);">
								<th class="px-4 py-2">JA4 Fingerprint</th>
								<th class="px-4 py-2">Sample User-Agent</th>
								<th class="px-4 py-2 text-right">Requests</th>
								<th class="px-4 py-2 text-right">Unique IPs</th>
								<th class="px-4 py-2 text-right">Blocked</th>
								{#if authStore.isAdmin}<th class="px-4 py-2 text-right">Action</th>{/if}
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each summary.top_ja4s as row (row.fingerprint)}
								<tr class="hover:bg-[var(--bg-hover)]">
									<td class="px-4 py-2">
										<div class="flex flex-wrap items-center gap-1.5">
											<span class="font-mono font-semibold" style="color: var(--text-primary);">{row.fingerprint}</span>
											{#if row.spoof_mismatch}
												<Badge variant="danger">Spoof Mismatch</Badge>
											{/if}
										</div>
									</td>
									<td class="max-w-xs truncate px-4 py-2 font-mono" style="color: var(--text-muted);" title={row.sample_ua}>
										{row.sample_ua || '—'}
									</td>
									<td class="px-4 py-2 text-right font-mono">{formatNumber(row.requests)}</td>
									<td class="px-4 py-2 text-right font-mono">{formatNumber(row.unique_ips)}</td>
									<td class="px-4 py-2 text-right font-mono">
										{#if row.blocked}<Badge variant="danger" mono>{formatNumber(row.blocked)}</Badge>{:else}0{/if}
									</td>
									{#if authStore.isAdmin}
										<td class="px-4 py-2 text-right">
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost"
												onclick={() => openMitigate('ja4', row.fingerprint, row.spoof_mismatch ? 'drop' : 'challenge', `JA4 ${row.fingerprint}`)}
											>
												<Ban class="h-3.5 w-3.5" /> Mitigate
											</button>
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{:else}
			{#if !summary?.top_subnets?.length}
				<EmptyState title="No subnet telemetry yet" description="Top /24 IPv4 and /48 IPv6 subnets will populate as traffic arrives." />
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr class="border-b uppercase" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);">
								<th class="px-4 py-2">Subnet (/24 or /48)</th>
								<th class="px-4 py-2">ASN</th>
								<th class="px-4 py-2">Country</th>
								<th class="px-4 py-2 text-right">Requests</th>
								<th class="px-4 py-2 text-right">Blocked</th>
								<th class="px-4 py-2 text-right">Challenged</th>
								{#if authStore.isAdmin}<th class="px-4 py-2 text-right">Action</th>{/if}
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each summary.top_subnets as row (row.subnet)}
								<tr class="hover:bg-[var(--bg-hover)]">
									<td class="px-4 py-2 font-mono font-semibold" style="color: var(--text-primary);">{row.subnet}</td>
									<td class="px-4 py-2 font-mono" style="color: var(--text-secondary);">{row.asn || '—'}</td>
									<td class="px-4 py-2 font-mono" style="color: var(--text-secondary);">{row.country || '—'}</td>
									<td class="px-4 py-2 text-right font-mono">{formatNumber(row.requests)}</td>
									<td class="px-4 py-2 text-right font-mono">
										{#if row.blocked}<Badge variant="danger" mono>{formatNumber(row.blocked)}</Badge>{:else}0{/if}
									</td>
									<td class="px-4 py-2 text-right font-mono">
										{#if row.challenged}<Badge variant="warning" mono>{formatNumber(row.challenged)}</Badge>{:else}0{/if}
									</td>
									{#if authStore.isAdmin}
										<td class="px-4 py-2 text-right">
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost"
												onclick={() => openMitigate('subnet', row.subnet, 'ratelimit', `Subnet ${row.subnet}`)}
											>
												<Ban class="h-3.5 w-3.5" /> Mitigate
											</button>
										</td>
									{/if}
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		{/if}
	</div>

	<!-- Active Dynamic Mitigations -->
	{#if authStore.isAdmin}
		<div class="card overflow-hidden">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
						Active Dynamic Mitigations ({mitigations.length})
					</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Raft-replicated fleet-wide rules evaluated immediately at every edge node.
					</p>
				</div>
				<div class="flex items-center gap-3">
					<label class="flex items-center gap-1.5 text-xs" style="color: var(--text-secondary);">
						<input type="checkbox" bind:checked={includeExpired} onchange={loadMitigations} />
						<span>Include expired</span>
					</label>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => openMitigate('asn', '', 'drop', '')}
					>
						<Plus class="h-3.5 w-3.5" /> New Rule
					</button>
				</div>
			</div>

			{#if !loadingMitigations && mitigations.length === 0}
				<EmptyState
					title="No active mitigations"
					description="Click Mitigate on any ASN, JA4 fingerprint, or subnet above — or create a custom mitigation rule."
				/>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr class="border-b uppercase" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);">
								<th class="px-4 py-2">Scope</th>
								<th class="px-4 py-2">Match</th>
								<th class="px-4 py-2">Action</th>
								<th class="px-4 py-2">Expires</th>
								<th class="px-4 py-2">Reason / Actor</th>
								<th class="px-4 py-2 text-right">Revoke</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each mitigations as rule (rule.id)}
								<tr class="hover:bg-[var(--bg-hover)] {rule.expired ? 'opacity-50' : ''}">
									<td class="px-4 py-2 font-mono">
										<Badge variant={rule.domain ? 'primary' : 'neutral'} mono>
											{rule.domain || 'Global'}
										</Badge>
									</td>
									<td class="px-4 py-2 font-mono">
										<span style="color: var(--text-muted);">{rule.match_type}:</span>
										<strong style="color: var(--text-primary);">{rule.match_value}</strong>
									</td>
									<td class="px-4 py-2">
										<Badge variant={actionBadgeVariant(rule.action)} mono>
											{rule.action}{rule.action === 'bump_pow' && rule.pow_bonus ? ` (+${rule.pow_bonus})` : ''}
										</Badge>
									</td>
									<td class="px-4 py-2 font-mono" style="color: var(--text-secondary);">
										{#if rule.expired}
											<Badge variant="neutral">Expired</Badge>
										{:else if rule.expires_at}
											{formatRelativeTime(rule.expires_at)}
										{:else}
											Permanent
										{/if}
									</td>
									<td class="px-4 py-2" style="color: var(--text-secondary);">
										{rule.reason || '—'}
										{#if rule.created_by}
											<span class="ml-1 text-[11px]" style="color: var(--text-muted);">by {rule.created_by}</span>
										{/if}
									</td>
									<td class="px-4 py-2 text-right">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost"
											aria-label="Revoke mitigation {rule.id}"
											onclick={() => revokeMitigation(rule)}
										>
											<Trash2 class="h-3.5 w-3.5" />
										</button>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>
	{/if}

	<!-- Recent Security Events Log -->
	<div class="card overflow-hidden">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Recent Security Events ({events.length})
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Click any event to inspect TLS JA4, spoof flags, headless signals, and apply one-click mitigations.
				</p>
			</div>
		</div>

		<!-- Event Filters -->
		<div
			class="grid grid-cols-2 gap-2 border-b p-3 sm:grid-cols-4 lg:grid-cols-8"
			style="background: var(--bg-raised); border-color: var(--border);"
		>
			<select class="select !py-1.5 !text-xs" aria-label="Filter action" bind:value={evAction} onchange={loadEvents}>
				<option value="">All Actions</option>
				<option value="waf_block">WAF Block</option>
				<option value="drop">Shield Drop</option>
				<option value="ratelimit">429 Rate Limit</option>
				<option value="challenge">PoW Challenge</option>
				<option value="pow_pass">PoW Pass</option>
				<option value="pow_fail">PoW Fail</option>
				<option value="auth_bypass">Auth Bypass</option>
			</select>

			<select class="select !py-1.5 !text-xs" aria-label="Filter UA class" bind:value={evUaClass} onchange={loadEvents}>
				<option value="">All UA Classes</option>
				<option value="spoofed">Spoofed</option>
				<option value="ancient_browser">Ancient Browser</option>
				<option value="cli_library">CLI / Library</option>
				<option value="known_bot">Known Bot</option>
				<option value="modern_browser">Modern Browser</option>
				<option value="empty">Empty</option>
			</select>

			<input type="text" class="input !py-1.5 !text-xs font-mono" placeholder="ASN (AS13335)" aria-label="Filter ASN" bind:value={evAsn} onchange={loadEvents} />
			<input type="text" class="input !py-1.5 !text-xs font-mono" placeholder="Country (US)" aria-label="Filter country" bind:value={evCountry} onchange={loadEvents} />
			<input type="text" class="input !py-1.5 !text-xs font-mono" placeholder="JA4 prefix…" aria-label="Filter JA4" bind:value={evJa4} onchange={loadEvents} />

			<select class="select !py-1.5 !text-xs" aria-label="Min headless score" bind:value={evMinHeadless} onchange={loadEvents}>
				<option value={0}>Headless ≥ 0</option>
				<option value={30}>Headless ≥ 30</option>
				<option value={60}>Headless ≥ 60</option>
				<option value={80}>Headless ≥ 80</option>
			</select>

			<div class="relative">
				<Search class="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2" style="color: var(--text-muted);" />
				<input
					type="search"
					class="input !py-1.5 !pl-7 !text-xs"
					placeholder="Search path/UA…"
					aria-label="Search events"
					bind:value={evQuery}
					onchange={loadEvents}
				/>
			</div>

			<button type="button" class="btn btn-sm btn-primary" disabled={loadingEvents} onclick={loadEvents}>
				Apply
			</button>
		</div>

		{#if !loadingEvents && events.length === 0}
			<EmptyState title="No security events match" description="Try broadening your filters or time window." />
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full border-collapse text-left text-xs">
					<thead>
						<tr class="border-b uppercase" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);">
							<th class="px-3 py-2">Time</th>
							<th class="px-3 py-2">Node</th>
							<th class="px-3 py-2">Domain / Path</th>
							<th class="px-3 py-2">Action</th>
							<th class="px-3 py-2">ASN / Geo</th>
							<th class="px-3 py-2">UA / Signals</th>
							<th class="px-3 py-2 text-right">Inspect</th>
						</tr>
					</thead>
					<tbody class="divide-y" style="border-color: var(--border);">
						{#each events as ev}
							<tr class="cursor-pointer hover:bg-[var(--bg-hover)]" onclick={() => (inspectedEvent = ev)}>
								<td class="whitespace-nowrap px-3 py-2 font-mono" style="color: var(--text-muted);">
									{formatDateTime(ev.timestamp)}
								</td>
								<td class="px-3 py-2 font-mono" style="color: var(--text-secondary);">
									{ev.node_id || '—'}
								</td>
								<td class="max-w-xs truncate px-3 py-2 font-mono" style="color: var(--text-primary);">
									<span class="font-semibold">{ev.domain}</span>
									<span style="color: var(--text-muted);"> {ev.method} {ev.path}</span>
								</td>
								<td class="px-3 py-2">
									<Badge variant={actionBadgeVariant(ev.action)} mono>{ev.action}</Badge>
								</td>
								<td class="whitespace-nowrap px-3 py-2 font-mono" style="color: var(--text-secondary);">
									{ev.asn || '—'} {ev.country ? `· ${ev.country}` : ''}
								</td>
								<td class="px-3 py-2">
									<div class="flex flex-wrap items-center gap-1">
										{#if ev.ua_class}
											<Badge variant={ev.spoof_mismatch ? 'danger' : 'neutral'} mono>{ev.ua_class}</Badge>
										{/if}
										{#if (ev.headless_score ?? 0) > 0}
											<Badge variant={(ev.headless_score ?? 0) >= 60 ? 'danger' : 'warning'} mono>
												H:{ev.headless_score}
											</Badge>
										{/if}
									</div>
								</td>
								<td class="px-3 py-2 text-right">
									<button
										type="button"
										class="btn btn-sm btn-ghost"
										aria-label="Inspect event"
										onclick={(e) => {
											e.stopPropagation();
											inspectedEvent = ev;
										}}
									>
										<Eye class="h-3.5 w-3.5" />
									</button>
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</div>
</div>

<!-- One-Click / Custom Mitigation Modal -->
<Modal
	open={showMitigateModal}
	title="Create Dynamic Mitigation Rule"
	subtitle="Replicated cluster-wide via Raft and enforced immediately across all edges."
	size="md"
	onClose={() => (showMitigateModal = false)}
>
	<form id="mitigate-form" class="space-y-4" onsubmit={submitMitigation}>
		<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="mit-domain">Domain Scope (empty = Global)</label>
				<select id="mit-domain" class="select font-mono" bind:value={mitDomain}>
					<option value="">Global (all domains)</option>
					{#each domains as d (d.domain)}
						<option value={d.domain}>{d.domain}</option>
					{/each}
				</select>
			</div>
			<div>
				<label class="label" for="mit-type">Match Type</label>
				<select id="mit-type" class="select font-mono" bind:value={mitMatchType}>
					<option value="asn">ASN (e.g. AS14061)</option>
					<option value="ja4">JA4 Fingerprint</option>
					<option value="subnet">Subnet (/24 or /48)</option>
					<option value="ip">Exact Client IP</option>
					<option value="country">Country Code (ISO-2)</option>
					<option value="ua_class">UA Class (spoofed, cli_library…)</option>
				</select>
			</div>
		</div>

		<div>
			<label class="label" for="mit-value">Match Value</label>
			<input
				id="mit-value"
				type="text"
				class="input font-mono"
				placeholder="AS14061 or 203.0.113.0/24"
				bind:value={mitMatchValue}
				required
			/>
		</div>

		<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="mit-action">Enforcement Action</label>
				<select id="mit-action" class="select font-mono" bind:value={mitAction}>
					<option value="drop">Drop (403 immediate)</option>
					<option value="ratelimit">Strict Rate-Limit (429)</option>
					<option value="challenge">Force PoW Challenge</option>
					<option value="bump_pow">Bump PoW Difficulty</option>
				</select>
			</div>
			<div>
				<label class="label" for="mit-ttl">Duration (TTL)</label>
				<select id="mit-ttl" class="select" bind:value={mitTtlChoice}>
					<option value="3600">1 Hour</option>
					<option value="86400">24 Hours</option>
					<option value="0">Permanent (manual revoke)</option>
				</select>
			</div>
		</div>

		{#if mitAction === 'bump_pow'}
			<div>
				<label class="label" for="mit-bonus">Extra PoW Difficulty Bits (+1 to +12)</label>
				<input id="mit-bonus" type="number" min="1" max="12" class="input font-mono" bind:value={mitPowBonus} />
			</div>
		{/if}

		<div>
			<label class="label" for="mit-reason">Operator Reason</label>
			<input id="mit-reason" type="text" class="input" placeholder="Scraper wave from datacenter ASN" bind:value={mitReason} />
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (showMitigateModal = false)}>Cancel</button>
		<button type="submit" form="mitigate-form" class="btn btn-danger" disabled={mitSaving}>
			{mitSaving ? 'Applying…' : 'Apply Mitigation'}
		</button>
	{/snippet}
</Modal>

<!-- Event Detail SlideOver -->
<SlideOver
	open={inspectedEvent !== null}
	title="Security Event Details"
	subtitle={inspectedEvent ? `${inspectedEvent.domain} · ${formatDateTime(inspectedEvent.timestamp)}` : ''}
	wide
	onClose={() => (inspectedEvent = null)}
>
	{#if inspectedEvent}
		<div class="space-y-4 text-xs">
			<div class="flex flex-wrap items-center gap-2">
				<Badge variant={actionBadgeVariant(inspectedEvent.action)} mono>{inspectedEvent.action}</Badge>
				<Badge variant="neutral" mono>HTTP {inspectedEvent.status_code}</Badge>
				{#if inspectedEvent.protocol}
					<Badge variant="neutral" mono>{inspectedEvent.protocol}</Badge>
				{/if}
				{#if inspectedEvent.node_id}
					<Badge variant="primary" mono>Node: {inspectedEvent.node_id}</Badge>
				{/if}
				{#if inspectedEvent.spoof_mismatch}
					<Badge variant="danger">Spoof Mismatch</Badge>
				{/if}
			</div>

			<dl class="grid grid-cols-1 gap-3 rounded-lg border p-3.5 sm:grid-cols-2" style="background: var(--bg-raised); border-color: var(--border);">
				<div>
					<dt style="color: var(--text-muted);">Request</dt>
					<dd class="font-mono break-all" style="color: var(--text-primary);">{inspectedEvent.method} {inspectedEvent.path}</dd>
				</div>
				<div>
					<dt style="color: var(--text-muted);">Reason / Rule ID</dt>
					<dd class="font-mono" style="color: var(--text-primary);">{inspectedEvent.reason || '—'} {inspectedEvent.rule_id ? `(${inspectedEvent.rule_id})` : ''}</dd>
				</div>
				<div>
					<dt style="color: var(--text-muted);">Client IP / Subnet</dt>
					<dd class="font-mono" style="color: var(--text-primary);">{inspectedEvent.client_ip || '—'} ({inspectedEvent.subnet || '—'})</dd>
				</div>
				<div>
					<dt style="color: var(--text-muted);">ASN &amp; Country</dt>
					<dd class="font-mono" style="color: var(--text-primary);">{inspectedEvent.asn || '—'} {inspectedEvent.asn_org ? `· ${inspectedEvent.asn_org}` : ''} {inspectedEvent.country ? `[${inspectedEvent.country}]` : ''}</dd>
				</div>
				<div class="sm:col-span-2">
					<dt style="color: var(--text-muted);">JA4 TLS Fingerprint</dt>
					<dd class="font-mono break-all" style="color: var(--text-primary);">{inspectedEvent.ja4 || '—'}</dd>
				</div>
				<div class="sm:col-span-2">
					<dt style="color: var(--text-muted);">User-Agent ({inspectedEvent.ua_class || 'unknown'})</dt>
					<dd class="font-mono break-all" style="color: var(--text-secondary);">{inspectedEvent.user_agent || '—'}</dd>
				</div>
				{#if inspectedEvent.mismatch_flags?.length}
					<div class="sm:col-span-2">
						<dt style="color: var(--text-muted);">Spoof Mismatch Flags</dt>
						<dd class="mt-1 flex flex-wrap gap-1">
							{#each inspectedEvent.mismatch_flags as f}
								<Badge variant="danger" mono>{f}</Badge>
							{/each}
						</dd>
					</div>
				{/if}
				{#if (inspectedEvent.headless_score ?? 0) > 0 || inspectedEvent.headless_signals?.length}
					<div class="sm:col-span-2">
						<dt style="color: var(--text-muted);">Headless Score: {inspectedEvent.headless_score ?? 0} {inspectedEvent.pow_solve_ms ? `(${inspectedEvent.pow_solve_ms}ms solve)` : ''}</dt>
						<dd class="mt-1 flex flex-wrap gap-1">
							{#each inspectedEvent.headless_signals ?? [] as sig}
								<Badge variant="warning" mono>{sig}</Badge>
							{/each}
						</dd>
					</div>
				{/if}
			</dl>

			{#if authStore.isAdmin}
				<div class="space-y-2">
					<span class="label">Quick Mitigate from Event</span>
					<div class="flex flex-wrap gap-2">
						{#if inspectedEvent.asn && inspectedEvent.asn !== 'AS0'}
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => {
									const ev = inspectedEvent!;
									inspectedEvent = null;
									openMitigate('asn', ev.asn!, 'drop', `From event on ${ev.domain}`);
								}}
							>
								Mitigate ASN ({inspectedEvent.asn})
							</button>
						{/if}
						{#if inspectedEvent.ja4}
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => {
									const ev = inspectedEvent!;
									inspectedEvent = null;
									openMitigate('ja4', ev.ja4!, 'drop', `JA4 from event on ${ev.domain}`);
								}}
							>
								Mitigate JA4
							</button>
						{/if}
						{#if inspectedEvent.subnet}
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => {
									const ev = inspectedEvent!;
									inspectedEvent = null;
									openMitigate('subnet', ev.subnet!, 'ratelimit', `Subnet from event on ${ev.domain}`);
								}}
							>
								Mitigate Subnet ({inspectedEvent.subnet})
							</button>
						{/if}
						{#if inspectedEvent.client_ip}
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								onclick={() => {
									const ev = inspectedEvent!;
									inspectedEvent = null;
									openMitigate('ip', ev.client_ip!, 'drop', `IP from event on ${ev.domain}`);
								}}
							>
								Drop IP ({inspectedEvent.client_ip})
							</button>
						{/if}
					</div>
				</div>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<button type="button" class="btn btn-sm btn-secondary" onclick={() => (inspectedEvent = null)}>Close</button>
	{/snippet}
</SlideOver>
