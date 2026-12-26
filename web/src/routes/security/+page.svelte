<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import {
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
		AlertTriangle,
		SlidersHorizontal,
		Siren
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatNumber, formatRelativeTime } from '$lib/format';
	import {
		Badge,
		EmptyState,
		FilterableSelect,
		Modal,
		PageHeader,
		SectionTabs,
		SlideOver,
		StatCard,
		SvgChart,
		type SectionTabItem,
		type SelectOption
	} from '$lib/components';
	import type {
		DomainConfig,
		EdgeNode,
		MitigationRule,
		SecurityEvent,
		SecuritySummary,
		ShieldConfig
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

	const ACTION_FILTER_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All Actions' },
		{ value: 'waf_block', label: 'Firewall (WAF) Block' },
		{ value: 'drop', label: 'Shield Drop (403)' },
		{ value: 'ratelimit', label: 'Rate Limit (429)' },
		{ value: 'challenge', label: 'Browser Check Issued' },
		{ value: 'pow_pass', label: 'Browser Check Passed' },
		{ value: 'pow_fail', label: 'Browser Check Failed' },
		{ value: 'auth_bypass', label: 'Logged-In Bypass' }
	];

	const UA_CLASS_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All User-Agent Classes' },
		{ value: 'spoofed', label: 'Spoofed Browser', description: 'TLS signature contradicts claimed User-Agent' },
		{ value: 'ancient_browser', label: 'Ancient Browser' },
		{ value: 'cli_library', label: 'CLI / HTTP Library' },
		{ value: 'known_bot', label: 'Known Bot' },
		{ value: 'modern_browser', label: 'Modern Browser' },
		{ value: 'empty', label: 'Empty User-Agent' }
	];

	const HEADLESS_SCORE_OPTIONS: SelectOption[] = [
		{ value: '0', label: 'Any headless score (≥ 0)' },
		{ value: '30', label: 'Suspicious (≥ 30)' },
		{ value: '60', label: 'Likely Headless Bot (≥ 60)' },
		{ value: '80', label: 'High Confidence Bot (≥ 80)' }
	];

	const MATCH_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'asn', label: 'Network (ASN)', description: 'e.g. AS14061' },
		{ value: 'ja4', label: 'TLS Client Signature (JA4)', description: 'Cryptographic TLS handshake fingerprint' },
		{ value: 'subnet', label: 'Subnet (/24 or /48)', description: 'IP range block' },
		{ value: 'ip', label: 'Exact Client IP', description: 'Single IPv4 or IPv6 address' },
		{ value: 'country', label: 'Country Code (ISO-2)', description: 'e.g. US, DE, JP' },
		{ value: 'ua_class', label: 'User-Agent Class', description: 'spoofed, cli_library, ancient_browser…' }
	];

	const MITIGATION_ACTION_OPTIONS: SelectOption[] = [
		{ value: 'drop', label: 'Block Immediately (403)', description: 'Reject matching requests at the edge' },
		{ value: 'ratelimit', label: 'Strict Rate Limit (429)', description: 'Throttle requests aggressively' },
		{ value: 'challenge', label: 'Force Browser Check (PoW)', description: 'Require Proof-of-Work verification' },
		{ value: 'bump_pow', label: 'Increase Browser Check Difficulty', description: 'Add extra PoW difficulty bits' }
	];

	const TTL_OPTIONS: SelectOption[] = [
		{ value: '3600', label: '1 Hour (Recommended)' },
		{ value: '21600', label: '6 Hours' },
		{ value: '86400', label: '24 Hours' },
		{ value: '0', label: 'Permanent (manual revoke)' }
	];

	const HEADLESS_SIGNAL_HELP: Record<string, string> = {
		webdriver: 'Browser explicitly advertised navigator.webdriver automation',
		swiftshader: 'Software WebGL renderer commonly used by headless Chrome/Playwright',
		llvmpipe: 'Headless Linux CPU renderer detected during WebGL probe',
		ja4_ua_mismatch: 'TLS handshake signature does not match the browser claimed in User-Agent',
		cookie_replay: 'Clearance cookie was replayed from a different IP/ASN or browser signature'
	};

	let selectedRange = $state('24h');
	let selectedNode = $state('all');
	let selectedDomain = $state('');
	let edges = $state<EdgeNode[]>([]);
	let domains = $state<DomainConfig[]>([]);

	let loadingSummary = $state(true);
	let loadingEvents = $state(true);
	let loadingMitigations = $state(true);

	let summarySeq = 0;
	let eventsSeq = 0;
	let mitSeq = 0;
	let shieldSeq = 0;

	let summary = $state<SummaryAPIResponse | null>(null);
	let peerErrors = $state<PeerError[]>([]);
	let events = $state<SecurityEvent[]>([]);
	let mitigations = $state<MitigationAPIItem[]>([]);
	let includeExpired = $state(false);

	let activeMainTab = $state<'overview' | 'events' | 'blocks'>('overview');
	let activeEntityTab = $state<'asns' | 'ja4s' | 'subnets'>('asns');
	let showAdvancedEventFilters = $state(false);

	// Per-domain Emergency Lockdown (Under Attack) state
	let selectedDomainUnderAttack = $state<boolean | null>(null);
	let togglingUnderAttack = $state(false);
	let showLockdownModal = $state(false);
	let lockdownDomain = $state('');
	let lockdownCurrentState = $state<boolean | null>(null);
	let lockdownLoading = $state(false);

	// Event filters
	let evAction = $state('');
	let evUaClass = $state('');
	let evAsn = $state('');
	let evCountry = $state('');
	let evJa4 = $state('');
	let evMinHeadless = $state('0');
	let evQuery = $state('');
	let evLimit = $state(100);
	let inspectedEvent = $state<SecurityEvent | null>(null);

	// Mitigation modal state
	let showMitigateModal = $state(false);
	let mitSaving = $state(false);
	let mitDomain = $state('');
	let mitMatchType = $state<'asn' | 'ja4' | 'subnet' | 'ip' | 'country' | 'ua_class'>('asn');
	let mitMatchValue = $state('');
	let mitAction = $state<'drop' | 'ratelimit' | 'challenge' | 'bump_pow'>('drop');
	let mitPowBonus = $state(4);
	let mitTtlChoice = $state('3600');
	let mitReason = $state('');

	function getTimeRangeParams() {
		const opt = RANGES.find((r) => r.id === selectedRange) ?? RANGES[2];
		const to = Math.floor(Date.now() / 1000);
		const from = to - opt.seconds;
		return { from, to, tier: opt.tier };
	}

	async function loadSelectedDomainShield() {
		const seq = ++shieldSeq;
		selectedDomainUnderAttack = null;
		if (!selectedDomain) return;
		try {
			const sc = await api.get<ShieldConfig>(`/api/v1/domains/${enc(selectedDomain)}/shield`);
			if (seq !== shieldSeq) return;
			selectedDomainUnderAttack = Boolean(sc?.under_attack);
		} catch {
			if (seq !== shieldSeq) return;
			selectedDomainUnderAttack = null;
		}
	}

	async function toggleUnderAttack(domainName: string, nextVal: boolean) {
		const ok = await confirmStore.ask({
			title: nextVal ? `Enable Emergency Lockdown for ${domainName}?` : `Disable Emergency Lockdown for ${domainName}?`,
			message: nextVal
				? 'This immediately raises Browser Check difficulty and tightens rate limits across all edge nodes for this site.'
				: 'Normal Shield rate limits and Browser Check difficulty will be restored for this site.',
			confirmLabel: nextVal ? 'Enable Lockdown' : 'Disable Lockdown',
			danger: nextVal
		});
		if (!ok) return;

		togglingUnderAttack = true;
		try {
			await api.post(`/api/v1/domains/${enc(domainName)}/shield/under-attack`, {
				under_attack: nextVal
			});
			if (domainName === selectedDomain) selectedDomainUnderAttack = nextVal;
			if (domainName === lockdownDomain) lockdownCurrentState = nextVal;
			toastStore.success(
				nextVal
					? `Emergency Lockdown enabled for ${domainName}.`
					: `Emergency Lockdown disabled for ${domainName}.`
			);
			showLockdownModal = false;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to toggle Emergency Lockdown.');
		} finally {
			togglingUnderAttack = false;
		}
	}

	async function inspectLockdownDomain(domainName: string) {
		lockdownDomain = domainName;
		lockdownCurrentState = null;
		if (!domainName) return;
		lockdownLoading = true;
		try {
			const sc = await api.get<ShieldConfig>(`/api/v1/domains/${enc(domainName)}/shield`);
			lockdownCurrentState = Boolean(sc?.under_attack);
		} catch {
			lockdownCurrentState = false;
		} finally {
			lockdownLoading = false;
		}
	}

	async function loadSummary() {
		const seq = ++summarySeq;
		summary = null;
		peerErrors = [];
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
			if (seq !== summarySeq) return;
			summary = res;
			peerErrors = res?.peer_errors ?? [];
		} catch (err) {
			if (seq !== summarySeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load security summary.');
			summary = null;
		} finally {
			if (seq === summarySeq) {
				loadingSummary = false;
			}
		}
	}

	async function loadEvents() {
		const seq = ++eventsSeq;
		events = [];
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
			const minH = Number(evMinHeadless) || 0;
			if (minH > 0) params.set('min_headless', String(minH));
			if (evQuery.trim()) params.set('q', evQuery.trim());

			const res = await api.get<EventsAPIResponse | SecurityEvent[]>(
				`/api/v1/security/events?${params.toString()}`
			);
			if (seq !== eventsSeq) return;
			if (Array.isArray(res)) {
				events = res;
			} else {
				events = res?.events ?? [];
				if (res?.peer_errors?.length) peerErrors = res.peer_errors;
			}
		} catch (err) {
			if (seq !== eventsSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load security events.');
			events = [];
		} finally {
			if (seq === eventsSeq) {
				loadingEvents = false;
			}
		}
	}

	async function loadMitigations() {
		const seq = ++mitSeq;
		if (!authStore.isAdmin) {
			mitigations = [];
			loadingMitigations = false;
			return;
		}
		mitigations = [];
		loadingMitigations = true;
		try {
			const params = new URLSearchParams();
			if (selectedDomain) params.set('domain', selectedDomain);
			if (includeExpired) params.set('include_expired', 'true');
			const qs = params.toString();
			const res = await api.get<MitigationAPIItem[]>(
				`/api/v1/security/mitigations${qs ? `?${qs}` : ''}`
			);
			if (seq !== mitSeq) return;
			mitigations = Array.isArray(res) ? res : [];
		} catch (err) {
			if (seq !== mitSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load active blocks.');
			mitigations = [];
		} finally {
			if (seq === mitSeq) {
				loadingMitigations = false;
			}
		}
	}

	async function reloadAll() {
		await Promise.all([
			loadSummary(),
			loadEvents(),
			loadMitigations(),
			loadSelectedDomainShield()
		]);
	}

	onMount(async () => {
		const qNode = $page.url.searchParams.get('node');
		const qDomain = $page.url.searchParams.get('domain');
		const qSearch = $page.url.searchParams.get('q');
		if (qNode) selectedNode = qNode;
		if (qDomain) selectedDomain = qDomain;
		if (qSearch) {
			evQuery = qSearch;
			activeMainTab = 'events';
		}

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
		mitReason = defaultReason || `Blocked ${matchType}:${matchValue} from Security Center`;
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
			toastStore.success(`Applied ${mitAction} rule for ${mitMatchType}=${mitMatchValue.trim()}.`);
			showMitigateModal = false;
			await loadMitigations();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to create block rule.');
		} finally {
			mitSaving = false;
		}
	}

	async function revokeMitigation(rule: MitigationAPIItem) {
		const ok = await confirmStore.ask({
			title: 'Revoke Temporary Block',
			message: `Remove ${rule.action} rule for ${rule.match_type}=${rule.match_value} (${rule.domain || 'All sites'})?`,
			confirmLabel: 'Revoke Rule',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/security/mitigations/${enc(rule.id)}`);
			toastStore.success(`Revoked rule ${rule.id}.`);
			await loadMitigations();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke rule.');
		}
	}

	let nodeOptions = $derived<SelectOption[]>([
		{ value: 'all', label: 'All Edge Nodes (Fleet)' },
		...edges.map((e) => ({ value: e.id, label: e.id, description: e.location || undefined }))
	]);

	let domainOptions = $derived<SelectOption[]>([
		{ value: '', label: 'All Sites & Domains' },
		...domains.map((d) => ({ value: d.domain, label: d.domain }))
	]);

	let modalDomainOptions = $derived<SelectOption[]>([
		{ value: '', label: 'Global (All Sites · Cluster-Wide)' },
		...domains.map((d) => ({ value: d.domain, label: d.domain }))
	]);

	let lockdownDomainOptions = $derived<SelectOption[]>(
		domains.map((d) => ({ value: d.domain, label: d.domain }))
	);

	let topSectionTabs = $derived<SectionTabItem[]>([
		{ id: 'security', label: 'Threats & Bot Defense', href: '/security' },
		{ id: 'profiles', label: 'Shield Profiles', href: '/security/profiles' },
		...(authStore.isAdmin
			? [{ id: 'waf', label: 'Global Firewall (WAF)', href: '/waf' }]
			: []),
		{ id: 'tor', label: 'Tor & Onion Services', href: '/tor' }
	]);

	let innerTabs = $derived<SectionTabItem[]>([
		{ id: 'overview', label: 'Threats & Overview' },
		{ id: 'events', label: 'Live Events', badge: events.length },
		...(authStore.isAdmin
			? [{ id: 'blocks', label: 'Temporary Blocks & Rules', badge: mitigations.length }]
			: [])
	]);

	let activeEventFilterCount = $derived(
		[evUaClass, evAsn.trim(), evCountry.trim(), evJa4.trim(), evMinHeadless !== '0' ? '1' : ''].filter(
			Boolean
		).length
	);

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

	let totalBlocked = $derived((summary?.waf_blocks ?? 0) + (summary?.shield_drops ?? 0));

	let mitigationPreviewText = $derived.by(() => {
		const actText: Record<string, string> = {
			drop: 'immediately block (HTTP 403)',
			ratelimit: 'strictly rate-limit (HTTP 429)',
			challenge: 'require a Browser Check (PoW) for',
			bump_pow: `increase Browser Check difficulty (+${mitPowBonus} bits) for`
		};
		const durText: Record<string, string> = {
			'3600': 'for 1 hour',
			'21600': 'for 6 hours',
			'86400': 'for 24 hours',
			'0': 'permanently until revoked'
		};
		const scope = mitDomain ? `on ${mitDomain}` : 'across all sites';
		const val = mitMatchValue.trim() || '…';
		return `This will ${actText[mitAction] ?? mitAction} requests matching ${mitMatchType}=${val} ${scope} across all edge nodes ${durText[mitTtlChoice] ?? ''}.`;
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
	<title>Security Center · Flaron</title>
</svelte:head>

<div class="space-y-5">
	<PageHeader
		title="Security Center"
		subtitle="Monitor bot attacks, inspect TLS client signatures (JA4), and apply instant fleet-wide blocks or Emergency Lockdown."
	>
		{#snippet actions()}
			{#if selectedDomain && selectedDomainUnderAttack !== null}
				<button
					type="button"
					class="btn btn-sm {selectedDomainUnderAttack ? 'btn-danger' : 'btn-secondary'}"
					disabled={togglingUnderAttack}
					onclick={() => toggleUnderAttack(selectedDomain, !selectedDomainUnderAttack)}
				>
					<Siren class="h-3.5 w-3.5" />
					<span>
						{selectedDomainUnderAttack
							? `Lockdown ON (${selectedDomain})`
							: `Emergency Lockdown (${selectedDomain})`}
					</span>
				</button>
			{:else if domains.length > 0}
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => {
						lockdownDomain = domains[0]?.domain ?? '';
						showLockdownModal = true;
						if (lockdownDomain) inspectLockdownDomain(lockdownDomain);
					}}
				>
					<Siren class="h-3.5 w-3.5" style="color: var(--danger-text);" />
					<span>Emergency Lockdown</span>
				</button>
			{/if}

			{#if authStore.isAdmin}
				<button
					type="button"
					class="btn btn-sm btn-primary"
					onclick={() => openMitigate('asn', '', 'drop', '')}
				>
					<Plus class="h-3.5 w-3.5" />
					<span>Add Temporary Block</span>
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<!-- Top Consolidated Section Navigation -->
	<SectionTabs tabs={topSectionTabs} activeId="security" ariaLabel="Security sections" />

	<!-- Compact Fleet Filter Bar -->
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex flex-wrap items-center gap-2">
			<div class="w-48">
				<FilterableSelect
					size="sm"
					mono
					value={selectedNode}
					options={nodeOptions}
					ariaLabel="Filter by edge node"
					onchange={(val) => {
						selectedNode = val || 'all';
						reloadAll();
					}}
				/>
			</div>
			<div class="w-52">
				<FilterableSelect
					size="sm"
					mono
					value={selectedDomain}
					options={domainOptions}
					ariaLabel="Filter by site"
					onchange={(val) => {
						selectedDomain = val;
						reloadAll();
					}}
				/>
			</div>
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
		</div>

		<button
			type="button"
			class="btn btn-sm btn-secondary"
			aria-label="Refresh security data"
			onclick={reloadAll}
			disabled={loadingSummary}
		>
			<RefreshCw class="h-3.5 w-3.5 {loadingSummary ? 'animate-spin' : ''}" />
			<span>Refresh</span>
		</button>
	</div>

	{#if selectedDomain && selectedDomainUnderAttack}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
			role="alert"
		>
			<div class="flex items-center gap-2 font-medium">
				<Siren class="h-4 w-4 shrink-0" />
				<span>
					<strong>Emergency Lockdown (Under Attack) is active on {selectedDomain}.</strong>
					Elevated Browser Checks and tightened rate limits are being enforced across all edge nodes.
				</span>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={togglingUnderAttack}
				onclick={() => toggleUnderAttack(selectedDomain, false)}
			>
				Disable Lockdown
			</button>
		</div>
	{/if}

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

	<!-- 4 Primary Security KPIs -->
	{#if loadingSummary}
		<div
			class="flex items-center gap-2.5 rounded-xl border px-4 py-3 text-xs font-medium"
			style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
			role="status"
			aria-live="polite"
		>
			<RefreshCw class="h-3.5 w-3.5 shrink-0 animate-spin" style="color: var(--accent-text);" />
			<span>
				Loading security telemetry for
				<strong class="font-mono" style="color: var(--text-primary);">{selectedDomain || 'all sites'}</strong>
				{#if selectedNode !== 'all'}
					on <strong class="font-mono" style="color: var(--text-primary);">{selectedNode}</strong>
				{/if}
				({selectedRange})…
			</span>
		</div>
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
			{#each Array.from({ length: 4 }) as _, idx (idx)}
				<div class="card space-y-2.5 p-4">
					<div class="h-3 w-24 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					<div class="h-7 w-24 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					<div class="h-3 w-36 animate-pulse rounded" style="background: var(--bg-raised);"></div>
				</div>
			{/each}
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
			<StatCard
				label="Total Requests"
				value={formatNumber(summary?.total_requests)}
				sub="Auth bypasses: {formatNumber(summary?.shield_auth_bypasses)}"
			/>
			<StatCard
				label="Blocked Threats"
				value={formatNumber(totalBlocked)}
				sub="Firewall (WAF) {formatNumber(summary?.waf_blocks)} · Shield drops {formatNumber(summary?.shield_drops)}"
				tone={totalBlocked > 0 ? 'danger' : 'default'}
			/>
			<StatCard
				label="Rate Limited (429)"
				value={formatNumber(summary?.shield_ratelimits)}
				sub="Throttled abusive traffic"
				tone={(summary?.shield_ratelimits ?? 0) > 0 ? 'warning' : 'default'}
			/>
			<StatCard
				label="Browser Checks (PoW)"
				value={formatNumber(summary?.shield_challenges)}
				sub="Pass {formatNumber(summary?.shield_pow_passed)} · Fail {formatNumber(summary?.shield_pow_failed)}{summary?.pow_solve_ms_p50 ? ` · p50 ${summary.pow_solve_ms_p50}ms` : ''}"
			/>
		</div>
	{/if}

	<!-- Sub-Tabs: Threats & Overview | Live Events | Temporary Blocks -->
	<SectionTabs
		tabs={innerTabs}
		activeId={activeMainTab}
		ariaLabel="Security views"
		onSelect={(id) => (activeMainTab = id as typeof activeMainTab)}
	/>

	{#if activeMainTab === 'overview'}
		{#if loadingSummary}
			<div class="space-y-4">
				<div class="card p-5">
					<div class="mb-4 h-4 w-56 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					<div class="space-y-2.5">
						{#each Array.from({ length: 5 }) as _, idx (idx)}
							<div class="h-8 animate-pulse rounded" style="background: var(--bg-raised);"></div>
						{/each}
					</div>
				</div>
				<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
					<div class="card p-5">
						<div class="h-40 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
					</div>
					<div class="card p-5">
						<div class="h-40 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
					</div>
				</div>
			</div>
		{:else}
		<div class="space-y-5">
			<!-- Top Threat Sources (ASNs / TLS Signatures (JA4) / Subnets) -->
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
							<span>Top Networks / ASNs ({summary?.top_asns?.length ?? 0})</span>
						</button>
						<button
							type="button"
							role="tab"
							aria-selected={activeEntityTab === 'ja4s'}
							class="btn btn-sm {activeEntityTab === 'ja4s' ? 'btn-primary' : 'btn-secondary'}"
							onclick={() => (activeEntityTab = 'ja4s')}
						>
							<Fingerprint class="h-3.5 w-3.5" />
							<span>TLS Client Signatures (JA4) ({summary?.top_ja4s?.length ?? 0})</span>
						</button>
						<button
							type="button"
							role="tab"
							aria-selected={activeEntityTab === 'subnets'}
							class="btn btn-sm {activeEntityTab === 'subnets' ? 'btn-primary' : 'btn-secondary'}"
							onclick={() => (activeEntityTab = 'subnets')}
						>
							<Network class="h-3.5 w-3.5" />
							<span>Top IP Subnets ({summary?.top_subnets?.length ?? 0})</span>
						</button>
					</div>
				</div>

				{#if activeEntityTab === 'asns'}
					{#if !summary?.top_asns?.length}
						<EmptyState
							title="No network (ASN) telemetry yet"
							description="Network rankings appear here as traffic flows through the edge."
						/>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
										<th class="px-4 py-2">ASN</th>
										<th class="px-4 py-2">Network / Provider</th>
										<th class="px-4 py-2 text-right">Requests</th>
										<th class="px-4 py-2 text-right">Unique IPs</th>
										<th class="px-4 py-2 text-right">Blocked</th>
										<th class="px-4 py-2 text-right">Challenged</th>
										{#if authStore.isAdmin}<th class="px-4 py-2 text-right">Action</th>{/if}
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#each summary.top_asns as row, idx (`${row.asn}-${idx}`)}
										<tr class="hover:bg-[var(--bg-hover)]">
											<td class="px-4 py-2 font-mono font-semibold" style="color: var(--text-primary);">
												{row.asn}
											</td>
											<td class="px-4 py-2" style="color: var(--text-secondary);">
												{row.org || '—'}
											</td>
											<td class="px-4 py-2 text-right font-mono">{formatNumber(row.requests)}</td>
											<td class="px-4 py-2 text-right font-mono">{formatNumber(row.unique_ips)}</td>
											<td class="px-4 py-2 text-right font-mono">
												{#if row.blocked}
													<Badge variant="danger" mono>{formatNumber(row.blocked)}</Badge>
												{:else}
													0
												{/if}
											</td>
											<td class="px-4 py-2 text-right font-mono">
												{#if row.challenged}
													<Badge variant="warning" mono>{formatNumber(row.challenged)}</Badge>
												{:else}
													0
												{/if}
											</td>
											{#if authStore.isAdmin}
												<td class="px-4 py-2 text-right">
													<button
														type="button"
														class="btn btn-sm btn-danger-ghost"
														onclick={() =>
															openMitigate('asn', row.asn, 'drop', `ASN ${row.asn} (${row.org || 'unknown'})`)}
													>
														<Ban class="h-3.5 w-3.5" /> Block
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
						<EmptyState
							title="No TLS client signatures yet"
							description="JA4 signatures fingerprint how clients connect over TLS and expose bots pretending to be real browsers."
						/>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
										<th class="px-4 py-2">TLS Signature (JA4)</th>
										<th class="px-4 py-2">Sample User-Agent</th>
										<th class="px-4 py-2 text-right">Requests</th>
										<th class="px-4 py-2 text-right">Unique IPs</th>
										<th class="px-4 py-2 text-right">Blocked</th>
										{#if authStore.isAdmin}<th class="px-4 py-2 text-right">Action</th>{/if}
									</tr>
								</thead>
								<tbody class="divide-y" style="border-color: var(--border);">
									{#each summary.top_ja4s as row, idx (`${row.fingerprint}-${idx}`)}
										<tr class="hover:bg-[var(--bg-hover)]">
											<td class="px-4 py-2">
												<div class="flex flex-wrap items-center gap-1.5">
													<span class="font-mono font-semibold" style="color: var(--text-primary);">
														{row.fingerprint}
													</span>
													{#if row.spoof_mismatch}
														<span
															title="Client's TLS handshake does not match the browser claimed in its User-Agent header"
														>
															<Badge variant="danger">Spoof Mismatch</Badge>
														</span>
													{/if}
												</div>
											</td>
											<td
												class="max-w-xs truncate px-4 py-2 font-mono"
												style="color: var(--text-muted);"
												title={row.sample_ua}
											>
												{row.sample_ua || '—'}
											</td>
											<td class="px-4 py-2 text-right font-mono">{formatNumber(row.requests)}</td>
											<td class="px-4 py-2 text-right font-mono">{formatNumber(row.unique_ips)}</td>
											<td class="px-4 py-2 text-right font-mono">
												{#if row.blocked}
													<Badge variant="danger" mono>{formatNumber(row.blocked)}</Badge>
												{:else}
													0
												{/if}
											</td>
											{#if authStore.isAdmin}
												<td class="px-4 py-2 text-right">
													<button
														type="button"
														class="btn btn-sm btn-danger-ghost"
														onclick={() =>
															openMitigate(
																'ja4',
																row.fingerprint,
																row.spoof_mismatch ? 'drop' : 'challenge',
																`JA4 ${row.fingerprint}`
															)}
													>
														<Ban class="h-3.5 w-3.5" /> Block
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
						<EmptyState
							title="No subnet telemetry yet"
							description="Top /24 IPv4 and /48 IPv6 subnets will populate as traffic arrives."
						/>
					{:else}
						<div class="overflow-x-auto">
							<table class="w-full border-collapse text-left text-xs">
								<thead>
									<tr
										class="border-b uppercase"
										style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									>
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
									{#each summary.top_subnets as row, idx (`${row.subnet}-${idx}`)}
										<tr class="hover:bg-[var(--bg-hover)]">
											<td class="px-4 py-2 font-mono font-semibold" style="color: var(--text-primary);">
												{row.subnet}
											</td>
											<td class="px-4 py-2 font-mono" style="color: var(--text-secondary);">
												{row.asn || '—'}
											</td>
											<td class="px-4 py-2 font-mono" style="color: var(--text-secondary);">
												{row.country || '—'}
											</td>
											<td class="px-4 py-2 text-right font-mono">{formatNumber(row.requests)}</td>
											<td class="px-4 py-2 text-right font-mono">
												{#if row.blocked}
													<Badge variant="danger" mono>{formatNumber(row.blocked)}</Badge>
												{:else}
													0
												{/if}
											</td>
											<td class="px-4 py-2 text-right font-mono">
												{#if row.challenged}
													<Badge variant="warning" mono>{formatNumber(row.challenged)}</Badge>
												{:else}
													0
												{/if}
											</td>
											{#if authStore.isAdmin}
												<td class="px-4 py-2 text-right">
													<button
														type="button"
														class="btn btn-sm btn-danger-ghost"
														onclick={() =>
															openMitigate('subnet', row.subnet, 'ratelimit', `Subnet ${row.subnet}`)}
													>
														<Ban class="h-3.5 w-3.5" /> Throttle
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

			<!-- Headless Bot Signals + User-Agent Intelligence -->
			<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
				<div class="card">
					<div class="card-header">
						<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
							<Bot class="h-4 w-4" style="color: var(--warning-text);" />
							<span>Headless Browser Signals</span>
						</h2>
						<span class="font-mono text-xs" style="color: var(--text-muted);">
							{formatNumber(summary?.shield_pow_passed)} solved · p50 {summary?.pow_solve_ms_p50 ?? 0}ms / p95 {summary?.pow_solve_ms_p95 ?? 0}ms
						</span>
					</div>
					<div class="card-body">
						{#if headlessSignalsList.length === 0}
							<EmptyState
								title="No headless automation detected"
								description="Signals such as WebDriver automation, software WebGL renderers, and TLS/User-Agent spoofing appear here when detected during Browser Checks."
							/>
						{:else}
							{@const maxSig = headlessSignalsList[0][1] || 1}
							<div class="space-y-3">
								{#each headlessSignalsList as [sig, count]}
									<div>
										<div class="mb-1 flex items-center justify-between text-xs">
											<div>
												<span class="font-mono font-medium" style="color: var(--text-primary);">
													{sig}
												</span>
												{#if HEADLESS_SIGNAL_HELP[sig]}
													<p class="text-[11px]" style="color: var(--text-muted);">
														{HEADLESS_SIGNAL_HELP[sig]}
													</p>
												{/if}
											</div>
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
							Client User-Agent Breakdown
						</h2>
						{#if authStore.isAdmin}
							<div class="flex items-center gap-1.5">
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => openMitigate('ua_class', 'spoofed', 'drop', 'Drop spoofed User-Agent clients')}
								>
									Block Spoofed
								</button>
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() =>
										openMitigate('ua_class', 'ancient_browser', 'challenge', 'Challenge outdated browser UAs')}
								>
									Check Ancient
								</button>
							</div>
						{/if}
					</div>
					<div class="card-body">
						<SvgChart type="donut" title="User-Agent classification breakdown" slices={uaClassSlices} />
					</div>
				</div>
			</div>
		</div>
		{/if}
	{:else if activeMainTab === 'events'}
		<!-- Live Security Events with Clean Compact Toolbar + Collapsible Advanced Filters -->
		<div class="space-y-3">
			<div class="card overflow-hidden">
				<div
					class="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3"
					style="border-color: var(--border);"
				>
					<div class="flex min-w-0 flex-1 flex-wrap items-center gap-2">
						<div class="w-48">
							<FilterableSelect
								size="sm"
								value={evAction}
								options={ACTION_FILTER_OPTIONS}
								ariaLabel="Filter by security action"
								onchange={(v) => {
									evAction = v;
									loadEvents();
								}}
							/>
						</div>
						<div class="relative w-full sm:w-64">
							<Search
								class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
								style="color: var(--text-muted);"
							/>
							<input
								type="search"
								class="input !py-1.5 !pl-8 !text-xs"
								placeholder="Search path, User-Agent, reason…"
								aria-label="Search security events"
								bind:value={evQuery}
								onchange={loadEvents}
							/>
						</div>
					</div>
					<div class="flex items-center gap-2">
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => (showAdvancedEventFilters = !showAdvancedEventFilters)}
						>
							<SlidersHorizontal class="h-3.5 w-3.5" />
							<span>Advanced Filters</span>
							{#if activeEventFilterCount > 0}
								<Badge variant="primary">{activeEventFilterCount}</Badge>
							{/if}
						</button>
						<button type="button" class="btn btn-sm btn-primary" disabled={loadingEvents} onclick={loadEvents}>
							Apply
						</button>
					</div>
				</div>

				{#if showAdvancedEventFilters}
					<div
						class="grid grid-cols-1 gap-3 border-b p-4 sm:grid-cols-2 lg:grid-cols-5"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<div>
							<label class="label" for="ev-ua">User-Agent Class</label>
							<FilterableSelect
								id="ev-ua"
								size="sm"
								value={evUaClass}
								options={UA_CLASS_OPTIONS}
								onchange={(v) => {
									evUaClass = v;
									loadEvents();
								}}
							/>
						</div>
						<div>
							<label class="label" for="ev-asn">Network (ASN)</label>
							<input
								id="ev-asn"
								type="text"
								class="input !py-1.5 !text-xs font-mono"
								placeholder="AS13335"
								bind:value={evAsn}
								onchange={loadEvents}
							/>
						</div>
						<div>
							<label class="label" for="ev-country">Country (ISO-2)</label>
							<input
								id="ev-country"
								type="text"
								class="input !py-1.5 !text-xs font-mono"
								placeholder="US"
								bind:value={evCountry}
								onchange={loadEvents}
							/>
						</div>
						<div>
							<label class="label" for="ev-ja4">TLS Signature (JA4)</label>
							<input
								id="ev-ja4"
								type="text"
								class="input !py-1.5 !text-xs font-mono"
								placeholder="t13d1516h2…"
								bind:value={evJa4}
								onchange={loadEvents}
							/>
						</div>
						<div>
							<label class="label" for="ev-headless">Min Headless Score</label>
							<FilterableSelect
								id="ev-headless"
								size="sm"
								value={evMinHeadless}
								options={HEADLESS_SCORE_OPTIONS}
								onchange={(v) => {
									evMinHeadless = v || '0';
									loadEvents();
								}}
							/>
						</div>
					</div>
				{/if}

				{#if loadingEvents}
					<div class="space-y-2.5 p-4" role="status" aria-live="polite">
						<div class="flex items-center gap-2 text-xs" style="color: var(--text-muted);">
							<RefreshCw class="h-3.5 w-3.5 animate-spin" style="color: var(--accent-text);" />
							<span>Loading security events for <strong class="font-mono">{selectedDomain || 'all sites'}</strong>…</span>
						</div>
						{#each Array.from({ length: 5 }) as _, idx (idx)}
							<div class="h-8 animate-pulse rounded" style="background: var(--bg-raised);"></div>
						{/each}
					</div>
				{:else if events.length === 0}
					<EmptyState
						title="No security events match"
						description="Try broadening your filters or expanding the selected time window."
					/>
				{:else}
					<div class="overflow-x-auto">
						<table class="w-full border-collapse text-left text-xs">
							<thead>
								<tr
									class="border-b uppercase"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
								>
									<th class="px-3 py-2">Time</th>
									<th class="px-3 py-2">Node</th>
									<th class="px-3 py-2">Site / Path</th>
									<th class="px-3 py-2">Action</th>
									<th class="px-3 py-2">Network / Geo</th>
									<th class="px-3 py-2">Signals</th>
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
													<Badge variant={ev.spoof_mismatch ? 'danger' : 'neutral'} mono>
														{ev.ua_class}
													</Badge>
												{/if}
												{#if (ev.headless_score ?? 0) > 0}
													<Badge variant={(ev.headless_score ?? 0) >= 60 ? 'danger' : 'warning'} mono>
														Bot:{ev.headless_score}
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
	{:else if authStore.isAdmin}
		<!-- Temporary Blocks & Rules -->
		<div class="card overflow-hidden">
			<div class="card-header">
				<div>
					<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
						<span>Temporary Blocks &amp; Rules ({mitigations.length})</span>
						<Badge variant="neutral">Cluster-Wide</Badge>
					</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Immediate fleet-wide blocks or challenges synced to every edge node.
					</p>
				</div>
				<div class="flex items-center gap-3">
					<label class="flex items-center gap-1.5 text-xs" style="color: var(--text-secondary);">
						<input type="checkbox" bind:checked={includeExpired} onchange={loadMitigations} />
						<span>Include expired</span>
					</label>
					<button
						type="button"
						class="btn btn-sm btn-primary"
						onclick={() => openMitigate('asn', '', 'drop', '')}
					>
						<Plus class="h-3.5 w-3.5" /> New Block Rule
					</button>
				</div>
			</div>

			{#if loadingMitigations}
				<div class="space-y-2.5 p-4" role="status" aria-live="polite">
					<div class="flex items-center gap-2 text-xs" style="color: var(--text-muted);">
						<RefreshCw class="h-3.5 w-3.5 animate-spin" style="color: var(--accent-text);" />
						<span>Loading active block rules…</span>
					</div>
					{#each Array.from({ length: 3 }) as _, idx (idx)}
						<div class="h-8 animate-pulse rounded" style="background: var(--bg-raised);"></div>
					{/each}
				</div>
			{:else if mitigations.length === 0}
				<EmptyState
					title="No active block rules"
					description="Block or challenge an abusive network (ASN), TLS signature, subnet, or IP address across every edge node in seconds."
				>
					{#snippet action()}
						<button
							type="button"
							class="btn btn-sm btn-primary"
							onclick={() => openMitigate('asn', '', 'drop', '')}
						>
							<Plus class="h-3.5 w-3.5" /> Create Temporary Block
						</button>
					{/snippet}
				</EmptyState>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr
								class="border-b uppercase"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2">Scope</th>
								<th class="px-4 py-2">Match</th>
								<th class="px-4 py-2">Action</th>
								<th class="px-4 py-2">Expires</th>
								<th class="px-4 py-2">Reason</th>
								<th class="px-4 py-2 text-right">Revoke</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each mitigations as rule, idx (`${rule.id}-${idx}`)}
								<tr class="hover:bg-[var(--bg-hover)] {rule.expired ? 'opacity-50' : ''}">
									<td class="px-4 py-2 font-mono">
										<Badge variant={rule.domain ? 'primary' : 'neutral'} mono>
											{rule.domain || 'All sites'}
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
											<span class="ml-1 text-[11px]" style="color: var(--text-muted);">
												by {rule.created_by}
											</span>
										{/if}
									</td>
									<td class="px-4 py-2 text-right">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost"
											aria-label="Revoke rule {rule.id}"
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
</div>

<!-- Quick Emergency Lockdown Modal -->
<Modal
	open={showLockdownModal}
	title="Emergency Lockdown (Under Attack)"
	subtitle="Instantly tighten rate limits and raise Browser Check difficulty for a site during an active flood."
	size="sm"
	onClose={() => (showLockdownModal = false)}
>
	<div class="space-y-4">
		<div>
			<label class="label" for="lockdown-domain">Select Site</label>
			<FilterableSelect
				id="lockdown-domain"
				mono
				value={lockdownDomain}
				options={lockdownDomainOptions}
				onchange={inspectLockdownDomain}
			/>
		</div>

		{#if lockdownDomain}
			<div
				class="rounded-lg border p-3 text-xs"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				{#if lockdownLoading}
					<span style="color: var(--text-muted);">Checking current status…</span>
				{:else if lockdownCurrentState}
					<div class="flex items-center gap-2 font-medium" style="color: var(--danger-text);">
						<Siren class="h-4 w-4 shrink-0" />
						<span>Emergency Lockdown is currently <strong>ENABLED</strong> on {lockdownDomain}.</span>
					</div>
				{:else}
					<span style="color: var(--text-secondary);">
						Emergency Lockdown is currently <strong>OFF</strong> on <strong class="font-mono">{lockdownDomain}</strong>.
					</span>
				{/if}
			</div>
		{/if}
	</div>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (showLockdownModal = false)}>
			Cancel
		</button>
		{#if lockdownDomain && !lockdownLoading}
			<button
				type="button"
				class="btn {lockdownCurrentState ? 'btn-primary' : 'btn-danger'}"
				disabled={togglingUnderAttack}
				onclick={() => toggleUnderAttack(lockdownDomain, !lockdownCurrentState)}
			>
				{lockdownCurrentState ? 'Disable Lockdown' : 'Enable Emergency Lockdown'}
			</button>
		{/if}
	{/snippet}
</Modal>

<!-- Create Temporary Block Modal -->
<Modal
	open={showMitigateModal}
	title="Create Temporary Block / Rule"
	subtitle="Replicated across the cluster and enforced immediately at every edge node."
	size="md"
	onClose={() => (showMitigateModal = false)}
>
	<form id="mitigate-form" class="space-y-4" onsubmit={submitMitigation}>
		<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
			<div>
				<label class="label" for="mit-domain">Site Scope</label>
				<FilterableSelect
					id="mit-domain"
					mono
					bind:value={mitDomain}
					options={modalDomainOptions}
				/>
			</div>
			<div>
				<label class="label" for="mit-type">Match Type</label>
				<FilterableSelect
					id="mit-type"
					value={mitMatchType}
					options={MATCH_TYPE_OPTIONS}
					onchange={(v) => (mitMatchType = (v as typeof mitMatchType) || 'asn')}
				/>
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
				<FilterableSelect
					id="mit-action"
					value={mitAction}
					options={MITIGATION_ACTION_OPTIONS}
					onchange={(v) => (mitAction = (v as typeof mitAction) || 'drop')}
				/>
			</div>
			<div>
				<label class="label" for="mit-ttl">Duration</label>
				<FilterableSelect id="mit-ttl" bind:value={mitTtlChoice} options={TTL_OPTIONS} />
			</div>
		</div>

		{#if mitAction === 'bump_pow'}
			<div>
				<label class="label" for="mit-bonus">Extra Browser Check Difficulty Bits (+1 to +12)</label>
				<input
					id="mit-bonus"
					type="number"
					min="1"
					max="12"
					class="input font-mono"
					bind:value={mitPowBonus}
				/>
			</div>
		{/if}

		<div>
			<label class="label" for="mit-reason">Operator Note</label>
			<input
				id="mit-reason"
				type="text"
				class="input"
				placeholder="Scraper wave from datacenter network"
				bind:value={mitReason}
			/>
		</div>

		<div
			class="rounded-lg border px-3.5 py-2.5 text-xs leading-relaxed"
			style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
		>
			<strong style="color: var(--text-primary);">Impact preview:</strong>
			{mitigationPreviewText}
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (showMitigateModal = false)}>
			Cancel
		</button>
		<button type="submit" form="mitigate-form" class="btn btn-danger" disabled={mitSaving}>
			{mitSaving ? 'Applying…' : 'Apply Rule'}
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
					<Badge variant="neutral" mono>Node: {inspectedEvent.node_id}</Badge>
				{/if}
				{#if inspectedEvent.spoof_mismatch}
					<Badge variant="danger">Spoof Mismatch</Badge>
				{/if}
			</div>

			<dl
				class="grid grid-cols-1 gap-3 rounded-lg border p-3.5 sm:grid-cols-2"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				<div>
					<dt style="color: var(--text-muted);">Request</dt>
					<dd class="font-mono break-all" style="color: var(--text-primary);">
						{inspectedEvent.method} {inspectedEvent.path}
					</dd>
				</div>
				<div>
					<dt style="color: var(--text-muted);">Reason / Rule ID</dt>
					<dd class="font-mono" style="color: var(--text-primary);">
						{inspectedEvent.reason || '—'} {inspectedEvent.rule_id ? `(${inspectedEvent.rule_id})` : ''}
					</dd>
				</div>
				<div>
					<dt style="color: var(--text-muted);">Client IP / Subnet</dt>
					<dd class="font-mono" style="color: var(--text-primary);">
						{inspectedEvent.client_ip || '—'} ({inspectedEvent.subnet || '—'})
					</dd>
				</div>
				<div>
					<dt style="color: var(--text-muted);">Network (ASN) &amp; Country</dt>
					<dd class="font-mono" style="color: var(--text-primary);">
						{inspectedEvent.asn || '—'}
						{inspectedEvent.asn_org ? `· ${inspectedEvent.asn_org}` : ''}
						{inspectedEvent.country ? `[${inspectedEvent.country}]` : ''}
					</dd>
				</div>
				<div class="sm:col-span-2">
					<dt style="color: var(--text-muted);">TLS Client Signature (JA4)</dt>
					<dd class="font-mono break-all" style="color: var(--text-primary);">
						{inspectedEvent.ja4 || '—'}
					</dd>
				</div>
				<div class="sm:col-span-2">
					<dt style="color: var(--text-muted);">User-Agent ({inspectedEvent.ua_class || 'unknown'})</dt>
					<dd class="font-mono break-all" style="color: var(--text-secondary);">
						{inspectedEvent.user_agent || '—'}
					</dd>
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
						<dt style="color: var(--text-muted);">
							Headless Score: {inspectedEvent.headless_score ?? 0}
							{inspectedEvent.pow_solve_ms ? `(${inspectedEvent.pow_solve_ms}ms solve)` : ''}
						</dt>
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
					<span class="label">Quick Block from Event</span>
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
								Block ASN ({inspectedEvent.asn})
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
								Block JA4 Signature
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
								Throttle Subnet ({inspectedEvent.subnet})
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
								Block IP ({inspectedEvent.client_ip})
							</button>
						{/if}
					</div>
				</div>
			{/if}
		</div>
	{/if}
	{#snippet footer()}
		<button type="button" class="btn btn-sm btn-secondary" onclick={() => (inspectedEvent = null)}>
			Close
		</button>
	{/snippet}
</SlideOver>
