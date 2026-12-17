<script lang="ts" module>
	export type SovereigntyEditorScope = 'group' | 'global' | 'zone' | 'domain';
</script>

<script lang="ts">
	import { untrack } from 'svelte';
	import {
		ShieldCheck,
		ShieldAlert,
		AlertTriangle,
		Globe,
		Info,
		Loader2,
		CheckCircle2,
		Ban
	} from 'lucide-svelte';
	import { api } from '$lib/api';
	import { formatNodeRegion } from '$lib/format';
	import Badge from './Badge.svelte';
	import CollapsibleSection from './CollapsibleSection.svelte';
	import FilterableMultiSelect from './FilterableMultiSelect.svelte';
	import FilterableSelect, { type SelectOption } from './FilterableSelect.svelte';
	import ToggleSwitch from './ToggleSwitch.svelte';
	import type {
		EdgeNode,
		EdgeSovereigntyPolicy,
		EffectiveSovereigntySummary,
		SovereigntyPolicyGroup,
		SovereigntyPreviewRequest,
		SovereigntyPreviewResponse
	} from '$lib/types';

	type UIMode = 'inherit' | 'group' | 'allow' | 'deny' | 'unrestricted';

	interface Props {
		scope: SovereigntyEditorScope;
		policy?: EdgeSovereigntyPolicy | null;
		groupId?: string;
		forceEmptyFleet?: boolean;
		zeroCompliantBlocked?: boolean;
		groups?: SovereigntyPolicyGroup[];
		edges?: EdgeNode[];
		domainName?: string;
		zoneName?: string;
		effectiveSummary?: EffectiveSovereigntySummary | null;
		disabled?: boolean;
		idPrefix?: string;
	}

	let {
		scope,
		policy = $bindable<EdgeSovereigntyPolicy | null>(null),
		groupId = $bindable<string>(''),
		forceEmptyFleet = $bindable<boolean>(false),
		zeroCompliantBlocked = $bindable<boolean>(false),
		groups = [],
		edges = [],
		domainName = '',
		zoneName = '',
		effectiveSummary = null,
		disabled = false,
		idPrefix = 'sov'
	}: Props = $props();

	const CONTINENT_META: Array<{ code: string; name: string }> = [
		{ code: 'EU', name: 'Europe' },
		{ code: 'NA', name: 'North America' },
		{ code: 'AS', name: 'Asia' },
		{ code: 'OC', name: 'Oceania' },
		{ code: 'SA', name: 'South America' },
		{ code: 'AF', name: 'Africa' },
		{ code: 'AN', name: 'Antarctica' }
	];

	const BLOCKED_STATUS_OPTIONS: SelectOption[] = [
		{
			value: '451',
			label: '451 Unavailable For Legal Reasons (Default)',
			description: 'Standard HTTP status for jurisdictional / compliance exclusion'
		},
		{
			value: '421',
			label: '421 Misdirected Request',
			description: 'Indicates this edge node is not authorized to serve the requested host'
		},
		{
			value: '403',
			label: '403 Forbidden',
			description: 'Generic access denial status code'
		},
		{
			value: '404',
			label: '404 Not Found',
			description: 'Opaque denial without disclosing policy enforcement'
		}
	];

	const REASON_LABELS: Record<string, string> = {
		country: 'country',
		continent: 'continent',
		node_id: 'node',
		unknown_geo: 'unknown geo',
		not_allowed: 'not in allowlist'
	};

	function deriveInitialMode(
		sc: SovereigntyEditorScope,
		p: EdgeSovereigntyPolicy | null | undefined,
		gid: string
	): UIMode {
		if ((sc === 'zone' || sc === 'domain') && gid) return 'group';
		if (p?.mode === 'allow') return 'allow';
		if (p?.mode === 'deny') return 'deny';
		if (p?.mode === 'unrestricted') return 'unrestricted';
		if (sc === 'group') return 'deny';
		if (sc === 'global') return 'unrestricted';
		return 'inherit';
	}

	let selectedMode = $state<UIMode>(untrack(() => deriveInitialMode(scope, policy, groupId)));
	let advancedOpen = $state(false);
	let countryValidationMsg = $state('');

	// Live preview state
	let preview = $state<SovereigntyPreviewResponse | null>(null);
	let previewLoading = $state(false);
	let previewSeq = 0;

	// Sync external prop changes (e.g. when switching domain/zone or resetting form)
	$effect(() => {
		const extMode = deriveInitialMode(scope, policy, groupId);
		untrack(() => {
			if (selectedMode === 'group' && !groupId && !policy) {
				// Stay in 'group' mode while admin is choosing a group from dropdown
				return;
			}
			if (selectedMode !== extMode) {
				selectedMode = extMode;
			}
		});
	});

	let modeOptions = $derived.by<SelectOption[]>(() => {
		const opts: SelectOption[] = [];
		if (scope === 'zone' || scope === 'domain') {
			opts.push({
				value: 'inherit',
				label: scope === 'zone' ? 'Inherit Cluster Default' : 'Inherit Zone / Cluster Default',
				description:
					scope === 'zone'
						? 'Follow the cluster-wide default sovereignty policy'
						: 'Follow parent DNS zone policy, or cluster default if none'
			});
			opts.push({
				value: 'group',
				label: 'Use Named Policy Group',
				description: 'Attach a reusable jurisdiction policy template from Edge Sovereignty',
				badge: groups.length > 0 ? `${groups.length} group${groups.length === 1 ? '' : 's'}` : undefined
			});
		}
		if (scope === 'global') {
			opts.push({
				value: 'unrestricted',
				label: 'Unrestricted (All PoPs — Default)',
				description: 'Serve traffic, caches, and certificates on every healthy edge node'
			});
		}
		opts.push(
			{
				value: 'allow',
				label: 'Allow Only Selected PoPs / Regions',
				description: 'Restrict traffic, keys, and caches strictly to matching regions or nodes'
			},
			{
				value: 'deny',
				label: 'Exclude (Deny) Selected PoPs / Regions',
				description: 'Exclude matching regions or nodes from GeoDNS, HTTP/TLS, keys, and caches'
			}
		);
		if (scope === 'zone' || scope === 'domain') {
			opts.push({
				value: 'unrestricted',
				label: 'Explicitly Unrestricted (Opt-Out)',
				description: 'Opt out of any inherited zone or cluster sovereignty restriction'
			});
		}
		return opts;
	});

	let groupOptions = $derived<SelectOption[]>(
		groups.map((g) => ({
			value: g.id,
			label: g.name,
			description: g.description || `${g.policy.mode.toUpperCase()} policy`,
			badge: g.total_nodes > 0 ? `${g.compliant_count}/${g.total_nodes} PoPs` : g.policy.mode
		}))
	);

	let continentOptions = $derived.by<SelectOption[]>(() => {
		const counts = new Map<string, number>();
		for (const e of edges) {
			const c = (e.continent ?? '').trim().toUpperCase();
			if (c) counts.set(c, (counts.get(c) ?? 0) + 1);
		}
		return CONTINENT_META.map((m) => {
			const cnt = counts.get(m.code) ?? 0;
			return {
				value: m.code,
				label: `${m.code} — ${m.name}`,
				badge: `${cnt} PoP${cnt === 1 ? '' : 's'}`
			};
		});
	});

	let countryOptions = $derived.by<SelectOption[]>(() => {
		const counts = new Map<string, { count: number; locations: string[] }>();
		for (const e of edges) {
			const cc = (e.country ?? '').trim().toUpperCase();
			if (!cc) continue;
			const entry = counts.get(cc) ?? { count: 0, locations: [] };
			entry.count++;
			if (e.location && !entry.locations.includes(e.location)) {
				entry.locations.push(e.location);
			}
			counts.set(cc, entry);
		}
		// Include any already-selected country codes so selected chips keep labels
		for (const cc of policy?.countries ?? []) {
			const up = cc.trim().toUpperCase();
			if (up && !counts.has(up)) {
				counts.set(up, { count: 0, locations: [] });
			}
		}
		return [...counts.entries()]
			.sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
			.map(([code, meta]) => ({
				value: code,
				label: code,
				description:
					meta.locations.length > 0
						? meta.locations.join(', ')
						: 'Pre-emptive ISO-3166 country code (0 active PoPs)',
				badge: `${meta.count} PoP${meta.count === 1 ? '' : 's'}`
			}));
	});

	let nodeOptions = $derived<SelectOption[]>(
		edges.map((e) => {
			const reg = formatNodeRegion(e);
			return {
				value: e.id,
				label: e.id,
				description: reg !== '—' ? reg : 'Geography metadata unset',
				badge: e.country ? e.country.toUpperCase() : undefined
			};
		})
	);

	function ensureActivePolicy(mode: 'allow' | 'deny'): EdgeSovereigntyPolicy {
		const prev = policy;
		return {
			mode,
			countries: prev?.countries ? [...prev.countries] : [],
			continents: prev?.continents ? [...prev.continents] : [],
			node_ids: prev?.node_ids ? [...prev.node_ids] : [],
			strict_cert_residency: prev?.mode === 'allow' || prev?.mode === 'deny' ? (prev.strict_cert_residency ?? true) : true,
			strict_cache_residency: prev?.mode === 'allow' || prev?.mode === 'deny' ? (prev.strict_cache_residency ?? true) : true,
			blocked_http_status: prev?.blocked_http_status || 451,
			fail_closed_unknown_geo: prev?.mode === 'allow' || prev?.mode === 'deny' ? (prev.fail_closed_unknown_geo ?? true) : true
		};
	}

	function handleModeChange(next: string) {
		const m = next as UIMode;
		selectedMode = m;
		countryValidationMsg = '';
		forceEmptyFleet = false;
		if (m === 'inherit') {
			groupId = '';
			policy = null;
		} else if (m === 'group') {
			policy = null;
			if (!groupId && groups.length > 0) {
				groupId = groups[0].id;
			}
		} else if (m === 'unrestricted') {
			groupId = '';
			policy = scope === 'global' ? null : { mode: 'unrestricted' };
		} else if (m === 'allow' || m === 'deny') {
			groupId = '';
			policy = ensureActivePolicy(m);
		}
	}

	function updatePolicy(patch: Partial<EdgeSovereigntyPolicy>) {
		if (selectedMode !== 'allow' && selectedMode !== 'deny') return;
		const base = ensureActivePolicy(selectedMode);
		policy = { ...base, ...patch };
	}

	function handleCountriesChange(next: string[]) {
		const valid: string[] = [];
		const seen = new Set<string>();
		const invalid: string[] = [];
		for (const raw of next) {
			const code = raw.trim().toUpperCase();
			if (!code) continue;
			if (/^[A-Z]{2}$/.test(code)) {
				if (!seen.has(code)) {
					seen.add(code);
					valid.push(code);
				}
			} else {
				invalid.push(raw);
			}
		}
		countryValidationMsg =
			invalid.length > 0
				? `Ignored invalid country code(s): ${invalid.join(', ')}. Use 2-letter ISO-3166 codes (e.g. DE, JP, AU).`
				: '';
		updatePolicy({ countries: valid });
	}

	function handleContinentsChange(next: string[]) {
		const valid = [...new Set(next.map((c) => c.trim().toUpperCase()).filter(Boolean))];
		updatePolicy({ continents: valid });
	}

	function handleNodesChange(next: string[]) {
		const valid = [...new Set(next.map((n) => n.trim()).filter(Boolean))];
		updatePolicy({ node_ids: valid });
	}

	let isRuleMode = $derived(selectedMode === 'allow' || selectedMode === 'deny');

	let hasAnyCriteria = $derived(
		isRuleMode &&
			((policy?.countries?.length ?? 0) > 0 ||
				(policy?.continents?.length ?? 0) > 0 ||
				(policy?.node_ids?.length ?? 0) > 0)
	);

	// Local fallback preview computation if backend preview endpoint is unavailable
	function computeLocalFallbackPreview(): SovereigntyPreviewResponse | null {
		if (edges.length === 0) return null;
		let activePolicy: EdgeSovereigntyPolicy | null = null;
		let source = 'custom';
		let sourceLabel = 'Custom policy';

		if (selectedMode === 'group') {
			const g = groups.find((x) => x.id === groupId);
			if (!g) return null;
			activePolicy = g.policy;
			source = 'group';
			sourceLabel = `Group: ${g.name}`;
		} else if (selectedMode === 'allow' || selectedMode === 'deny') {
			activePolicy = policy;
		} else if (selectedMode === 'unrestricted') {
			activePolicy = { mode: 'unrestricted' };
			source = 'unrestricted';
			sourceLabel = 'Unrestricted';
		} else if (effectiveSummary) {
			activePolicy = effectiveSummary.policy;
			source = effectiveSummary.source;
			sourceLabel = effectiveSummary.source_label;
		} else {
			activePolicy = { mode: 'unrestricted' };
			source = 'unrestricted';
			sourceLabel = 'Unrestricted';
		}

		const mode = activePolicy?.mode ?? '';
		const countrySet = new Set((activePolicy?.countries ?? []).map((c) => c.toUpperCase()));
		const contSet = new Set((activePolicy?.continents ?? []).map((c) => c.toUpperCase()));
		const nodeSet = new Set(activePolicy?.node_ids ?? []);
		const failClosed = activePolicy?.fail_closed_unknown_geo ?? true;

		const compliant: SovereigntyPreviewResponse['compliant_nodes'] = [];
		const excluded: SovereigntyPreviewResponse['excluded_nodes'] = [];

		for (const e of edges) {
			const cc = (e.country ?? '').trim().toUpperCase();
			const cont = (e.continent ?? '').trim().toUpperCase();
			const summary = {
				id: e.id,
				location: e.location,
				country: cc || undefined,
				continent: cont || undefined,
				healthy: e.healthy ?? true
			};
			if (mode !== 'allow' && mode !== 'deny') {
				compliant.push(summary);
				continue;
			}
			const geoRequired = countrySet.size > 0 || contSet.size > 0;
			const geoMissing = (countrySet.size > 0 && !cc) || (contSet.size > 0 && !cont);

			if (mode === 'allow') {
				if (nodeSet.has(e.id) || (cc && countrySet.has(cc)) || (cont && contSet.has(cont))) {
					compliant.push(summary);
				} else if (geoRequired && geoMissing && failClosed) {
					excluded.push({ ...summary, reason: 'unknown_geo' });
				} else {
					excluded.push({ ...summary, reason: 'not_allowed' });
				}
			} else {
				if (nodeSet.has(e.id)) {
					excluded.push({ ...summary, reason: 'node_id' });
				} else if (cc && countrySet.has(cc)) {
					excluded.push({ ...summary, reason: 'country' });
				} else if (cont && contSet.has(cont)) {
					excluded.push({ ...summary, reason: 'continent' });
				} else if (geoRequired && geoMissing && failClosed) {
					excluded.push({ ...summary, reason: 'unknown_geo' });
				} else {
					compliant.push(summary);
				}
			}
		}

		const healthyCompliant = compliant.filter((n) => n.healthy).length;
		return {
			source,
			source_label: sourceLabel,
			policy: activePolicy ?? { mode: 'unrestricted' },
			compliant_nodes: compliant,
			excluded_nodes: excluded,
			compliant_count: compliant.length,
			excluded_count: excluded.length,
			healthy_compliant_count: healthyCompliant,
			total_nodes: edges.length
		};
	}

	let previewTriggerKey = $derived(
		JSON.stringify({
			scope,
			selectedMode,
			groupId,
			policy,
			domainName,
			zoneName,
			edgesLen: edges.length
		})
	);

	// Debounced live Blast-Radius Preview via POST /api/v1/sovereignty/preview
	$effect(() => {
		previewTriggerKey;
		const reqMode = selectedMode;
		const reqPolicy = policy;
		const reqGroupId = groupId;
		const reqDomain = domainName;
		const reqZone = zoneName;

		// Skip preview call if rule mode has no criteria yet or group mode has no group yet
		if ((reqMode === 'allow' || reqMode === 'deny') && !hasAnyCriteria) {
			preview = computeLocalFallbackPreview();
			previewLoading = false;
			return;
		}
		if (reqMode === 'group' && !reqGroupId) {
			preview = null;
			previewLoading = false;
			return;
		}

		const seq = ++previewSeq;
		previewLoading = true;
		const timer = setTimeout(async () => {
			try {
				const body: SovereigntyPreviewRequest = {};
				if (reqMode === 'group' && reqGroupId) {
					body.group_id = reqGroupId;
				} else if (reqMode === 'allow' || reqMode === 'deny' || reqMode === 'unrestricted') {
					body.policy = reqPolicy ?? { mode: 'unrestricted' };
				}
				if (reqDomain) body.domain = reqDomain;
				if (reqZone) body.zone = reqZone;

				const res = await api.post<SovereigntyPreviewResponse>('/api/v1/sovereignty/preview', body);
				if (seq === previewSeq) {
					preview = res;
				}
			} catch {
				if (seq === previewSeq) {
					preview = computeLocalFallbackPreview();
				}
			} finally {
				if (seq === previewSeq) {
					previewLoading = false;
				}
			}
		}, 200);

		return () => clearTimeout(timer);
	});

	let isZeroCompliant = $derived(
		Boolean(preview && preview.total_nodes > 0 && preview.compliant_count === 0)
	);

	let isSpofWarning = $derived(
		Boolean(preview && preview.total_nodes > 1 && preview.healthy_compliant_count === 1)
	);

	let unknownGeoExcludedCount = $derived(
		(preview?.excluded_nodes ?? []).filter((n) => n.reason === 'unknown_geo').length
	);

	$effect(() => {
		const blocked = isZeroCompliant && !forceEmptyFleet;
		untrack(() => {
			if (!isZeroCompliant && forceEmptyFleet) {
				forceEmptyFleet = false;
			}
			if (zeroCompliantBlocked !== blocked) {
				zeroCompliantBlocked = blocked;
			}
		});
	});

	function formatEffectivePolicyText(eff: EffectiveSovereigntySummary): string {
		const p = eff.policy;
		if (!p || p.mode === '' || p.mode === 'unrestricted') {
			return `Unrestricted (all ${eff.total_nodes} PoPs)`;
		}
		const targets = [
			...(p.countries ?? []),
			...(p.continents ?? []),
			...(p.node_ids ?? [])
		];
		const verb = p.mode === 'allow' ? 'Allow' : 'Deny';
		const scopeText = targets.length > 0 ? `[${targets.join(', ')}]` : '';
		return `${verb} ${scopeText} · ${eff.compliant_count}/${eff.total_nodes} PoPs`.trim();
	}

	let advancedSummary = $derived.by(() => {
		const fc = policy?.fail_closed_unknown_geo ?? true;
		const code = policy?.blocked_http_status || 451;
		return `${fc ? 'Fail closed on unknown geo' : 'Fail open on unknown geo'} · HTTP ${code}`;
	});
</script>

<div class="space-y-4">
	{#if effectiveSummary && (scope === 'domain' || scope === 'zone')}
		<div
			class="flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
			style="background: var(--bg-raised); border-color: var(--border);"
		>
			<div class="flex items-center gap-2">
				<Globe class="h-4 w-4 shrink-0" style="color: var(--accent-text);" />
				<span style="color: var(--text-secondary);">
					<strong style="color: var(--text-primary);">Effective:</strong>
					{effectiveSummary.source_label} · {formatEffectivePolicyText(effectiveSummary)}
				</span>
			</div>
			{#if effectiveSummary.policy?.strict_cert_residency}
				<Badge variant="primary">Strict Key Residency</Badge>
			{/if}
		</div>
	{/if}

	<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
		<div>
			<label class="label" for="{idPrefix}-mode">Jurisdiction Placement Mode</label>
			<FilterableSelect
				id="{idPrefix}-mode"
				value={selectedMode}
				options={modeOptions}
				{disabled}
				onchange={handleModeChange}
			/>
		</div>

		{#if selectedMode === 'group'}
			<div>
				<label class="label" for="{idPrefix}-group">Policy Group</label>
				<FilterableSelect
					id="{idPrefix}-group"
					bind:value={groupId}
					options={groupOptions}
					{disabled}
					placeholder={groups.length > 0 ? 'Select a policy group…' : 'No policy groups defined yet'}
					emptyText="No policy groups available"
				/>
				{#if groups.length === 0}
					<p class="field-hint">
						Create reusable jurisdiction templates on the
						<a href="/sovereignty" class="font-medium underline" style="color: var(--accent-text);">
							Edge Sovereignty
						</a>
						page.
					</p>
				{/if}
			</div>
		{/if}
	</div>

	{#if isRuleMode}
		<div class="grid grid-cols-1 gap-4 md:grid-cols-3">
			<div>
				<label class="label" for="{idPrefix}-continents">Continents</label>
				<FilterableMultiSelect
					id="{idPrefix}-continents"
					selected={policy?.continents ?? []}
					options={continentOptions}
					{disabled}
					placeholder="Any continent"
					onchange={handleContinentsChange}
				/>
				<p class="field-hint">Match edge nodes by continent code.</p>
			</div>

			<div>
				<label class="label" for="{idPrefix}-countries">Countries (ISO-2)</label>
				<FilterableMultiSelect
					id="{idPrefix}-countries"
					mono
					allowCustom
					selected={policy?.countries ?? []}
					options={countryOptions}
					{disabled}
					placeholder="Type ISO-2 code (e.g. DE, JP)…"
					onchange={handleCountriesChange}
				/>
				{#if countryValidationMsg}
					<p class="mt-1 text-[11px]" style="color: var(--warning-text);">{countryValidationMsg}</p>
				{:else}
					<p class="field-hint">Registered PoP countries listed first; custom ISO-2 allowed.</p>
				{/if}
			</div>

			<div>
				<label class="label" for="{idPrefix}-nodes">Specific Edge Nodes</label>
				<FilterableMultiSelect
					id="{idPrefix}-nodes"
					mono
					selected={policy?.node_ids ?? []}
					options={nodeOptions}
					{disabled}
					placeholder="Select specific PoPs…"
					onchange={handleNodesChange}
				/>
				<p class="field-hint">Explicitly include or exclude individual edge node IDs.</p>
			</div>
		</div>

		{#if !hasAnyCriteria}
			<div
				class="flex items-center gap-2 rounded-lg border px-3 py-2 text-xs"
				style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			>
				<AlertTriangle class="h-3.5 w-3.5 shrink-0" />
				<span>Select at least one continent, country, or edge node for an {selectedMode.toUpperCase()} rule.</span>
			</div>
		{/if}

		<!-- Residency Toggles (Visible by default per #481) -->
		<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
			<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
				<ToggleSwitch
					id="{idPrefix}-strict-cert"
					compact
					{disabled}
					checked={policy?.strict_cert_residency ?? true}
					onchange={(v) => updatePolicy({ strict_cert_residency: v })}
					label="Strict TLS Private Key Residency"
					description="Prevent TLS private keys from being issued on, distributed to, or stored on excluded PoPs."
				/>
			</div>
			<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
				<ToggleSwitch
					id="{idPrefix}-strict-cache"
					compact
					{disabled}
					checked={policy?.strict_cache_residency ?? true}
					onchange={(v) => updatePolicy({ strict_cache_residency: v })}
					label="Strict Cache Residency (RAM, Comet &amp; Nebula)"
					description="Block excluded PoPs from caching, peer-pulling, or serving objects for this scope."
				/>
			</div>
		</div>

		<!-- Collapsed Advanced Enforcement per #481 -->
		<CollapsibleSection
			title="Advanced Enforcement"
			subtitle="Control unknown-geography handling and the HTTP status returned if an excluded PoP is dialed directly."
			summary={advancedSummary}
			bind:open={advancedOpen}
		>
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<ToggleSwitch
						id="{idPrefix}-fail-closed"
						compact
						{disabled}
						checked={policy?.fail_closed_unknown_geo ?? true}
						onchange={(v) => updatePolicy({ fail_closed_unknown_geo: v })}
						label="Fail Closed on Unknown PoP Geography"
						description="Exclude edge nodes missing country/continent metadata when region rules apply."
					/>
				</div>
				<div>
					<label class="label" for="{idPrefix}-blocked-status">Blocked HTTP Status</label>
					<FilterableSelect
						id="{idPrefix}-blocked-status"
						value={String(policy?.blocked_http_status || 451)}
						options={BLOCKED_STATUS_OPTIONS}
						{disabled}
						onchange={(v) => updatePolicy({ blocked_http_status: Number(v) || 451 })}
					/>
					<p class="field-hint">Returned if a client bypasses GeoDNS and connects directly to an excluded PoP.</p>
				</div>
			</div>
		</CollapsibleSection>
	{/if}

	<!-- Live Debounced Blast-Radius Preview -->
	{#if preview || previewLoading}
		<div
			class="space-y-3 rounded-xl border p-4"
			style="background: var(--bg-raised); border-color: {isZeroCompliant
				? 'var(--danger-text)'
				: isSpofWarning
					? 'var(--warning-text)'
					: 'var(--border)'};"
		>
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="flex items-center gap-2">
					{#if isZeroCompliant}
						<ShieldAlert class="h-4 w-4 shrink-0" style="color: var(--danger-text);" />
					{:else}
						<ShieldCheck class="h-4 w-4 shrink-0" style="color: var(--accent-text);" />
					{/if}
					<span class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
						Blast-Radius Preview
					</span>
					{#if previewLoading}
						<Loader2 class="h-3.5 w-3.5 animate-spin" style="color: var(--text-muted);" />
					{/if}
				</div>
				{#if preview}
					<div class="flex flex-wrap items-center gap-1.5">
						<Badge variant={isZeroCompliant ? 'danger' : 'success'} mono>
							{preview.compliant_count}/{preview.total_nodes} Compliant
						</Badge>
						{#if preview.excluded_count > 0}
							<Badge variant="warning" mono>
								{preview.excluded_count} Excluded
							</Badge>
						{/if}
						{#if preview.affected_domains && preview.affected_domains.length > 0}
							<Badge variant="neutral">
								Affects {preview.affected_domains.length} site{preview.affected_domains.length === 1 ? '' : 's'}
							</Badge>
						{/if}
					</div>
				{/if}
			</div>

			{#if preview}
				<!-- Guardrail 1: 0 Compliant PoPs (Red Danger Alert + explicit override checkbox) -->
				{#if isZeroCompliant}
					<div
						class="space-y-2.5 rounded-lg border p-3 text-xs"
						style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
						role="alert"
					>
						<div class="flex items-start gap-2">
							<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
							<div>
								<p class="font-semibold">Zero Compliant Edge Nodes Remaining</p>
								<p class="mt-0.5">
									This policy excludes all {preview.total_nodes} edge nodes in the cluster. Traffic will fail closed until at least one compliant PoP is available.
								</p>
							</div>
						</div>
						<label class="flex cursor-pointer items-center gap-2 font-medium">
							<input
								id="{idPrefix}-force-empty"
								type="checkbox"
								{disabled}
								bind:checked={forceEmptyFleet}
							/>
							<span>I understand — force save with 0 compliant PoPs</span>
						</label>
					</div>
				{/if}

				<!-- Guardrail 2: 1 Healthy Compliant PoP (Amber SPOF Warning) -->
				{#if isSpofWarning}
					<div
						class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					>
						<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<span>
							Single point of failure: only <strong>1 healthy compliant edge node</strong> remains in this scope.
						</span>
					</div>
				{/if}

				<!-- Wildcard overlap warning -->
				{#if preview.wildcard_overlap_warning}
					<div
						class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					>
						<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<span>{preview.wildcard_overlap_warning}</span>
					</div>
				{/if}

				<!-- Guardrail 3: Unknown-Geo PoPs Notice -->
				{#if unknownGeoExcludedCount > 0}
					<div
						class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
					>
						<Info class="mt-0.5 h-3.5 w-3.5 shrink-0" style="color: var(--accent-text);" />
						<span>
							{unknownGeoExcludedCount} edge node{unknownGeoExcludedCount === 1 ? ' is' : 's are'} excluded due to missing country/continent metadata.
							<a href="/nodes" class="ml-1 font-medium underline" style="color: var(--accent-text);">
								Configure node geography on Edge Nodes →
							</a>
						</span>
					</div>
				{/if}

				<!-- Compliant & Excluded PoP Pills -->
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="space-y-1.5">
						<div class="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--success-text);">
							<CheckCircle2 class="h-3.5 w-3.5" />
							<span>Compliant PoPs ({preview.compliant_count}/{preview.total_nodes})</span>
						</div>
						{#if preview.compliant_nodes.length === 0}
							<p class="text-xs" style="color: var(--text-muted);">None</p>
						{:else}
							<div class="flex flex-wrap gap-1.5">
								{#each preview.compliant_nodes as n, idx (`c-${n.id}-${idx}`)}
									<span
										class="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[11px]"
										style="background: var(--bg-surface); border-color: var(--border); color: var(--text-primary);"
										title={n.location || n.id}
									>
										<span
											class="h-1.5 w-1.5 rounded-full"
											style="background: {n.healthy ? 'var(--success-text)' : 'var(--warning-text)'};"
										></span>
										<span>{n.id}</span>
										{#if n.country}
											<span style="color: var(--text-muted);">{n.country}</span>
										{/if}
									</span>
								{/each}
							</div>
						{/if}
					</div>

					<div class="space-y-1.5">
						<div class="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
							<Ban class="h-3.5 w-3.5" />
							<span>Excluded PoPs ({preview.excluded_count}/{preview.total_nodes})</span>
						</div>
						{#if preview.excluded_nodes.length === 0}
							<p class="text-xs" style="color: var(--text-muted);">None</p>
						{:else}
							<div class="flex flex-wrap gap-1.5">
								{#each preview.excluded_nodes as n, idx (`x-${n.id}-${idx}`)}
									<span
										class="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[11px]"
										style="background: var(--bg-surface); border-color: var(--border); color: var(--text-muted);"
										title={n.reason ? `Excluded: ${n.reason}` : n.id}
									>
										<span>{n.id}</span>
										{#if n.country}
											<span>{n.country}</span>
										{/if}
										{#if n.reason}
											<span
												class="rounded px-1 text-[10px]"
												style="background: var(--bg-raised); color: var(--warning-text);"
											>
												{REASON_LABELS[n.reason] ?? n.reason}
											</span>
										{/if}
									</span>
								{/each}
							</div>
						{/if}
					</div>
				</div>
			{/if}
		</div>
	{/if}
</div>
