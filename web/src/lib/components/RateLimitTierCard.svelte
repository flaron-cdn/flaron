<script lang="ts">
	import { ChevronRight, Trash2 } from 'lucide-svelte';
	import FilterableMultiSelect from './FilterableMultiSelect.svelte';
	import FilterableSelect, { type SelectOption } from './FilterableSelect.svelte';
	import type { RateLimitTier } from '$lib/types';

	interface Props {
		tier: RateLimitTier;
		index: number;
		defaultScope?: string;
		defaultKeyBy?: string;
		idPrefix?: string;
		disabled?: boolean;
		readonly?: boolean;
		onRemove?: () => void;
	}

	let {
		tier = $bindable(),
		index,
		defaultScope = 'cluster',
		defaultKeyBy = 'ip',
		idPrefix = 'tier',
		disabled = false,
		readonly = false,
		onRemove
	}: Props = $props();

	const SCOPE_OPTIONS: SelectOption[] = [
		{ value: 'cluster', label: 'Cluster-Wide', description: 'Shared counters across all edge nodes' },
		{ value: 'node', label: 'Per-Node', description: 'Independent counters on each edge node' }
	];

	const KEY_BY_OPTIONS: SelectOption[] = [
		{ value: 'ip', label: 'Client IP', badge: 'ip' },
		{ value: 'subnet', label: 'Subnet (/24 · /48)', badge: 'subnet' },
		{ value: 'asn', label: 'Network (ASN)', badge: 'asn' },
		{ value: 'ja4', label: 'TLS Signature (JA4)', badge: 'ja4' },
		{ value: 'global', label: 'Site-Wide Pool', badge: 'global' }
	];

	const UA_CLASS_OPTIONS: SelectOption[] = [
		{ value: 'modern_browser', label: 'Modern Browser', badge: 'modern_browser' },
		{ value: 'ancient_browser', label: 'Ancient Browser', badge: 'ancient_browser' },
		{ value: 'spoofed', label: 'Spoofed Browser', badge: 'spoofed' },
		{ value: 'cli_library', label: 'CLI / HTTP Library', badge: 'cli_library' },
		{ value: 'known_bot', label: 'Known Bot', badge: 'known_bot' },
		{ value: 'empty', label: 'Empty User-Agent', badge: 'empty' }
	];

	const EXEMPT_REASON_OPTIONS: SelectOption[] = [
		{ value: 'accept', label: 'Exempt Accept Header', badge: 'accept' },
		{ value: 'api', label: 'API Path (/api/*)', badge: 'api' },
		{ value: 'non_get', label: 'Non-GET Method', badge: 'non_get' },
		{ value: 'metadata', label: 'RSS / Sitemap / robots.txt', badge: 'metadata' },
		{ value: 'allow_path', label: 'Allowlisted Path Prefix', badge: 'allow_path' },
		{ value: 'allow_path_regex', label: 'Allowlisted Path Regex', badge: 'allow_path_regex' },
		{ value: 'allow_ua', label: 'Allowlisted User-Agent', badge: 'allow_ua' },
		{ value: 'allow_cidr', label: 'Allowlisted CIDR', badge: 'allow_cidr' },
		{ value: 'static', label: 'Static Asset', badge: 'static' },
		{ value: 'well_known', label: '/.well-known/*', badge: 'well_known' },
		{ value: 'tor_exit_allow', label: 'Tor Exit (Allow)', badge: 'tor_exit_allow' },
		{ value: 'tor_onion_allow', label: 'Onion Service (Allow)', badge: 'tor_onion_allow' }
	];

	const POW_VERIFIED_MODES: Array<{ value: '' | 'verified' | 'unverified'; label: string }> = [
		{ value: '', label: 'Any' },
		{ value: 'verified', label: 'Verified Only' },
		{ value: 'unverified', label: 'Unverified Only' }
	];

	function hasAdvancedValues(t: RateLimitTier): boolean {
		return Boolean(
			(t.ua_classes?.length ?? 0) > 0 ||
				(t.pow_verified && t.pow_verified !== '') ||
				(t.user_agent_regex ?? '').trim() !== '' ||
				(t.asns?.length ?? 0) > 0 ||
				(t.exempt_reasons?.length ?? 0) > 0
		);
	}

	function parseAsns(raw: string): string[] {
		return raw
			.split(/[\s,]+/)
			.map((s) => s.trim())
			.filter((s) => s.length > 0);
	}

	// svelte-ignore state_referenced_locally
	let advancedOpen = $state(hasAdvancedValues(tier));
	// svelte-ignore state_referenced_locally
	let asnsText = $state((tier.asns ?? []).join(', '));

	$effect(() => {
		const external = (tier.asns ?? []).join(', ');
		const localNorm = parseAsns(asnsText).join(', ');
		const extNorm = parseAsns(external).join(', ');
		if (localNorm !== extNorm) {
			asnsText = external;
		}
	});

	let inputsDisabled = $derived(disabled || readonly);
	let rateDisabled = $derived(inputsDisabled || Boolean(tier.bypass));

	let matcherCount = $derived.by(() => {
		let count = 0;
		if ((tier.path_regex ?? '').trim()) count += 1;
		if ((tier.query_regex ?? '').trim()) count += 1;
		if ((tier.ua_classes?.length ?? 0) > 0) count += 1;
		if (tier.pow_verified === 'verified' || tier.pow_verified === 'unverified') count += 1;
		if ((tier.user_agent_regex ?? '').trim()) count += 1;
		if ((tier.asns?.length ?? 0) > 0) count += 1;
		if ((tier.exempt_reasons?.length ?? 0) > 0) count += 1;
		return count;
	});

	let powMode = $derived<'' | 'verified' | 'unverified'>(
		tier.pow_verified === 'verified' || tier.pow_verified === 'unverified'
			? tier.pow_verified
			: ''
	);

	let advPanelId = $derived(`${idPrefix}-${index}-adv`);
	let tierNameTrimmed = $derived((tier.name ?? '').trim());
</script>

<div
	class="space-y-3 rounded-[5px] border p-3.5"
	style="background: var(--bg-raised); border-color: var(--border);"
>
	<!-- Header -->
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div class="flex min-w-0 flex-wrap items-center gap-2">
			<span class="text-xs font-semibold" style="color: var(--text-primary);">
				Tier #{index + 1}
			</span>
			{#if tierNameTrimmed}
				<span class="truncate font-mono text-xs" style="color: var(--text-muted);">
					{tierNameTrimmed}
				</span>
			{/if}
			{#if tier.bypass}
				<span
					class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium leading-tight"
					style="background: var(--warning-bg); color: var(--warning-text); border-color: var(--warning-text);"
				>
					Bypass
				</span>
			{:else if tier.isolated}
				<span
					class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium leading-tight"
					style="background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent-text);"
				>
					Isolated Pool
				</span>
			{/if}
			<span
				class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium leading-tight"
				style={matcherCount > 0
					? 'background: var(--bg-surface); color: var(--text-secondary); border-color: var(--border-strong);'
					: 'background: var(--warning-bg); color: var(--warning-text); border-color: var(--warning-text);'}
			>
				{matcherCount > 0
					? `${matcherCount} matcher${matcherCount === 1 ? '' : 's'}`
					: '0 matchers'}
			</span>
		</div>

		{#if onRemove && !readonly}
			<button
				type="button"
				class="btn btn-sm btn-danger-ghost rounded-[3px]!"
				disabled={disabled}
				aria-label="Remove rate-limit tier {index + 1}{tierNameTrimmed ? ` (${tierNameTrimmed})` : ''}"
				onclick={onRemove}
			>
				<Trash2 class="h-3.5 w-3.5" />
				<span>Remove</span>
			</button>
		{/if}
	</div>

	<!-- Row 1: Identity & Path/Query Matchers -->
	<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-name">Tier Name</label>
			<input
				id="{idPrefix}-{index}-name"
				type="text"
				class="input rounded-[3px]! font-mono text-xs"
				placeholder="rss-readers"
				disabled={inputsDisabled}
				bind:value={tier.name}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-path">Path Regex</label>
			<input
				id="{idPrefix}-{index}-path"
				type="text"
				class="input rounded-[3px]! font-mono text-xs"
				placeholder="^/feeds/.*/rss$"
				disabled={inputsDisabled}
				bind:value={tier.path_regex}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-query">Query Regex</label>
			<input
				id="{idPrefix}-{index}-query"
				type="text"
				class="input rounded-[3px]! font-mono text-xs"
				placeholder="page=([2-9]|[1-9][0-9]+)"
				disabled={inputsDisabled}
				bind:value={tier.query_regex}
			/>
		</div>
	</div>

	<!-- Row 2: Pool Isolation & Bypass -->
	<div class="space-y-2">
		<div class="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs" style="color: var(--text-primary);">
			<label class="flex items-center gap-2 {inputsDisabled || tier.bypass ? 'opacity-55' : ''}">
				<input
					id="{idPrefix}-{index}-isolated"
					type="checkbox"
					disabled={inputsDisabled || Boolean(tier.bypass)}
					bind:checked={tier.isolated}
				/>
				<span>Dedicated pool (don't drain site-wide bucket)</span>
			</label>
			<label class="flex items-center gap-2 {inputsDisabled ? 'opacity-55' : ''}">
				<input
					id="{idPrefix}-{index}-bypass"
					type="checkbox"
					disabled={inputsDisabled}
					bind:checked={tier.bypass}
				/>
				<span>Bypass rate limiting</span>
			</label>
		</div>

		{#if tier.bypass}
			<div
				class="rounded-[3px] border px-2.5 py-1.5 text-[11px]"
				style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
				role="note"
			>
				Matching requests skip all rate limits for this site. Rate settings below are disabled and ignored.
			</div>
		{/if}
	</div>

	<!-- Row 3: 6-Column Rate Grid -->
	<div
		class="grid grid-cols-1 gap-2.5 sm:grid-cols-3 lg:grid-cols-6 {tier.bypass
			? 'opacity-50'
			: ''}"
	>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-scope">Scope</label>
			<FilterableSelect
				id="{idPrefix}-{index}-scope"
				size="sm"
				value={tier.scope || defaultScope}
				options={SCOPE_OPTIONS}
				disabled={rateDisabled}
				onchange={(v) => (tier.scope = v || defaultScope)}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-keyby">Key By</label>
			<FilterableSelect
				id="{idPrefix}-{index}-keyby"
				size="sm"
				mono
				value={tier.key_by || defaultKeyBy}
				options={KEY_BY_OPTIONS}
				disabled={rateDisabled}
				onchange={(v) => (tier.key_by = v || defaultKeyBy)}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-grps">Global Req/s</label>
			<input
				id="{idPrefix}-{index}-grps"
				type="number"
				step="0.1"
				min="0"
				class="input rounded-[3px]! font-mono text-xs"
				disabled={rateDisabled}
				bind:value={tier.global_rps}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-gburst">Global Burst</label>
			<input
				id="{idPrefix}-{index}-gburst"
				type="number"
				min="0"
				class="input rounded-[3px]! font-mono text-xs"
				disabled={rateDisabled}
				bind:value={tier.global_burst}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-iprps">Per-Key Req/s</label>
			<input
				id="{idPrefix}-{index}-iprps"
				type="number"
				step="0.1"
				min="0"
				class="input rounded-[3px]! font-mono text-xs"
				disabled={rateDisabled}
				bind:value={tier.per_ip_rps}
			/>
		</div>
		<div>
			<label class="label text-xs" for="{idPrefix}-{index}-ipburst">Per-Key Burst</label>
			<input
				id="{idPrefix}-{index}-ipburst"
				type="number"
				min="0"
				class="input rounded-[3px]! font-mono text-xs"
				disabled={rateDisabled}
				bind:value={tier.per_ip_burst}
			/>
		</div>
	</div>

	<!-- Row 4: Collapsible Advanced Matchers -->
	<div
		class="rounded-[5px] border"
		style="background: var(--bg-surface); border-color: var(--border);"
	>
		<button
			type="button"
			class="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-xs font-medium"
			style="color: var(--text-secondary);"
			aria-expanded={advancedOpen}
			aria-controls={advPanelId}
			onclick={() => (advancedOpen = !advancedOpen)}
		>
			<span class="inline-flex items-center gap-1.5">
				<ChevronRight
					class="h-3.5 w-3.5 shrink-0 transition-transform duration-150 {advancedOpen
						? 'rotate-90'
						: ''}"
					style="color: var(--text-muted);"
				/>
				<span>Advanced Matchers</span>
			</span>
			<span class="text-[11px]" style="color: var(--text-muted);">
				{hasAdvancedValues(tier) ? 'Configured' : 'Optional'}
			</span>
		</button>

		{#if advancedOpen}
			<div
				id={advPanelId}
				class="grid grid-cols-1 gap-3 border-t p-3 sm:grid-cols-2"
				style="border-color: var(--border);"
			>
				<div>
					<label class="label text-xs" for="{idPrefix}-{index}-uaclasses">User-Agent Classes</label>
					<FilterableMultiSelect
						id="{idPrefix}-{index}-uaclasses"
						options={UA_CLASS_OPTIONS}
						selected={tier.ua_classes ?? []}
						placeholder="Any UA class"
						disabled={inputsDisabled}
						mono
						onchange={(next) => (tier.ua_classes = next)}
					/>
				</div>

				<div>
					<span class="label text-xs" id="{idPrefix}-{index}-pow-label">Browser Check (PoW) Status</span>
					<div
						class="grid grid-cols-3 gap-1 rounded-[3px] border p-0.5"
						style="background: var(--bg-inset); border-color: var(--border-strong);"
						role="radiogroup"
						aria-labelledby="{idPrefix}-{index}-pow-label"
					>
						{#each POW_VERIFIED_MODES as opt (opt.value)}
							{@const active = powMode === opt.value}
							<button
								type="button"
								role="radio"
								aria-checked={active}
								disabled={inputsDisabled}
								class="rounded-[3px] px-2 py-1 text-[11px] font-medium transition-colors disabled:opacity-55"
								style={active
									? 'background: var(--accent-muted); color: var(--accent-text);'
									: 'color: var(--text-secondary);'}
								onclick={() => (tier.pow_verified = opt.value)}
							>
								{opt.label}
							</button>
						{/each}
					</div>
				</div>

				<div>
					<label class="label text-xs" for="{idPrefix}-{index}-uaregex">User-Agent Regex</label>
					<input
						id="{idPrefix}-{index}-uaregex"
						type="text"
						class="input rounded-[3px]! font-mono text-xs"
						placeholder="ExampleRelay/1\.0"
						disabled={inputsDisabled}
						bind:value={tier.user_agent_regex}
					/>
				</div>

				<div>
					<label class="label text-xs" for="{idPrefix}-{index}-asns">ASNs (comma-separated)</label>
					<input
						id="{idPrefix}-{index}-asns"
						type="text"
						class="input rounded-[3px]! font-mono text-xs"
						placeholder="AS64496, AS64497"
						disabled={inputsDisabled}
						value={asnsText}
						oninput={(e) => {
							const v = (e.currentTarget as HTMLInputElement).value;
							asnsText = v;
							tier.asns = parseAsns(v);
						}}
					/>
				</div>

				<div class="sm:col-span-2">
					<label class="label text-xs" for="{idPrefix}-{index}-exempt">Exemption Reasons</label>
					<FilterableMultiSelect
						id="{idPrefix}-{index}-exempt"
						options={EXEMPT_REASON_OPTIONS}
						selected={tier.exempt_reasons ?? []}
						placeholder="Any exemption reason"
						disabled={inputsDisabled}
						mono
						onchange={(next) => (tier.exempt_reasons = next)}
					/>
					<p class="field-hint">
						All configured matchers in a tier combine with AND logic. At least one matcher is required.
					</p>
				</div>
			</div>
		{/if}
	</div>
</div>
