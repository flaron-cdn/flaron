<script lang="ts">
	import { untrack } from 'svelte';
	import {
		Save,
		Plus,
		Trash2,
		RefreshCw,
		Lock,
		ArrowDownToLine,
		ArrowUpFromLine,
		GitBranch,
		AlertTriangle,
		CheckCircle2
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { formatDateTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		DirtyGuard,
		DurationInput,
		FilterableSelect,
		ToggleSwitch
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import type { DNSZone } from '$lib/types';

	interface ForwardRuleWire {
		subzone: string;
		upstream_servers: string[];
		max_cache_ttl_seconds?: number;
		forward_edns_ecs?: boolean;
		pass_dnssec?: boolean;
		enabled: boolean;
	}

	interface SecondaryConfigWire {
		enabled: boolean;
		primary_servers: string[];
		tsig_name?: string;
		tsig_algorithm?: string;
		tsig_secret?: string;
		clear_tsig_secret?: boolean;
		has_tsig_secret?: boolean;
		refresh_interval_seconds?: number;
		last_sync_at?: string;
		last_sync_serial?: number;
		last_sync_error?: string;
	}

	interface TransferConfigWire {
		enabled: boolean;
		allowed_cidrs: string[];
		tsig_name?: string;
		tsig_algorithm?: string;
		tsig_secret?: string;
		clear_tsig_secret?: boolean;
		has_tsig_secret?: boolean;
	}

	type ExtendedDNSZone = DNSZone & {
		forward_rules?: ForwardRuleWire[];
		secondary?: SecondaryConfigWire | null;
		transfer?: TransferConfigWire | null;
	};

	interface Props {
		zone: ExtendedDNSZone;
		onZoneUpdated: (updated: ExtendedDNSZone) => void;
		onSynced?: () => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { zone, onZoneUpdated, onSynced, onDirtyChange }: Props = $props();

	const TSIG_ALGO_OPTIONS: SelectOption[] = [
		{ value: 'hmac-sha256', label: 'HMAC-SHA256 (Recommended)' },
		{ value: 'hmac-sha512', label: 'HMAC-SHA512' },
		{ value: 'hmac-sha384', label: 'HMAC-SHA384' },
		{ value: 'hmac-sha1', label: 'HMAC-SHA1 (Legacy)' }
	];

	interface EditableForwardRule {
		_id: number;
		subzone: string;
		upstreamsText: string;
		maxCacheTtlSeconds: number;
		forwardEdnsEcs: boolean;
		passDnssec: boolean;
		enabled: boolean;
	}

	let nextRuleId = 1;
	function makeForwardRule(partial?: Partial<Omit<EditableForwardRule, '_id'>>): EditableForwardRule {
		return {
			_id: nextRuleId++,
			subzone: partial?.subzone ?? '',
			upstreamsText: partial?.upstreamsText ?? '',
			maxCacheTtlSeconds: partial?.maxCacheTtlSeconds ?? 300,
			forwardEdnsEcs: partial?.forwardEdnsEcs ?? true,
			passDnssec: partial?.passDnssec ?? true,
			enabled: partial?.enabled ?? true
		};
	}

	let saving = $state(false);
	let syncing = $state(false);
	let initialSnapshot = $state('');

	// 1. Subzone Forwarding Rules
	let forwardRules = $state<EditableForwardRule[]>([]);

	// 2. Inbound Secondary Sync (AXFR/IXFR + NOTIFY)
	let secEnabled = $state(false);
	let secPrimariesText = $state('');
	let secRefreshSeconds = $state(3600);
	let secTsigName = $state('');
	let secTsigAlgorithm = $state('hmac-sha256');
	let secHasTsigSecret = $state(false);
	let secTsigSecret = $state('');
	let secClearTsigSecret = $state(false);

	// 3. Outbound Zone Transfers (AXFR)
	let xferEnabled = $state(false);
	let xferCidrsText = $state('');
	let xferTsigName = $state('');
	let xferTsigAlgorithm = $state('hmac-sha256');
	let xferHasTsigSecret = $state(false);
	let xferTsigSecret = $state('');
	let xferClearTsigSecret = $state(false);

	function buildPayload() {
		const secondary: SecondaryConfigWire = {
			enabled: secEnabled,
			primary_servers: splitLinesOrCommas(secPrimariesText),
			tsig_name: secTsigName.trim(),
			tsig_algorithm: secTsigAlgorithm || 'hmac-sha256',
			refresh_interval_seconds: Math.max(60, Number(secRefreshSeconds) || 3600)
		};
		if (secClearTsigSecret) {
			secondary.clear_tsig_secret = true;
		} else if (secTsigSecret.trim()) {
			secondary.tsig_secret = secTsigSecret.trim();
		}

		const transfer: TransferConfigWire = {
			enabled: xferEnabled,
			allowed_cidrs: splitLinesOrCommas(xferCidrsText),
			tsig_name: xferTsigName.trim(),
			tsig_algorithm: xferTsigAlgorithm || 'hmac-sha256'
		};
		if (xferClearTsigSecret) {
			transfer.clear_tsig_secret = true;
		} else if (xferTsigSecret.trim()) {
			transfer.tsig_secret = xferTsigSecret.trim();
		}

		return {
			forward_rules: forwardRules
				.filter((r) => splitLinesOrCommas(r.upstreamsText).length > 0)
				.map((r) => ({
					subzone: r.subzone.trim(),
					upstream_servers: splitLinesOrCommas(r.upstreamsText),
					max_cache_ttl_seconds: Math.max(0, Number(r.maxCacheTtlSeconds) || 0),
					forward_edns_ecs: r.forwardEdnsEcs,
					pass_dnssec: r.passDnssec,
					enabled: r.enabled
				})),
			secondary,
			transfer
		};
	}

	function applyFromZone(z: ExtendedDNSZone) {
		forwardRules = (z.forward_rules ?? []).map((r) =>
			makeForwardRule({
				subzone: r.subzone ?? '',
				upstreamsText: joinLines(r.upstream_servers),
				maxCacheTtlSeconds: r.max_cache_ttl_seconds ?? 300,
				forwardEdnsEcs: r.forward_edns_ecs ?? true,
				passDnssec: r.pass_dnssec ?? true,
				enabled: r.enabled !== false
			})
		);

		const sec = z.secondary;
		secEnabled = Boolean(sec?.enabled);
		secPrimariesText = joinLines(sec?.primary_servers);
		secRefreshSeconds = sec?.refresh_interval_seconds || 3600;
		secTsigName = sec?.tsig_name ?? '';
		secTsigAlgorithm = sec?.tsig_algorithm || 'hmac-sha256';
		secHasTsigSecret = Boolean(sec?.has_tsig_secret);
		secTsigSecret = '';
		secClearTsigSecret = false;

		const xfer = z.transfer;
		xferEnabled = Boolean(xfer?.enabled);
		xferCidrsText = joinLines(xfer?.allowed_cidrs);
		xferTsigName = xfer?.tsig_name ?? '';
		xferTsigAlgorithm = xfer?.tsig_algorithm || 'hmac-sha256';
		xferHasTsigSecret = Boolean(xfer?.has_tsig_secret);
		xferTsigSecret = '';
		xferClearTsigSecret = false;

		initialSnapshot = JSON.stringify(buildPayload());
	}

	let lastZoneKey = '';
	$effect(() => {
		const key = `${zone.zone}|${zone.serial ?? 0}|${JSON.stringify(zone.forward_rules ?? [])}|${JSON.stringify(zone.secondary ?? null)}|${JSON.stringify(zone.transfer ?? null)}`;
		if (key !== lastZoneKey) {
			lastZoneKey = key;
			untrack(() => applyFromZone(zone));
		}
	});

	let dirty = $derived(
		initialSnapshot !== '' && JSON.stringify(buildPayload()) !== initialSnapshot
	);

	$effect(() => {
		onDirtyChange?.(dirty);
	});

	function addForwardRule() {
		forwardRules = [...forwardRules, makeForwardRule()];
	}

	function removeForwardRule(id: number) {
		forwardRules = forwardRules.filter((r) => r._id !== id);
	}

	async function handleSave() {
		saving = true;
		try {
			const updated = await api.patch<ExtendedDNSZone>(
				`/api/v1/dns/zones/${enc(zone.zone)}`,
				buildPayload()
			);
			applyFromZone(updated);
			onZoneUpdated(updated);
			toastStore.success(`Saved forwarding & transfer settings for "${zone.zone}".`);
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to save forwarding & transfer settings'
			);
		} finally {
			saving = false;
		}
	}

	async function handleSyncNow() {
		syncing = true;
		try {
			const res = await api.post<{ status: string; serial?: number; record_count?: number }>(
				`/api/v1/dns/zones/${enc(zone.zone)}/sync`
			);
			toastStore.success(
				`Synced "${zone.zone}" from primary (SOA #${res.serial ?? '—'}, ${res.record_count ?? 0} records).`
			);
			onSynced?.();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Secondary zone sync failed');
		} finally {
			syncing = false;
		}
	}
</script>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h2 class="text-sm font-semibold">Forwarding &amp; Zone Transfers</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Forward subzones to external authoritative nameservers, mirror zones as a secondary via AXFR/IXFR + NOTIFY, or serve outbound AXFR transfers.
			</p>
		</div>
		{#if authStore.isAdmin}
			<button
				type="button"
				class="btn btn-sm btn-primary"
				disabled={saving || !dirty}
				onclick={handleSave}
			>
				<Save class="h-3.5 w-3.5" />
				{saving ? 'Saving…' : 'Save Changes'}
			</button>
		{/if}
	</div>

	<!-- Card 1: Subzone Forwarding (Passthrough NS) -->
	<div class="card">
		<div class="card-header">
			<div>
				<h3 class="flex items-center gap-2 text-sm font-semibold">
					<GitBranch class="h-4 w-4" />
					Subzone Forwarding (Passthrough NS)
				</h3>
				<p class="text-xs" style="color: var(--text-muted);">
					Forward queries for a subdomain (or the entire zone) to external or internal upstream DNS servers with optional caching and EDNS Client Subnet forwarding.
				</p>
			</div>
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-sm btn-secondary" onclick={addForwardRule}>
					<Plus class="h-3.5 w-3.5" />
					Add Forwarding Rule
				</button>
			{/if}
		</div>
		<div class="card-body space-y-3">
			{#if forwardRules.length === 0}
				<p class="text-xs" style="color: var(--text-muted);">
					No forwarding rules configured. All queries for <code class="font-mono">{zone.zone}</code> are answered directly from local Raft records.
				</p>
			{:else}
				{#each forwardRules as rule (rule._id)}
					<div
						class="space-y-3 rounded-lg border p-3.5"
						style="border-color: var(--border); background: var(--bg-raised);"
					>
						<div class="flex flex-wrap items-center justify-between gap-2">
							<ToggleSwitch
								id="fwd-en-{rule._id}"
								label="Rule Enabled"
								compact
								disabled={!authStore.isAdmin}
								bind:checked={rule.enabled}
							/>
							{#if authStore.isAdmin}
								<button
									type="button"
									class="btn btn-sm btn-danger-ghost"
									aria-label="Remove forwarding rule"
									onclick={() => removeForwardRule(rule._id)}
								>
									<Trash2 class="h-3.5 w-3.5" />
									Remove
								</button>
							{/if}
						</div>

						<div class="grid grid-cols-1 gap-4 sm:grid-cols-12">
							<div class="sm:col-span-4">
								<label class="label" for="fwd-sub-{rule._id}">Subzone Label</label>
								<input
									id="fwd-sub-{rule._id}"
									class="input font-mono text-xs"
									placeholder="corp (blank = entire zone)"
									disabled={!authStore.isAdmin}
									bind:value={rule.subzone}
								/>
								<p class="field-hint">
									Matches <code class="font-mono">{rule.subzone.trim() ? `${rule.subzone.trim()}.${zone.zone}` : zone.zone}</code>.
								</p>
							</div>
							<div class="sm:col-span-5">
								<label class="label" for="fwd-up-{rule._id}">Upstream Resolvers (IP:port)</label>
								<textarea
									id="fwd-up-{rule._id}"
									rows="2"
									class="textarea font-mono text-xs"
									placeholder="192.0.2.53:53&#10;2001:db8::53:53"
									disabled={!authStore.isAdmin}
									bind:value={rule.upstreamsText}
								></textarea>
							</div>
							<div class="sm:col-span-3">
								<DurationInput
									id="fwd-ttl-{rule._id}"
									label="Max Cache TTL"
									defaultUnit="m"
									min={0}
									disabled={!authStore.isAdmin}
									bind:value={rule.maxCacheTtlSeconds}
								/>
							</div>
						</div>

						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<ToggleSwitch
								id="fwd-ecs-{rule._id}"
								label="Forward EDNS Client Subnet (ECS)"
								description="Pass client subnet hints to upstream nameservers."
								compact
								disabled={!authStore.isAdmin}
								bind:checked={rule.forwardEdnsEcs}
							/>
							<ToggleSwitch
								id="fwd-dnssec-{rule._id}"
								label="Pass Through DNSSEC Records (DO)"
								description="Preserve upstream RRSIG and DNSKEY records in responses."
								compact
								disabled={!authStore.isAdmin}
								bind:checked={rule.passDnssec}
							/>
						</div>
					</div>
				{/each}
			{/if}
		</div>
	</div>

	<!-- Card 2: Inbound Secondary Sync (AXFR/IXFR + NOTIFY) -->
	<div class="card">
		<div class="card-header">
			<div>
				<h3 class="flex items-center gap-2 text-sm font-semibold">
					<ArrowDownToLine class="h-4 w-4" />
					Inbound Secondary Sync (AXFR/IXFR + NOTIFY)
				</h3>
				<p class="text-xs" style="color: var(--text-muted);">
					Mirror this zone automatically from an external primary nameserver via AXFR/IXFR transfers and live DNS NOTIFY packets on port 53.
				</p>
			</div>
			{#if authStore.isAdmin && secEnabled}
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					disabled={syncing || dirty}
					title={dirty ? 'Save pending changes before triggering a manual sync' : 'Trigger immediate AXFR/IXFR sync'}
					onclick={handleSyncNow}
				>
					<RefreshCw class="h-3.5 w-3.5 {syncing ? 'animate-spin' : ''}" />
					{syncing ? 'Syncing…' : 'Sync Now'}
				</button>
			{/if}
		</div>
		<div class="card-body space-y-4">
			<ToggleSwitch
				id="sec-enabled"
				label="Enable Inbound Secondary Mirroring"
				description="Pull authoritative records from the primary server(s) below and replicate them across the cluster."
				disabled={!authStore.isAdmin}
				bind:checked={secEnabled}
			/>

			{#if zone.secondary?.last_sync_at || zone.secondary?.last_sync_error}
				<div
					class="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3.5 py-2.5 text-xs"
					style={zone.secondary?.last_sync_error
						? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
						: 'background: var(--bg-raised); border-color: var(--border);'}
				>
					<div class="flex items-center gap-2">
						{#if zone.secondary?.last_sync_error}
							<AlertTriangle class="h-4 w-4 shrink-0" />
							<span><strong>Last sync failed:</strong> {zone.secondary.last_sync_error}</span>
						{:else}
							<CheckCircle2 class="h-4 w-4 shrink-0" style="color: var(--success-text);" />
							<span>
								Last synced <strong>{formatDateTime(zone.secondary?.last_sync_at)}</strong>
								{#if zone.secondary?.last_sync_serial}
									· Serial <code class="font-mono">#{zone.secondary.last_sync_serial}</code>
								{/if}
							</span>
						{/if}
					</div>
				</div>
			{/if}

			{#if secEnabled}
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="sec-primaries">Primary Nameserver(s) (IP:port)</label>
						<textarea
							id="sec-primaries"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="192.0.2.53:53&#10;2001:db8::53:53"
							disabled={!authStore.isAdmin}
							bind:value={secPrimariesText}
						></textarea>
						<p class="field-hint">Port defaults to 53 if omitted. NOTIFY packets from these IPs trigger immediate sync.</p>
					</div>
					<div>
						<DurationInput
							id="sec-refresh"
							label="Sync Refresh Interval"
							defaultUnit="h"
							min={60}
							hint="Fallback polling interval when no NOTIFY is received."
							disabled={!authStore.isAdmin}
							bind:value={secRefreshSeconds}
						/>
					</div>
				</div>

				<!-- Write-only TSIG Secret for Secondary -->
				<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-xs font-semibold">Optional TSIG Authentication</span>
						{#if secHasTsigSecret && !secClearTsigSecret}
							<Badge variant="success">
								<Lock class="h-3 w-3" />
								Configured — enter new value to rotate
							</Badge>
						{:else if secClearTsigSecret}
							<Badge variant="warning">Will be cleared on save</Badge>
						{/if}
					</div>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div>
							<label class="label" for="sec-tsig-name">TSIG Key Name</label>
							<input
								id="sec-tsig-name"
								class="input font-mono text-xs"
								placeholder="axfr-key.example.com."
								disabled={!authStore.isAdmin}
								bind:value={secTsigName}
							/>
						</div>
						<div>
							<label class="label" for="sec-tsig-alg">TSIG Algorithm</label>
							<FilterableSelect
								id="sec-tsig-alg"
								size="sm"
								options={TSIG_ALGO_OPTIONS}
								disabled={!authStore.isAdmin}
								bind:value={secTsigAlgorithm}
							/>
						</div>
					</div>
					<div>
						<label class="label" for="sec-tsig-secret">TSIG Secret (Base64)</label>
						<input
							id="sec-tsig-secret"
							type="password"
							autocomplete="new-password"
							class="input font-mono text-xs"
							disabled={!authStore.isAdmin || secClearTsigSecret}
							placeholder={secHasTsigSecret
								? 'Leave blank to keep existing TSIG secret, or enter new Base64 key…'
								: 'Base64-encoded shared TSIG secret'}
							bind:value={secTsigSecret}
						/>
					</div>
					{#if authStore.isAdmin && secHasTsigSecret}
						<ToggleSwitch
							id="sec-clear-tsig"
							label="Clear Stored TSIG Secret"
							compact
							tone="danger"
							bind:checked={secClearTsigSecret}
							onchange={(v) => {
								if (v) secTsigSecret = '';
							}}
						/>
					{/if}
				</div>
			{/if}
		</div>
	</div>

	<!-- Card 3: Outbound Zone Transfers (AXFR) -->
	<div class="card">
		<div class="card-header">
			<div>
				<h3 class="flex items-center gap-2 text-sm font-semibold">
					<ArrowUpFromLine class="h-4 w-4" />
					Outbound Zone Transfers (AXFR)
				</h3>
				<p class="text-xs" style="color: var(--text-muted);">
					Allow external secondary nameservers to transfer this zone over TCP port 53, gated by IP/CIDR allowlist and optional TSIG authentication.
				</p>
			</div>
		</div>
		<div class="card-body space-y-4">
			<ToggleSwitch
				id="xfer-enabled"
				label="Allow Outbound AXFR Zone Transfers"
				description="Serve full zone transfers to authorized secondary IPs or TSIG-signed clients."
				disabled={!authStore.isAdmin}
				bind:checked={xferEnabled}
			/>

			{#if xferEnabled}
				<div>
					<label class="label" for="xfer-cidrs">Allowed Secondary IPs / CIDRs</label>
					<textarea
						id="xfer-cidrs"
						rows="3"
						class="textarea font-mono text-xs"
						placeholder="198.51.100.10/32&#10;2001:db8:1::/48"
						disabled={!authStore.isAdmin}
						bind:value={xferCidrsText}
					></textarea>
					<p class="field-hint">One IPv4/IPv6 address or CIDR per line or comma-separated.</p>
				</div>

				<!-- Write-only TSIG Secret for Outbound AXFR -->
				<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-xs font-semibold">Optional TSIG Authentication</span>
						{#if xferHasTsigSecret && !xferClearTsigSecret}
							<Badge variant="success">
								<Lock class="h-3 w-3" />
								Configured — enter new value to rotate
							</Badge>
						{:else if xferClearTsigSecret}
							<Badge variant="warning">Will be cleared on save</Badge>
						{/if}
					</div>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div>
							<label class="label" for="xfer-tsig-name">TSIG Key Name</label>
							<input
								id="xfer-tsig-name"
								class="input font-mono text-xs"
								placeholder="secondary-key.example.com."
								disabled={!authStore.isAdmin}
								bind:value={xferTsigName}
							/>
						</div>
						<div>
							<label class="label" for="xfer-tsig-alg">TSIG Algorithm</label>
							<FilterableSelect
								id="xfer-tsig-alg"
								size="sm"
								options={TSIG_ALGO_OPTIONS}
								disabled={!authStore.isAdmin}
								bind:value={xferTsigAlgorithm}
							/>
						</div>
					</div>
					<div>
						<label class="label" for="xfer-tsig-secret">TSIG Secret (Base64)</label>
						<input
							id="xfer-tsig-secret"
							type="password"
							autocomplete="new-password"
							class="input font-mono text-xs"
							disabled={!authStore.isAdmin || xferClearTsigSecret}
							placeholder={xferHasTsigSecret
								? 'Leave blank to keep existing TSIG secret, or enter new Base64 key…'
								: 'Base64-encoded shared TSIG secret'}
							bind:value={xferTsigSecret}
						/>
					</div>
					{#if authStore.isAdmin && xferHasTsigSecret}
						<ToggleSwitch
							id="xfer-clear-tsig"
							label="Clear Stored TSIG Secret"
							compact
							tone="danger"
							bind:checked={xferClearTsigSecret}
							onchange={(v) => {
								if (v) xferTsigSecret = '';
							}}
						/>
					{/if}
				</div>
			{/if}
		</div>
	</div>

	<DirtyGuard
		{dirty}
		{saving}
		message="You have unsaved forwarding or zone transfer changes."
		onSave={handleSave}
		onReset={() => applyFromZone(zone)}
	/>
</div>
