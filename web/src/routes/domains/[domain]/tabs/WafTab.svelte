<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Save, ExternalLink, ShieldCheck, Plus } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CodeEditor,
		CollapsibleSection,
		DirtyGuard,
		FilterableSelect,
		ToggleSwitch,
		type SelectOption
	} from '$lib/components';
	import type { DomainConfig, WAFConfig } from '$lib/types';

	interface Props {
		domain: DomainConfig;
		onSaved: (updated: DomainConfig) => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { domain, onSaved, onDirtyChange }: Props = $props();

	let wafEnabled = $state(false);
	let wafParanoia = $state('0');
	let wafDetectOnly = $state(false);
	let wafMaxBodyBytes = $state(0);
	let wafBodyLimitAction = $state('reject');
	let wafBodyBypassText = $state('');
	let wafCustomRulesText = $state('');
	let customRulesOpen = $state(false);
	let saving = $state(false);
	let globalWaf = $state<WAFConfig | null>(null);
	let initialSnap = $state('');

	const BODY_LIMIT_ACTION_OPTIONS: SelectOption[] = [
		{
			value: 'reject',
			label: 'Reject with 413 (Default)',
			description: 'Blocks requests larger than the WAF inspection limit.'
		},
		{
			value: 'skip',
			label: 'Skip body inspection and stream',
			description: 'Streams oversized uploads straight to origin (still bounded by Site Max Body Size).'
		}
	];

	// Inline quick exclusion creator for admins
	let showAddExcl = $state(false);
	let exclRuleIds = $state('');
	let exclReason = $state('');
	let addingExcl = $state(false);

	const SENSITIVITY_OPTIONS: SelectOption[] = [
		{
			value: '0',
			label: 'Inherit Cluster Default',
			description: 'Uses the Global Firewall default sensitivity level'
		},
		{
			value: '1',
			label: 'Level 1 — Standard (Recommended)',
			description: 'Blocks common SQLi, XSS, and RCE payloads with minimal false positives'
		},
		{
			value: '2',
			label: 'Level 2 — Strict',
			description: 'Adds stricter protocol and header inspection'
		},
		{
			value: '3',
			label: 'Level 3 — High Sensitivity',
			description: 'May require rule exclusions for rich-text editors or webhooks'
		},
		{
			value: '4',
			label: 'Level 4 — Maximum',
			description: 'Tightest OWASP CRS ruleset — test in Log-Only mode first'
		}
	];

	function parseCustomRulesLines(text: string): string[] {
		return text
			.split('\n')
			.map((l) => l.trim())
			.filter((l) => l.length > 0);
	}

	function snap(): string {
		return JSON.stringify({
			wafEnabled,
			wafParanoia: Number(wafParanoia) || 0,
			wafDetectOnly,
			wafMaxBodyBytes: Number(wafMaxBodyBytes) || 0,
			wafBodyLimitAction: wafBodyLimitAction === 'skip' ? 'skip' : 'reject',
			wafBodyBypassPrefixes: parseCustomRulesLines(wafBodyBypassText),
			wafCustomRules: parseCustomRulesLines(wafCustomRulesText)
		});
	}

	function hydrate(d: DomainConfig) {
		wafEnabled = Boolean(d.waf_enabled);
		wafParanoia = String(d.waf_paranoia_level ?? 0);
		wafDetectOnly = Boolean(d.waf_detection_only);
		wafMaxBodyBytes = d.waf_max_body_bytes ?? 0;
		wafBodyLimitAction = d.waf_body_limit_action === 'skip' ? 'skip' : 'reject';
		wafBodyBypassText = joinLines(d.waf_body_bypass_prefixes);
		wafCustomRulesText = joinLines(d.waf_custom_rules);
		initialSnap = snap();
	}

	$effect(() => {
		const d = domain;
		untrack(() => hydrate(d));
	});

	let dirty = $derived(initialSnap !== '' && snap() !== initialSnap);
	$effect(() => {
		onDirtyChange?.(dirty);
	});

	async function loadGlobalWaf() {
		if (!authStore.isAdmin) return;
		try {
			globalWaf = await api.get<WAFConfig>('/api/v1/waf');
		} catch {
			// non-fatal
		}
	}

	onMount(() => {
		loadGlobalWaf();
	});

	let matchingExclusions = $derived(
		(globalWaf?.exclusions ?? []).filter(
			(ex) => ex.domain === '*' || ex.domain.toLowerCase() === domain.domain.toLowerCase()
		)
	);

	let customRulesCount = $derived(parseCustomRulesLines(wafCustomRulesText).length);

	async function save() {
		saving = true;
		try {
			const payload: Record<string, unknown> = {
				...domain,
				waf_enabled: wafEnabled,
				waf_paranoia_level: Number(wafParanoia) || 0,
				waf_detection_only: wafDetectOnly,
				waf_max_body_bytes: Number(wafMaxBodyBytes) || 0,
				waf_body_limit_action: wafBodyLimitAction === 'skip' ? 'skip' : 'reject',
				waf_body_bypass_prefixes: parseCustomRulesLines(wafBodyBypassText)
			};
			if (authStore.isAdmin) {
				payload.waf_custom_rules = parseCustomRulesLines(wafCustomRulesText);
			}
			const updated = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, payload);
			toastStore.success('Firewall (WAF) settings saved.');
			onSaved(updated);
			initialSnap = snap();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save Firewall settings.');
		} finally {
			saving = false;
		}
	}

	async function addExclusion(e: SubmitEvent) {
		e.preventDefault();
		if (!globalWaf) return;
		const ids = splitLinesOrCommas(exclRuleIds)
			.map((s) => Number(s))
			.filter((n) => Number.isInteger(n) && n > 0);
		if (ids.length === 0) {
			toastStore.error('Enter at least one numeric OWASP rule ID (e.g. 942100).');
			return;
		}
		addingExcl = true;
		try {
			const nextExclusions = [
				...(globalWaf.exclusions ?? []),
				{
					domain: domain.domain,
					rule_ids: ids,
					reason: exclReason.trim() || `Exclusion for ${domain.domain}`
				}
			];
			globalWaf = await api.put<WAFConfig>('/api/v1/waf', {
				...globalWaf,
				exclusions: nextExclusions
			});
			exclRuleIds = '';
			exclReason = '';
			showAddExcl = false;
			toastStore.success(`Added Firewall exclusion for ${domain.domain}.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to add rule exclusion.');
		} finally {
			addingExcl = false;
		}
	}
</script>

<div class="space-y-5">
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<ShieldCheck class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Firewall (WAF) Protection</span>
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Blocks SQL injection, XSS, and common exploit payloads using OWASP Core Rule Set for
					<span class="font-mono">{domain.domain}</span>.
				</p>
			</div>
			<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
				<Save class="h-3.5 w-3.5" />
				<span>{saving ? 'Saving…' : 'Save Firewall'}</span>
			</button>
		</div>

		<div class="card-body space-y-4">
			<div
				class="grid grid-cols-1 gap-4 rounded-xl border p-4 sm:grid-cols-2"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				<ToggleSwitch
					bind:checked={wafEnabled}
					tone="success"
					label="Enable Firewall (WAF)"
					description="Inspect incoming HTTP requests for malicious payloads."
				/>
				<ToggleSwitch
					bind:checked={wafDetectOnly}
					disabled={!wafEnabled}
					label="Log-Only Mode (Detection Only)"
					description="Record rule matches in Security Events without blocking visitors."
				/>
			</div>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 {!wafEnabled ? 'opacity-55' : ''}">
				<div>
					<label class="label" for="dwaf-paranoia">Sensitivity Level</label>
					<FilterableSelect
						id="dwaf-paranoia"
						disabled={!wafEnabled}
						bind:value={wafParanoia}
						options={SENSITIVITY_OPTIONS}
					/>
					{#if wafParanoia === '0' && globalWaf}
						<p class="field-hint">
							Currently inheriting Global Firewall default: Level {globalWaf.default_paranoia_level || 1}.
						</p>
					{/if}
				</div>

				<ByteInput
					id="dwaf-max-body"
					label="WAF Request Body Inspection Cap"
					bind:value={wafMaxBodyBytes}
					defaultUnit="MiB"
					disabled={!wafEnabled}
					hint="0 inherits Global WAF default (independent of proxy upload limit)"
				/>
			</div>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 {!wafEnabled ? 'opacity-55' : ''}">
				<div>
					<label class="label" for="dwaf-limit-action">When Body Exceeds Inspection Limit</label>
					<FilterableSelect
						id="dwaf-limit-action"
						disabled={!wafEnabled}
						bind:value={wafBodyLimitAction}
						options={BODY_LIMIT_ACTION_OPTIONS}
					/>
					<p class="field-hint">
						Use <code class="font-mono">Skip</code> for media or encrypted upload sites so large files stream straight to the origin.
					</p>
				</div>

				<div>
					<label class="label" for="dwaf-bypass-prefixes">Bypass Body Inspection (Path Prefixes)</label>
					<textarea
						id="dwaf-bypass-prefixes"
						class="textarea font-mono text-xs"
						rows="3"
						disabled={!wafEnabled}
						placeholder={`/_matrix/media\n/_matrix/client/v1/media`}
						bind:value={wafBodyBypassText}
					></textarea>
					<p class="field-hint">
						One prefix per line. Header and URI rules still run; binary uploads stream directly to origin.
					</p>
				</div>
			</div>
		</div>
	</div>

	<!-- Per-Domain Custom SecLang Rules (Admin-only) -->
	{#if authStore.isAdmin}
		<CollapsibleSection
			title="Per-Domain Custom SecLang Rules (Expert)"
			subtitle="Sandboxed Coraza SecRule directives scoped exclusively to {domain.domain}."
			summary={customRulesCount > 0 ? `${customRulesCount} custom directive line${customRulesCount === 1 ? '' : 's'}` : 'None configured'}
			disabled={!wafEnabled}
			bind:open={customRulesOpen}
		>
			<div class="space-y-3">
				<CodeEditor
					id="dwaf-custom-rules"
					label="Custom SecLang Rules (one directive per line)"
					language="text"
					rows={6}
					maxBytes={65536}
					placeholder={`# Example: block a custom path\nSecRule REQUEST_URI "@beginsWith /internal-debug" "id:100501,phase:1,deny,status:403"`}
					bind:value={wafCustomRulesText}
				/>
				<p class="field-hint">
					File-loading directives (<code class="font-mono">Include</code>, <code class="font-mono">@inspectFile</code>, <code class="font-mono">SecRemoteRules</code>) are blocked for security.
				</p>
			</div>
		</CollapsibleSection>
	{/if}

	<!-- Global Firewall Policy & Matching Exclusions -->
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Global Firewall Policy &amp; Rule Exclusions
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Cluster-wide OWASP rule exclusions applying to this site.
				</p>
			</div>
			{#if authStore.isAdmin}
				<div class="flex items-center gap-2">
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => (showAddExcl = !showAddExcl)}
					>
						<Plus class="h-3.5 w-3.5" />
						<span>Add Exclusion</span>
					</button>
					<a href="/waf" class="btn btn-sm btn-secondary">
						<span>Global Firewall</span>
						<ExternalLink class="h-3.5 w-3.5" />
					</a>
				</div>
			{/if}
		</div>
		<div class="card-body space-y-3 text-xs">
			{#if showAddExcl && authStore.isAdmin}
				<form
					class="grid grid-cols-1 items-end gap-3 rounded-xl border p-3.5 sm:grid-cols-3"
					style="background: var(--bg-raised); border-color: var(--border-strong);"
					onsubmit={addExclusion}
				>
					<div>
						<label class="label text-xs" for="ex-ids">Rule IDs (comma-separated)</label>
						<input
							id="ex-ids"
							type="text"
							class="input font-mono"
							placeholder="942100, 941100"
							bind:value={exclRuleIds}
							required
						/>
					</div>
					<div>
						<label class="label text-xs" for="ex-reason">Reason</label>
						<input
							id="ex-reason"
							type="text"
							class="input"
							placeholder="Allow markdown HTML payloads"
							bind:value={exclReason}
						/>
					</div>
					<div class="flex items-center gap-2">
						<button type="submit" class="btn btn-sm btn-primary flex-1" disabled={addingExcl}>
							{addingExcl ? 'Saving…' : 'Save Exclusion'}
						</button>
						<button type="button" class="btn btn-sm btn-secondary" onclick={() => (showAddExcl = false)}>
							Cancel
						</button>
					</div>
				</form>
			{/if}

			{#if globalWaf}
				<div class="flex flex-wrap items-center gap-2">
					<Badge variant={globalWaf.global_enabled ? 'success' : 'warning'}>
						Global Firewall: {globalWaf.global_enabled ? 'Enabled' : 'Disabled'}
					</Badge>
					<Badge variant="neutral">Default Sensitivity: Level {globalWaf.default_paranoia_level || 1}</Badge>
				</div>
				{#if matchingExclusions.length === 0}
					<p style="color: var(--text-muted);">
						No rule exclusions currently target this site.
					</p>
				{:else}
					<div class="space-y-2">
						{#each matchingExclusions as ex, idx (`${ex.domain}-${idx}`)}
							<div
								class="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2"
								style="background: var(--bg-raised); border-color: var(--border);"
							>
								<div>
									<span class="font-mono font-semibold" style="color: var(--text-primary);">
										{ex.domain}
									</span>
									<span class="ml-2" style="color: var(--text-muted);">
										{ex.reason || 'No reason provided'}
									</span>
								</div>
								<div class="flex flex-wrap gap-1">
									{#each ex.rule_ids ?? [] as rid}
										<Badge variant="neutral" mono>#{rid}</Badge>
									{/each}
								</div>
							</div>
						{/each}
					</div>
				{/if}
			{:else}
				<p style="color: var(--text-muted);">Global Firewall policy details are visible to cluster admins.</p>
			{/if}
		</div>
	</div>

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved Firewall (WAF) changes."
		onSave={save}
		onReset={() => hydrate(domain)}
	/>
</div>
