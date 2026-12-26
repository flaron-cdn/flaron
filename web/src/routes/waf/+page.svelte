<script lang="ts">
	import { onMount } from 'svelte';
	import { ShieldAlert, Save, RefreshCw, Plus, Trash2 } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import {
		Badge,
		ByteInput,
		CodeEditor,
		CollapsibleSection,
		DirtyGuard,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		ToggleSwitch
	} from '$lib/components';
	import type { SectionTabItem, SelectOption } from '$lib/components';
	import type { DomainConfig, WAFExclusion } from '$lib/types';

	interface WAFWireConfig {
		global_enabled: boolean;
		default_paranoia_level: number;
		default_max_body_bytes?: number;
		exclusions: WAFExclusion[];
		custom_rules: string[] | string;
	}

	interface EditableExclusion {
		domain: string;
		ruleIdsText: string;
		reason: string;
	}

	const PARANOIA_OPTIONS: SelectOption[] = [
		{
			value: '1',
			label: 'Level 1 — Standard (Recommended)',
			description: 'Blocks SQLi, XSS, and common exploits with minimal false positives.'
		},
		{
			value: '2',
			label: 'Level 2 — Moderate',
			description: 'Adds stricter encoding and anomaly checks; test in Detection Only first.'
		},
		{
			value: '3',
			label: 'Level 3 — Strict',
			description: 'Aggressive payload inspection suited for high-risk endpoints.'
		},
		{
			value: '4',
			label: 'Level 4 — Maximum',
			description: 'Strictest OWASP CRS ruleset; expect to add site-specific exclusions.'
		}
	];

	const SECURITY_TABS: SectionTabItem[] = [
		{ id: 'security', label: 'Threats & Bot Defense', href: '/security' },
		{ id: 'profiles', label: 'Shield Profiles', href: '/security/profiles' },
		{ id: 'waf', label: 'Global Firewall (WAF)', href: '/waf' },
		{ id: 'tor', label: 'Tor & Onion Services', href: '/tor' }
	];

	let loading = $state(true);
	let saving = $state(false);
	let reloading = $state(false);
	let customRulesOpen = $state(false);

	let domains = $state<DomainConfig[]>([]);
	let globalEnabled = $state(false);
	let defaultParanoiaStr = $state('1');
	let defaultMaxBodyBytes = $state(0);
	let exclusions = $state<EditableExclusion[]>([]);
	let customRulesText = $state('');

	let originalWire = $state<WAFWireConfig | null>(null);
	let initialSnapshot = $state('');

	let domainOptions = $derived<SelectOption[]>([
		{ value: '*', label: '* (All Sites)', description: 'Apply exclusion across every domain' },
		...domains.map((d) => ({ value: d.domain, label: d.domain }))
	]);

	function parseRuleIds(raw: string): number[] {
		return raw
			.split(/[\s,]+/)
			.map((s) => parseInt(s.trim(), 10))
			.filter((n) => Number.isFinite(n) && n > 0);
	}

	function parseCustomRules(raw: string): string[] {
		return raw
			.split('\n')
			.map((l) => l.trimEnd())
			.filter((l) => l.trim().length > 0);
	}

	function buildPayload() {
		return {
			global_enabled: globalEnabled,
			default_paranoia_level: Number(defaultParanoiaStr) || 1,
			default_max_body_bytes: Math.max(0, Number(defaultMaxBodyBytes) || 0),
			exclusions: exclusions
				.filter((e) => e.domain.trim() !== '')
				.map((e) => ({
					domain: e.domain.trim(),
					rule_ids: parseRuleIds(e.ruleIdsText),
					reason: e.reason.trim()
				})),
			custom_rules: parseCustomRules(customRulesText)
		};
	}

	let dirty = $derived(initialSnapshot !== '' && JSON.stringify(buildPayload()) !== initialSnapshot);
	let customRuleCount = $derived(parseCustomRules(customRulesText).length);

	function applyConfig(cfg: WAFWireConfig) {
		originalWire = cfg;
		globalEnabled = Boolean(cfg.global_enabled);
		defaultParanoiaStr = String(cfg.default_paranoia_level || 1);
		defaultMaxBodyBytes = cfg.default_max_body_bytes ?? 0;
		exclusions = (cfg.exclusions ?? []).map((e) => ({
			domain: e.domain ?? '',
			ruleIdsText: (e.rule_ids ?? []).join(', '),
			reason: e.reason ?? ''
		}));
		customRulesText = Array.isArray(cfg.custom_rules)
			? cfg.custom_rules.join('\n')
			: (cfg.custom_rules ?? '');
		customRulesOpen = parseCustomRules(customRulesText).length > 0;
		initialSnapshot = JSON.stringify(buildPayload());
	}

	async function loadWAF() {
		loading = true;
		try {
			const [cfg, domList] = await Promise.all([
				api.get<WAFWireConfig>('/api/v1/waf'),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[])
			]);
			domains = domList ?? [];
			applyConfig(cfg);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load firewall settings');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadWAF();
	});

	function addExclusion() {
		exclusions = [...exclusions, { domain: '*', ruleIdsText: '', reason: '' }];
	}

	function removeExclusion(index: number) {
		exclusions = exclusions.filter((_, i) => i !== index);
	}

	async function handleSave(alsoReload = false) {
		saving = true;
		try {
			const updated = await api.put<WAFWireConfig>('/api/v1/waf', buildPayload());
			applyConfig(updated);
			if (alsoReload) {
				try {
					await api.post('/api/v1/waf/reload');
					toastStore.success('Firewall settings saved and rule engine reloaded live.');
				} catch {
					toastStore.success('Firewall settings saved (reload skipped).');
				}
			} else {
				toastStore.success('Firewall settings saved and replicated.');
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save firewall settings');
		} finally {
			saving = false;
		}
	}

	async function handleReload() {
		reloading = true;
		try {
			await api.post('/api/v1/waf/reload');
			toastStore.success('Firewall rule engine reloaded live.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Firewall reload failed');
		} finally {
			reloading = false;
		}
	}
</script>

<svelte:head>
	<title>Global Firewall (WAF) · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Security Center"
		subtitle="Blocks SQL injection, XSS, and exploit payloads across your fleet using OWASP rules."
	>
		{#snippet badges()}
			{#if !loading}
				<Badge variant={globalEnabled ? 'success' : 'neutral'} dot>
					{globalEnabled ? 'Firewall Active' : 'Firewall Off'}
				</Badge>
				<Badge variant="neutral">Cluster-Wide</Badge>
			{/if}
		{/snippet}
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-secondary" disabled={reloading} onclick={handleReload}>
					<RefreshCw class="h-4 w-4 {reloading ? 'animate-spin' : ''}" />
					{reloading ? 'Reloading…' : 'Reload WAF'}
				</button>
				<button
					type="button"
					class="btn btn-primary"
					disabled={saving || !dirty}
					onclick={() => handleSave(true)}
				>
					<Save class="h-4 w-4" />
					{saving ? 'Saving…' : 'Save & Reload'}
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={SECURITY_TABS} activeId="waf" ariaLabel="Security Center navigation" />

	{#if loading}
		<div class="card p-6">
			<div class="h-48 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else}
		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold">
					<ShieldAlert class="h-4 w-4" />
					Global Firewall Defaults
				</h2>
			</div>
			<div class="card-body space-y-5">
				<div class="grid grid-cols-1 items-start gap-6 sm:grid-cols-2">
					<ToggleSwitch
						id="waf-global-enabled"
						label="Enable Global Firewall (WAF)"
						description="Master switch for OWASP Core Rule Set inspection across all sites with WAF turned on."
						disabled={!authStore.isAdmin}
						bind:checked={globalEnabled}
					/>

					<div>
						<label class="label" for="waf-paranoia">Default Sensitivity Level (1–4)</label>
						<FilterableSelect
							id="waf-paranoia"
							options={PARANOIA_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={defaultParanoiaStr}
						/>
						<p class="field-hint">
							Individual sites can inherit this level, override it, or run in Detection Only mode.
						</p>
					</div>
				</div>

				<div class="border-t pt-4" style="border-color: var(--border);">
					<div class="max-w-md">
						<ByteInput
							id="waf-max-body"
							label="Default WAF Body Inspection Limit"
							defaultUnit="MiB"
							allowZeroDefault
							hint="Independent of proxy max request size. 0 = default (50 MiB); individual sites can override under Sites → WAF."
							disabled={!authStore.isAdmin}
							bind:value={defaultMaxBodyBytes}
						/>
					</div>
				</div>
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold">Rule Exclusions ({exclusions.length})</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Bypass specific OWASP rule IDs on a site (or across all sites) to resolve false positives.
					</p>
				</div>
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-sm btn-secondary" onclick={addExclusion}>
						<Plus class="h-3.5 w-3.5" />
						Add Exclusion
					</button>
				{/if}
			</div>
			<div class="card-body space-y-3">
				{#if exclusions.length === 0}
					<p class="text-sm" style="color: var(--text-muted);">
						No rule exclusions configured. Add an exclusion if legitimate traffic triggers a specific OWASP rule ID.
					</p>
				{:else}
					{#each exclusions as excl, i (i)}
						<div
							class="grid grid-cols-1 items-start gap-3 rounded-lg border p-3 md:grid-cols-12"
							style="border-color: var(--border); background: var(--bg-raised);"
						>
							<div class="md:col-span-4">
								<label class="label" for="waf-excl-domain-{i}">Site / Domain</label>
								<FilterableSelect
									id="waf-excl-domain-{i}"
									size="sm"
									mono
									allowCustom
									customLabel="Use custom domain"
									placeholder="Select site or *"
									options={domainOptions}
									disabled={!authStore.isAdmin}
									bind:value={excl.domain}
								/>
							</div>
							<div class="md:col-span-3">
								<label class="label" for="waf-excl-rules-{i}">Rule IDs</label>
								<input
									id="waf-excl-rules-{i}"
									class="input font-mono text-xs"
									placeholder="941100, 942100"
									disabled={!authStore.isAdmin}
									bind:value={excl.ruleIdsText}
								/>
							</div>
							<div class="md:col-span-4">
								<label class="label" for="waf-excl-reason-{i}">Reason</label>
								<input
									id="waf-excl-reason-{i}"
									class="input text-xs"
									placeholder="False positive on webhook JSON"
									disabled={!authStore.isAdmin}
									bind:value={excl.reason}
								/>
							</div>
							<div class="flex items-end justify-end pt-6 md:col-span-1">
								{#if authStore.isAdmin}
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost"
										aria-label="Remove exclusion row {i + 1}"
										onclick={() => removeExclusion(i)}
									>
										<Trash2 class="h-4 w-4" />
									</button>
								{/if}
							</div>
						</div>
					{/each}
				{/if}
			</div>
		</div>

		<CollapsibleSection
			title="Custom SecLang Directives (Expert)"
			subtitle="Append custom ModSecurity / Coraza SecRule lines to the global firewall ruleset (site-scoped custom rules can also be added under Sites → WAF)."
			summary={customRuleCount > 0 ? `${customRuleCount} directive(s)` : 'None'}
			summaryTone={customRuleCount > 0 ? 'primary' : 'neutral'}
			bind:open={customRulesOpen}
		>
			<CodeEditor
				id="waf-custom-rules"
				label="Custom Rules"
				language="seclang"
				rows={10}
				readonly={!authStore.isAdmin}
				placeholder={`SecRule REQUEST_URI "@beginsWith /internal-debug" "id:100001,phase:1,deny,status:403,msg:'Blocked internal path'"`}
				hint="Click Save & Reload to activate custom rules immediately without restarting edge nodes."
				bind:value={customRulesText}
			/>
		</CollapsibleSection>

		<DirtyGuard
			{dirty}
			{saving}
			onSave={() => handleSave(true)}
			onReset={() => originalWire && applyConfig(originalWire)}
		/>
	{/if}
</div>
