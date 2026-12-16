<script lang="ts">
	import { onMount } from 'svelte';
	import { ShieldAlert, Save, RefreshCw, Plus, Trash2 } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { Badge, CodeEditor, DirtyGuard } from '$lib/components';
	import type { WAFExclusion } from '$lib/types';

	interface WAFWireConfig {
		global_enabled: boolean;
		default_paranoia_level: number;
		exclusions: WAFExclusion[];
		custom_rules: string[] | string;
	}

	interface EditableExclusion {
		domain: string;
		ruleIdsText: string;
		reason: string;
	}

	let loading = $state(true);
	let saving = $state(false);
	let reloading = $state(false);

	let globalEnabled = $state(false);
	let defaultParanoia = $state(1);
	let exclusions = $state<EditableExclusion[]>([]);
	let customRulesText = $state('');

	let originalWire = $state<WAFWireConfig | null>(null);
	let initialSnapshot = $state('');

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
			default_paranoia_level: Number(defaultParanoia) || 1,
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

	function applyConfig(cfg: WAFWireConfig) {
		originalWire = cfg;
		globalEnabled = Boolean(cfg.global_enabled);
		defaultParanoia = cfg.default_paranoia_level || 1;
		exclusions = (cfg.exclusions ?? []).map((e) => ({
			domain: e.domain ?? '',
			ruleIdsText: (e.rule_ids ?? []).join(', '),
			reason: e.reason ?? ''
		}));
		customRulesText = Array.isArray(cfg.custom_rules)
			? cfg.custom_rules.join('\n')
			: (cfg.custom_rules ?? '');
		initialSnapshot = JSON.stringify(buildPayload());
	}

	async function loadWAF() {
		loading = true;
		try {
			const cfg = await api.get<WAFWireConfig>('/api/v1/waf');
			applyConfig(cfg);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load WAF configuration');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadWAF();
	});

	function addExclusion() {
		exclusions = [...exclusions, { domain: '', ruleIdsText: '', reason: '' }];
	}

	function removeExclusion(index: number) {
		exclusions = exclusions.filter((_, i) => i !== index);
	}

	async function handleSave() {
		saving = true;
		try {
			const payload = buildPayload();
			const updated = await api.put<WAFWireConfig>('/api/v1/waf', payload);
			applyConfig(updated);
			toastStore.success('Global WAF configuration saved and replicated.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save WAF config');
		} finally {
			saving = false;
		}
	}

	async function handleReload() {
		reloading = true;
		try {
			await api.post('/api/v1/waf/reload');
			toastStore.success('WAF rule engine reloaded live.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'WAF reload failed');
		} finally {
			reloading = false;
		}
	}
</script>

<svelte:head>
	<title>Global WAF · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<div class="flex items-center gap-2">
				<h1 class="text-2xl font-bold tracking-tight">Global Web Application Firewall</h1>
				{#if !loading}
					<Badge variant={globalEnabled ? 'success' : 'neutral'} dot>
						{globalEnabled ? 'Enabled' : 'Disabled'}
					</Badge>
				{/if}
			</div>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Configure OWASP CRS default paranoia level, per-domain rule exclusions, and custom SecLang directives.
			</p>
		</div>

		{#if authStore.isAdmin}
			<div class="flex flex-wrap items-center gap-2">
				<button type="button" class="btn btn-secondary" disabled={reloading} onclick={handleReload}>
					<RefreshCw class="h-4 w-4 {reloading ? 'animate-spin' : ''}" />
					{reloading ? 'Reloading…' : 'Reload WAF'}
				</button>
				<button
					type="button"
					class="btn btn-primary"
					disabled={saving || !dirty}
					onclick={handleSave}
				>
					<Save class="h-4 w-4" />
					{saving ? 'Saving…' : 'Save Changes'}
				</button>
			</div>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-48 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else}
		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold">
					<ShieldAlert class="h-4 w-4" />
					Global Defaults
				</h2>
			</div>
			<div class="card-body grid grid-cols-1 gap-6 sm:grid-cols-2">
				<div class="flex items-start gap-3">
					<input
						id="waf-global-enabled"
						type="checkbox"
						class="mt-1"
						disabled={!authStore.isAdmin}
						bind:checked={globalEnabled}
					/>
					<div>
						<label class="label !mb-0 cursor-pointer" for="waf-global-enabled">
							Enable Global WAF Engine
						</label>
						<p class="field-hint">
							Master toggle for Coraza/OWASP CRS inspection across domains with WAF enabled.
						</p>
					</div>
				</div>

				<div>
					<label class="label" for="waf-paranoia">Default Paranoia Level (1–4)</label>
					<select
						id="waf-paranoia"
						class="select"
						disabled={!authStore.isAdmin}
						bind:value={defaultParanoia}
					>
						<option value={1}>Level 1 — Baseline protection (lowest false positives)</option>
						<option value={2}>Level 2 — Moderate inspection</option>
						<option value={3}>Level 3 — Strict inspection</option>
						<option value={4}>Level 4 — Maximum security (high sensitivity)</option>
					</select>
				</div>
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold">Rule Exclusions ({exclusions.length})</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Bypass specific CRS rule IDs for individual domains (or <code>*</code> globally).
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
						No WAF rule exclusions configured.
					</p>
				{:else}
					{#each exclusions as excl, i (i)}
						<div
							class="grid grid-cols-1 items-start gap-3 rounded-lg border p-3 md:grid-cols-12"
							style="border-color: var(--border); background: var(--bg-raised);"
						>
							<div class="md:col-span-3">
								<label class="label" for="waf-excl-domain-{i}">Domain</label>
								<input
									id="waf-excl-domain-{i}"
									class="input font-mono text-xs"
									placeholder="app.example.com or *"
									disabled={!authStore.isAdmin}
									bind:value={excl.domain}
								/>
							</div>
							<div class="md:col-span-4">
								<label class="label" for="waf-excl-rules-{i}">Rule IDs (comma-separated)</label>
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
									placeholder="False positive on rich-text webhook payload"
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

		<div class="card">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold">Custom SecLang Rules</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						One SecRule / SecAction directive per line, appended to the global Coraza ruleset.
					</p>
				</div>
			</div>
			<div class="card-body">
				<CodeEditor
					id="waf-custom-rules"
					label="Custom Directives"
					language="seclang"
					rows={10}
					readonly={!authStore.isAdmin}
					placeholder={`SecRule REQUEST_URI "@beginsWith /internal-debug" "id:100001,phase:1,deny,status:403,msg:'Blocked internal path'"`}
					hint="Click Save Changes, then Reload WAF to apply changes immediately without restarting."
					bind:value={customRulesText}
				/>
			</div>
		</div>

		<DirtyGuard
			{dirty}
			{saving}
			onSave={handleSave}
			onReset={() => originalWire && applyConfig(originalWire)}
		/>
	{/if}
</div>
