<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Save, ExternalLink, ShieldCheck } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { Badge, DirtyGuard } from '$lib/components';
	import type { DomainConfig, WAFConfig } from '$lib/types';

	interface Props {
		domain: DomainConfig;
		onSaved: (updated: DomainConfig) => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { domain, onSaved, onDirtyChange }: Props = $props();

	let wafEnabled = $state(false);
	let wafParanoia = $state(1);
	let wafDetectOnly = $state(false);
	let saving = $state(false);
	let globalWaf = $state<WAFConfig | null>(null);
	let initialSnap = $state('');

	function snap(): string {
		return JSON.stringify({ wafEnabled, wafParanoia: Number(wafParanoia), wafDetectOnly });
	}

	function hydrate(d: DomainConfig) {
		wafEnabled = Boolean(d.waf_enabled);
		wafParanoia = d.waf_paranoia_level || 1;
		wafDetectOnly = Boolean(d.waf_detection_only);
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

	onMount(async () => {
		if (!authStore.isAdmin) return;
		try {
			globalWaf = await api.get<WAFConfig>('/api/v1/waf');
		} catch {
			// non-fatal
		}
	});

	let matchingExclusions = $derived(
		(globalWaf?.exclusions ?? []).filter(
			(ex) => ex.domain === '*' || ex.domain.toLowerCase() === domain.domain.toLowerCase()
		)
	);

	async function save() {
		saving = true;
		try {
			const updated = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, {
				...domain,
				waf_enabled: wafEnabled,
				waf_paranoia_level: Number(wafParanoia) || 1,
				waf_detection_only: wafDetectOnly
			});
			toastStore.success('Domain WAF settings saved.');
			onSaved(updated);
			initialSnap = snap();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save WAF settings.');
		} finally {
			saving = false;
		}
	}
</script>

<div class="space-y-5">
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<ShieldCheck class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Per-Domain Coraza WAF Controls</span>
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					OWASP CRS inspection toggles and paranoia level for <span class="font-mono">{domain.domain}</span>.
				</p>
			</div>
			<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
				<Save class="h-3.5 w-3.5" />
				<span>{saving ? 'Saving…' : 'Save WAF'}</span>
			</button>
		</div>

		<div class="card-body space-y-4">
			<div
				class="grid grid-cols-1 gap-3 rounded-lg border p-4 sm:grid-cols-2"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				<label class="flex items-center gap-2 text-sm font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={wafEnabled} />
					<span>Enable Coraza WAF</span>
				</label>
				<label class="flex items-center gap-2 text-sm font-medium" style="color: var(--text-primary);">
					<input type="checkbox" bind:checked={wafDetectOnly} disabled={!wafEnabled} />
					<span>Detection Only (log matches without blocking)</span>
				</label>
			</div>

			<div class="max-w-xs">
				<label class="label" for="dwaf-paranoia">Paranoia Level</label>
				<select id="dwaf-paranoia" class="select" disabled={!wafEnabled} bind:value={wafParanoia}>
					<option value={1}>Level 1 — Standard (recommended)</option>
					<option value={2}>Level 2 — Strict</option>
					<option value={3}>Level 3 — High sensitivity</option>
					<option value={4}>Level 4 — Maximum paranoia</option>
				</select>
			</div>
		</div>
	</div>

	<!-- Global WAF Policy & Matching Exclusions -->
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Global WAF Policy &amp; Exclusions
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Cluster-wide Coraza rules and rule ID exclusions applying to this domain.
				</p>
			</div>
			{#if authStore.isAdmin}
				<a href="/waf" class="btn btn-sm btn-secondary">
					<span>Manage Global WAF</span>
					<ExternalLink class="h-3.5 w-3.5" />
				</a>
			{/if}
		</div>
		<div class="card-body space-y-3 text-xs">
			{#if globalWaf}
				<div class="flex flex-wrap items-center gap-2">
					<Badge variant={globalWaf.global_enabled ? 'success' : 'warning'}>
						Global WAF: {globalWaf.global_enabled ? 'Enabled' : 'Disabled'}
					</Badge>
					<Badge variant="neutral">Default Paranoia: L{globalWaf.default_paranoia_level || 1}</Badge>
				</div>
				{#if matchingExclusions.length === 0}
					<p style="color: var(--text-muted);">No global WAF rule exclusions specifically target this domain.</p>
				{:else}
					<div class="space-y-2">
						{#each matchingExclusions as ex}
							<div
								class="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2"
								style="background: var(--bg-raised); border-color: var(--border);"
							>
								<div>
									<span class="font-mono font-semibold" style="color: var(--text-primary);">
										{ex.domain}
									</span>
									<span class="ml-2" style="color: var(--text-muted);">{ex.reason || 'No reason provided'}</span>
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
				<p style="color: var(--text-muted);">Global WAF details are visible to cluster admins.</p>
			{/if}
		</div>
	</div>

	<DirtyGuard {dirty} {saving} message="Unsaved WAF changes." onSave={save} onReset={() => hydrate(domain)} />
</div>
