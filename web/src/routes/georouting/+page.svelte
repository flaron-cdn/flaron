<script lang="ts">
	import { onMount } from 'svelte';
	import { Compass, Plus, Save, Trash2, ArrowUp, ArrowDown } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { DirtyGuard } from '$lib/components';
	import type { GeoRoutingConfig, GeoRoutingRule } from '$lib/types';

	const CONTINENTS = [
		{ code: '', label: 'Any Continent' },
		{ code: 'NA', label: 'NA — North America' },
		{ code: 'SA', label: 'SA — South America' },
		{ code: 'EU', label: 'EU — Europe' },
		{ code: 'AF', label: 'AF — Africa' },
		{ code: 'AS', label: 'AS — Asia' },
		{ code: 'OC', label: 'OC — Oceania' }
	];

	let loading = $state(true);
	let saving = $state(false);
	let defaultDatacenter = $state('');
	let rules = $state<GeoRoutingRule[]>([]);
	let originalConfig = $state<GeoRoutingConfig | null>(null);
	let initialSnapshot = $state('');

	function buildPayload(): GeoRoutingConfig {
		return {
			default_datacenter: defaultDatacenter.trim(),
			rules: rules
				.filter((r) => r.datacenter.trim() !== '')
				.map((r, idx) => ({
					continent: (r.continent ?? '').trim().toUpperCase(),
					country: (r.country ?? '').trim().toUpperCase(),
					datacenter: r.datacenter.trim(),
					priority: Number(r.priority ?? (idx + 1) * 10)
				}))
		};
	}

	let dirty = $derived(initialSnapshot !== '' && JSON.stringify(buildPayload()) !== initialSnapshot);

	function applyConfig(cfg: GeoRoutingConfig) {
		originalConfig = cfg;
		defaultDatacenter = cfg.default_datacenter ?? '';
		rules = [...(cfg.rules ?? [])]
			.sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))
			.map((r, idx) => ({
				continent: r.continent ?? '',
				country: r.country ?? '',
				datacenter: r.datacenter ?? '',
				priority: r.priority ?? (idx + 1) * 10
			}));
		initialSnapshot = JSON.stringify(buildPayload());
	}

	async function loadConfig() {
		loading = true;
		try {
			const cfg = await api.get<GeoRoutingConfig>('/api/v1/georouting');
			applyConfig(cfg);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load geo-routing config');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadConfig();
	});

	function addRule() {
		const nextPriority = rules.length > 0 ? Math.max(...rules.map((r) => r.priority ?? 0)) + 10 : 10;
		rules = [...rules, { continent: '', country: '', datacenter: '', priority: nextPriority }];
	}

	function removeRule(index: number) {
		rules = rules.filter((_, i) => i !== index);
	}

	function moveRule(index: number, delta: -1 | 1) {
		const target = index + delta;
		if (target < 0 || target >= rules.length) return;
		const copy = [...rules];
		[copy[index], copy[target]] = [copy[target], copy[index]];
		// Re-number priorities cleanly in ascending order
		rules = copy.map((r, i) => ({ ...r, priority: (i + 1) * 10 }));
	}

	async function handleSave() {
		saving = true;
		try {
			const updated = await api.put<GeoRoutingConfig>('/api/v1/georouting', buildPayload());
			applyConfig(updated);
			toastStore.success('Cluster Geo-Routing policy saved and applied to DNS.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save geo-routing');
		} finally {
			saving = false;
		}
	}
</script>

<svelte:head>
	<title>Geo-Routing · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Geo-Routing Policy</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Cluster-wide default GeoDNS policy mapping client continents and countries to edge datacenters.
			</p>
		</div>
		{#if authStore.isAdmin}
			<button
				type="button"
				class="btn btn-primary"
				disabled={saving || !dirty}
				onclick={handleSave}
			>
				<Save class="h-4 w-4" />
				{saving ? 'Saving…' : 'Save Policy'}
			</button>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-40 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else}
		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold">
					<Compass class="h-4 w-4" />
					Fallback Datacenter
				</h2>
			</div>
			<div class="card-body max-w-md">
				<label class="label" for="geo-default-dc">Default Datacenter</label>
				<input
					id="geo-default-dc"
					class="input font-mono"
					placeholder="us-east-1"
					disabled={!authStore.isAdmin}
					bind:value={defaultDatacenter}
				/>
				<p class="field-hint">
					Used whenever a DNS client's GeoIP location does not match any ordered rule below.
				</p>
			</div>
		</div>

		<div class="card">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold">Ordered Geo-Routing Rules ({rules.length})</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Evaluated in ascending priority order (lower number = higher priority).
					</p>
				</div>
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-sm btn-secondary" onclick={addRule}>
						<Plus class="h-3.5 w-3.5" />
						Add Rule
					</button>
				{/if}
			</div>
			<div class="card-body space-y-3">
				{#if rules.length === 0}
					<p class="text-sm" style="color: var(--text-muted);">
						No geo-routing rules configured. All queries fall back to the default datacenter.
					</p>
				{:else}
					{#each rules as rule, i (i)}
						<div
							class="grid grid-cols-1 items-end gap-3 rounded-lg border p-3 md:grid-cols-12"
							style="border-color: var(--border); background: var(--bg-raised);"
						>
							<div class="md:col-span-2">
								<label class="label" for="geo-prio-{i}">Priority</label>
								<input
									id="geo-prio-{i}"
									type="number"
									class="input font-mono text-xs"
									disabled={!authStore.isAdmin}
									bind:value={rule.priority}
								/>
							</div>
							<div class="md:col-span-3">
								<label class="label" for="geo-cont-{i}">Continent</label>
								<select
									id="geo-cont-{i}"
									class="select text-xs"
									disabled={!authStore.isAdmin}
									bind:value={rule.continent}
								>
									{#each CONTINENTS as c (c.code)}
										<option value={c.code}>{c.label}</option>
									{/each}
								</select>
							</div>
							<div class="md:col-span-2">
								<label class="label" for="geo-ctry-{i}">Country (ISO-2)</label>
								<input
									id="geo-ctry-{i}"
									class="input font-mono text-xs uppercase"
									maxlength="2"
									placeholder="US"
									disabled={!authStore.isAdmin}
									bind:value={rule.country}
								/>
							</div>
							<div class="md:col-span-3">
								<label class="label" for="geo-dc-{i}">Target Datacenter</label>
								<input
									id="geo-dc-{i}"
									class="input font-mono text-xs"
									placeholder="eu-central-1"
									disabled={!authStore.isAdmin}
									bind:value={rule.datacenter}
								/>
							</div>
							<div class="flex items-center justify-end gap-1 md:col-span-2">
								{#if authStore.isAdmin}
									<button
										type="button"
										class="btn btn-sm btn-ghost !px-1.5"
										aria-label="Move rule up"
										disabled={i === 0}
										onclick={() => moveRule(i, -1)}
									>
										<ArrowUp class="h-3.5 w-3.5" />
									</button>
									<button
										type="button"
										class="btn btn-sm btn-ghost !px-1.5"
										aria-label="Move rule down"
										disabled={i === rules.length - 1}
										onclick={() => moveRule(i, 1)}
									>
										<ArrowDown class="h-3.5 w-3.5" />
									</button>
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost !px-1.5"
										aria-label="Remove geo rule {i + 1}"
										onclick={() => removeRule(i)}
									>
										<Trash2 class="h-3.5 w-3.5" />
									</button>
								{/if}
							</div>
						</div>
					{/each}
				{/if}
			</div>
		</div>

		<DirtyGuard
			{dirty}
			{saving}
			onSave={handleSave}
			onReset={() => originalConfig && applyConfig(originalConfig)}
		/>
	{/if}
</div>
