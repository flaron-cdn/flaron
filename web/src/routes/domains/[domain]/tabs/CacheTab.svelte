<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Plus, Trash2, Save, Flame, RotateCcw } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DirtyGuard,
		DurationInput,
		ToggleSwitch
	} from '$lib/components';
	import type { CachePathRule, CachePolicy, CachePurgeResponse, DomainConfig } from '$lib/types';

	interface Props {
		domain: DomainConfig;
		onDomainSaved: (updated: DomainConfig) => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { domain, onDomainSaved, onDirtyChange }: Props = $props();

	let loading = $state(true);
	let saving = $state(false);
	let purging = $state(false);
	let purgeResult = $state<CachePurgeResponse | null>(null);
	let overridesOpen = $state(false);

	let cacheEnabled = $state(false);
	let cacheUnauthHtml = $state(false);
	let cacheUnauthJson = $state(false);
	let defaultTTL = $state(30);
	let swrSeconds = $state(60);
	let bypassPrefixesText = $state('');
	let pathRules = $state<CachePathRule[]>([]);
	let initialSnap = $state('');

	function serialize(): string {
		return JSON.stringify({
			cacheEnabled,
			cacheUnauthHtml,
			cacheUnauthJson,
			defaultTTL: Number(defaultTTL) || 0,
			swrSeconds: Number(swrSeconds) || 0,
			bypassPrefixes: splitLinesOrCommas(bypassPrefixesText),
			pathRules: pathRules.map((r) => ({
				path_prefix: r.path_prefix.trim(),
				ttl_seconds: Number(r.ttl_seconds) || 0,
				bypass: Boolean(r.bypass)
			}))
		});
	}

	function applyData(p: CachePolicy | null, enabledFlag: boolean) {
		cacheEnabled = enabledFlag;
		cacheUnauthHtml = Boolean(p?.cache_unauth_html);
		cacheUnauthJson = Boolean(p?.cache_unauth_json);
		defaultTTL = p?.default_unauth_ttl_seconds ?? 30;
		swrSeconds = p?.stale_while_revalidate_seconds ?? 60;
		bypassPrefixesText = joinLines(p?.bypass_path_prefixes);
		pathRules = (p?.path_rules ?? []).map((r) => ({
			path_prefix: r.path_prefix,
			ttl_seconds: r.ttl_seconds ?? 0,
			bypass: Boolean(r.bypass)
		}));
		initialSnap = serialize();
	}

	async function load() {
		loading = true;
		const domCache = Boolean(domain.cache_enabled);
		try {
			const data = await api.get<CachePolicy>(
				`/api/v1/domains/${enc(domain.domain)}/cache-policy`
			);
			applyData(data, domCache);
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				applyData(null, domCache);
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load cache policy.');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		load();
	});

	$effect(() => {
		const flag = Boolean(domain.cache_enabled);
		untrack(() => {
			if (!loading && !dirty) {
				cacheEnabled = flag;
				initialSnap = serialize();
			}
		});
	});

	let dirty = $derived(!loading && initialSnap !== '' && serialize() !== initialSnap);

	$effect(() => {
		onDirtyChange?.(dirty);
	});

	function applyCachePreset(kind: 'static' | 'public_web' | 'aggressive') {
		cacheEnabled = true;
		if (kind === 'static') {
			cacheUnauthHtml = false;
			cacheUnauthJson = false;
			defaultTTL = 300;
			swrSeconds = 60;
		} else if (kind === 'public_web') {
			cacheUnauthHtml = true;
			cacheUnauthJson = true;
			defaultTTL = 30;
			swrSeconds = 60;
		} else {
			cacheUnauthHtml = true;
			cacheUnauthJson = true;
			defaultTTL = 300;
			swrSeconds = 300;
		}
	}

	async function save() {
		saving = true;
		try {
			if (cacheEnabled !== Boolean(domain.cache_enabled)) {
				const updatedDom = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, {
					...domain,
					cache_enabled: cacheEnabled
				});
				onDomainSaved(updatedDom);
			}
			const payload: CachePolicy = {
				cache_unauth_html: cacheUnauthHtml,
				cache_unauth_json: cacheUnauthJson,
				default_unauth_ttl_seconds: Number(defaultTTL) || 0,
				stale_while_revalidate_seconds: Number(swrSeconds) || 0,
				bypass_path_prefixes: splitLinesOrCommas(bypassPrefixesText),
				path_rules: pathRules
					.filter((r) => r.path_prefix.trim() !== '')
					.map((r) => ({
						path_prefix: r.path_prefix.trim(),
						ttl_seconds: Number(r.ttl_seconds) || 0,
						bypass: Boolean(r.bypass)
					}))
			};
			const saved = await api.put<CachePolicy>(
				`/api/v1/domains/${enc(domain.domain)}/cache-policy`,
				payload
			);
			applyData(saved, cacheEnabled);
			toastStore.success('Edge cache settings saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save cache policy.');
		} finally {
			saving = false;
		}
	}

	async function resetPolicy() {
		const ok = await confirmStore.ask({
			title: 'Reset Edge Cache Policy',
			message: `Remove custom cache policy overrides for ${domain.domain}?`,
			confirmLabel: 'Reset Policy',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domain.domain)}/cache-policy`);
			applyData(null, cacheEnabled);
			toastStore.success('Cache policy reset to defaults.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to reset cache policy.');
		}
	}

	async function purgeCache() {
		const ok = await confirmStore.ask({
			title: 'Purge Site Cache Cluster-Wide',
			message: `Evict all cached responses for ${domain.domain} across every edge node?`,
			confirmLabel: 'Purge Cache',
			danger: true
		});
		if (!ok) return;
		purging = true;
		try {
			const res = await api.post<CachePurgeResponse>(
				`/api/v1/domains/${enc(domain.domain)}/cache/purge`
			);
			purgeResult = res;
			toastStore.success(`Purged edge cache for ${domain.domain}.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Cache purge failed.');
		} finally {
			purging = false;
		}
	}

	let overridesSummary = $derived.by(() => {
		const bypassCount = splitLinesOrCommas(bypassPrefixesText).length;
		return `${bypassCount} bypass prefix${bypassCount === 1 ? '' : 'es'} · ${pathRules.length} path rule${pathRules.length === 1 ? '' : 's'} · SWR ${swrSeconds}s`;
	});
</script>

<div class="space-y-5">
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Auth-Aware Edge Cache
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Dynamic HTML &amp; JSON are cached only for logged-out visitors (never cached when Authorization, auth cookies, Set-Cookie, private, or no-store are present).
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<button type="button" class="btn btn-sm btn-secondary" disabled={purging} onclick={purgeCache}>
					<Flame class="h-3.5 w-3.5" style="color: var(--warning-text);" />
					<span>{purging ? 'Purging…' : 'Purge Cache'}</span>
				</button>
				<button type="button" class="btn btn-sm btn-danger-ghost" onclick={resetPolicy}>
					<RotateCcw class="h-3.5 w-3.5" />
					<span>Reset</span>
				</button>
				<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
					<Save class="h-3.5 w-3.5" />
					<span>{saving ? 'Saving…' : 'Save Cache'}</span>
				</button>
			</div>
		</div>

		<div class="card-body space-y-5">
			{#if purgeResult?.edges}
				<div
					class="rounded-lg border p-3 text-xs"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<div class="mb-2 font-semibold" style="color: var(--text-primary);">
						Cluster Cache Purge Results
					</div>
					<div class="flex flex-wrap gap-2">
						{#each Object.entries(purgeResult.edges) as [edgeId, status]}
							<Badge variant={status === 'ok' ? 'success' : 'warning'} mono>
								{edgeId}: {status}
							</Badge>
						{/each}
					</div>
				</div>
			{/if}

			{#if loading}
				<div class="h-24 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
			{:else}
				<!-- Master Edge Cache Switch right on CacheTab -->
				<div
					class="rounded-xl border p-4"
					style="background: var(--bg-raised); border-color: {cacheEnabled
						? 'var(--border)'
						: 'var(--warning-text)'};"
				>
					<ToggleSwitch
						bind:checked={cacheEnabled}
						tone="success"
						label="Enable Edge Cache for {domain.domain}"
						description={cacheEnabled
							? 'Flaron edge nodes cache eligible responses close to visitors and reduce load on your backend origin.'
							: 'Edge caching is currently OFF. Turn this on to serve cached static and public responses from the edge.'}
					/>
				</div>

				<!-- Quick Cache Presets -->
				<div>
					<span class="label">Quick Presets</span>
					<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
						<button
							type="button"
							onclick={() => applyCachePreset('static')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">
								Static Assets Only
							</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								Images, CSS, JS &amp; fonts cached; HTML/JSON always fresh from origin.
							</p>
						</button>
						<button
							type="button"
							onclick={() => applyCachePreset('public_web')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">
								Public Pages + API (Recommended)
							</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								Caches logged-out HTML &amp; JSON for 30s with 60s background refresh.
							</p>
						</button>
						<button
							type="button"
							onclick={() => applyCachePreset('aggressive')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">
								High-Traffic / Aggressive
							</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								5-minute public HTML &amp; JSON cache with 5-minute stale-while-revalidate.
							</p>
						</button>
					</div>
				</div>

				<div class="space-y-4 {!cacheEnabled ? 'opacity-55' : ''}">
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
							<ToggleSwitch
								compact
								disabled={!cacheEnabled}
								bind:checked={cacheUnauthHtml}
								label="Cache Logged-Out HTML Pages"
								description="Dramatically speeds up public pages during traffic spikes."
							/>
						</div>
						<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
							<ToggleSwitch
								compact
								disabled={!cacheEnabled}
								bind:checked={cacheUnauthJson}
								label="Cache Logged-Out JSON Responses"
								description="Caches public read-only API feeds for anonymous visitors."
							/>
						</div>
					</div>

					<div class="max-w-md">
						<DurationInput
							id="cp-default-ttl"
							label="Default Public Cache Duration (TTL)"
							bind:value={defaultTTL}
							disabled={!cacheEnabled}
							hint="Used when your backend does not send a Cache-Control s-maxage or max-age header."
						/>
					</div>
				</div>
			{/if}
		</div>
	</div>

	{#if !loading}
		<CollapsibleSection
			title="Stale-While-Revalidate, Bypass Prefixes & Path Overrides"
			subtitle="Fine-grained per-path TTLs, bypass paths, and background revalidation window."
			summary={overridesSummary}
			disabled={!cacheEnabled}
			bind:open={overridesOpen}
		>
			<div class="space-y-5">
				<div class="max-w-md">
					<DurationInput
						id="cp-swr"
						label="Stale-While-Revalidate Window"
						bind:value={swrSeconds}
						disabled={!cacheEnabled}
						hint="Serves cached content instantly while refreshing asynchronously from your backend."
					/>
				</div>

				<div>
					<label class="label" for="cp-bypass-prefixes">Always Bypass Cache (Path Prefixes, one per line)</label>
					<textarea
						id="cp-bypass-prefixes"
						rows="3"
						class="textarea font-mono"
						disabled={!cacheEnabled}
						placeholder="/auth/&#10;/login&#10;/_edge/"
						bind:value={bypassPrefixesText}
					></textarea>
					<p class="field-hint">
						Requests matching these prefixes always bypass cache with zero buffering.
					</p>
				</div>

				<div>
					<div class="mb-2 flex items-center justify-between gap-2">
						<div>
							<span class="label !mb-0">Per-Path TTL &amp; Bypass Rules</span>
							<p class="field-hint !mt-0">Longest matching path prefix wins.</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							disabled={!cacheEnabled}
							onclick={() =>
								(pathRules = [...pathRules, { path_prefix: '/', ttl_seconds: 60, bypass: false }])}
						>
							<Plus class="h-3.5 w-3.5" /> Add Path Rule
						</button>
					</div>

					{#if pathRules.length > 0}
						<div class="space-y-2">
							{#each pathRules as rule, idx}
								<div
									class="grid grid-cols-1 items-end gap-2 rounded-lg border p-3 sm:grid-cols-12"
									style="background: var(--bg-raised); border-color: var(--border);"
								>
									<div class="sm:col-span-5">
										<label class="label text-xs" for="pr-prefix-{idx}">Path Prefix</label>
										<input
											id="pr-prefix-{idx}"
											type="text"
											class="input font-mono"
											placeholder="/api/v1/public"
											disabled={!cacheEnabled}
											bind:value={rule.path_prefix}
										/>
									</div>
									<div class="sm:col-span-3">
										<label class="label text-xs" for="pr-ttl-{idx}">TTL (seconds)</label>
										<input
											id="pr-ttl-{idx}"
											type="number"
											min="0"
											class="input font-mono"
											disabled={!cacheEnabled || rule.bypass}
											bind:value={rule.ttl_seconds}
										/>
									</div>
									<div class="pb-2 sm:col-span-2">
										<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
											<input type="checkbox" disabled={!cacheEnabled} bind:checked={rule.bypass} />
											<span>Bypass</span>
										</label>
									</div>
									<div class="sm:col-span-2">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost w-full"
											disabled={!cacheEnabled}
											onclick={() => (pathRules = pathRules.filter((_, i) => i !== idx))}
										>
											<Trash2 class="h-3.5 w-3.5" /> Remove
										</button>
									</div>
								</div>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		</CollapsibleSection>
	{/if}

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved edge cache changes."
		onSave={save}
		onReset={load}
	/>
</div>
