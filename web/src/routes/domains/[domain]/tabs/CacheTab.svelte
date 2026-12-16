<script lang="ts">
	import { onMount } from 'svelte';
	import { Plus, Trash2, Save, Flame, RotateCcw } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DirtyGuard } from '$lib/components';
	import type { CachePathRule, CachePolicy, CachePurgeResponse } from '$lib/types';

	interface Props {
		domainName: string;
		cacheEnabled: boolean;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let { domainName, cacheEnabled, onDirtyChange }: Props = $props();

	let loading = $state(true);
	let saving = $state(false);
	let purging = $state(false);
	let purgeResult = $state<CachePurgeResponse | null>(null);

	let cacheUnauthHtml = $state(false);
	let cacheUnauthJson = $state(false);
	let defaultTTL = $state(30);
	let swrSeconds = $state(60);
	let bypassPrefixesText = $state('');
	let pathRules = $state<CachePathRule[]>([]);
	let initialSnap = $state('');

	function serialize(): string {
		return JSON.stringify({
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

	function applyData(p: CachePolicy | null) {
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
		try {
			const data = await api.get<CachePolicy>(`/api/v1/domains/${enc(domainName)}/cache-policy`);
			applyData(data);
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				applyData(null);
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

	let dirty = $derived(!loading && initialSnap !== '' && serialize() !== initialSnap);

	$effect(() => {
		onDirtyChange?.(dirty);
	});

	async function save() {
		saving = true;
		try {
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
			const saved = await api.put<CachePolicy>(`/api/v1/domains/${enc(domainName)}/cache-policy`, payload);
			applyData(saved);
			toastStore.success('Edge cache policy saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save cache policy.');
		} finally {
			saving = false;
		}
	}

	async function resetPolicy() {
		const ok = await confirmStore.ask({
			title: 'Reset Edge Cache Policy',
			message: `Remove custom cache policy overrides for ${domainName}?`,
			confirmLabel: 'Reset Policy',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/cache-policy`);
			applyData(null);
			toastStore.success('Cache policy reset to defaults.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to reset cache policy.');
		}
	}

	async function purgeCache() {
		const ok = await confirmStore.ask({
			title: 'Purge Domain Cache Cluster-Wide',
			message: `Evict all cached responses for ${domainName} across every alive edge node?`,
			confirmLabel: 'Purge Cache',
			danger: true
		});
		if (!ok) return;
		purging = true;
		try {
			const res = await api.post<CachePurgeResponse>(`/api/v1/domains/${enc(domainName)}/cache/purge`);
			purgeResult = res;
			toastStore.success(`Purged edge cache for ${domainName}.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Cache purge failed.');
		} finally {
			purging = false;
		}
	}
</script>

<div class="space-y-5">
	{#if !cacheEnabled}
		<div
			class="rounded-lg border px-4 py-3 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
		>
			Edge Cache is currently <strong>disabled</strong> on the Routing tab for this domain. Enable it in
			Routing for these cache policies to take effect.
		</div>
	{/if}

	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Auth-Aware Edge Cache Policy
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Dynamic HTML/JSON is cached only for unauthenticated requests with no Authorization header, auth cookies, Set-Cookie, private, or no-store.
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				<button type="button" class="btn btn-sm btn-secondary" disabled={purging} onclick={purgeCache}>
					<Flame class="h-3.5 w-3.5" style="color: var(--warning-text);" />
					<span>{purging ? 'Purging…' : 'Purge Cluster Cache'}</span>
				</button>
				<button type="button" class="btn btn-sm btn-danger-ghost" onclick={resetPolicy}>
					<RotateCcw class="h-3.5 w-3.5" />
					<span>Reset</span>
				</button>
				<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
					<Save class="h-3.5 w-3.5" />
					<span>{saving ? 'Saving…' : 'Save Policy'}</span>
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
				<div
					class="grid grid-cols-1 gap-3 rounded-lg border p-4 sm:grid-cols-2"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={cacheUnauthHtml} />
						<span>Cache Unauthenticated HTML Responses</span>
					</label>
					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={cacheUnauthJson} />
						<span>Cache Unauthenticated JSON Responses</span>
					</label>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="cp-default-ttl">Default Unauthenticated TTL (seconds)</label>
						<input id="cp-default-ttl" type="number" min="0" class="input font-mono" bind:value={defaultTTL} />
						<p class="field-hint">Used when origin omits s-maxage / max-age.</p>
					</div>
					<div>
						<label class="label" for="cp-swr">Stale-While-Revalidate Window (seconds)</label>
						<input id="cp-swr" type="number" min="0" class="input font-mono" bind:value={swrSeconds} />
						<p class="field-hint">Serves stale instantly while refreshing asynchronously in background.</p>
					</div>
				</div>

				<div>
					<label class="label" for="cp-bypass-prefixes">Bypass Path Prefixes (one per line)</label>
					<textarea
						id="cp-bypass-prefixes"
						rows="3"
						class="textarea font-mono"
						placeholder="/auth/&#10;/login&#10;/_edge/"
						bind:value={bypassPrefixesText}
					></textarea>
					<p class="field-hint">Requests matching these prefixes always bypass cache with zero buffering.</p>
				</div>

				<!-- Path Rules -->
				<div>
					<div class="mb-2 flex items-center justify-between">
						<div>
							<span class="label !mb-0">Per-Path TTL &amp; Bypass Rules</span>
							<p class="field-hint !mt-0">Longest matching prefix wins.</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => (pathRules = [...pathRules, { path_prefix: '/', ttl_seconds: 60, bypass: false }])}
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
										<input id="pr-prefix-{idx}" type="text" class="input font-mono" placeholder="/api/v1/public" bind:value={rule.path_prefix} />
									</div>
									<div class="sm:col-span-3">
										<label class="label text-xs" for="pr-ttl-{idx}">TTL (sec)</label>
										<input id="pr-ttl-{idx}" type="number" min="0" class="input font-mono" disabled={rule.bypass} bind:value={rule.ttl_seconds} />
									</div>
									<div class="sm:col-span-2 pb-2">
										<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
											<input type="checkbox" bind:checked={rule.bypass} />
											<span>Bypass</span>
										</label>
									</div>
									<div class="sm:col-span-2">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost w-full"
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
			{/if}
		</div>
	</div>

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved cache policy changes."
		onSave={save}
		onReset={load}
	/>
</div>
