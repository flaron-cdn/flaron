<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import { Plus, Trash2, Save, Flame, RotateCcw, HardDrive, ExternalLink, X } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DirtyGuard,
		DurationInput,
		FilterableSelect,
		ToggleSwitch
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import type {
		CachePathRule,
		CachePolicy,
		CachePurgeResponse,
		CometProfile,
		DomainConfig
	} from '$lib/types';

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

	// Comet pull-through media cache state
	let cometProfiles = $state<CometProfile[]>([]);
	let cometProfile = $state('');
	let cometPrefixes = $state<string[]>([]);
	let newCometPrefix = $state('');

	let initialSnap = $state('');
	let initialPolicySnap = $state('');

	function normalizePrefix(raw: string): string {
		const trimmed = raw.trim();
		if (!trimmed) return '';
		return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
	}

	function normalizePrefixList(list: string[], pending = ''): string[] {
		const out: string[] = [];
		const seen = new Set<string>();
		const combined = pending.trim() ? [...list, ...splitLinesOrCommas(pending)] : list;
		for (const item of combined) {
			const norm = normalizePrefix(item);
			if (norm && !seen.has(norm)) {
				seen.add(norm);
				out.push(norm);
			}
		}
		return out;
	}

	function addCometPrefix() {
		const parts = splitLinesOrCommas(newCometPrefix);
		if (parts.length === 0) return;
		cometPrefixes = normalizePrefixList(cometPrefixes, newCometPrefix);
		newCometPrefix = '';
	}

	function removeCometPrefix(idx: number) {
		cometPrefixes = cometPrefixes.filter((_, i) => i !== idx);
	}

	function onCometPrefixKeydown(e: KeyboardEvent) {
		if (e.key === 'Enter') {
			e.preventDefault();
			addCometPrefix();
		}
	}

	function serializePolicy(): string {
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

	function serialize(): string {
		const activeComet = cometProfile.trim();
		return JSON.stringify({
			cacheEnabled,
			cometProfile: activeComet,
			cometPrefixes: activeComet ? normalizePrefixList(cometPrefixes, newCometPrefix) : [],
			policy: serializePolicy()
		});
	}

	function applyData(
		p: CachePolicy | null,
		enabledFlag: boolean,
		profileName: string,
		prefixes: string[]
	) {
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
		cometProfile = profileName;
		cometPrefixes = normalizePrefixList(prefixes);
		newCometPrefix = '';
		initialPolicySnap = serializePolicy();
		initialSnap = serialize();
	}

	async function load() {
		loading = true;
		const domCache = Boolean(domain.cache_enabled);
		const domCometProfile = domain.comet_profile ?? '';
		const domCometPrefixes = domain.comet_path_prefixes ?? [];
		try {
			const [policyRes, profilesRes] = await Promise.allSettled([
				api.get<CachePolicy>(`/api/v1/domains/${enc(domain.domain)}/cache-policy`),
				api.get<CometProfile[] | { profiles: CometProfile[] }>('/api/v1/comet/profiles')
			]);

			if (profilesRes.status === 'fulfilled') {
				const raw = profilesRes.value;
				cometProfiles = Array.isArray(raw) ? raw : (raw?.profiles ?? []);
			} else {
				cometProfiles = [];
			}

			if (policyRes.status === 'fulfilled') {
				applyData(policyRes.value, domCache, domCometProfile, domCometPrefixes);
			} else if (policyRes.reason instanceof ApiError && policyRes.reason.status === 404) {
				applyData(null, domCache, domCometProfile, domCometPrefixes);
			} else {
				applyData(null, domCache, domCometProfile, domCometPrefixes);
				toastStore.error(
					policyRes.reason instanceof ApiError
						? policyRes.reason.message
						: 'Failed to load cache policy.'
				);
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
		const prof = domain.comet_profile ?? '';
		const prefs = domain.comet_path_prefixes ?? [];
		untrack(() => {
			if (!loading && !dirty) {
				cacheEnabled = flag;
				cometProfile = prof;
				cometPrefixes = normalizePrefixList(prefs);
				newCometPrefix = '';
				initialSnap = serialize();
			}
		});
	});

	let cometProfileOptions = $derived.by<SelectOption[]>(() => {
		const opts: SelectOption[] = [
			{
				value: '',
				label: 'None (Disabled)',
				description: 'Use standard RAM Edge Cache & Backend Origin'
			}
		];
		let foundBound = cometProfile === '';
		for (const p of cometProfiles) {
			if (p.name === cometProfile) foundBound = true;
			const upstreamSummary = `${p.upstream_urls.length} upstream${p.upstream_urls.length === 1 ? '' : 's'}${p.peer_shield_enabled ? ' · Peer Shield' : ''}`;
			opts.push({
				value: p.name,
				label: p.name,
				description: p.description ? `${p.description} (${upstreamSummary})` : upstreamSummary,
				badge: p.enabled ? 'Active' : 'Disabled'
			});
		}
		if (!foundBound && cometProfile) {
			opts.push({
				value: cometProfile,
				label: cometProfile,
				description: 'Currently bound Comet profile',
				badge: 'Bound'
			});
		}
		return opts;
	});

	let selectedCometProfile = $derived(
		cometProfile ? (cometProfiles.find((p) => p.name === cometProfile) ?? null) : null
	);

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
			const nextCometProfile = cometProfile.trim();
			const nextCometPrefixes = nextCometProfile
				? normalizePrefixList(cometPrefixes, newCometPrefix)
				: [];
			const prevCacheEnabled = Boolean(domain.cache_enabled);
			const prevCometProfile = domain.comet_profile ?? '';
			const prevCometPrefixes = normalizePrefixList(domain.comet_path_prefixes ?? []);
			const cacheToggleChanged = cacheEnabled !== prevCacheEnabled;
			const cometChanged =
				nextCometProfile !== prevCometProfile ||
				JSON.stringify(nextCometPrefixes) !== JSON.stringify(prevCometPrefixes);
			const domainChanged = cacheToggleChanged || cometChanged;
			const policyChanged = serializePolicy() !== initialPolicySnap;

			if (domainChanged) {
				const updatedDom = await api.put<DomainConfig>(`/api/v1/domains/${enc(domain.domain)}`, {
					...domain,
					cache_enabled: cacheEnabled,
					comet_profile: nextCometProfile,
					comet_path_prefixes: nextCometPrefixes
				});
				onDomainSaved(updatedDom);
			}

			let savedPolicy: CachePolicy | null = null;
			if (policyChanged) {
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
				savedPolicy = await api.put<CachePolicy>(
					`/api/v1/domains/${enc(domain.domain)}/cache-policy`,
					payload
				);
			}

			if (savedPolicy) {
				applyData(savedPolicy, cacheEnabled, nextCometProfile, nextCometPrefixes);
			} else {
				cometProfile = nextCometProfile;
				cometPrefixes = nextCometPrefixes;
				newCometPrefix = '';
				initialPolicySnap = serializePolicy();
				initialSnap = serialize();
			}

			if (cometChanged && !cacheToggleChanged && !policyChanged) {
				toastStore.success('Media cache (Comet) settings saved.');
			} else {
				toastStore.success('Edge cache settings saved.');
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save cache settings.');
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
			applyData(null, cacheEnabled, cometProfile, cometPrefixes);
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

	function formatCompactTTL(seconds: number | undefined): string {
		if (!seconds || seconds <= 0) return 'Default TTL';
		if (seconds % 86400 === 0) return `${seconds / 86400}d`;
		if (seconds % 3600 === 0) return `${seconds / 3600}h`;
		if (seconds % 60 === 0) return `${seconds / 60}m`;
		return `${seconds}s`;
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
					Auth-Aware Edge RAM Cache
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Fast in-memory edge cache for small HTML, JSON, and static assets for logged-out visitors (never cached when Authorization, auth cookies, Set-Cookie, private, or no-store are present).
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
						{#each Object.entries(purgeResult.edges) as [edgeId, status], idx (`${edgeId}__${idx}`)}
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
							{#each pathRules as rule, idx (`${rule.path_prefix}__${idx}`)}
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

		<!-- Pull-Through Media Cache (Comet) -->
		<div class="card">
			<div class="card-header">
				<div class="flex items-start gap-2.5">
					<HardDrive class="mt-0.5 h-4 w-4 shrink-0" style="color: var(--accent-text);" />
					<div>
						<div class="flex flex-wrap items-center gap-2">
							<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
								Pull-Through Media Cache (Comet)
							</h2>
							{#if cometProfile}
								<Badge variant={selectedCometProfile?.enabled === false ? 'warning' : 'success'} mono>
									{cometProfile}
								</Badge>
							{/if}
						</div>
						<p class="text-xs" style="color: var(--text-muted);">
							Disk-backed pull-through CDN for large images, videos, and files with native <span class="font-mono">206 Range</span> seeking and optional peer origin-shielding. Requests matching a Comet route automatically bypass Edge RAM Cache.
						</p>
					</div>
				</div>
				<div class="flex flex-wrap items-center gap-2">
					<a href="/comet" class="btn btn-sm btn-secondary">
						<span>Manage in Comet</span>
						<ExternalLink class="h-3.5 w-3.5" />
					</a>
					<button
						type="button"
						class="btn btn-sm btn-primary"
						disabled={saving || !dirty}
						onclick={save}
					>
						<Save class="h-3.5 w-3.5" />
						<span>{saving ? 'Saving…' : 'Save'}</span>
					</button>
				</div>
			</div>

			<div class="card-body space-y-4">
				<div class="max-w-lg">
					<label class="label" for="comet-profile-select">Comet Media Cache Profile</label>
					<FilterableSelect
						id="comet-profile-select"
						bind:value={cometProfile}
						options={cometProfileOptions}
						placeholder="Select a Comet profile…"
					/>
					<p class="field-hint">
						Bind a cluster-wide Comet profile to serve large media from edge disks. Select None to disable.
					</p>
				</div>

				{#if selectedCometProfile}
					<div
						class="rounded-xl border p-3.5 text-xs"
						style="background: var(--bg-raised); border-color: {selectedCometProfile.enabled
							? 'var(--border)'
							: 'var(--warning-text)'};"
					>
						<div class="flex flex-wrap items-center gap-2">
							<Badge variant={selectedCometProfile.enabled ? 'success' : 'warning'}>
								{selectedCometProfile.enabled ? 'Profile Active' : 'Profile Disabled'}
							</Badge>
							<Badge variant="neutral" mono>
								{selectedCometProfile.upstream_urls.length} upstream{selectedCometProfile
									.upstream_urls.length === 1
									? ''
									: 's'}
							</Badge>
							{#if selectedCometProfile.max_age_seconds}
								<Badge variant="neutral" mono>
									Disk TTL {formatCompactTTL(selectedCometProfile.max_age_seconds)}
								</Badge>
							{/if}
							{#if selectedCometProfile.max_object_bytes}
								<Badge variant="neutral" mono>
									Max {formatBytes(selectedCometProfile.max_object_bytes)}
								</Badge>
							{/if}
							{#if selectedCometProfile.peer_shield_enabled}
								<Badge variant="primary">Peer Origin-Shield</Badge>
							{/if}
						</div>
						{#if selectedCometProfile.description}
							<p class="mt-2" style="color: var(--text-secondary);">
								{selectedCometProfile.description}
							</p>
						{/if}
						{#if !selectedCometProfile.enabled}
							<p class="mt-1.5" style="color: var(--warning-text);">
								This Comet profile is currently disabled cluster-wide. Requests will pass through to the origin until it is enabled on the Comet page.
							</p>
						{/if}
					</div>
				{/if}

				<div class="space-y-2.5 {!cometProfile ? 'opacity-55' : ''}">
					<div>
						<label class="label" for="comet-prefix-input">Comet Path Prefixes</label>
						<div class="flex max-w-lg items-center gap-2">
							<input
								id="comet-prefix-input"
								type="text"
								class="input font-mono"
								placeholder="/media/ or /uploads/"
								disabled={!cometProfile}
								bind:value={newCometPrefix}
								onkeydown={onCometPrefixKeydown}
							/>
							<button
								type="button"
								class="btn btn-sm btn-secondary shrink-0"
								disabled={!cometProfile || !newCometPrefix.trim()}
								onclick={addCometPrefix}
							>
								<Plus class="h-3.5 w-3.5" />
								<span>Add</span>
							</button>
						</div>
						<p class="field-hint">
							Leave empty to route the entire domain through Comet.
						</p>
					</div>

					{#if cometPrefixes.length > 0}
						<div class="flex flex-wrap gap-2">
							{#each cometPrefixes as prefix, idx (`${prefix}__${idx}`)}
								<span
									class="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-xs"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
								>
									<span>{prefix}</span>
									<button
										type="button"
										class="rounded-full p-0.5 transition-colors hover:bg-[var(--bg-hover)]"
										style="color: var(--text-muted);"
										disabled={!cometProfile}
										aria-label="Remove prefix {prefix}"
										onclick={() => removeCometPrefix(idx)}
									>
										<X class="h-3 w-3" />
									</button>
								</span>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		</div>
	{/if}

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved edge cache changes."
		onSave={save}
		onReset={load}
	/>
</div>
