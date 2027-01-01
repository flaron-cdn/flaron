<script lang="ts">
	import { untrack } from 'svelte';
	import {
		AlertTriangle,
		ChevronRight,
		Plus,
		RefreshCw,
		Save,
		Sparkles,
		Trash2
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { confirmStore } from '$lib/confirm.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { formatRelativeTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import { CollapsibleSection, ToggleSwitch } from '$lib/components';
	import type {
		CORSBakeResponse,
		CORSPeerError,
		CORSRule,
		DomainCORSPolicy,
		DomainConfig,
		LearnedCORSObservation,
		LearnedCORSResponse
	} from '$lib/types';

	interface Props {
		domain: DomainConfig;
	}

	interface EditableCORSRule extends CORSRule {
		_originsText: string;
		_headersText: string;
		_exposeText: string;
	}

	const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const;

	let { domain }: Props = $props();

	let open = $state(false);
	let loading = $state(false);
	let loadingLearned = $state(false);
	let saving = $state(false);
	let baking = $state(false);
	let clearing = $state(false);
	let error = $state('');

	let enabled = $state(false);
	let learningMode = $state(false);
	let rules = $state<EditableCORSRule[]>([]);
	let observations = $state<LearnedCORSObservation[]>([]);
	let peerErrors = $state<Array<CORSPeerError | string>>([]);
	let disableLearningAfterBake = $state(true);

	let initialSnapshot = $state('');
	let initializedDomain = '';

	const ruleKeys = new WeakMap<EditableCORSRule, number>();
	let nextRuleKey = 1;
	function ruleKey(r: EditableCORSRule): number {
		let k = ruleKeys.get(r);
		if (k === undefined) {
			k = nextRuleKey++;
			ruleKeys.set(r, k);
		}
		return k;
	}

	function parseOrigins(raw: string): string[] {
		return Array.from(new Set(splitLinesOrCommas(raw)));
	}

	function parseTokenList(raw: string): string[] {
		return Array.from(
			new Set(
				raw
					.split(/[\n,]+/)
					.map((s) => s.trim())
					.filter((s) => s.length > 0)
			)
		);
	}

	function normalizeMethods(list: string[] | undefined): string[] {
		return Array.from(
			new Set((list ?? []).map((m) => m.trim().toUpperCase()).filter((m) => m.length > 0))
		).sort();
	}

	function toEditableRule(r: CORSRule): EditableCORSRule {
		return {
			id: r.id ?? '',
			path_prefix: r.path_prefix || '/',
			allow_origins: [...(r.allow_origins ?? [])],
			allow_methods: normalizeMethods(r.allow_methods),
			allow_headers: [...(r.allow_headers ?? [])],
			expose_headers: [...(r.expose_headers ?? [])],
			allow_credentials: Boolean(r.allow_credentials),
			max_age_seconds: r.max_age_seconds ?? 3600,
			handle_preflight: r.handle_preflight !== false,
			inject_on_edge_errors: r.inject_on_edge_errors !== false,
			_originsText: joinLines(r.allow_origins),
			_headersText: (r.allow_headers ?? []).join(', '),
			_exposeText: (r.expose_headers ?? []).join(', ')
		};
	}

	function buildPolicyPayload(): DomainCORSPolicy {
		return {
			enabled,
			learning_mode: learningMode,
			rules: rules.map((r) => ({
				id: (r.id ?? '').trim() || undefined,
				path_prefix: (r.path_prefix ?? '').trim() || '/',
				allow_origins: parseOrigins(r._originsText),
				allow_methods: normalizeMethods(r.allow_methods),
				allow_headers: parseTokenList(r._headersText),
				expose_headers: parseTokenList(r._exposeText),
				allow_credentials: Boolean(r.allow_credentials),
				max_age_seconds: Math.min(86400, Math.max(0, Math.trunc(Number(r.max_age_seconds) || 0))),
				handle_preflight: Boolean(r.handle_preflight),
				inject_on_edge_errors: Boolean(r.inject_on_edge_errors)
			}))
		};
	}

	function hydratePolicy(policy: DomainCORSPolicy | null | undefined) {
		enabled = Boolean(policy?.enabled);
		learningMode = Boolean(policy?.learning_mode);
		rules = (policy?.rules ?? []).map(toEditableRule);
		initialSnapshot = JSON.stringify(buildPolicyPayload());
	}

	function ruleWarnings(r: EditableCORSRule): string[] {
		const warnings: string[] = [];
		const origins = parseOrigins(r._originsText);
		const headers = parseTokenList(r._headersText);
		const hasWildcardOrigin = origins.includes('*');
		const hasNullOrigin = origins.some((o) => o.toLowerCase() === 'null');
		const hasWildcardHeader = headers.includes('*');
		if (hasNullOrigin) {
			warnings.push('Origin "null" is not allowed.');
		}
		if (r.allow_credentials && hasWildcardOrigin) {
			warnings.push('Cannot combine Allow Credentials with wildcard origin "*".');
		}
		if (r.allow_credentials && hasWildcardHeader) {
			warnings.push('Cannot combine Allow Credentials with wildcard allow header "*".');
		}
		const maxAge = Number(r.max_age_seconds);
		if (!Number.isNaN(maxAge) && (maxAge < 0 || maxAge > 86400)) {
			warnings.push('Max-Age must be between 0 and 86400 seconds.');
		}
		return warnings;
	}

	let hasValidationErrors = $derived(rules.some((r) => ruleWarnings(r).length > 0));
	let dirty = $derived(!loading && initialSnapshot !== '' && JSON.stringify(buildPolicyPayload()) !== initialSnapshot);

	let summaryText = $derived.by(() => {
		if (enabled && learningMode) return 'Active + Learning';
		if (learningMode) return 'Learning';
		if (enabled) return `Active · ${rules.length} rule${rules.length === 1 ? '' : 's'}`;
		return 'Off';
	});

	let summaryTone = $derived<'neutral' | 'primary' | 'success' | 'warning'>(
		enabled && learningMode
			? 'primary'
			: learningMode
				? 'warning'
				: enabled
					? 'success'
					: 'neutral'
	);

	function formatPeerError(pe: CORSPeerError | string): string {
		if (typeof pe === 'string') return pe;
		return `${pe.node_id}: ${pe.error}`;
	}

	async function loadLearned() {
		loadingLearned = true;
		try {
			const res = await api.get<LearnedCORSResponse>(
				`/api/v1/domains/${enc(domain.domain)}/cors/learned`
			);
			observations = Array.isArray(res?.observations) ? res.observations : [];
			peerErrors = Array.isArray(res?.peer_errors) ? res.peer_errors : [];
		} catch (err) {
			observations = [];
			peerErrors = [];
			if (!(err instanceof ApiError && err.status === 404)) {
				toastStore.error(
					err instanceof ApiError ? err.message : 'Failed to load learned CORS observations.'
				);
			}
		} finally {
			loadingLearned = false;
		}
	}

	async function loadAll(autoDisclose = false) {
		loading = true;
		error = '';
		try {
			const [policyRes, learnedRes] = await Promise.all([
				api.get<DomainCORSPolicy>(`/api/v1/domains/${enc(domain.domain)}/cors`).catch((err) => {
					if (err instanceof ApiError && err.status === 404) {
						return { enabled: false, learning_mode: false, rules: [] } as DomainCORSPolicy;
					}
					throw err;
				}),
				api
					.get<LearnedCORSResponse>(`/api/v1/domains/${enc(domain.domain)}/cors/learned`)
					.catch(() => ({ observations: [], peer_errors: [] }) as LearnedCORSResponse)
			]);
			hydratePolicy(policyRes);
			observations = Array.isArray(learnedRes?.observations) ? learnedRes.observations : [];
			peerErrors = Array.isArray(learnedRes?.peer_errors) ? learnedRes.peer_errors : [];
			if (autoDisclose) {
				open = Boolean(
					policyRes?.enabled ||
						policyRes?.learning_mode ||
						(policyRes?.rules?.length ?? 0) > 0 ||
						observations.length > 0
				);
			}
		} catch (err) {
			hydratePolicy({ enabled: false, learning_mode: false, rules: [] });
			error = err instanceof ApiError ? err.message : 'Failed to load Edge CORS policy.';
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		const domName = domain.domain;
		if (domName && domName !== initializedDomain) {
			initializedDomain = domName;
			untrack(() => loadAll(true));
		}
	});

	function addRule() {
		rules = [
			...rules,
			{
				id: '',
				path_prefix: '/api/',
				allow_origins: [],
				allow_methods: ['GET', 'POST', 'OPTIONS'],
				allow_headers: ['Authorization', 'Content-Type'],
				expose_headers: [],
				allow_credentials: false,
				max_age_seconds: 3600,
				handle_preflight: true,
				inject_on_edge_errors: true,
				_originsText: '',
				_headersText: 'Authorization, Content-Type',
				_exposeText: ''
			}
		];
	}

	function toggleMethod(rule: EditableCORSRule, method: string) {
		const cur = new Set(rule.allow_methods.map((m) => m.toUpperCase()));
		if (cur.has(method)) {
			cur.delete(method);
		} else {
			cur.add(method);
		}
		rule.allow_methods = Array.from(cur).sort();
	}

	async function savePolicy() {
		error = '';
		if (hasValidationErrors) {
			error = 'Fix the validation warnings on your CORS rules before saving.';
			return;
		}
		saving = true;
		try {
			const payload = buildPolicyPayload();
			const updated = await api.put<DomainCORSPolicy>(
				`/api/v1/domains/${enc(domain.domain)}/cors`,
				payload
			);
			hydratePolicy(updated);
			toastStore.success('Edge CORS policy saved.');
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Failed to save Edge CORS policy.';
			toastStore.error(error);
		} finally {
			saving = false;
		}
	}

	async function bakeLearned() {
		baking = true;
		error = '';
		try {
			const res = await api.post<CORSBakeResponse>(
				`/api/v1/domains/${enc(domain.domain)}/cors/bake`,
				{ disable_learning: disableLearningAfterBake }
			);
			if (res?.policy) {
				hydratePolicy(res.policy);
			}
			const count = res?.baked_count ?? 0;
			toastStore.success(
				count > 0
					? `Baked ${count} learned CORS ${count === 1 ? 'policy' : 'policies'} into edge rules.`
					: 'No learned CORS policies needed baking.'
			);
			await loadLearned();
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Failed to bake learned CORS policies.';
			toastStore.error(error);
		} finally {
			baking = false;
		}
	}

	async function clearLearned() {
		const ok = await confirmStore.ask({
			title: 'Clear Learned CORS Observations',
			message: `Delete all observed preflight data for ${domain.domain} across every edge node?`,
			confirmLabel: 'Clear Learned Data',
			danger: true
		});
		if (!ok) return;

		clearing = true;
		try {
			await api.del(`/api/v1/domains/${enc(domain.domain)}/cors/learned`);
			observations = [];
			peerErrors = [];
			toastStore.success('Cleared learned CORS observations.');
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to clear learned CORS observations.'
			);
		} finally {
			clearing = false;
		}
	}
</script>

<CollapsibleSection
	title="Edge CORS Policy"
	subtitle="Answer browser preflight checks at the edge, add CORS headers to edge error pages, and learn rules from origin traffic."
	summary={summaryText}
	{summaryTone}
	bind:open
>
	{#snippet actions()}
		{#if open && dirty}
			<span
				class="inline-flex items-center rounded-[3px] border px-2 py-0.5 text-[11px] font-medium"
				style="background: var(--warning-bg); color: var(--warning-text); border-color: var(--warning-text);"
			>
				Unsaved changes
			</span>
		{/if}
		{#if open}
			<button
				type="button"
				class="btn btn-sm btn-primary rounded-[3px]!"
				disabled={saving || loading || !dirty || hasValidationErrors}
				onclick={savePolicy}
			>
				<Save class="h-3.5 w-3.5" />
				<span>{saving ? 'Saving…' : 'Save CORS Policy'}</span>
			</button>
		{/if}
	{/snippet}

	<div class="space-y-4">
		{#if error}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span>{error}</span>
			</div>
		{/if}

		{#if loading}
			<div
				class="h-24 animate-pulse rounded-[5px]"
				style="background: var(--bg-raised);"
			></div>
		{:else}
			<!-- Top Controls -->
			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
				<div
					class="rounded-[5px] border p-3.5"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<ToggleSwitch
						id="cors-enabled"
						compact
						tone="success"
						bind:checked={enabled}
						label="Enable Edge CORS Policy"
						description="Handle matching preflight requests and CORS headers directly at edge nodes."
					/>
				</div>
				<div
					class="rounded-[5px] border p-3.5"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<ToggleSwitch
						id="cors-learning"
						compact
						tone="accent"
						bind:checked={learningMode}
						label="Learn from Origin Preflights"
						description="Record successful origin OPTIONS responses so you can bake real rules in one click."
					/>
				</div>
			</div>

			<!-- Learned Policies Panel -->
			{#if learningMode || observations.length > 0}
				<div
					class="space-y-3 rounded-[5px] border p-4"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
								Learned Preflight Policies ({observations.length})
							</h3>
							<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
								Grouped from successful origin OPTIONS responses across the cluster.
							</p>
						</div>

						<div class="flex flex-wrap items-center gap-2">
							<button
								type="button"
								class="btn btn-sm btn-secondary rounded-[3px]!"
								disabled={loadingLearned}
								onclick={loadLearned}
							>
								<RefreshCw class="h-3.5 w-3.5 {loadingLearned ? 'animate-spin' : ''}" />
								<span>Refresh</span>
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost rounded-[3px]!"
								disabled={clearing || observations.length === 0}
								onclick={clearLearned}
							>
								<Trash2 class="h-3.5 w-3.5" />
								<span>Clear</span>
							</button>
							<button
								type="button"
								class="btn btn-sm btn-primary rounded-[3px]!"
								disabled={baking || observations.length === 0}
								onclick={bakeLearned}
							>
								<Sparkles class="h-3.5 w-3.5" />
								<span>{baking ? 'Baking…' : 'Bake into Edge Policy'}</span>
							</button>
						</div>
					</div>

					<div
						class="rounded-[5px] border px-3 py-2"
						style="background: var(--bg-surface); border-color: var(--border);"
					>
						<ToggleSwitch
							id="cors-disable-learning-bake"
							compact
							bind:checked={disableLearningAfterBake}
							label="Turn off learning mode after baking"
						/>
					</div>

					{#if peerErrors.length > 0}
						<div
							class="rounded-[5px] border px-3 py-2 text-xs"
							style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
							role="alert"
						>
							Partial cluster results — could not reach {peerErrors.length} node{peerErrors.length === 1 ? '' : 's'}:
							{peerErrors.map(formatPeerError).join(', ')}
						</div>
					{/if}

					{#if observations.length === 0}
						<p class="text-xs" style="color: var(--text-muted);">
							No preflight policies observed yet. Send browser requests with CORS preflights while learning mode is on, then click Refresh.
						</p>
					{:else}
						<div class="space-y-2.5">
							{#each observations as obs, idx (`${obs.path_prefix}-${obs.allow_credentials}-${idx}`)}
								<div
									class="space-y-2 rounded-[5px] border p-3"
									style="background: var(--bg-surface); border-color: var(--border);"
								>
									<div class="flex flex-wrap items-center justify-between gap-2">
										<div class="flex flex-wrap items-center gap-1.5">
											<span class="font-mono text-xs font-semibold" style="color: var(--text-primary);">
												{obs.path_prefix}
											</span>
											<span
												class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
												style="background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);"
											>
												{obs.hits} hit{obs.hits === 1 ? '' : 's'}
											</span>
											{#if obs.allow_credentials}
												<span
													class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
													style="background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent-text);"
												>
													Credentials
												</span>
											{/if}
											{#if obs.max_age_seconds > 0}
												<span
													class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[11px]"
													style="background: var(--bg-raised); color: var(--text-muted); border-color: var(--border);"
												>
													max-age {obs.max_age_seconds}s
												</span>
											{/if}
										</div>
										{#if obs.last_seen > 0}
											<span class="text-[11px]" style="color: var(--text-muted);">
												Last seen {formatRelativeTime(obs.last_seen)}
											</span>
										{/if}
									</div>

									<div class="grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
										<div>
											<span class="font-medium" style="color: var(--text-muted);">Allow Origins:</span>
											<span class="ml-1 font-mono" style="color: var(--text-primary);">
												{obs.allow_origins.join(', ') || '—'}
											</span>
										</div>
										<div>
											<span class="font-medium" style="color: var(--text-muted);">Allow Methods:</span>
											<span class="ml-1 font-mono" style="color: var(--text-primary);">
												{obs.allow_methods.join(', ') || '—'}
											</span>
										</div>
										{#if obs.allow_headers && obs.allow_headers.length > 0}
											<div>
												<span class="font-medium" style="color: var(--text-muted);">Allow Headers:</span>
												<span class="ml-1 font-mono" style="color: var(--text-primary);">
													{obs.allow_headers.join(', ')}
												</span>
											</div>
										{/if}
										{#if obs.sample_paths && obs.sample_paths.length > 0}
											<div>
												<span class="font-medium" style="color: var(--text-muted);">Sample Paths:</span>
												<span class="ml-1 font-mono" style="color: var(--text-secondary);">
													{obs.sample_paths.join(', ')}
												</span>
											</div>
										{/if}
										{#if obs.node_ids && obs.node_ids.length > 0}
											<div class="sm:col-span-2">
												<span class="font-medium" style="color: var(--text-muted);">Observed On:</span>
												<span class="ml-1 font-mono" style="color: var(--text-secondary);">
													{obs.node_ids.join(', ')}
												</span>
											</div>
										{/if}
									</div>
								</div>
							{/each}
						</div>
					{/if}
				</div>
			{/if}

			<!-- Rules Editor -->
			<div class="space-y-3">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
							Edge CORS Rules ({rules.length})
						</h3>
						<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
							Longest matching path prefix wins.
						</p>
					</div>
					<button
						type="button"
						class="btn btn-sm btn-secondary rounded-[3px]!"
						onclick={addRule}
					>
						<Plus class="h-3.5 w-3.5" />
						<span>Add Rule</span>
					</button>
				</div>

				{#if rules.length === 0}
					<div
						class="rounded-[5px] border px-4 py-5 text-center text-xs"
						style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
					>
						No CORS rules configured yet. Add a rule manually or enable learning mode to bake observed preflights.
					</div>
				{:else}
					<div class="space-y-3">
						{#each rules as rule, idx (ruleKey(rule))}
							{@const warnings = ruleWarnings(rule)}
							<div
								class="space-y-3 rounded-[5px] border p-3.5"
								style="background: var(--bg-raised); border-color: var(--border);"
							>
								<div class="flex flex-wrap items-center justify-between gap-2">
									<div class="flex min-w-0 flex-wrap items-center gap-2">
										<span class="text-xs font-semibold" style="color: var(--text-primary);">
											Rule #{idx + 1}
										</span>
										<span class="truncate font-mono text-xs" style="color: var(--text-muted);">
											{(rule.path_prefix ?? '').trim() || '/'}
										</span>
										{#if rule.allow_credentials}
											<span
												class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
												style="background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent-text);"
											>
												Credentials
											</span>
										{/if}
									</div>
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost rounded-[3px]!"
										aria-label="Remove CORS rule {idx + 1} ({(rule.path_prefix ?? '').trim() || '/'})"
										onclick={() => (rules = rules.filter((_, i) => i !== idx))}
									>
										<Trash2 class="h-3.5 w-3.5" />
										<span>Remove</span>
									</button>
								</div>

								{#if warnings.length > 0}
									<div
										class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
										style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
										role="alert"
									>
										<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
										<span>{warnings.join(' ')}</span>
									</div>
								{/if}

								<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
									<div>
										<label class="label text-xs" for="cors-prefix-{idx}">Path Prefix</label>
										<input
											id="cors-prefix-{idx}"
											type="text"
											class="input rounded-[3px]! font-mono text-xs"
											placeholder="/api/"
											bind:value={rule.path_prefix}
										/>
									</div>
									<div>
										<label class="label text-xs" for="cors-maxage-{idx}">Max-Age (seconds)</label>
										<input
											id="cors-maxage-{idx}"
											type="number"
											min="0"
											max="86400"
											class="input rounded-[3px]! font-mono text-xs"
											placeholder="3600"
											bind:value={rule.max_age_seconds}
										/>
									</div>
								</div>

								<div>
									<label class="label text-xs" for="cors-origins-{idx}">
										Allowed Origins (one per line or comma-separated)
									</label>
									<textarea
										id="cors-origins-{idx}"
										rows="2"
										class="textarea rounded-[3px]! font-mono text-xs"
										placeholder="https://app.example.com&#10;https://*.example.com"
										bind:value={rule._originsText}
									></textarea>
									<p class="field-hint">
										Use exact origins, <code class="font-mono">https://*.example.com</code>, or <code class="font-mono">*</code> (not valid with credentials).
									</p>
								</div>

								<div>
									<span class="label text-xs" id="cors-methods-label-{idx}">Allowed Methods</span>
									<div
										class="flex flex-wrap gap-1.5"
										role="group"
										aria-labelledby="cors-methods-label-{idx}"
									>
										{#each HTTP_METHODS as method (method)}
											{@const active = rule.allow_methods.includes(method)}
											<button
												type="button"
												aria-pressed={active}
												class="rounded-[3px] border px-2 py-1 font-mono text-[11px] font-medium transition-colors"
												style={active
													? 'background: var(--accent-muted); border-color: var(--accent-text); color: var(--accent-text);'
													: 'background: var(--bg-surface); border-color: var(--border-strong); color: var(--text-secondary);'}
												onclick={() => toggleMethod(rule, method)}
											>
												{method}
											</button>
										{/each}
									</div>
								</div>

								<div>
									<label class="label text-xs" for="cors-headers-{idx}">
										Allowed Headers (comma-separated)
									</label>
									<input
										id="cors-headers-{idx}"
										type="text"
										class="input rounded-[3px]! font-mono text-xs"
										placeholder="Authorization, Content-Type"
										bind:value={rule._headersText}
									/>
								</div>

								<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
									<div
										class="rounded-[5px] border p-2.5"
										style="background: var(--bg-surface); border-color: var(--border);"
									>
										<ToggleSwitch
											id="cors-creds-{idx}"
											compact
											bind:checked={rule.allow_credentials}
											label="Allow Credentials"
											description="Emit Allow-Credentials: true."
										/>
									</div>
									<div
										class="rounded-[5px] border p-2.5"
										style="background: var(--bg-surface); border-color: var(--border);"
									>
										<ToggleSwitch
											id="cors-preflight-{idx}"
											compact
											bind:checked={rule.handle_preflight}
											label="Handle Preflights"
											description="Answer OPTIONS at the edge (204)."
										/>
									</div>
									<div
										class="rounded-[5px] border p-2.5"
										style="background: var(--bg-surface); border-color: var(--border);"
									>
										<ToggleSwitch
											id="cors-errors-{idx}"
											compact
											bind:checked={rule.inject_on_edge_errors}
											label="Edge Error Headers"
											description="Attach CORS on 418/429/403/413."
										/>
									</div>
								</div>

								<details
									class="group rounded-[5px] border"
									style="background: var(--bg-surface); border-color: var(--border);"
								>
									<summary
										class="flex cursor-pointer list-none items-center gap-1.5 px-3 py-2 text-xs font-medium"
										style="color: var(--text-secondary);"
									>
										<ChevronRight
											class="h-3.5 w-3.5 shrink-0 transition-transform duration-150 group-open:rotate-90"
											style="color: var(--text-muted);"
										/>
										<span>Expose Headers (Optional)</span>
									</summary>
									<div class="border-t p-3" style="border-color: var(--border);">
										<label class="label text-xs" for="cors-expose-{idx}">
											Response Headers Exposed to Browsers
										</label>
										<input
											id="cors-expose-{idx}"
											type="text"
											class="input rounded-[3px]! font-mono text-xs"
											placeholder="X-Request-Id, ETag"
											bind:value={rule._exposeText}
										/>
										<p class="field-hint">
											Comma-separated header names. Wildcard <code class="font-mono">*</code> is not allowed.
										</p>
									</div>
								</details>
							</div>
						{/each}
					</div>
				{/if}

				<div class="flex justify-end pt-1">
					<button
						type="button"
						class="btn btn-sm btn-primary rounded-[3px]!"
						disabled={saving || loading || !dirty || hasValidationErrors}
						onclick={savePolicy}
					>
						<Save class="h-3.5 w-3.5" />
						<span>{saving ? 'Saving…' : 'Save CORS Policy'}</span>
					</button>
				</div>
			</div>
		{/if}
	</div>
</CollapsibleSection>
