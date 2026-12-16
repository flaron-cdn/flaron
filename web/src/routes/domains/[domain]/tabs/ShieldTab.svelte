<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Shield,
		ShieldAlert,
		Plus,
		Trash2,
		Save,
		RotateCcw,
		Upload,
		Eye,
		RefreshCw,
		ExternalLink
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, CodeEditor, DirtyGuard } from '$lib/components';
	import type {
		AuthVerifierRule,
		RateLimitTier,
		ShieldAssetMeta,
		ShieldConfig,
		ShieldThemeConfig
	} from '$lib/types';

	interface Props {
		domainName: string;
		onDirtyChange?: (dirty: boolean) => void;
		onStatusChange?: (enabled: boolean, mode: string) => void;
	}

	let { domainName, onDirtyChange, onStatusChange }: Props = $props();

	let loading = $state(true);
	let saving = $state(false);

	// Top-level
	let enabled = $state(false);
	let mode = $state<'enforce' | 'monitor'>('enforce');
	let underAttack = $state(false);
	let underAttackPowBonus = $state(4);
	let underAttackRpsFactor = $state(0.25);
	let togglingUnderAttack = $state(false);
	let dropAiScrapers = $state(true);
	let extraDropUAs = $state('');
	let allowPathPrefixes = $state('');
	let allowUserAgents = $state('');
	let exemptApiFromPow = $state(true);
	let exemptStaticAssets = $state(true);
	let exemptWellKnown = $state(true);
	let exemptMachineMetadata = $state(true);
	let exemptNonGetFromPow = $state(true);
	let exemptAcceptHeaders = $state('');

	// Rate Limit
	let rlEnabled = $state(false);
	let rlScope = $state<'node' | 'cluster'>('cluster');
	let rlKeyBy = $state<'ip' | 'subnet' | 'asn' | 'ja4' | 'global'>('ip');
	let rlStrictFactor = $state(0.25);
	let rlGlobalRps = $state(25);
	let rlGlobalBurst = $state(50);
	let rlPerIpRps = $state(5);
	let rlPerIpBurst = $state(15);
	let rlRetryAfter = $state(15);
	let rlTiers = $state<RateLimitTier[]>([]);

	// PoW & Headless Policy
	let powEnabled = $state(false);
	let powDifficulty = $state(20);
	let powMaxDifficulty = $state(24);
	let powClearanceHours = $state(168);
	let powHttpCode = $state(418);
	let powBeforeCache = $state(false);
	let powBindIpPrefix = $state(false);
	let powCookieBinding = $state<'none' | 'ip' | 'subnet' | 'asn'>('none');
	let powHeadlessThreshold = $state(60);
	let powHeadlessAction = $state<'log' | 'bump_pow' | 'strict_ratelimit' | 'drop'>('log');
	let powHeadlessPowBonus = $state(4);

	// Auth
	interface EditableAuthRule extends AuthVerifierRule {
		_cookiesText: string;
		_statusesText: string;
	}
	let authEnabled = $state(false);
	let authCookieName = $state('__Host-flaron-auth');
	let authSessionTTL = $state(86400);
	let authCacheTTL = $state(600);
	let authNegCacheTTL = $state(30);
	let authInjectBridge = $state(false);
	let authRules = $state<EditableAuthRule[]>([]);

	// Theme & Assets
	let themeTitle = $state('');
	let themeSubtitle = $state('');
	let themeChallengeMsg = $state('');
	let themeRlTitle = $state('');
	let themeRlMsg = $state('');
	let themeContactUrl = $state('');
	let themeLoginUrl = $state('');
	let themeLoginLabel = $state('');
	let themeLogoUrl = $state('');
	let themeDoneLogoUrl = $state('');
	let themeCustomCss = $state('');
	let themeCustomChallengeHtml = $state('');
	let themeCustom429Html = $state('');
	let assets = $state<Record<string, ShieldAssetMeta>>({});

	// Asset upload state
	let uploadFileName = $state('');
	let uploadFile = $state<File | null>(null);
	let uploadingAsset = $state(false);

	// Live sandboxed preview
	let previewKind = $state<'challenge' | '429'>('challenge');
	let previewHtml = $state('');
	let previewLoading = $state(false);
	let previewError = $state('');

	let initialSnap = $state('');

	function buildThemePayload(): ShieldThemeConfig {
		return {
			title: themeTitle.trim() || undefined,
			subtitle: themeSubtitle.trim() || undefined,
			challenge_message: themeChallengeMsg.trim() || undefined,
			rate_limit_title: themeRlTitle.trim() || undefined,
			rate_limit_message: themeRlMsg.trim() || undefined,
			contact_url: themeContactUrl.trim() || undefined,
			login_url: themeLoginUrl.trim() || undefined,
			login_label: themeLoginLabel.trim() || undefined,
			logo_url: themeLogoUrl.trim() || undefined,
			done_logo_url: themeDoneLogoUrl.trim() || undefined,
			custom_css: themeCustomCss || undefined,
			custom_challenge_html: themeCustomChallengeHtml || undefined,
			custom_429_html: themeCustom429Html || undefined
		};
	}

	function buildConfigPayload(): ShieldConfig {
		return {
			enabled,
			mode,
			under_attack: underAttack,
			under_attack_pow_bonus: Number(underAttackPowBonus) || 4,
			under_attack_rps_factor: Number(underAttackRpsFactor) || 0.25,
			drop_ai_scrapers: dropAiScrapers,
			extra_drop_user_agents: splitLinesOrCommas(extraDropUAs),
			allow_path_prefixes: splitLinesOrCommas(allowPathPrefixes),
			allow_user_agents: splitLinesOrCommas(allowUserAgents),
			exempt_api_from_pow: exemptApiFromPow,
			exempt_static_assets: exemptStaticAssets,
			exempt_well_known: exemptWellKnown,
			exempt_machine_metadata: exemptMachineMetadata,
			exempt_non_get_from_pow: exemptNonGetFromPow,
			exempt_accept_headers: splitLinesOrCommas(exemptAcceptHeaders),
			rate_limit: {
				enabled: rlEnabled,
				scope: rlScope,
				key_by: rlKeyBy,
				strict_factor: Number(rlStrictFactor) || 0.25,
				global_rps: Number(rlGlobalRps) || 0,
				global_burst: Number(rlGlobalBurst) || 0,
				per_ip_rps: Number(rlPerIpRps) || 0,
				per_ip_burst: Number(rlPerIpBurst) || 0,
				retry_after_seconds: Number(rlRetryAfter) || 0,
				tiers: rlTiers.map((t) => ({
					name: (t.name ?? '').trim(),
					path_regex: (t.path_regex ?? '').trim(),
					query_regex: (t.query_regex ?? '').trim(),
					scope: t.scope || rlScope,
					key_by: t.key_by || rlKeyBy,
					global_rps: Number(t.global_rps) || 0,
					global_burst: Number(t.global_burst) || 0,
					per_ip_rps: Number(t.per_ip_rps) || 0,
					per_ip_burst: Number(t.per_ip_burst) || 0
				}))
			},
			pow: {
				enabled: powEnabled,
				difficulty: Number(powDifficulty) || 20,
				max_difficulty: Number(powMaxDifficulty) || 24,
				clearance_ttl_hours: Number(powClearanceHours) || 168,
				challenge_http_code: Number(powHttpCode) || 418,
				challenge_before_cache: powBeforeCache,
				bind_ip_prefix: powBindIpPrefix,
				cookie_binding: powCookieBinding,
				headless_threshold: Number(powHeadlessThreshold) || 60,
				headless_action: powHeadlessAction,
				headless_pow_bonus: Number(powHeadlessPowBonus) || 4
			},
			auth: {
				enabled: authEnabled,
				cookie_name: authCookieName.trim() || undefined,
				session_ttl_seconds: Number(authSessionTTL) || 86400,
				cache_ttl_seconds: Number(authCacheTTL) || 600,
				negative_cache_ttl_seconds: Number(authNegCacheTTL) || 30,
				inject_spa_bridge: authInjectBridge,
				rules: authRules.map((r) => ({
					name: (r.name ?? '').trim(),
					local_storage_key: (r.local_storage_key ?? '').trim() || undefined,
					local_storage_json_path: (r.local_storage_json_path ?? '').trim() || undefined,
					cookie_names: splitLinesOrCommas(r._cookiesText),
					header_bearer: Boolean(r.header_bearer),
					header_name: (r.header_name ?? '').trim() || undefined,
					query_param: (r.query_param ?? '').trim() || undefined,
					verify_method: (r.verify_method || 'GET').toUpperCase(),
					verify_path: (r.verify_path ?? '').trim(),
					verify_host: (r.verify_host ?? '').trim() || undefined,
					credential_placement: r.credential_placement || 'bearer_header',
					json_body_field: (r.json_body_field ?? '').trim() || undefined,
					verify_header_name: (r.verify_header_name ?? '').trim() || undefined,
					verify_cookie_name: (r.verify_cookie_name ?? '').trim() || undefined,
					valid_status_codes: splitLinesOrCommas(r._statusesText)
						.map((s) => Number(s))
						.filter((n) => Number.isInteger(n) && n >= 100 && n <= 599),
					valid_json_field: (r.valid_json_field ?? '').trim() || undefined,
					require_jwt_format: Boolean(r.require_jwt_format),
					min_token_length: Number(r.min_token_length) || 16
				}))
			},
			theme: buildThemePayload()
		};
	}

	function hydrate(cfg: ShieldConfig | null) {
		enabled = Boolean(cfg?.enabled);
		mode = cfg?.mode === 'monitor' ? 'monitor' : 'enforce';
		underAttack = Boolean(cfg?.under_attack);
		underAttackPowBonus = cfg?.under_attack_pow_bonus ?? 4;
		underAttackRpsFactor = cfg?.under_attack_rps_factor ?? 0.25;
		dropAiScrapers = cfg?.drop_ai_scrapers ?? true;
		extraDropUAs = joinLines(cfg?.extra_drop_user_agents);
		allowPathPrefixes = joinLines(cfg?.allow_path_prefixes);
		allowUserAgents = joinLines(cfg?.allow_user_agents);
		exemptApiFromPow = cfg?.exempt_api_from_pow ?? true;
		exemptStaticAssets = cfg?.exempt_static_assets ?? true;
		exemptWellKnown = cfg?.exempt_well_known ?? true;
		exemptMachineMetadata = cfg?.exempt_machine_metadata ?? true;
		exemptNonGetFromPow = cfg?.exempt_non_get_from_pow ?? true;
		exemptAcceptHeaders = joinLines(cfg?.exempt_accept_headers);

		rlEnabled = Boolean(cfg?.rate_limit?.enabled);
		rlScope = cfg?.rate_limit?.scope === 'node' ? 'node' : 'cluster';
		const kb = cfg?.rate_limit?.key_by;
		rlKeyBy =
			kb === 'subnet' || kb === 'asn' || kb === 'ja4' || kb === 'global' || kb === 'ip' ? kb : 'ip';
		rlStrictFactor = cfg?.rate_limit?.strict_factor ?? 0.25;
		rlGlobalRps = cfg?.rate_limit?.global_rps ?? 25;
		rlGlobalBurst = cfg?.rate_limit?.global_burst ?? 50;
		rlPerIpRps = cfg?.rate_limit?.per_ip_rps ?? 5;
		rlPerIpBurst = cfg?.rate_limit?.per_ip_burst ?? 15;
		rlRetryAfter = cfg?.rate_limit?.retry_after_seconds ?? 15;
		rlTiers = (cfg?.rate_limit?.tiers ?? []).map((t) => ({
			...t,
			scope: t.scope || rlScope,
			key_by: t.key_by || rlKeyBy
		}));

		powEnabled = Boolean(cfg?.pow?.enabled);
		powDifficulty = cfg?.pow?.difficulty ?? 20;
		powMaxDifficulty = cfg?.pow?.max_difficulty ?? 24;
		powClearanceHours = cfg?.pow?.clearance_ttl_hours ?? 168;
		powHttpCode = cfg?.pow?.challenge_http_code ?? 418;
		powBeforeCache = Boolean(cfg?.pow?.challenge_before_cache);
		powBindIpPrefix = Boolean(cfg?.pow?.bind_ip_prefix);
		const cb = cfg?.pow?.cookie_binding;
		powCookieBinding = cb === 'ip' || cb === 'subnet' || cb === 'asn' || cb === 'none' ? cb : (powBindIpPrefix ? 'subnet' : 'none');
		powHeadlessThreshold = cfg?.pow?.headless_threshold ?? 60;
		const ha = cfg?.pow?.headless_action;
		powHeadlessAction =
			ha === 'bump_pow' || ha === 'strict_ratelimit' || ha === 'drop' || ha === 'log' ? ha : 'log';
		powHeadlessPowBonus = cfg?.pow?.headless_pow_bonus ?? 4;

		authEnabled = Boolean(cfg?.auth?.enabled);
		authCookieName = cfg?.auth?.cookie_name || '__Host-flaron-auth';
		authSessionTTL = cfg?.auth?.session_ttl_seconds ?? 86400;
		authCacheTTL = cfg?.auth?.cache_ttl_seconds ?? 600;
		authNegCacheTTL = cfg?.auth?.negative_cache_ttl_seconds ?? 30;
		authInjectBridge = Boolean(cfg?.auth?.inject_spa_bridge);
		authRules = (cfg?.auth?.rules ?? []).map((r) => ({
			...r,
			_cookiesText: (r.cookie_names ?? []).join(', '),
			_statusesText: (r.valid_status_codes ?? [200]).join(', ')
		}));

		const th = cfg?.theme;
		themeTitle = th?.title ?? '';
		themeSubtitle = th?.subtitle ?? '';
		themeChallengeMsg = th?.challenge_message ?? '';
		themeRlTitle = th?.rate_limit_title ?? '';
		themeRlMsg = th?.rate_limit_message ?? '';
		themeContactUrl = th?.contact_url ?? '';
		themeLoginUrl = th?.login_url ?? '';
		themeLoginLabel = th?.login_label ?? '';
		themeLogoUrl = th?.logo_url ?? '';
		themeDoneLogoUrl = th?.done_logo_url ?? '';
		themeCustomCss = th?.custom_css ?? '';
		themeCustomChallengeHtml = th?.custom_challenge_html ?? '';
		themeCustom429Html = th?.custom_429_html ?? '';
		assets = th?.assets ? { ...th.assets } : {};

		initialSnap = JSON.stringify(buildConfigPayload());
		onStatusChange?.(enabled, mode);
	}

	async function load() {
		loading = true;
		try {
			const data = await api.get<ShieldConfig>(`/api/v1/domains/${enc(domainName)}/shield`);
			hydrate(data);
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				hydrate(null);
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Shield config.');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		load();
	});

	let dirty = $derived(!loading && initialSnap !== '' && JSON.stringify(buildConfigPayload()) !== initialSnap);
	$effect(() => {
		onDirtyChange?.(dirty);
	});

	function addTier() {
		rlTiers = [
			...rlTiers,
			{
				name: 'deep-pages',
				path_regex: '',
				query_regex: 'page=([2-9]|[1-9][0-9]+)',
				scope: rlScope,
				key_by: rlKeyBy,
				global_rps: 2,
				global_burst: 5,
				per_ip_rps: 0.5,
				per_ip_burst: 2
			}
		];
	}

	async function toggleUnderAttackNow() {
		const nextState = !underAttack;
		const ok = await confirmStore.ask({
			title: nextState ? 'Enable Under Attack Mode?' : 'Disable Under Attack Mode?',
			message: nextState
				? `Immediately tighten unauthenticated rate limits (×${underAttackRpsFactor}), add +${underAttackPowBonus} PoW bits, and drop spoofed/ancient/headless bots on ${domainName}?`
				: `Return ${domainName} to normal Shield policy?`,
			confirmLabel: nextState ? 'Enable Under Attack' : 'Disable Under Attack',
			danger: nextState
		});
		if (!ok) return;
		togglingUnderAttack = true;
		try {
			const updated = await api.post<ShieldConfig>(
				`/api/v1/domains/${enc(domainName)}/shield/under-attack`,
				{
					under_attack: nextState,
					under_attack_pow_bonus: Number(underAttackPowBonus) || 4,
					under_attack_rps_factor: Number(underAttackRpsFactor) || 0.25
				}
			);
			hydrate(updated);
			toastStore.success(nextState ? `Under Attack Mode ENABLED for ${domainName}.` : `Under Attack Mode disabled for ${domainName}.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to toggle Under Attack Mode.');
		} finally {
			togglingUnderAttack = false;
		}
	}

	function addAuthRule() {
		authRules = [
			...authRules,
			{
				name: `rule-${authRules.length + 1}`,
				local_storage_key: '',
				local_storage_json_path: '',
				cookie_names: [],
				header_bearer: true,
				header_name: '',
				query_param: '',
				verify_method: 'GET',
				verify_path: '/api/v1/me',
				verify_host: '',
				credential_placement: 'bearer_header',
				json_body_field: '',
				verify_header_name: '',
				verify_cookie_name: '',
				valid_status_codes: [200],
				valid_json_field: '',
				require_jwt_format: false,
				min_token_length: 16,
				_cookiesText: '',
				_statusesText: '200'
			}
		];
	}

	async function save() {
		saving = true;
		try {
			const payload = buildConfigPayload();
			const updated = await api.put<ShieldConfig>(`/api/v1/domains/${enc(domainName)}/shield`, payload);
			hydrate(updated);
			toastStore.success('Shield edge protection configuration saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save Shield configuration.');
		} finally {
			saving = false;
		}
	}

	async function resetShield() {
		const ok = await confirmStore.ask({
			title: 'Disable & Delete Shield Config',
			message: `Remove all Shield rules, rate limits, PoW settings, and theme customization for ${domainName}?`,
			confirmLabel: 'Reset Shield',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/shield`);
			hydrate(null);
			toastStore.success('Shield configuration removed.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to reset Shield.');
		}
	}

	async function uploadAsset(e: SubmitEvent) {
		e.preventDefault();
		if (!uploadFile) {
			toastStore.error('Select a file to upload.');
			return;
		}
		const name = (uploadFileName.trim() || uploadFile.name).trim();
		if (!name) return;
		uploadingAsset = true;
		try {
			const ct = uploadFile.type || 'application/octet-stream';
			await api.upload(
				`/api/v1/domains/${enc(domainName)}/shield/assets/${enc(name)}`,
				uploadFile,
				'PUT',
				{ 'Content-Type': ct }
			);
			toastStore.success(`Uploaded theme asset "${name}".`);
			uploadFileName = '';
			uploadFile = null;
			await load();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to upload theme asset.');
		} finally {
			uploadingAsset = false;
		}
	}

	async function deleteAsset(name: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Theme Asset',
			message: `Remove "${name}" from ${domainName}'s Shield assets?`,
			confirmLabel: 'Delete Asset',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/shield/assets/${enc(name)}`);
			const next = { ...assets };
			delete next[name];
			assets = next;
			toastStore.success(`Deleted asset "${name}".`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete asset.');
		}
	}

	async function renderPreview(kind: 'challenge' | '429' = previewKind) {
		previewKind = kind;
		previewLoading = true;
		previewError = '';
		try {
			const res = await api.post<{ html: string }>(`/api/v1/domains/${enc(domainName)}/shield/preview`, {
				kind,
				theme: buildThemePayload()
			});
			previewHtml = res?.html ?? '';
		} catch (err) {
			previewError = err instanceof ApiError ? err.message : 'Preview endpoint failed.';
		} finally {
			previewLoading = false;
		}
	}
</script>

<div class="space-y-5">
	<!-- Master Shield Card -->
	<div class="card">
		<div class="card-header">
			<div class="flex items-center gap-2">
				<Shield class="h-4 w-4" style="color: var(--accent-text);" />
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Shield Edge Protection
				</h2>
				<Badge variant={enabled ? (mode === 'monitor' ? 'warning' : 'success') : 'neutral'}>
					{enabled ? (mode === 'monitor' ? 'Monitor Mode' : 'Enforcing') : 'Disabled'}
				</Badge>
			</div>
			<div class="flex items-center gap-2">
				<button type="button" class="btn btn-sm btn-danger-ghost" onclick={resetShield}>
					<RotateCcw class="h-3.5 w-3.5" /> Reset
				</button>
				<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={save}>
					<Save class="h-3.5 w-3.5" />
					<span>{saving ? 'Saving…' : 'Save Shield'}</span>
				</button>
			</div>
		</div>

		<div class="card-body space-y-5">
			{#if loading}
				<div class="h-32 animate-pulse rounded-lg" style="background: var(--bg-raised);"></div>
			{:else}
				<!-- Under Attack Mode Banner -->
				<div
					class="flex flex-wrap items-center justify-between gap-4 rounded-xl border p-4"
					style={underAttack
						? 'background: var(--danger-bg); border-color: var(--danger-text);'
						: 'background: var(--bg-raised); border-color: var(--border);'}
				>
					<div class="space-y-1">
						<div class="flex items-center gap-2">
							<ShieldAlert class="h-4 w-4" style="color: {underAttack ? 'var(--danger-text)' : 'var(--warning-text)'};" />
							<span class="text-sm font-semibold" style="color: var(--text-primary);">
								Under Attack Mode
							</span>
							<Badge variant={underAttack ? 'danger' : 'neutral'} dot>
								{underAttack ? 'ACTIVE' : 'Standby'}
							</Badge>
						</div>
						<p class="text-xs" style="color: var(--text-secondary);">
							Tightens unauth RPS (×{underAttackRpsFactor}), adds +{underAttackPowBonus} PoW difficulty bits, and drops spoofed/ancient/headless bots immediately across the fleet.
						</p>
					</div>
					<div class="flex flex-wrap items-center gap-3">
						<div class="flex items-center gap-2 text-xs">
							<label for="ua-pow-bonus" style="color: var(--text-muted);">PoW +bits</label>
							<input id="ua-pow-bonus" type="number" min="1" max="12" class="input !w-16 !py-1 font-mono text-xs" bind:value={underAttackPowBonus} />
							<label for="ua-rps-fac" style="color: var(--text-muted);">RPS ×</label>
							<input id="ua-rps-fac" type="number" step="0.05" min="0.05" max="1" class="input !w-20 !py-1 font-mono text-xs" bind:value={underAttackRpsFactor} />
						</div>
						<button
							type="button"
							class="btn btn-sm {underAttack ? 'btn-secondary' : 'btn-danger'}"
							disabled={togglingUnderAttack}
							onclick={toggleUnderAttackNow}
						>
							{togglingUnderAttack ? 'Updating…' : underAttack ? 'Disable Under Attack' : 'Enable Under Attack'}
						</button>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<label
						class="flex items-center gap-2.5 rounded-lg border p-3.5 text-sm font-medium"
						style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
					>
						<input type="checkbox" bind:checked={enabled} />
						<span>Enable Shield Protection on {domainName}</span>
					</label>
					<div>
						<label class="label" for="sh-mode">Enforcement Mode</label>
						<select id="sh-mode" class="select" bind:value={mode}>
							<option value="enforce">Enforce (block, rate-limit, and challenge traffic)</option>
							<option value="monitor">Monitor (log decisions without blocking)</option>
						</select>
					</div>
				</div>

				<!-- Bot Drops & Exemptions -->
				<div class="rounded-lg border p-4 space-y-4" style="border-color: var(--border);">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Bot Drops &amp; Request Exemptions
					</h3>
					<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3 text-xs" style="color: var(--text-primary);">
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={dropAiScrapers} />
							<span>Drop known AI scrapers</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={exemptStaticAssets} />
							<span>Exempt static assets</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={exemptWellKnown} />
							<span>Exempt /.well-known/*</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={exemptMachineMetadata} />
							<span>Exempt machine metadata (RSS/sitemap)</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={exemptApiFromPow} />
							<span>Exempt API paths from PoW</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={exemptNonGetFromPow} />
							<span>Exempt non-GET from PoW</span>
						</label>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div>
							<label class="label" for="sh-drop-uas">Extra Dropped User-Agents (one per line)</label>
							<textarea id="sh-drop-uas" rows="2" class="textarea font-mono" placeholder="BadBot/1.0" bind:value={extraDropUAs}></textarea>
						</div>
						<div>
							<label class="label" for="sh-allow-uas">Allowed User-Agents (one per line)</label>
							<textarea id="sh-allow-uas" rows="2" class="textarea font-mono" placeholder="UptimeMonitor/2.0" bind:value={allowUserAgents}></textarea>
						</div>
						<div>
							<label class="label" for="sh-allow-paths">Allowed Path Prefixes (one per line)</label>
							<textarea id="sh-allow-paths" rows="2" class="textarea font-mono" placeholder="/federation/&#10;/api/health" bind:value={allowPathPrefixes}></textarea>
						</div>
						<div>
							<label class="label" for="sh-exempt-accept">Exempt Accept Headers (one per line)</label>
							<textarea id="sh-exempt-accept" rows="2" class="textarea font-mono" placeholder="application/activity+json&#10;application/ld+json" bind:value={exemptAcceptHeaders}></textarea>
						</div>
					</div>
				</div>

				<!-- Rate Limiting -->
				<div class="rounded-lg border p-4 space-y-4" style="border-color: var(--border);">
					<div class="flex items-center justify-between gap-2">
						<label class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
							<input type="checkbox" bind:checked={rlEnabled} />
							<span>Unauthenticated Global &amp; Tiered Rate Limiting</span>
						</label>
						<button type="button" class="btn btn-sm btn-secondary" onclick={addTier}>
							<Plus class="h-3.5 w-3.5" /> Add Tier
						</button>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
						<div>
							<label class="label text-xs" for="rl-scope">Rate Limit Scope</label>
							<select id="rl-scope" class="select" bind:value={rlScope}>
								<option value="cluster">Cluster-Wide (Fleet Coordinated)</option>
								<option value="node">Per-Node (Local Only)</option>
							</select>
						</div>
						<div>
							<label class="label text-xs" for="rl-keyby">Key Dimension</label>
							<select id="rl-keyby" class="select font-mono" bind:value={rlKeyBy}>
								<option value="ip">ip — Client IP</option>
								<option value="subnet">subnet — /24 (v4) or /48 (v6)</option>
								<option value="asn">asn — Autonomous System</option>
								<option value="ja4">ja4 — TLS JA4 Fingerprint</option>
								<option value="global">global — Domain-wide pool</option>
							</select>
						</div>
						<div>
							<label class="label text-xs" for="rl-strict">Strict / Headless Factor (0.05–1.0)</label>
							<input id="rl-strict" type="number" step="0.05" min="0.05" max="1" class="input font-mono" bind:value={rlStrictFactor} />
						</div>
					</div>

					<div class="grid grid-cols-2 gap-3 sm:grid-cols-5">
						<div>
							<label class="label text-xs" for="rl-grps">Global RPS</label>
							<input id="rl-grps" type="number" step="0.1" min="0" class="input font-mono" bind:value={rlGlobalRps} />
						</div>
						<div>
							<label class="label text-xs" for="rl-gburst">Global Burst</label>
							<input id="rl-gburst" type="number" min="0" class="input font-mono" bind:value={rlGlobalBurst} />
						</div>
						<div>
							<label class="label text-xs" for="rl-iprps">Per-IP RPS</label>
							<input id="rl-iprps" type="number" step="0.1" min="0" class="input font-mono" bind:value={rlPerIpRps} />
						</div>
						<div>
							<label class="label text-xs" for="rl-ipburst">Per-IP Burst</label>
							<input id="rl-ipburst" type="number" min="0" class="input font-mono" bind:value={rlPerIpBurst} />
						</div>
						<div>
							<label class="label text-xs" for="rl-retry">Retry-After (s)</label>
							<input id="rl-retry" type="number" min="0" class="input font-mono" bind:value={rlRetryAfter} />
						</div>
					</div>

					{#each rlTiers as tier, idx}
						<div class="rounded-lg border p-3 space-y-2.5" style="background: var(--bg-raised); border-color: var(--border);">
							<div class="flex items-center justify-between gap-2">
								<span class="text-xs font-semibold" style="color: var(--text-secondary);">Tier #{idx + 1}</span>
								<button
									type="button"
									class="btn btn-sm btn-danger-ghost"
									onclick={() => (rlTiers = rlTiers.filter((_, i) => i !== idx))}
								>
									<Trash2 class="h-3.5 w-3.5" /> Remove
								</button>
							</div>
							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
								<div>
									<label class="label text-xs" for="tier-name-{idx}">Name</label>
									<input id="tier-name-{idx}" type="text" class="input font-mono" bind:value={tier.name} />
								</div>
								<div>
									<label class="label text-xs" for="tier-path-{idx}">Path Regex</label>
									<input id="tier-path-{idx}" type="text" class="input font-mono" placeholder="^/archive/" bind:value={tier.path_regex} />
								</div>
								<div>
									<label class="label text-xs" for="tier-query-{idx}">Query Regex</label>
									<input id="tier-query-{idx}" type="text" class="input font-mono" placeholder="page=([2-9]|[1-9][0-9]+)" bind:value={tier.query_regex} />
								</div>
							</div>
							<div class="grid grid-cols-2 gap-2.5 sm:grid-cols-6">
								<div>
									<label class="label text-xs" for="tier-scope-{idx}">Scope</label>
									<select id="tier-scope-{idx}" class="select !text-xs" bind:value={tier.scope}>
										<option value="cluster">Cluster</option>
										<option value="node">Node</option>
									</select>
								</div>
								<div>
									<label class="label text-xs" for="tier-keyby-{idx}">Key By</label>
									<select id="tier-keyby-{idx}" class="select font-mono !text-xs" bind:value={tier.key_by}>
										<option value="ip">ip</option>
										<option value="subnet">subnet</option>
										<option value="asn">asn</option>
										<option value="ja4">ja4</option>
										<option value="global">global</option>
									</select>
								</div>
								<div>
									<label class="label text-xs" for="tier-grps-{idx}">Global RPS</label>
									<input id="tier-grps-{idx}" type="number" step="0.1" min="0" class="input font-mono" bind:value={tier.global_rps} />
								</div>
								<div>
									<label class="label text-xs" for="tier-gburst-{idx}">Global Burst</label>
									<input id="tier-gburst-{idx}" type="number" min="0" class="input font-mono" bind:value={tier.global_burst} />
								</div>
								<div>
									<label class="label text-xs" for="tier-iprps-{idx}">Per-Key RPS</label>
									<input id="tier-iprps-{idx}" type="number" step="0.1" min="0" class="input font-mono" bind:value={tier.per_ip_rps} />
								</div>
								<div>
									<label class="label text-xs" for="tier-ipburst-{idx}">Per-Key Burst</label>
									<input id="tier-ipburst-{idx}" type="number" min="0" class="input font-mono" bind:value={tier.per_ip_burst} />
								</div>
							</div>
						</div>
					{/each}
				</div>

				<!-- Proof-of-Work -->
				<div class="rounded-lg border p-4 space-y-4" style="border-color: var(--border);">
					<label class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={powEnabled} />
						<span>JavaScript Proof-of-Work Challenge</span>
					</label>
					<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
						<div>
							<label class="label text-xs" for="pow-diff">Base Difficulty (8–32)</label>
							<input id="pow-diff" type="number" min="8" max="32" class="input font-mono" bind:value={powDifficulty} />
						</div>
						<div>
							<label class="label text-xs" for="pow-max">Max Adaptive Difficulty</label>
							<input id="pow-max" type="number" min="8" max="32" class="input font-mono" bind:value={powMaxDifficulty} />
						</div>
						<div>
							<label class="label text-xs" for="pow-ttl">Clearance TTL (hours)</label>
							<input id="pow-ttl" type="number" min="1" class="input font-mono" bind:value={powClearanceHours} />
						</div>
						<div>
							<label class="label text-xs" for="pow-code">Challenge HTTP Code</label>
							<select id="pow-code" class="select font-mono" bind:value={powHttpCode}>
								<option value={418}>418</option>
								<option value={403}>403</option>
								<option value={429}>429</option>
								<option value={200}>200</option>
							</select>
						</div>
					</div>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-4">
						<div>
							<label class="label text-xs" for="pow-bind">Clearance Cookie Binding</label>
							<select id="pow-bind" class="select font-mono" bind:value={powCookieBinding}>
								<option value="none">none (UA family only)</option>
								<option value="ip">ip (exact client IP)</option>
								<option value="subnet">subnet (/24 v4 or /48 v6)</option>
								<option value="asn">asn (Autonomous System)</option>
							</select>
						</div>
						<div>
							<label class="label text-xs" for="pow-hthresh">Headless Score Threshold (0–100)</label>
							<input id="pow-hthresh" type="number" min="0" max="100" class="input font-mono" bind:value={powHeadlessThreshold} />
						</div>
						<div>
							<label class="label text-xs" for="pow-hact">Headless Detection Action</label>
							<select id="pow-hact" class="select font-mono" bind:value={powHeadlessAction}>
								<option value="log">log (telemetry only)</option>
								<option value="bump_pow">bump_pow (require harder retry)</option>
								<option value="strict_ratelimit">strict_ratelimit (apply strict factor)</option>
								<option value="drop">drop (reject 403)</option>
							</select>
						</div>
						<div>
							<label class="label text-xs" for="pow-hbonus">Headless PoW Bonus (+bits)</label>
							<input id="pow-hbonus" type="number" min="1" max="12" class="input font-mono" bind:value={powHeadlessPowBonus} />
						</div>
					</div>
					<div class="flex flex-wrap gap-5 text-xs" style="color: var(--text-primary);">
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={powBeforeCache} />
							<span>Challenge before Edge Cache</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" bind:checked={powBindIpPrefix} />
							<span>Legacy /24 &amp; /48 IP-prefix binding</span>
						</label>
					</div>
				</div>

				<!-- Verified Auth Bypass (all 18 AuthVerifierRule fields incl. query_param!) -->
				<div class="rounded-lg border p-4 space-y-4" style="border-color: var(--border);">
					<div class="flex items-center justify-between gap-2">
						<label class="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
							<input type="checkbox" bind:checked={authEnabled} />
							<span>Declarative Verified Auth Bypass ({authRules.length} rules)</span>
						</label>
						<button type="button" class="btn btn-sm btn-secondary" onclick={addAuthRule}>
							<Plus class="h-3.5 w-3.5" /> Add Verifier Rule
						</button>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-4">
						<div>
							<label class="label text-xs" for="auth-cookie">Edge Auth Cookie</label>
							<input id="auth-cookie" type="text" class="input font-mono" bind:value={authCookieName} />
						</div>
						<div>
							<label class="label text-xs" for="auth-sttl">Session TTL (s)</label>
							<input id="auth-sttl" type="number" min="60" class="input font-mono" bind:value={authSessionTTL} />
						</div>
						<div>
							<label class="label text-xs" for="auth-cttl">Positive Cache TTL (s)</label>
							<input id="auth-cttl" type="number" min="1" class="input font-mono" bind:value={authCacheTTL} />
						</div>
						<div>
							<label class="label text-xs" for="auth-ncttl">Negative Cache TTL (s)</label>
							<input id="auth-ncttl" type="number" min="1" class="input font-mono" bind:value={authNegCacheTTL} />
						</div>
					</div>

					<label class="flex items-center gap-2 text-xs font-medium" style="color: var(--text-primary);">
						<input type="checkbox" bind:checked={authInjectBridge} />
						<span>Inject SPA localStorage session bridge</span>
					</label>

					{#each authRules as rule, idx}
						<div class="rounded-lg border p-3.5 space-y-3" style="background: var(--bg-raised); border-color: var(--border);">
							<div class="flex items-center justify-between gap-2">
								<span class="text-xs font-semibold" style="color: var(--text-primary);">
									Verifier Rule #{idx + 1}
								</span>
								<button
									type="button"
									class="btn btn-sm btn-danger-ghost"
									onclick={() => (authRules = authRules.filter((_, i) => i !== idx))}
								>
									<Trash2 class="h-3.5 w-3.5" /> Remove
								</button>
							</div>

							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
								<div>
									<label class="label text-xs" for="ar-name-{idx}">Rule Name</label>
									<input id="ar-name-{idx}" type="text" class="input font-mono" bind:value={rule.name} />
								</div>
								<div>
									<label class="label text-xs" for="ar-lskey-{idx}">localStorage Key</label>
									<input id="ar-lskey-{idx}" type="text" class="input font-mono" placeholder="session" bind:value={rule.local_storage_key} />
								</div>
								<div>
									<label class="label text-xs" for="ar-lspath-{idx}">localStorage JSON Path</label>
									<input id="ar-lspath-{idx}" type="text" class="input font-mono" placeholder="token|profiles[id=$.active].jwt" bind:value={rule.local_storage_json_path} />
								</div>
							</div>

							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
								<div>
									<label class="label text-xs" for="ar-cookies-{idx}">Cookie Names (comma)</label>
									<input id="ar-cookies-{idx}" type="text" class="input font-mono" placeholder="session, jwt" bind:value={rule._cookiesText} />
								</div>
								<div>
									<label class="label text-xs" for="ar-hdr-{idx}">Custom Header Name</label>
									<input id="ar-hdr-{idx}" type="text" class="input font-mono" placeholder="X-Session-Token" bind:value={rule.header_name} />
								</div>
								<div>
									<label class="label text-xs" for="ar-qparam-{idx}">Query Parameter</label>
									<input id="ar-qparam-{idx}" type="text" class="input font-mono" placeholder="access_token" bind:value={rule.query_param} />
								</div>
								<div>
									<label class="label text-xs" for="ar-minlen-{idx}">Min Token Length</label>
									<input id="ar-minlen-{idx}" type="number" min="1" class="input font-mono" bind:value={rule.min_token_length} />
								</div>
							</div>

							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
								<div>
									<label class="label text-xs" for="ar-method-{idx}">Verify Method</label>
									<select id="ar-method-{idx}" class="select font-mono" bind:value={rule.verify_method}>
										<option value="GET">GET</option>
										<option value="POST">POST</option>
										<option value="HEAD">HEAD</option>
									</select>
								</div>
								<div>
									<label class="label text-xs" for="ar-path-{idx}">Verify Origin Path</label>
									<input id="ar-path-{idx}" type="text" class="input font-mono" placeholder="/api/v1/me" bind:value={rule.verify_path} />
								</div>
								<div>
									<label class="label text-xs" for="ar-host-{idx}">Verify Host Override</label>
									<input id="ar-host-{idx}" type="text" class="input font-mono" placeholder="optional" bind:value={rule.verify_host} />
								</div>
								<div>
									<label class="label text-xs" for="ar-place-{idx}">Credential Placement</label>
									<select id="ar-place-{idx}" class="select font-mono" bind:value={rule.credential_placement}>
										<option value="bearer_header">bearer_header</option>
										<option value="json_body">json_body</option>
										<option value="forward_cookies">forward_cookies</option>
										<option value="header">header</option>
										<option value="cookie">cookie</option>
									</select>
								</div>
							</div>

							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
								<div>
									<label class="label text-xs" for="ar-jfield-{idx}">JSON Body Field</label>
									<input id="ar-jfield-{idx}" type="text" class="input font-mono" placeholder="token" bind:value={rule.json_body_field} />
								</div>
								<div>
									<label class="label text-xs" for="ar-vhdr-{idx}">Verify Header Name</label>
									<input id="ar-vhdr-{idx}" type="text" class="input font-mono" placeholder="X-Auth-Token" bind:value={rule.verify_header_name} />
								</div>
								<div>
									<label class="label text-xs" for="ar-vcookie-{idx}">Verify Cookie Name</label>
									<input id="ar-vcookie-{idx}" type="text" class="input font-mono" placeholder="session" bind:value={rule.verify_cookie_name} />
								</div>
								<div>
									<label class="label text-xs" for="ar-statuses-{idx}">Valid Status Codes</label>
									<input id="ar-statuses-{idx}" type="text" class="input font-mono" placeholder="200" bind:value={rule._statusesText} />
								</div>
							</div>

							<div class="grid grid-cols-1 items-end gap-2.5 sm:grid-cols-3">
								<div>
									<label class="label text-xs" for="ar-vjson-{idx}">Required Truthy JSON Field</label>
									<input id="ar-vjson-{idx}" type="text" class="input font-mono" placeholder="user.id" bind:value={rule.valid_json_field} />
								</div>
								<label class="flex items-center gap-2 pb-2 text-xs" style="color: var(--text-primary);">
									<input type="checkbox" bind:checked={rule.header_bearer} />
									<span>Accept Authorization: Bearer</span>
								</label>
								<label class="flex items-center gap-2 pb-2 text-xs" style="color: var(--text-primary);">
									<input type="checkbox" bind:checked={rule.require_jwt_format} />
									<span>Pre-filter 3-segment JWT</span>
								</label>
							</div>
						</div>
					{/each}
				</div>

				<!-- Custom Theme & Branding -->
				<div class="rounded-lg border p-4 space-y-4" style="border-color: var(--border);">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Custom Theme &amp; Branding (100% Per-Domain)
					</h3>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						<div>
							<label class="label text-xs" for="th-title">Challenge Title</label>
							<input id="th-title" type="text" class="input" placeholder="Checking your browser" bind:value={themeTitle} />
						</div>
						<div>
							<label class="label text-xs" for="th-sub">Subtitle</label>
							<input id="th-sub" type="text" class="input" placeholder="Optional subtitle" bind:value={themeSubtitle} />
						</div>
						<div>
							<label class="label text-xs" for="th-cmsg">Challenge Status Message</label>
							<input id="th-cmsg" type="text" class="input" placeholder="Verifying your browser…" bind:value={themeChallengeMsg} />
						</div>
						<div>
							<label class="label text-xs" for="th-rtitle">429 Page Title</label>
							<input id="th-rtitle" type="text" class="input" placeholder="Too many requests" bind:value={themeRlTitle} />
						</div>
						<div class="sm:col-span-2">
							<label class="label text-xs" for="th-rmsg">429 Page Message</label>
							<input id="th-rmsg" type="text" class="input" placeholder="Heavy automated traffic right now…" bind:value={themeRlMsg} />
						</div>
						<div>
							<label class="label text-xs" for="th-login">Login URL</label>
							<input id="th-login" type="text" class="input font-mono" placeholder="/login" bind:value={themeLoginUrl} />
						</div>
						<div>
							<label class="label text-xs" for="th-loginlbl">Login Button Label</label>
							<input id="th-loginlbl" type="text" class="input" placeholder="Log in" bind:value={themeLoginLabel} />
						</div>
						<div>
							<label class="label text-xs" for="th-contact">Contact URL</label>
							<input id="th-contact" type="text" class="input font-mono" placeholder="mailto:ops@example.com" bind:value={themeContactUrl} />
						</div>
						<div>
							<label class="label text-xs" for="th-logo">Logo URL (active)</label>
							<input id="th-logo" type="text" class="input font-mono" placeholder="/_edge/shield/assets/logo.svg" bind:value={themeLogoUrl} />
						</div>
						<div>
							<label class="label text-xs" for="th-dlogo">Done Logo URL (verified)</label>
							<input id="th-dlogo" type="text" class="input font-mono" placeholder="/_edge/shield/assets/done.webp" bind:value={themeDoneLogoUrl} />
						</div>
					</div>

					<CodeEditor
						id="th-css"
						label="Custom CSS"
						language="css"
						rows={6}
						maxBytes={65536}
						placeholder=":root &#123; --accent: #2563eb; &#125;"
						bind:value={themeCustomCss}
					/>

					<div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
						<CodeEditor
							id="th-chtml"
							label="Custom Challenge HTML Override (optional)"
							language="html"
							rows={5}
							maxBytes={262144}
							placeholder="Optional full HTML template override…"
							bind:value={themeCustomChallengeHtml}
						/>
						<CodeEditor
							id="th-rhtml"
							label="Custom 429 HTML Override (optional)"
							language="html"
							rows={5}
							maxBytes={262144}
							placeholder="Optional full 429 HTML template override…"
							bind:value={themeCustom429Html}
						/>
					</div>

					<!-- Sandboxed Live Iframe Preview -->
					<div class="rounded-xl border p-4 space-y-3" style="background: var(--bg-raised); border-color: var(--border);">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<div>
								<h4 class="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
									<Eye class="h-3.5 w-3.5" style="color: var(--accent-text);" />
									<span>Sandboxed Live Theme Preview</span>
								</h4>
								<p class="text-xs" style="color: var(--text-muted);">
									Renders your current unsaved Theme &amp; CSS directly through Shield's template engine in a sandboxed iframe.
								</p>
							</div>
							<div class="flex items-center gap-2">
								<button
									type="button"
									class="btn btn-sm {previewKind === 'challenge' ? 'btn-primary' : 'btn-secondary'}"
									disabled={previewLoading}
									onclick={() => renderPreview('challenge')}
								>
									Preview Challenge
								</button>
								<button
									type="button"
									class="btn btn-sm {previewKind === '429' ? 'btn-primary' : 'btn-secondary'}"
									disabled={previewLoading}
									onclick={() => renderPreview('429')}
								>
									Preview 429
								</button>
								{#if previewHtml}
									<button
										type="button"
										class="btn btn-sm btn-ghost"
										aria-label="Refresh preview"
										disabled={previewLoading}
										onclick={() => renderPreview(previewKind)}
									>
										<RefreshCw class="h-3.5 w-3.5 {previewLoading ? 'animate-spin' : ''}" />
									</button>
								{/if}
							</div>
						</div>

						{#if previewError}
							<div class="text-xs" style="color: var(--danger-text);">{previewError}</div>
						{/if}

						{#if previewHtml}
							<iframe
								title="Sandboxed Shield {previewKind} preview"
								sandbox="allow-same-origin"
								srcdoc={previewHtml}
								class="h-[460px] w-full rounded-lg border bg-white"
								style="border-color: var(--border-strong);"
							></iframe>
						{/if}
					</div>
				</div>

				<!-- Per-Domain Theme Assets -->
				<div class="rounded-lg border p-4 space-y-4" style="border-color: var(--border);">
					<div>
						<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
							Per-Domain Scoped Theme Assets (max 512 KiB each)
						</h3>
						<p class="text-xs" style="color: var(--text-muted);">
							Uploaded assets are served strictly on <code class="font-mono">{domainName}</code> at <code class="font-mono">/_edge/shield/assets/&lt;name&gt;</code>.
						</p>
					</div>

					<form class="grid grid-cols-1 items-end gap-3 sm:grid-cols-3" onsubmit={uploadAsset}>
						<div>
							<label class="label text-xs" for="asset-name">Asset Filename (optional override)</label>
							<input id="asset-name" type="text" class="input font-mono" placeholder="logo.svg" bind:value={uploadFileName} />
						</div>
						<div>
							<label class="label text-xs" for="asset-file">File (SVG, WebP, PNG, CSS, WOFF2)</label>
							<input
								id="asset-file"
								type="file"
								class="input !py-1.5 text-xs"
								accept="image/*,text/css,.css,.svg,.webp,.png,.jpg,.woff2"
								onchange={(e) => {
									const files = (e.currentTarget as HTMLInputElement).files;
									uploadFile = files && files[0] ? files[0] : null;
								}}
							/>
						</div>
						<div>
							<button type="submit" class="btn btn-secondary w-full" disabled={uploadingAsset || !uploadFile}>
								<Upload class="h-3.5 w-3.5" />
								<span>{uploadingAsset ? 'Uploading…' : 'Upload Asset'}</span>
							</button>
						</div>
					</form>

					{#if Object.keys(assets).length > 0}
						<div class="divide-y rounded-lg border" style="border-color: var(--border);">
							{#each Object.entries(assets) as [name, meta]}
								<div class="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
									<div class="flex items-center gap-2.5">
										<span class="font-mono font-semibold" style="color: var(--text-primary);">{name}</span>
										<Badge variant="neutral" mono>{meta.content_type}</Badge>
										<span class="font-mono" style="color: var(--text-muted);">{formatBytes(meta.size)}</span>
									</div>
									<div class="flex items-center gap-1.5">
										<a
											href="/api/v1/domains/{enc(domainName)}/shield/assets/{enc(name)}"
											target="_blank"
											rel="noopener noreferrer"
											class="btn btn-sm btn-secondary"
										>
											<ExternalLink class="h-3 w-3" /> View
										</a>
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost"
											aria-label="Delete asset {name}"
											onclick={() => deleteAsset(name)}
										>
											<Trash2 class="h-3.5 w-3.5" />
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
		message="Unsaved Shield configuration changes."
		onSave={save}
		onReset={load}
	/>
</div>
