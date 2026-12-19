<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Shield,
		Siren,
		Plus,
		Trash2,
		Save,
		RotateCcw,
		Upload,
		Eye,
		RefreshCw,
		ExternalLink,
		SlidersHorizontal,
		Image
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CodeEditor,
		CollapsibleSection,
		DirtyGuard,
		DurationInput,
		FilterableSelect,
		ToggleSwitch,
		type SelectOption
	} from '$lib/components';
	import type {
		AuthVerifierRule,
		RateLimitTier,
		ShieldAssetMeta,
		ShieldConfig,
		ShieldThemeConfig,
		TorExitPolicy
	} from '$lib/types';

	interface Props {
		domainName: string;
		onDirtyChange?: (dirty: boolean) => void;
		onStatusChange?: (enabled: boolean, mode: string, underAttack?: boolean) => void;
	}

	let { domainName, onDirtyChange, onStatusChange }: Props = $props();

	let loading = $state(true);
	let saving = $state(false);

	// Section disclosure states
	let secBotsOpen = $state(false);
	let secRateOpen = $state(false);
	let secPowOpen = $state(false);
	let secAuthOpen = $state(false);
	let secThemeOpen = $state(false);
	let secTorOpen = $state(false);
	let showHtmlOverrides = $state(false);
	let showUaTuning = $state(false);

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
	let powHttpCode = $state('418');
	let powBeforeCache = $state(false);
	let powBindIpPrefix = $state(false);
	let powCookieBinding = $state<'none' | 'ip' | 'subnet' | 'asn'>('none');
	let powHeadlessThreshold = $state(60);
	let powHeadlessAction = $state<'log' | 'bump_pow' | 'strict_ratelimit' | 'drop'>('log');
	let powHeadlessPowBonus = $state(4);

	// Tor Browser & Onion Visitors
	let torExitPolicy = $state<TorExitPolicy>('');
	let torRfpTolerance = $state(false);
	let torPowDifficulty = $state(0);
	let torRateLimitRpm = $state(0);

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

	// FilterableSelect option catalogs
	const MODE_OPTIONS: SelectOption[] = [
		{ value: 'enforce', label: 'Enforce', description: 'Actively block, rate-limit, and challenge traffic' },
		{ value: 'monitor', label: 'Monitor Only', description: 'Log decisions in Security Events without blocking' }
	];

	const SCOPE_OPTIONS: SelectOption[] = [
		{ value: 'cluster', label: 'Cluster-Wide (Fleet Coordinated)', description: 'Shared rate limit counters across all edge nodes' },
		{ value: 'node', label: 'Per-Node (Local Only)', description: 'Independent counters on each edge node' }
	];

	const KEY_BY_OPTIONS: SelectOption[] = [
		{ value: 'ip', label: 'Client IP', badge: 'ip', description: 'Individual IPv4 or IPv6 address' },
		{ value: 'subnet', label: 'Subnet (/24 v4 · /48 v6)', badge: 'subnet', description: 'Stops rotating botnets sharing a range' },
		{ value: 'asn', label: 'Network (ASN)', badge: 'asn', description: 'Rate limit by hosting provider / ISP' },
		{ value: 'ja4', label: 'TLS Signature (JA4)', badge: 'ja4', description: 'Throttle by TLS client fingerprint' },
		{ value: 'global', label: 'Site-Wide Pool', badge: 'global', description: 'Single shared budget across all visitors' }
	];

	const HTTP_CODE_OPTIONS: SelectOption[] = [
		{ value: '418', label: '418 (Recommended)', description: 'Prevents bots & proxies from caching the challenge page' },
		{ value: '403', label: '403 Forbidden' },
		{ value: '429', label: '429 Too Many Requests' },
		{ value: '200', label: '200 OK' }
	];

	const COOKIE_BINDING_OPTIONS: SelectOption[] = [
		{ value: 'none', label: 'Browser family only', badge: 'none', description: 'Best for mobile users switching networks' },
		{ value: 'subnet', label: 'Subnet (/24 v4 · /48 v6)', badge: 'subnet', description: 'Strong replay protection with carrier-NAT tolerance' },
		{ value: 'asn', label: 'Network (ASN)', badge: 'asn', description: 'Bound to ISP / network number' },
		{ value: 'ip', label: 'Exact Client IP', badge: 'ip', description: 'Strictest binding; re-challenges if IP changes' }
	];

	const HEADLESS_ACTION_OPTIONS: SelectOption[] = [
		{ value: 'log', label: 'Log Only', badge: 'log', description: 'Record headless score in telemetry without blocking' },
		{ value: 'bump_pow', label: 'Require Harder Check', badge: 'bump_pow', description: 'Add extra Proof-of-Work bits to suspicious browsers' },
		{ value: 'strict_ratelimit', label: 'Apply Strict Rate Limit', badge: 'strict_ratelimit', description: 'Multiply rate limit by strict factor' },
		{ value: 'drop', label: 'Block Immediately (403)', badge: 'drop', description: 'Reject high-confidence headless browsers' }
	];

	const TOR_EXIT_POLICY_OPTIONS: SelectOption[] = [
		{
			value: '',
			label: 'Inherit Default Shield Policy',
			description: 'Apply normal Shield Browser Check and rate-limit rules to Tor exit and .onion visitors'
		},
		{
			value: 'allow',
			label: 'Allow (Skip PoW)',
			badge: 'allow',
			description:
				'Skip Browser Checks and generic per-IP rate limits for Tor exit and .onion visitors (optional Tor Rate Limit still applies)'
		},
		{
			value: 'challenge',
			label: 'Challenge — Proof-of-Work',
			badge: 'challenge',
			description: 'Require Browser Check (PoW) for Tor exit and .onion visitors with optional custom difficulty'
		},
		{
			value: 'rate_limit',
			label: 'Dedicated Rate Limit',
			badge: 'rate_limit',
			description: 'Apply a dedicated Tor requests-per-minute cap (per exit IP, or shared for .onion) without PoW'
		},
		{
			value: 'block',
			label: 'Block Tor Exit Nodes',
			badge: 'block',
			description: 'Deny traffic arriving from known clearnet Tor exit IPs (403); does not block .onion visitors'
		}
	];

	const VERIFY_METHOD_OPTIONS: SelectOption[] = [
		{ value: 'GET', label: 'GET' },
		{ value: 'POST', label: 'POST' },
		{ value: 'HEAD', label: 'HEAD' }
	];

	const CRED_PLACEMENT_OPTIONS: SelectOption[] = [
		{ value: 'bearer_header', label: 'Authorization: Bearer header', badge: 'bearer_header' },
		{ value: 'json_body', label: 'JSON Request Body field', badge: 'json_body' },
		{ value: 'forward_cookies', label: 'Forward Browser Cookies', badge: 'forward_cookies' },
		{ value: 'header', label: 'Custom Request Header', badge: 'header' },
		{ value: 'cookie', label: 'Named Cookie', badge: 'cookie' }
	];

	function solveTimeHint(bits: number): string {
		if (bits <= 15) return 'Instant (< 0.1s on phones)';
		if (bits <= 17) return 'Very fast (~0.2–0.4s)';
		if (bits <= 19) return 'Fast (~0.5–1s on laptops, ~1.5s on phones)';
		if (bits === 20) return 'Balanced (~1–2s on laptops, ~3–4s on phones)';
		if (bits <= 22) return 'Strict (~4–8s on laptops, ~10–15s on phones)';
		return 'Very heavy (15s+ — use only during active floods)';
	}

	function applyQuickPreset(kind: 'monitor' | 'balanced' | 'strict' | 'api') {
		enabled = true;
		dropAiScrapers = true;
		exemptStaticAssets = true;
		exemptWellKnown = true;
		exemptMachineMetadata = true;
		exemptNonGetFromPow = true;

		if (kind === 'monitor') {
			mode = 'monitor';
			rlEnabled = true;
			powEnabled = true;
			powDifficulty = 18;
			powHeadlessAction = 'log';
			exemptApiFromPow = true;
			toastStore.info('Applied "Monitor Only" preset — click Save Shield to activate.');
		} else if (kind === 'balanced') {
			mode = 'enforce';
			rlEnabled = true;
			rlScope = 'cluster';
			rlKeyBy = 'ip';
			rlGlobalRps = 25;
			rlGlobalBurst = 50;
			rlPerIpRps = 5;
			rlPerIpBurst = 15;
			powEnabled = true;
			powDifficulty = 18;
			powMaxDifficulty = 22;
			powCookieBinding = 'none';
			powHeadlessAction = 'log';
			exemptApiFromPow = true;
			toastStore.info('Applied "Balanced Web" preset — click Save Shield to activate.');
		} else if (kind === 'strict') {
			mode = 'enforce';
			rlEnabled = true;
			rlScope = 'cluster';
			rlKeyBy = 'subnet';
			rlGlobalRps = 15;
			rlGlobalBurst = 30;
			rlPerIpRps = 3;
			rlPerIpBurst = 10;
			powEnabled = true;
			powDifficulty = 20;
			powMaxDifficulty = 24;
			powCookieBinding = 'subnet';
			powHeadlessThreshold = 60;
			powHeadlessAction = 'bump_pow';
			powHeadlessPowBonus = 4;
			exemptApiFromPow = true;
			toastStore.info('Applied "Anti-Scraper Strict" preset — click Save Shield to activate.');
		} else {
			mode = 'enforce';
			rlEnabled = true;
			rlScope = 'cluster';
			rlKeyBy = 'ip';
			rlGlobalRps = 50;
			rlGlobalBurst = 100;
			rlPerIpRps = 10;
			rlPerIpBurst = 25;
			powEnabled = false;
			exemptApiFromPow = true;
			toastStore.info('Applied "API Protection" preset — click Save Shield to activate.');
		}
	}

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
			tor_exit_policy: torExitPolicy,
			tor_rfp_tolerance: torRfpTolerance,
			tor_pow_difficulty: Math.min(32, Math.max(0, Number(torPowDifficulty) || 0)),
			tor_rate_limit_rpm: Math.max(0, Number(torRateLimitRpm) || 0),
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
		powHttpCode = String(cfg?.pow?.challenge_http_code ?? 418);
		powBeforeCache = Boolean(cfg?.pow?.challenge_before_cache);
		powBindIpPrefix = Boolean(cfg?.pow?.bind_ip_prefix);
		const cb = cfg?.pow?.cookie_binding;
		powCookieBinding =
			cb === 'ip' || cb === 'subnet' || cb === 'asn' || cb === 'none'
				? cb
				: powBindIpPrefix
					? 'subnet'
					: 'none';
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

		const tp = cfg?.tor_exit_policy;
		torExitPolicy =
			tp === 'allow' || tp === 'challenge' || tp === 'rate_limit' || tp === 'block' ? tp : '';
		torRfpTolerance = Boolean(cfg?.tor_rfp_tolerance);
		torPowDifficulty = cfg?.tor_pow_difficulty ?? 0;
		torRateLimitRpm = cfg?.tor_rate_limit_rpm ?? 0;
		secTorOpen = Boolean(
			torExitPolicy !== '' || torRfpTolerance || torPowDifficulty > 0 || torRateLimitRpm > 0
		);

		initialSnap = JSON.stringify(buildConfigPayload());
		onStatusChange?.(enabled, mode, underAttack);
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

	// Live summary pills for the 5 collapsible accordion sections
	let botsSummary = $derived.by(() => {
		const exemptCount = [
			exemptStaticAssets,
			exemptWellKnown,
			exemptMachineMetadata,
			exemptApiFromPow,
			exemptNonGetFromPow
		].filter(Boolean).length;
		const customCount =
			splitLinesOrCommas(extraDropUAs).length +
			splitLinesOrCommas(allowUserAgents).length +
			splitLinesOrCommas(allowPathPrefixes).length +
			splitLinesOrCommas(exemptAcceptHeaders).length;
		return `${dropAiScrapers ? 'AI scrapers blocked' : 'AI scrapers allowed'} · ${exemptCount} exemptions${customCount > 0 ? ` · ${customCount} custom entries` : ''}`;
	});

	let rateSummary = $derived.by(() => {
		if (!rlEnabled) return 'Off';
		return `ON · ${rlScope === 'cluster' ? 'Cluster' : 'Node'} by ${rlKeyBy} · ${rlPerIpRps} req/s (burst ${rlPerIpBurst})${rlTiers.length > 0 ? ` · ${rlTiers.length} tier${rlTiers.length === 1 ? '' : 's'}` : ''}`;
	});

	let powSummary = $derived.by(() => {
		if (!powEnabled) return 'Off';
		return `ON · Difficulty ${powDifficulty} (max ${powMaxDifficulty}) · ${powClearanceHours}h clearance · Headless: ${powHeadlessAction}`;
	});

	let authSummary = $derived.by(() => {
		if (!authEnabled) return 'Off';
		return `ON · ${authRules.length} verifier rule${authRules.length === 1 ? '' : 's'}${authInjectBridge ? ' · SPA bridge' : ''}`;
	});

	let themeSummary = $derived.by(() => {
		const assetCount = Object.keys(assets).length;
		const custom = Boolean(
			themeTitle.trim() || themeCustomCss.trim() || themeLogoUrl.trim() || themeCustomChallengeHtml.trim()
		);
		if (!custom && assetCount === 0) return 'Default neutral page';
		return `${custom ? 'Custom branding' : 'Default styling'}${assetCount > 0 ? ` · ${assetCount} asset${assetCount === 1 ? '' : 's'}` : ''}`;
	});

	let torSummary = $derived.by(() => {
		const policyLabels: Record<string, string> = {
			'': 'Default',
			allow: 'Allow',
			challenge: 'Challenge',
			rate_limit: 'Rate Limit',
			block: 'Block'
		};
		const parts = [policyLabels[torExitPolicy] ?? 'Default'];
		if (torRfpTolerance) parts.push('RFP Tolerant');
		if ((torExitPolicy === '' || torExitPolicy === 'challenge') && torPowDifficulty > 0) {
			parts.push(`PoW ${torPowDifficulty}b`);
		}
		if (torExitPolicy !== 'block' && torRateLimitRpm > 0) {
			parts.push(`${torRateLimitRpm} req/min`);
		}
		return parts.join(' · ');
	});

	let torSummaryTone = $derived<'neutral' | 'success' | 'warning' | 'danger' | 'primary'>(
		torExitPolicy === 'block'
			? 'danger'
			: torExitPolicy === 'allow'
				? 'success'
				: torExitPolicy !== '' || torRfpTolerance || torPowDifficulty > 0 || torRateLimitRpm > 0
					? 'primary'
					: 'neutral'
	);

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
			title: nextState ? 'Enable Emergency Lockdown?' : 'Disable Emergency Lockdown?',
			message: nextState
				? `Immediately tighten unauthenticated rate limits (×${underAttackRpsFactor}), add +${underAttackPowBonus} Browser Check bits, and drop spoofed/ancient/headless bots on ${domainName}?`
				: `Return ${domainName} to normal Bot Shield policy?`,
			confirmLabel: nextState ? 'Enable Lockdown' : 'Disable Lockdown',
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
			toastStore.success(
				nextState
					? `Emergency Lockdown ENABLED for ${domainName}.`
					: `Emergency Lockdown disabled for ${domainName}.`
			);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to toggle Emergency Lockdown.');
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
			const updated = await api.put<ShieldConfig>(
				`/api/v1/domains/${enc(domainName)}/shield`,
				payload
			);
			hydrate(updated);
			toastStore.success('Bot Shield configuration saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save Shield configuration.');
		} finally {
			saving = false;
		}
	}

	async function resetShield() {
		const ok = await confirmStore.ask({
			title: 'Reset & Disable Bot Shield',
			message: `Remove all Bot Shield rules, rate limits, Browser Check settings, and custom branding for ${domainName}?`,
			confirmLabel: 'Reset Shield',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/shield`);
			hydrate(null);
			toastStore.success('Bot Shield configuration removed.');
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
			toastStore.success(`Uploaded asset "${name}".`);
			uploadFileName = '';
			uploadFile = null;
			await load();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to upload asset.');
		} finally {
			uploadingAsset = false;
		}
	}

	async function deleteAsset(name: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Branding Asset',
			message: `Remove "${name}" from ${domainName}?`,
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

<div class="space-y-4">
	<!-- Master Shield Card -->
	<div class="card">
		<div class="card-header">
			<div class="flex items-center gap-2">
				<Shield class="h-4 w-4" style="color: var(--accent-text);" />
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Bot &amp; Traffic Shield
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
				<!-- Emergency Lockdown (Under Attack) Banner -->
				<div
					class="space-y-3 rounded-xl border p-4"
					style={underAttack
						? 'background: var(--danger-bg); border-color: var(--danger-text);'
						: 'background: var(--bg-raised); border-color: var(--border);'}
				>
					<div class="flex flex-wrap items-center justify-between gap-3">
						<div class="space-y-0.5">
							<div class="flex items-center gap-2">
								<Siren
									class="h-4 w-4"
									style="color: {underAttack ? 'var(--danger-text)' : 'var(--warning-text)'};"
								/>
								<span class="text-sm font-semibold" style="color: var(--text-primary);">
									Emergency Lockdown (Under Attack)
								</span>
								<Badge variant={underAttack ? 'danger' : 'neutral'} dot>
									{underAttack ? 'ACTIVE' : 'Standby'}
								</Badge>
							</div>
							<p class="text-xs" style="color: var(--text-secondary);">
								Instant fleet-wide defense: tightens rate limits (×{underAttackRpsFactor}), raises Browser Check by +{underAttackPowBonus} bits, and drops spoofed or headless bots.
							</p>
						</div>
						<div class="flex items-center gap-2">
							<button
								type="button"
								class="btn btn-sm btn-ghost"
								onclick={() => (showUaTuning = !showUaTuning)}
							>
								<SlidersHorizontal class="h-3.5 w-3.5" />
								<span>Tune</span>
							</button>
							<button
								type="button"
								class="btn btn-sm {underAttack ? 'btn-secondary' : 'btn-danger'}"
								disabled={togglingUnderAttack}
								onclick={toggleUnderAttackNow}
							>
								{togglingUnderAttack
									? 'Updating…'
									: underAttack
										? 'Disable Lockdown'
										: 'Enable Lockdown'}
							</button>
						</div>
					</div>

					{#if showUaTuning}
						<div
							class="grid grid-cols-1 gap-3 border-t pt-3 sm:grid-cols-2"
							style="border-color: var(--border);"
						>
							<div>
								<label class="label text-xs" for="ua-pow-bonus">Lockdown Extra PoW Difficulty (+bits)</label>
								<input
									id="ua-pow-bonus"
									type="number"
									min="1"
									max="12"
									class="input font-mono"
									bind:value={underAttackPowBonus}
								/>
							</div>
							<div>
								<label class="label text-xs" for="ua-rps-fac">Lockdown Rate Limit Multiplier (0.05–1.0)</label>
								<input
									id="ua-rps-fac"
									type="number"
									step="0.05"
									min="0.05"
									max="1"
									class="input font-mono"
									bind:value={underAttackRpsFactor}
								/>
							</div>
						</div>
					{/if}
				</div>

				<!-- Master Switch + Mode -->
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div class="rounded-xl border p-4" style="background: var(--bg-raised); border-color: var(--border);">
						<ToggleSwitch
							bind:checked={enabled}
							tone="success"
							label="Enable Bot & Traffic Shield"
							description="Protect {domainName} from scrapers, request floods, and automated abuse."
						/>
					</div>
					<div>
						<label class="label" for="sh-mode">Enforcement Mode</label>
						<FilterableSelect
							id="sh-mode"
							disabled={!enabled}
							value={mode}
							options={MODE_OPTIONS}
							onchange={(v) => (mode = v === 'monitor' ? 'monitor' : 'enforce')}
						/>
					</div>
				</div>

				<!-- Quick Setup Presets -->
				<div>
					<span class="label">Quick Setup Presets</span>
					<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
						<button
							type="button"
							onclick={() => applyQuickPreset('monitor')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">Monitor Only</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								Logs threats without blocking or challenging any visitor.
							</p>
						</button>
						<button
							type="button"
							onclick={() => applyQuickPreset('balanced')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">Balanced Web</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								Drops AI scrapers, 5 req/s per IP, light Browser Check (18 bits).
							</p>
						</button>
						<button
							type="button"
							onclick={() => applyQuickPreset('strict')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">
								Anti-Scraper Strict
							</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								Cluster subnet limits, PoW 20 + harder retry for headless bots.
							</p>
						</button>
						<button
							type="button"
							onclick={() => applyQuickPreset('api')}
							class="rounded-xl border p-3 text-left transition-colors hover:border-[var(--accent-text)]"
							style="background: var(--bg-raised); border-color: var(--border);"
						>
							<div class="text-xs font-semibold" style="color: var(--text-primary);">API Protection</div>
							<p class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
								Rate limiting ON, Browser Check OFF so API clients aren't interrupted.
							</p>
						</button>
					</div>
				</div>
			{/if}
		</div>
	</div>

	{#if !loading}
		<!-- Accordion 1: Bot Filtering & Exemptions -->
		<CollapsibleSection
			title="1. Bot Filtering & Exemptions"
			subtitle="AI scraper blocking, safe static/API exemptions, and custom allow/drop lists."
			summary={botsSummary}
			summaryTone={dropAiScrapers ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secBotsOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-2 lg:grid-cols-3" style="color: var(--text-primary);">
					<label class="flex items-center gap-2">
						<input type="checkbox" bind:checked={dropAiScrapers} />
						<span>Block known AI &amp; bulk scrapers</span>
					</label>
					<label class="flex items-center gap-2">
						<input type="checkbox" bind:checked={exemptStaticAssets} />
						<span>Exempt static files (images, CSS, JS)</span>
					</label>
					<label class="flex items-center gap-2">
						<input type="checkbox" bind:checked={exemptWellKnown} />
						<span>Exempt /.well-known/* (ACME, WebFinger)</span>
					</label>
					<label class="flex items-center gap-2">
						<input type="checkbox" bind:checked={exemptMachineMetadata} />
						<span>Exempt RSS feeds, sitemaps &amp; robots.txt</span>
					</label>
					<label class="flex items-center gap-2">
						<input type="checkbox" bind:checked={exemptApiFromPow} />
						<span>Exempt /api/* paths from Browser Check</span>
					</label>
					<label class="flex items-center gap-2">
						<input type="checkbox" bind:checked={exemptNonGetFromPow} />
						<span>Exempt POST/PUT/DELETE from Browser Check</span>
					</label>
				</div>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="sh-drop-uas">Extra Blocked User-Agents (one per line)</label>
						<textarea
							id="sh-drop-uas"
							rows="2"
							class="textarea font-mono"
							placeholder="BadScraper/1.0"
							bind:value={extraDropUAs}
						></textarea>
					</div>
					<div>
						<label class="label" for="sh-allow-uas">Always Allowed User-Agents (one per line)</label>
						<textarea
							id="sh-allow-uas"
							rows="2"
							class="textarea font-mono"
							placeholder="UptimeMonitor/2.0"
							bind:value={allowUserAgents}
						></textarea>
					</div>
					<div>
						<label class="label" for="sh-allow-paths">Always Allowed Path Prefixes (one per line)</label>
						<textarea
							id="sh-allow-paths"
							rows="2"
							class="textarea font-mono"
							placeholder="/api/health&#10;/webhooks/"
							bind:value={allowPathPrefixes}
						></textarea>
					</div>
					<div>
						<label class="label" for="sh-exempt-accept">Exempt Accept Headers (one per line)</label>
						<textarea
							id="sh-exempt-accept"
							rows="2"
							class="textarea font-mono"
							placeholder="application/activity+json&#10;application/ld+json"
							bind:value={exemptAcceptHeaders}
						></textarea>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Accordion 2: Rate Limiting -->
		<CollapsibleSection
			title="2. Rate Limiting"
			subtitle="Throttle excessive unauthenticated requests globally, per IP/subnet/ASN, or on expensive paths."
			summary={rateSummary}
			summaryTone={rlEnabled ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secRateOpen}
		>
			<div class="space-y-4">
				<div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<ToggleSwitch
						bind:checked={rlEnabled}
						tone="success"
						label="Enable Unauthenticated Rate Limiting"
						description="Logged-in visitors verified by Auth Bypass are never slowed down."
					/>
					<button type="button" class="btn btn-sm btn-secondary" onclick={addTier}>
						<Plus class="h-3.5 w-3.5" /> Add Path Tier
					</button>
				</div>

				<div class="space-y-4 {!rlEnabled ? 'opacity-55' : ''}">
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
						<div>
							<label class="label text-xs" for="rl-scope">Counting Scope</label>
							<FilterableSelect
								id="rl-scope"
								disabled={!rlEnabled}
								value={rlScope}
								options={SCOPE_OPTIONS}
								onchange={(v) => (rlScope = v === 'node' ? 'node' : 'cluster')}
							/>
						</div>
						<div>
							<label class="label text-xs" for="rl-keyby">Group Visitors By</label>
							<FilterableSelect
								id="rl-keyby"
								disabled={!rlEnabled}
								value={rlKeyBy}
								options={KEY_BY_OPTIONS}
								onchange={(v) => (rlKeyBy = (v as typeof rlKeyBy) || 'ip')}
							/>
						</div>
						<div>
							<label class="label text-xs" for="rl-strict">Strict / Headless Multiplier (0.05–1.0)</label>
							<input
								id="rl-strict"
								type="number"
								step="0.05"
								min="0.05"
								max="1"
								disabled={!rlEnabled}
								class="input font-mono"
								bind:value={rlStrictFactor}
							/>
						</div>
					</div>

					<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
						<div>
							<label class="label text-xs" for="rl-grps">Site-Wide Req/s</label>
							<input id="rl-grps" type="number" step="0.1" min="0" disabled={!rlEnabled} class="input font-mono" bind:value={rlGlobalRps} />
						</div>
						<div>
							<label class="label text-xs" for="rl-gburst">Site-Wide Burst</label>
							<input id="rl-gburst" type="number" min="0" disabled={!rlEnabled} class="input font-mono" bind:value={rlGlobalBurst} />
						</div>
						<div>
							<label class="label text-xs" for="rl-iprps">Per-Key Req/s</label>
							<input id="rl-iprps" type="number" step="0.1" min="0" disabled={!rlEnabled} class="input font-mono" bind:value={rlPerIpRps} />
						</div>
						<div>
							<label class="label text-xs" for="rl-ipburst">Per-Key Burst</label>
							<input id="rl-ipburst" type="number" min="0" disabled={!rlEnabled} class="input font-mono" bind:value={rlPerIpBurst} />
						</div>
					</div>

					<div class="max-w-xs">
						<DurationInput
							id="rl-retry"
							label="Retry-After Header Duration"
							disabled={!rlEnabled}
							bind:value={rlRetryAfter}
						/>
					</div>

					{#each rlTiers as tier, idx}
						<div class="space-y-3 rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
							<div class="flex items-center justify-between gap-2">
								<span class="text-xs font-semibold" style="color: var(--text-primary);">
									Path / Query Tier #{idx + 1}
								</span>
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
									<label class="label text-xs" for="tier-name-{idx}">Tier Name</label>
									<input id="tier-name-{idx}" type="text" class="input font-mono" bind:value={tier.name} />
								</div>
								<div>
									<label class="label text-xs" for="tier-path-{idx}">Path Regex</label>
									<input id="tier-path-{idx}" type="text" class="input font-mono" placeholder="^/search" bind:value={tier.path_regex} />
								</div>
								<div>
									<label class="label text-xs" for="tier-query-{idx}">Query Regex</label>
									<input id="tier-query-{idx}" type="text" class="input font-mono" placeholder="page=([2-9]|[1-9][0-9]+)" bind:value={tier.query_regex} />
								</div>
							</div>
							<div class="grid grid-cols-2 gap-2.5 sm:grid-cols-6">
								<div>
									<label class="label text-xs" for="tier-scope-{idx}">Scope</label>
									<FilterableSelect
										id="tier-scope-{idx}"
										size="sm"
										value={tier.scope || rlScope}
										options={SCOPE_OPTIONS}
										onchange={(v) => (tier.scope = v || rlScope)}
									/>
								</div>
								<div>
									<label class="label text-xs" for="tier-keyby-{idx}">Key By</label>
									<FilterableSelect
										id="tier-keyby-{idx}"
										size="sm"
										mono
										value={tier.key_by || rlKeyBy}
										options={KEY_BY_OPTIONS}
										onchange={(v) => (tier.key_by = v || rlKeyBy)}
									/>
								</div>
								<div>
									<label class="label text-xs" for="tier-grps-{idx}">Global Req/s</label>
									<input id="tier-grps-{idx}" type="number" step="0.1" min="0" class="input font-mono" bind:value={tier.global_rps} />
								</div>
								<div>
									<label class="label text-xs" for="tier-gburst-{idx}">Global Burst</label>
									<input id="tier-gburst-{idx}" type="number" min="0" class="input font-mono" bind:value={tier.global_burst} />
								</div>
								<div>
									<label class="label text-xs" for="tier-iprps-{idx}">Per-Key Req/s</label>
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
			</div>
		</CollapsibleSection>

		<!-- Accordion 3: Browser Check (Proof-of-Work) -->
		<CollapsibleSection
			title="3. Browser Check (Proof-of-Work)"
			subtitle="Invisible background verification that stops automated bots without CAPTCHAs."
			summary={powSummary}
			summaryTone={powEnabled ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secPowOpen}
		>
			<div class="space-y-4">
				<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<ToggleSwitch
						bind:checked={powEnabled}
						tone="success"
						label="Enable Browser Check (Proof-of-Work)"
						description="Requires unauthenticated browsers to solve a lightweight SHA-256 check once, then grants a signed clearance cookie."
					/>
				</div>

				<div class="space-y-4 {!powEnabled ? 'opacity-55' : ''}">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
						<div>
							<label class="label text-xs" for="pow-diff">Base Difficulty (8–32 bits)</label>
							<input id="pow-diff" type="number" min="8" max="32" disabled={!powEnabled} class="input font-mono" bind:value={powDifficulty} />
							<p class="field-hint">{solveTimeHint(powDifficulty)}</p>
						</div>
						<div>
							<label class="label text-xs" for="pow-max">Max Adaptive Difficulty</label>
							<input id="pow-max" type="number" min="8" max="32" disabled={!powEnabled} class="input font-mono" bind:value={powMaxDifficulty} />
							<p class="field-hint">Upper cap during floods or headless bumps.</p>
						</div>
						<div>
							<label class="label text-xs" for="pow-ttl">Clearance Duration (hours)</label>
							<input id="pow-ttl" type="number" min="1" disabled={!powEnabled} class="input font-mono" bind:value={powClearanceHours} />
							<p class="field-hint">168h = 7 days before re-checking.</p>
						</div>
						<div>
							<label class="label text-xs" for="pow-code">Challenge HTTP Code</label>
							<FilterableSelect
								id="pow-code"
								disabled={!powEnabled}
								mono
								bind:value={powHttpCode}
								options={HTTP_CODE_OPTIONS}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
						<div>
							<label class="label text-xs" for="pow-bind">Clearance Cookie Binding</label>
							<FilterableSelect
								id="pow-bind"
								disabled={!powEnabled}
								value={powCookieBinding}
								options={COOKIE_BINDING_OPTIONS}
								onchange={(v) => (powCookieBinding = (v as typeof powCookieBinding) || 'none')}
							/>
						</div>
						<div>
							<label class="label text-xs" for="pow-hthresh">Headless Bot Score Threshold (0–100)</label>
							<input id="pow-hthresh" type="number" min="0" max="100" disabled={!powEnabled} class="input font-mono" bind:value={powHeadlessThreshold} />
						</div>
						<div>
							<label class="label text-xs" for="pow-hact">Action on Headless Browser</label>
							<FilterableSelect
								id="pow-hact"
								disabled={!powEnabled}
								value={powHeadlessAction}
								options={HEADLESS_ACTION_OPTIONS}
								onchange={(v) => (powHeadlessAction = (v as typeof powHeadlessAction) || 'log')}
							/>
						</div>
						<div>
							<label class="label text-xs" for="pow-hbonus">Headless Extra Difficulty (+bits)</label>
							<input
								id="pow-hbonus"
								type="number"
								min="1"
								max="12"
								disabled={!powEnabled || powHeadlessAction !== 'bump_pow'}
								class="input font-mono"
								bind:value={powHeadlessPowBonus}
							/>
						</div>
					</div>

					<div class="flex flex-wrap gap-5 text-xs" style="color: var(--text-primary);">
						<label class="flex items-center gap-2">
							<input type="checkbox" disabled={!powEnabled} bind:checked={powBeforeCache} />
							<span>Run Browser Check before Edge Cache</span>
						</label>
						<label class="flex items-center gap-2">
							<input type="checkbox" disabled={!powEnabled} bind:checked={powBindIpPrefix} />
							<span>Legacy /24 &amp; /48 IP-prefix cookie binding</span>
						</label>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Accordion 4: Logged-In User Bypass (Auth Verifiers) -->
		<CollapsibleSection
			title="4. Logged-In User Bypass (Session Verifiers)"
			subtitle="Let signed-in users skip rate limits and Browser Checks by verifying their app session against your backend."
			summary={authSummary}
			summaryTone={authEnabled ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secAuthOpen}
		>
			<div class="space-y-4">
				<div class="flex flex-wrap items-center justify-between gap-3 rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<ToggleSwitch
						bind:checked={authEnabled}
						tone="success"
						label="Enable Logged-In User Bypass"
						description="Checks credentials against your origin once, then issues an edge-verified session cookie."
					/>
					<button type="button" class="btn btn-sm btn-secondary" onclick={addAuthRule}>
						<Plus class="h-3.5 w-3.5" /> Add Verifier Rule
					</button>
				</div>

				<div class="space-y-4 {!authEnabled ? 'opacity-55' : ''}">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
						<div>
							<label class="label text-xs" for="auth-cookie">Edge Auth Cookie Name</label>
							<input id="auth-cookie" type="text" disabled={!authEnabled} class="input font-mono" bind:value={authCookieName} />
						</div>
						<DurationInput
							id="auth-sttl"
							label="Verified Session TTL"
							disabled={!authEnabled}
							defaultUnit="h"
							min={60}
							bind:value={authSessionTTL}
						/>
						<DurationInput
							id="auth-cttl"
							label="Positive Cache TTL"
							disabled={!authEnabled}
							defaultUnit="m"
							min={1}
							bind:value={authCacheTTL}
						/>
						<DurationInput
							id="auth-ncttl"
							label="Negative Cache TTL"
							disabled={!authEnabled}
							defaultUnit="s"
							min={1}
							bind:value={authNegCacheTTL}
						/>
					</div>

					<ToggleSwitch
						compact
						disabled={!authEnabled}
						bind:checked={authInjectBridge}
						label="Inject SPA localStorage session bridge"
						description="Automatically upgrades single-page apps that store auth tokens in localStorage instead of cookies."
					/>

					{#each authRules as rule, idx}
						<div class="space-y-3 rounded-xl border p-4" style="background: var(--bg-raised); border-color: var(--border);">
							<div class="flex items-center justify-between gap-2">
								<span class="text-xs font-semibold" style="color: var(--text-primary);">
									Verifier Rule #{idx + 1}{rule.name ? ` — ${rule.name}` : ''}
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
									<FilterableSelect
										id="ar-method-{idx}"
										mono
										value={rule.verify_method || 'GET'}
										options={VERIFY_METHOD_OPTIONS}
										onchange={(v) => (rule.verify_method = v || 'GET')}
									/>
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
									<FilterableSelect
										id="ar-place-{idx}"
										value={rule.credential_placement || 'bearer_header'}
										options={CRED_PLACEMENT_OPTIONS}
										onchange={(v) => (rule.credential_placement = v || 'bearer_header')}
									/>
								</div>
							</div>

							<!-- Conditional Placement Fields (shown only when matching placement is selected!) -->
							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
								{#if rule.credential_placement === 'json_body'}
									<div>
										<label class="label text-xs" for="ar-jfield-{idx}">JSON Body Field</label>
										<input id="ar-jfield-{idx}" type="text" class="input font-mono" placeholder="token" bind:value={rule.json_body_field} />
									</div>
								{:else if rule.credential_placement === 'header'}
									<div>
										<label class="label text-xs" for="ar-vhdr-{idx}">Verify Header Name</label>
										<input id="ar-vhdr-{idx}" type="text" class="input font-mono" placeholder="X-Auth-Token" bind:value={rule.verify_header_name} />
									</div>
								{:else if rule.credential_placement === 'cookie'}
									<div>
										<label class="label text-xs" for="ar-vcookie-{idx}">Verify Cookie Name</label>
										<input id="ar-vcookie-{idx}" type="text" class="input font-mono" placeholder="session" bind:value={rule.verify_cookie_name} />
									</div>
								{/if}

								<div>
									<label class="label text-xs" for="ar-statuses-{idx}">Valid HTTP Status Codes</label>
									<input id="ar-statuses-{idx}" type="text" class="input font-mono" placeholder="200" bind:value={rule._statusesText} />
								</div>
								<div>
									<label class="label text-xs" for="ar-vjson-{idx}">Required Truthy JSON Field</label>
									<input id="ar-vjson-{idx}" type="text" class="input font-mono" placeholder="user.id" bind:value={rule.valid_json_field} />
								</div>
							</div>

							<div class="flex flex-wrap items-center gap-5 text-xs" style="color: var(--text-primary);">
								<label class="flex items-center gap-2">
									<input type="checkbox" bind:checked={rule.header_bearer} />
									<span>Accept Authorization: Bearer</span>
								</label>
								<label class="flex items-center gap-2">
									<input type="checkbox" bind:checked={rule.require_jwt_format} />
									<span>Require 3-segment JWT format</span>
								</label>
							</div>
						</div>
					{/each}
				</div>
			</div>
		</CollapsibleSection>

		<!-- Accordion 5: Challenge Page Branding, Assets & Live Preview -->
		<CollapsibleSection
			title="5. Challenge Page Branding & Assets"
			subtitle="Customize text, logos, CSS, uploaded assets, and preview the Browser Check & 429 pages live."
			summary={themeSummary}
			disabled={!enabled}
			bind:open={secThemeOpen}
		>
			<div class="space-y-5">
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
						<label class="label text-xs" for="th-logo">Active Logo URL</label>
						<input id="th-logo" type="text" class="input font-mono" placeholder="/_edge/shield/assets/logo.svg" bind:value={themeLogoUrl} />
					</div>
					<div>
						<label class="label text-xs" for="th-dlogo">Verified / Done Logo URL</label>
						<input id="th-dlogo" type="text" class="input font-mono" placeholder="/_edge/shield/assets/done.webp" bind:value={themeDoneLogoUrl} />
					</div>
				</div>

				<!-- Uploaded Branding Assets with One-Click "Use as Logo" -->
				<div class="space-y-3 rounded-xl border p-4" style="background: var(--bg-raised); border-color: var(--border);">
					<div>
						<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
							Site Branding Assets (max 512 KiB each)
						</h3>
						<p class="text-xs" style="color: var(--text-muted);">
							Served strictly on <code class="font-mono">{domainName}</code> at <code class="font-mono">/_edge/shield/assets/&lt;name&gt;</code>.
						</p>
					</div>

					<form class="grid grid-cols-1 items-end gap-3 sm:grid-cols-3" onsubmit={uploadAsset}>
						<div>
							<label class="label text-xs" for="asset-name">Filename (optional override)</label>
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
						<div class="divide-y rounded-lg border" style="background: var(--bg-surface); border-color: var(--border);">
							{#each Object.entries(assets) as [name, meta]}
								{@const isImg = meta.content_type.startsWith('image/')}
								{@const assetUrl = `/_edge/shield/assets/${name}`}
								<div class="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
									<div class="flex items-center gap-2.5">
										<span class="font-mono font-semibold" style="color: var(--text-primary);">{name}</span>
										<Badge variant="neutral" mono>{meta.content_type}</Badge>
										<span class="font-mono" style="color: var(--text-muted);">{formatBytes(meta.size)}</span>
									</div>
									<div class="flex flex-wrap items-center gap-1.5">
										{#if isImg}
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												onclick={() => {
													themeLogoUrl = assetUrl;
													toastStore.success(`Set Active Logo to ${assetUrl}.`);
												}}
											>
												<Image class="h-3 w-3" /> Use as Logo
											</button>
											<button
												type="button"
												class="btn btn-sm btn-secondary"
												onclick={() => {
													themeDoneLogoUrl = assetUrl;
													toastStore.success(`Set Done Logo to ${assetUrl}.`);
												}}
											>
												Use as Done
											</button>
										{/if}
										<a
											href="/api/v1/domains/{enc(domainName)}/shield/assets/{enc(name)}"
											target="_blank"
											rel="noopener noreferrer"
											class="btn btn-sm btn-ghost"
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

				<CodeEditor
					id="th-css"
					label="Custom CSS"
					language="css"
					rows={5}
					maxBytes={65536}
					placeholder=":root &#123; --accent: #2563eb; &#125;"
					bind:value={themeCustomCss}
				/>

				<!-- Optional Full HTML Template Overrides -->
				<div class="rounded-xl border p-3.5" style="border-color: var(--border);">
					<button
						type="button"
						class="flex w-full items-center justify-between text-left text-xs font-semibold"
						style="color: var(--text-secondary);"
						onclick={() => (showHtmlOverrides = !showHtmlOverrides)}
					>
						<span>Full HTML Template Overrides (Advanced)</span>
						<span style="color: var(--accent-text);">{showHtmlOverrides ? 'Hide' : 'Show'}</span>
					</button>
					{#if showHtmlOverrides}
						<div class="mt-3 grid grid-cols-1 gap-4 lg:grid-cols-2">
							<CodeEditor
								id="th-chtml"
								label="Custom Challenge HTML Override"
								language="html"
								rows={5}
								maxBytes={262144}
								placeholder="Optional full HTML template override…"
								bind:value={themeCustomChallengeHtml}
							/>
							<CodeEditor
								id="th-rhtml"
								label="Custom 429 HTML Override"
								language="html"
								rows={5}
								maxBytes={262144}
								placeholder="Optional full 429 HTML template override…"
								bind:value={themeCustom429Html}
							/>
						</div>
					{/if}
				</div>

				<!-- Sandboxed Live Iframe Preview -->
				<div class="space-y-3 rounded-xl border p-4" style="background: var(--bg-raised); border-color: var(--border);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<h4 class="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
								<Eye class="h-3.5 w-3.5" style="color: var(--accent-text);" />
								<span>Live Page Preview</span>
							</h4>
							<p class="text-xs" style="color: var(--text-muted);">
								Renders your current unsaved branding and CSS in a sandboxed iframe.
							</p>
						</div>
						<div class="flex items-center gap-2">
							<button
								type="button"
								class="btn btn-sm {previewKind === 'challenge' ? 'btn-primary' : 'btn-secondary'}"
								disabled={previewLoading}
								onclick={() => renderPreview('challenge')}
							>
								Preview Browser Check
							</button>
							<button
								type="button"
								class="btn btn-sm {previewKind === '429' ? 'btn-primary' : 'btn-secondary'}"
								disabled={previewLoading}
								onclick={() => renderPreview('429')}
							>
								Preview 429 Page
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
							sandbox=""
							srcdoc={previewHtml}
							class="h-[460px] w-full rounded-lg border bg-white"
							style="border-color: var(--border-strong);"
						></iframe>
					{/if}
				</div>
			</div>
		</CollapsibleSection>

		<!-- Accordion 6: Tor Browser & Onion Visitors -->
		<CollapsibleSection
			title="Tor Browser &amp; Onion Visitors"
			subtitle="Tailor Bot Shield treatment for Tor exit and .onion traffic, and prevent false-positive headless penalties from Tor Browser's ResistFingerprinting."
			summary={torSummary}
			summaryTone={torSummaryTone}
			disabled={!enabled}
			bind:open={secTorOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label text-xs" for="tor-exit-policy">Tor Visitor Policy</label>
						<FilterableSelect
							id="tor-exit-policy"
							value={torExitPolicy}
							options={TOR_EXIT_POLICY_OPTIONS}
							disabled={!enabled}
							onchange={(v) => (torExitPolicy = (v as TorExitPolicy) || '')}
						/>
						<p class="field-hint">
							Allow (Skip PoW) skips Browser Checks and generic per-IP rate limits for both Tor exit nodes and <code class="font-mono">.onion</code> visitors (Block applies to clearnet Tor exits only).
						</p>
					</div>

					<div
						class="rounded-xl border p-3.5"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<ToggleSwitch
							id="tor-rfp-tolerance"
							compact
							disabled={!enabled}
							bind:checked={torRfpTolerance}
							label="Tor Browser RFP Tolerance"
							description="Prevents Tor Browser's ResistFingerprinting canvas/WebGL/screen rounding from triggering false-positive Headless Bot penalties."
						/>
					</div>
				</div>

				{#if torExitPolicy !== 'block'}
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						{#if torExitPolicy === '' || torExitPolicy === 'challenge'}
							<div>
								<label class="label text-xs" for="tor-pow-diff">
									Tor PoW Difficulty (0 = inherit site difficulty)
								</label>
								<input
									id="tor-pow-diff"
									type="number"
									min="0"
									max="32"
									disabled={!enabled}
									class="input font-mono"
									bind:value={torPowDifficulty}
								/>
								<p class="field-hint">
									Overrides Browser Check difficulty (1–32 bits) for Tor exit and <code class="font-mono">.onion</code> visitors.
								</p>
							</div>
						{/if}

						<div>
							<label class="label text-xs" for="tor-rl-rpm">
								Tor Rate Limit (req/min, 0 = off / inherit)
							</label>
							<input
								id="tor-rl-rpm"
								type="number"
								min="0"
								disabled={!enabled}
								class="input font-mono"
								bind:value={torRateLimitRpm}
							/>
							<p class="field-hint">
								Applies per exit IP for Tor exits, or as a dedicated Tor cap for <code class="font-mono">.onion</code> visitors.
							</p>
						</div>
					</div>
				{/if}

				<div class="flex items-center justify-between border-t pt-3 text-xs" style="border-color: var(--border);">
					<span style="color: var(--text-muted);">
						Want to publish a native v3 <code class="font-mono">.onion</code> address for {domainName}?
					</span>
					<a href="/tor" class="btn btn-sm btn-secondary shrink-0">
						<span>Tor &amp; Onion Services</span>
						<ExternalLink class="h-3.5 w-3.5" />
					</a>
				</div>
			</div>
		</CollapsibleSection>
	{/if}

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved Bot Shield changes."
		onSave={save}
		onReset={load}
	/>
</div>
