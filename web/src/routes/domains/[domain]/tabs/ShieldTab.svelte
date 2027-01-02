<script lang="ts">
	import { onMount } from 'svelte';
	import {
		AlertTriangle,
		Shield,
		Siren,
		Plus,
		Trash2,
		Save,
		RotateCcw,
		Upload,
		Eye,
		EyeOff,
		Copy,
		Check,
		KeyRound,
		RefreshCw,
		ExternalLink,
		SlidersHorizontal,
		Image,
		ChevronRight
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
		FilterableMultiSelect,
		FilterableSelect,
		RateLimitTierCard,
		ToggleSwitch,
		type SelectOption
	} from '$lib/components';
	import type {
		AuthVerifierRule,
		DomainPasswordConfig,
		HaloPasswordCharClass,
		HaloPasswordComboMode,
		RateLimitTier,
		ShieldAssetMeta,
		ShieldChallengeMode,
		ShieldConfig,
		ShieldFormGateMode,
		ShieldProfile,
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
	let secPrivacyPassOpen = $state(false);
	let secBehaviouralOpen = $state(false);
	let secFormGateOpen = $state(false);
	let secPwOpen = $state(false);
	let showHtmlOverrides = $state(false);
	let showUaTuning = $state(false);

	// Top-level
	let enabled = $state(false);
	let mode = $state<'enforce' | 'monitor'>('enforce');
	let challengeMode = $state<ShieldChallengeMode>('interstitial');
	let underAttack = $state(false);
	let underAttackPowBonus = $state(4);
	let underAttackRpsFactor = $state(0.25);
	let togglingUnderAttack = $state(false);
	let dropAiScrapers = $state(true);
	let extraDropUAs = $state('');
	let allowCidrs = $state('');
	let allowPathPrefixes = $state('');
	let allowPathRegexes = $state('');
	let allowUserAgents = $state('');
	let exemptApiFromPow = $state(true);
	let exemptStaticAssets = $state(true);
	let exemptWellKnown = $state(true);
	let exemptMachineMetadata = $state(true);
	let exemptNonGetFromPow = $state(true);
	let exemptAcceptHeaders = $state('');
	let exemptAcceptFromRateLimit = $state(false);
	let availableProfiles = $state<ShieldProfile[]>([]);
	let profileIds = $state<string[]>([]);

	// Rate Limit
	let rlEnabled = $state(false);
	let rlScope = $state<'node' | 'cluster'>('cluster');
	let rlKeyBy = $state<'ip' | 'subnet' | 'asn' | 'ja4' | 'global'>('ip');
	let rlStrictFactor = $state(0.25);
	let rlGlobalRps = $state(25);
	let rlGlobalBurst = $state(50);
	let rlPerIpRps = $state(5);
	let rlPerIpBurst = $state(15);
	let rlUnverifiedGlobalRps = $state(0);
	let rlUnverifiedGlobalBurst = $state(0);
	let rlUnverifiedPerIpRps = $state(0);
	let rlUnverifiedPerIpBurst = $state(0);
	let unverifiedPoolOpen = $state(false);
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

	// Privacy Pass (RFC 9576)
	let ppEnabled = $state(false);
	let ppSelfIssuerEnabled = $state(true);
	let ppBatchSize = $state(4);
	let ppExternalIssuersText = $state('');

	// Behavioural & Form Signals
	let behEnabled = $state(false);
	let behHoneypotEnabled = $state(true);
	let behTimingEnabled = $state(true);
	let behMinDwellMs = $state(800);
	let behEntropyThreshold = $state(50);
	let behTorSafeMode = $state(true);

	// Form-Gate Widget (POST Protection)
	let fgEnabled = $state(false);
	let fgDefaultMode = $state<ShieldFormGateMode>('managed');
	let fgSiteKey = $state('');
	let fgSecretKey = $state('');
	let fgHasSecretKey = $state(false);
	let fgProtectedPathsText = $state('');
	let fgTokenTtlSeconds = $state(300);
	let fgShowSecret = $state(false);
	let rotatingGateSecret = $state(false);

	// Clipboard copy feedback
	let copiedKey = $state('');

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

	const CHALLENGE_MODE_OPTIONS: SelectOption[] = [
		{
			value: 'interstitial',
			label: 'Interstitial Page (Default)',
			badge: 'interstitial',
			description: 'Full-page Browser Check before the site loads'
		},
		{
			value: 'passive',
			label: 'Passive Background PoW',
			badge: 'passive',
			description: 'Injects /.edge/passive.js silently on HTML; escalates only on high risk or Lockdown'
		},
		{
			value: 'off',
			label: 'Off (Rate Limits & Rules Only)',
			badge: 'off',
			description: 'Disables PoW while keeping bot filtering, rate limits, and Form Gate active'
		}
	];

	const FORM_GATE_MODES: Array<{ value: 'invisible' | 'managed' | 'interactive'; label: string; desc: string }> = [
		{ value: 'invisible', label: 'Invisible', desc: 'Silent background verification' },
		{ value: 'managed', label: 'Managed', desc: 'Silent by default; checkbox if suspicious' },
		{ value: 'interactive', label: 'Interactive', desc: 'Always renders visible check widget' }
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

	function splitLinesOnly(raw: string): string[] {
		return raw
			.split('\n')
			.map((s) => s.trim())
			.filter((s) => s.length > 0);
	}

	function normalizeSortedList(items: string[] | undefined): string[] {
		return Array.from(
			new Set((items ?? []).map((s) => s.trim()).filter((s) => s.length > 0))
		).sort();
	}

	function normalizeProfileIds(ids: string[] | undefined): string[] {
		return normalizeSortedList(ids);
	}

	function normalizeAsns(items: string[] | undefined): string[] {
		return Array.from(
			new Set(
				(items ?? [])
					.map((raw) => {
						const t = raw.trim().toUpperCase();
						if (!t) return '';
						const digits = t.startsWith('AS') ? t.slice(2) : t;
						return /^\d+$/.test(digits) ? `AS${digits}` : t;
					})
					.filter((s) => s.length > 0)
			)
		).sort();
	}

	function normalizeTier(t: RateLimitTier, fallbackScope: string, fallbackKeyBy: string): RateLimitTier {
		const bypass = Boolean(t.bypass);
		const pv = t.pow_verified === 'verified' || t.pow_verified === 'unverified' ? t.pow_verified : '';
		return {
			name: (t.name ?? '').trim(),
			path_regex: (t.path_regex ?? '').trim(),
			query_regex: (t.query_regex ?? '').trim(),
			scope: t.scope || fallbackScope,
			key_by: t.key_by || fallbackKeyBy,
			global_rps: Number(t.global_rps) || 0,
			global_burst: Number(t.global_burst) || 0,
			per_ip_rps: Number(t.per_ip_rps) || 0,
			per_ip_burst: Number(t.per_ip_burst) || 0,
			ua_classes: normalizeSortedList(t.ua_classes),
			pow_verified: pv,
			user_agent_regex: (t.user_agent_regex ?? '').trim(),
			asns: normalizeAsns(t.asns),
			exempt_reasons: normalizeSortedList(t.exempt_reasons),
			isolated: Boolean(t.isolated && !bypass),
			bypass
		};
	}

	function buildConfigPayload(): ShieldConfig {
		return {
			enabled,
			mode,
			challenge_mode: challengeMode || 'interstitial',
			under_attack: underAttack,
			under_attack_pow_bonus: Number(underAttackPowBonus) || 4,
			under_attack_rps_factor: Number(underAttackRpsFactor) || 0.25,
			drop_ai_scrapers: dropAiScrapers,
			extra_drop_user_agents: splitLinesOrCommas(extraDropUAs),
			allow_cidrs: splitLinesOrCommas(allowCidrs),
			allow_path_prefixes: splitLinesOrCommas(allowPathPrefixes),
			allow_path_regexes: splitLinesOnly(allowPathRegexes),
			allow_user_agents: splitLinesOrCommas(allowUserAgents),
			exempt_api_from_pow: exemptApiFromPow,
			exempt_static_assets: exemptStaticAssets,
			exempt_well_known: exemptWellKnown,
			exempt_machine_metadata: exemptMachineMetadata,
			exempt_non_get_from_pow: exemptNonGetFromPow,
			exempt_accept_headers: splitLinesOrCommas(exemptAcceptHeaders),
			exempt_accept_from_rate_limit: exemptAcceptFromRateLimit,
			profile_ids: normalizeProfileIds(profileIds),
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
				unverified_global_rps: Number(rlUnverifiedGlobalRps) || 0,
				unverified_global_burst: Number(rlUnverifiedGlobalBurst) || 0,
				unverified_per_ip_rps: Number(rlUnverifiedPerIpRps) || 0,
				unverified_per_ip_burst: Number(rlUnverifiedPerIpBurst) || 0,
				retry_after_seconds: Number(rlRetryAfter) || 0,
				tiers: rlTiers.map((t) => normalizeTier(t, rlScope, rlKeyBy))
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
			privacy_pass: {
				enabled: ppEnabled,
				self_issuer_enabled: ppSelfIssuerEnabled,
				batch_size: Math.min(20, Math.max(1, Number(ppBatchSize) || 4)),
				external_issuer_urls: splitLinesOrCommas(ppExternalIssuersText)
			},
			behavioural: {
				enabled: behEnabled,
				honeypot_enabled: behHoneypotEnabled,
				timing_enabled: behTimingEnabled,
				min_form_dwell_ms: Math.max(0, Number(behMinDwellMs) || 0),
				entropy_threshold: Math.min(100, Math.max(0, Number(behEntropyThreshold) || 0)),
				tor_safe_mode: behTorSafeMode
			},
			form_gate: {
				enabled: fgEnabled,
				default_mode: fgDefaultMode || 'managed',
				site_key: fgSiteKey.trim() || undefined,
				protected_post_paths: splitLinesOrCommas(fgProtectedPathsText),
				token_ttl_seconds: Math.max(30, Number(fgTokenTtlSeconds) || 300)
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
		const cm = cfg?.challenge_mode;
		challengeMode = cm === 'passive' || cm === 'off' || cm === 'interstitial' ? cm : 'interstitial';
		underAttack = Boolean(cfg?.under_attack);
		underAttackPowBonus = cfg?.under_attack_pow_bonus ?? 4;
		underAttackRpsFactor = cfg?.under_attack_rps_factor ?? 0.25;
		dropAiScrapers = cfg?.drop_ai_scrapers ?? true;
		extraDropUAs = joinLines(cfg?.extra_drop_user_agents);
		allowCidrs = joinLines(cfg?.allow_cidrs);
		allowPathPrefixes = joinLines(cfg?.allow_path_prefixes);
		allowPathRegexes = joinLines(cfg?.allow_path_regexes);
		allowUserAgents = joinLines(cfg?.allow_user_agents);
		exemptApiFromPow = cfg?.exempt_api_from_pow ?? true;
		exemptStaticAssets = cfg?.exempt_static_assets ?? true;
		exemptWellKnown = cfg?.exempt_well_known ?? true;
		exemptMachineMetadata = cfg?.exempt_machine_metadata ?? true;
		exemptNonGetFromPow = cfg?.exempt_non_get_from_pow ?? true;
		exemptAcceptHeaders = joinLines(cfg?.exempt_accept_headers);
		exemptAcceptFromRateLimit = Boolean(cfg?.exempt_accept_from_rate_limit);
		profileIds = normalizeProfileIds(cfg?.profile_ids);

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
		rlUnverifiedGlobalRps = cfg?.rate_limit?.unverified_global_rps ?? 0;
		rlUnverifiedGlobalBurst = cfg?.rate_limit?.unverified_global_burst ?? 0;
		rlUnverifiedPerIpRps = cfg?.rate_limit?.unverified_per_ip_rps ?? 0;
		rlUnverifiedPerIpBurst = cfg?.rate_limit?.unverified_per_ip_burst ?? 0;
		unverifiedPoolOpen =
			rlUnverifiedGlobalRps > 0 ||
			rlUnverifiedGlobalBurst > 0 ||
			rlUnverifiedPerIpRps > 0 ||
			rlUnverifiedPerIpBurst > 0;
		rlRetryAfter = cfg?.rate_limit?.retry_after_seconds ?? 15;
		rlTiers = (cfg?.rate_limit?.tiers ?? []).map((t) => normalizeTier(t, rlScope, rlKeyBy));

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

		const pp = cfg?.privacy_pass;
		ppEnabled = Boolean(pp?.enabled);
		ppSelfIssuerEnabled = pp?.self_issuer_enabled ?? true;
		ppBatchSize = pp?.batch_size ?? 4;
		ppExternalIssuersText = joinLines(pp?.external_issuer_urls);
		secPrivacyPassOpen = ppEnabled;

		const beh = cfg?.behavioural;
		behEnabled = Boolean(beh?.enabled);
		behHoneypotEnabled = beh?.honeypot_enabled ?? true;
		behTimingEnabled = beh?.timing_enabled ?? true;
		behMinDwellMs = beh?.min_form_dwell_ms ?? 800;
		behEntropyThreshold = beh?.entropy_threshold ?? 50;
		behTorSafeMode = beh?.tor_safe_mode ?? true;
		secBehaviouralOpen = behEnabled;

		const fg = cfg?.form_gate;
		fgEnabled = Boolean(fg?.enabled);
		const fm = fg?.default_mode;
		fgDefaultMode =
			fm === 'invisible' || fm === 'interactive' || fm === 'managed' ? fm : 'managed';
		fgSiteKey = fg?.site_key ?? '';
		fgSecretKey = fg?.secret_key ?? '';
		fgHasSecretKey = Boolean(fg?.has_secret_key || fg?.secret_key);
		fgProtectedPathsText = joinLines(fg?.protected_post_paths);
		fgTokenTtlSeconds = fg?.token_ttl_seconds ?? 300;
		fgShowSecret = false;
		secFormGateOpen = fgEnabled;

		initialSnap = JSON.stringify(buildConfigPayload());
		onStatusChange?.(enabled, mode, underAttack);
	}

	async function load() {
		loading = true;
		try {
			const [profilesRes, data] = await Promise.all([
				api.get<ShieldProfile[]>('/api/v1/shield/profiles').catch(() => [] as ShieldProfile[]),
				api.get<ShieldConfig>(`/api/v1/domains/${enc(domainName)}/shield`)
			]);
			availableProfiles = Array.isArray(profilesRes) ? profilesRes : [];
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

	// Password Hygiene (independent /password-policy endpoint)
	const PW_STRENGTH_OPTIONS: SelectOption[] = [
		{ value: '0', label: 'Off (0)', description: 'No entropy/pattern check' },
		{ value: '1', label: '1 — Weak', description: 'Blocks trivial passwords' },
		{ value: '2', label: '2 — Fair', description: 'Moderate guesswork resistance' },
		{ value: '3', label: '3 — Strong (Recommended)', description: 'Resists targeted & offline cracking' },
		{ value: '4', label: '4 — Very Strong', description: 'High-entropy passphrase or random string' }
	];
	const PW_MIN_CLASSES_OPTIONS: SelectOption[] = [
		{ value: '0', label: 'Off (0)' },
		{ value: '1', label: '1 of 4' },
		{ value: '2', label: '2 of 4' },
		{ value: '3', label: '3 of 4' },
		{ value: '4', label: 'All 4' }
	];
	const PW_CHAR_CLASSES: Array<{ id: HaloPasswordCharClass; label: string }> = [
		{ id: 'upper', label: 'Uppercase (A-Z)' },
		{ id: 'lower', label: 'Lowercase (a-z)' },
		{ id: 'digit', label: 'Digits (0-9)' },
		{ id: 'special', label: 'Special (!@#…)' }
	];
	const PW_STRENGTH_NAMES = ['Off', 'Weak', 'Fair', 'Strong', 'Very Strong'];
	interface PwPreset {
		id: string;
		label: string;
		min_length: number;
		min_strength: number;
		min_char_classes: number;
		min_chars_per_class: number;
		required_classes: HaloPasswordCharClass[];
		combination_mode: HaloPasswordComboMode;
		check_breached_offline: boolean;
		check_hibp: boolean;
		hibp_min_count: number;
		reject_user_context: boolean;
	}
	const PW_PRESETS: PwPreset[] = [
		{
			id: 'passphrase',
			label: 'Modern Passphrase',
			min_length: 12,
			min_strength: 3,
			min_char_classes: 0,
			min_chars_per_class: 1,
			required_classes: [],
			combination_mode: 'and',
			check_breached_offline: true,
			check_hibp: true,
			hibp_min_count: 1,
			reject_user_context: true
		},
		{
			id: 'mix_or_strong',
			label: 'Mix OR Strong',
			min_length: 12,
			min_strength: 3,
			min_char_classes: 3,
			min_chars_per_class: 2,
			required_classes: [],
			combination_mode: 'or',
			check_breached_offline: true,
			check_hibp: true,
			hibp_min_count: 1,
			reject_user_context: true
		},
		{
			id: 'strict',
			label: 'Strict',
			min_length: 12,
			min_strength: 3,
			min_char_classes: 3,
			min_chars_per_class: 2,
			required_classes: [],
			combination_mode: 'and',
			check_breached_offline: true,
			check_hibp: true,
			hibp_min_count: 1,
			reject_user_context: true
		}
	];

	let pwLoading = $state(false);
	let pwSaving = $state(false);
	let pwRotatingSecret = $state(false);
	let pwShowSecret = $state(false);
	let pwEnabled = $state(false);
	let pwMinLength = $state(12);
	let pwMinStrength = $state(0);
	let pwMinCharClasses = $state(0);
	let pwMinCharsPerClass = $state(1);
	let pwRequiredClasses = $state<HaloPasswordCharClass[]>([]);
	let pwComboMode = $state<HaloPasswordComboMode>('and');
	let pwCheckBreachedOffline = $state(true);
	let pwCheckHibp = $state(false);
	let pwHibpMinCount = $state(1);
	let pwRejectUserContext = $state(false);
	let pwVerifySecret = $state('');
	let pwHasVerifySecret = $state(false);
	let pwError = $state('');

	function applyPasswordPolicyDTO(cfg?: DomainPasswordConfig | null) {
		pwEnabled = Boolean(cfg?.enabled);
		pwCheckBreachedOffline = cfg?.check_breached_offline ?? true;
		const p = cfg?.policy;
		pwMinLength = p?.min_length && p.min_length >= 6 ? p.min_length : 12;
		pwMinStrength = p?.min_strength ?? 0;
		pwMinCharClasses = p?.min_char_classes ?? 0;
		pwMinCharsPerClass = p?.min_chars_per_class && p.min_chars_per_class >= 1 ? p.min_chars_per_class : 1;
		pwRequiredClasses = [...(p?.required_classes ?? [])];
		pwComboMode = p?.combination_mode === 'or' ? 'or' : 'and';
		pwCheckHibp = Boolean(p?.check_hibp);
		pwHibpMinCount = p?.hibp_min_count && p.hibp_min_count >= 1 ? p.hibp_min_count : 1;
		pwRejectUserContext = Boolean(p?.reject_user_context);
		if (cfg?.verify_secret) {
			pwVerifySecret = cfg.verify_secret;
		}
		pwHasVerifySecret = Boolean(cfg?.has_verify_secret || cfg?.verify_secret);
	}

	async function loadPasswordPolicy() {
		pwLoading = true;
		pwError = '';
		try {
			const res = await api.get<DomainPasswordConfig>(
				`/api/v1/domains/${enc(domainName)}/password-policy`
			);
			applyPasswordPolicyDTO(res);
		} catch {
			// Keep sensible defaults if endpoint unavailable
		} finally {
			pwLoading = false;
		}
	}

	async function savePasswordPolicy() {
		pwError = '';
		const minLen = Number(pwMinLength);
		if (!Number.isFinite(minLen) || minLen < 6 || minLen > 64) {
			pwError = 'Minimum password length must be between 6 and 64 characters.';
			return;
		}
		const payload: DomainPasswordConfig = {
			enabled: pwEnabled,
			check_breached_offline: pwCheckBreachedOffline,
			policy: {
				min_length: Math.round(minLen),
				min_strength: Math.min(4, Math.max(0, Number(pwMinStrength) || 0)),
				min_char_classes: Math.min(4, Math.max(0, Number(pwMinCharClasses) || 0)),
				min_chars_per_class: Math.min(8, Math.max(1, Number(pwMinCharsPerClass) || 1)),
				required_classes: [...pwRequiredClasses],
				combination_mode: pwComboMode,
				check_hibp: pwCheckHibp,
				hibp_min_count: Math.max(1, Number(pwHibpMinCount) || 1),
				reject_user_context: pwRejectUserContext
			}
		};
		pwSaving = true;
		try {
			const res = await api.put<DomainPasswordConfig>(
				`/api/v1/domains/${enc(domainName)}/password-policy`,
				payload
			);
			applyPasswordPolicyDTO(res);
			if (res?.verify_secret) {
				pwShowSecret = true;
			}
			toastStore.success('Password hygiene policy saved.');
		} catch (err) {
			pwError = err instanceof ApiError ? err.message : 'Failed to save password policy.';
			toastStore.error(pwError);
		} finally {
			pwSaving = false;
		}
	}

	async function rotatePasswordSecret() {
		const ok = await confirmStore.ask({
			title: 'Rotate Password Verify Secret',
			message: `Generate a new verify secret for ${domainName}? Existing backend /.edge/pw-verify integrations using the old secret will fail until updated.`,
			confirmLabel: 'Rotate Secret',
			danger: true
		});
		if (!ok) return;
		pwRotatingSecret = true;
		try {
			const res = await api.post<{ verify_secret?: string }>(
				`/api/v1/domains/${enc(domainName)}/password-policy/rotate-secret`,
				{}
			);
			if (res?.verify_secret) {
				pwVerifySecret = res.verify_secret;
				pwHasVerifySecret = true;
				pwShowSecret = true;
			}
			toastStore.success('Password verify secret rotated. Copy and store it now.');
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to rotate password verify secret.'
			);
		} finally {
			pwRotatingSecret = false;
		}
	}

	function applyPwPreset(preset: PwPreset) {
		pwMinLength = preset.min_length;
		pwMinStrength = preset.min_strength;
		pwMinCharClasses = preset.min_char_classes;
		pwMinCharsPerClass = preset.min_chars_per_class;
		pwRequiredClasses = [...preset.required_classes];
		pwComboMode = preset.combination_mode;
		pwCheckBreachedOffline = preset.check_breached_offline;
		pwCheckHibp = preset.check_hibp;
		pwHibpMinCount = preset.hibp_min_count;
		pwRejectUserContext = preset.reject_user_context;
	}

	function togglePwRequiredClass(cls: HaloPasswordCharClass) {
		if (pwRequiredClasses.includes(cls)) {
			pwRequiredClasses = pwRequiredClasses.filter((c) => c !== cls);
		} else {
			pwRequiredClasses = [...pwRequiredClasses, cls];
		}
	}

	let pwClassRulesActive = $derived(pwMinCharClasses > 0 || pwRequiredClasses.length > 0);
	let pwEffectiveClassCount = $derived(Math.max(pwMinCharClasses, pwRequiredClasses.length));
	let pwPerClassVal = $derived(Math.max(1, Number(pwMinCharsPerClass) || 1));
	let pwMinLenVal = $derived(Math.max(6, Number(pwMinLength) || 12));
	let pwClassFloor = $derived(pwEffectiveClassCount * pwPerClassVal);
	let pwShowComboRule = $derived(pwMinStrength > 0 && pwClassRulesActive);
	let pwShowShortWarning = $derived(Number(pwMinLength) >= 6 && Number(pwMinLength) <= 7);
	let pwShowFloorNote = $derived(
		pwClassRulesActive && pwClassFloor > pwMinLenVal && pwComboMode !== 'or'
	);

	let activePwPresetId = $derived.by(() => {
		const match = PW_PRESETS.find(
			(p) =>
				p.min_length === Number(pwMinLength) &&
				p.min_strength === pwMinStrength &&
				p.min_char_classes === pwMinCharClasses &&
				(!pwClassRulesActive || p.min_chars_per_class === pwPerClassVal) &&
				p.required_classes.length === pwRequiredClasses.length &&
				p.combination_mode === pwComboMode &&
				p.check_breached_offline === pwCheckBreachedOffline &&
				p.check_hibp === pwCheckHibp &&
				(!pwCheckHibp || p.hibp_min_count === (Number(pwHibpMinCount) || 1)) &&
				p.reject_user_context === pwRejectUserContext
		);
		return match?.id ?? '';
	});

	let pwSummarySentence = $derived.by(() => {
		const breachParts: string[] = [];
		if (pwCheckBreachedOffline) breachParts.push('offline list');
		if (pwCheckHibp) breachParts.push('HIBP');
		let base = `Users must choose a password of at least ${pwMinLenVal} characters`;
		if (breachParts.length > 0) {
			base += ` not found in known breaches (${breachParts.join(' + ')})`;
		}
		if (pwRejectUserContext) {
			base += breachParts.length > 0 ? ' and not containing their account info' : ' without their account info';
		}
		base += '.';
		const parts: string[] = [];
		if (pwClassRulesActive) {
			const labelMap: Record<HaloPasswordCharClass, string> = {
				upper: 'uppercase',
				lower: 'lowercase',
				digit: 'digits',
				special: 'special characters'
			};
			const countText =
				pwMinCharClasses > 0
					? `${pwMinCharClasses} of 4 classes`
					: `${pwRequiredClasses.length} required class${pwRequiredClasses.length === 1 ? '' : 'es'}`;
			let cls = `include at least ${pwPerClassVal} character${pwPerClassVal === 1 ? '' : 's'} from ${countText}`;
			if (pwRequiredClasses.length > 0 && pwMinCharClasses > 0) {
				cls += ` (including ${pwRequiredClasses.map((c) => labelMap[c]).join(', ')})`;
			} else if (pwRequiredClasses.length > 0) {
				cls = `include at least ${pwPerClassVal} character${pwPerClassVal === 1 ? '' : 's'} from ${pwRequiredClasses.map((c) => labelMap[c]).join(', ')}`;
			}
			parts.push(cls);
		}
		if (pwMinStrength > 0) {
			parts.push(`reach ${PW_STRENGTH_NAMES[pwMinStrength]} (${pwMinStrength}/4) quality`);
		}
		if (parts.length === 0) return base;
		if (parts.length === 1) return `${base} Must ${parts[0]}.`;
		return `${base} Must ${parts[0]}${pwComboMode === 'or' ? ' OR ' : ' AND '}${parts[1]}.`;
	});

	let pwHygieneSummary = $derived.by(() => {
		if (!pwEnabled) return 'Off';
		const parts: string[] = [`Min ${pwMinLenVal}ch`];
		if (pwMinStrength > 0) parts.push(`${PW_STRENGTH_NAMES[pwMinStrength]} (${pwMinStrength}/4)`);
		if (pwCheckHibp) parts.push('HIBP');
		else if (pwCheckBreachedOffline) parts.push('Offline List');
		return parts.join(' · ');
	});

	let pwEmbedSnippet = $derived(
		`<div data-pw-meter data-input="password"></div>\n<script src="https://${domainName}/.edge/pw-meter.js" defer><\/script>`
	);

	onMount(() => {
		load();
		loadPasswordPolicy();
	});

	let dirty = $derived(!loading && initialSnap !== '' && JSON.stringify(buildConfigPayload()) !== initialSnap);
	$effect(() => {
		onDirtyChange?.(dirty);
	});

	let profileOptions = $derived.by<SelectOption[]>(() => {
		const seen = new Set<string>();
		const opts: SelectOption[] = [];
		for (const p of availableProfiles) {
			seen.add(p.id);
			const descParts: string[] = [];
			if (p.description) descParts.push(p.description);
			const tierLen = p.rate_limit_tiers?.length ?? 0;
			if (tierLen > 0) descParts.push(`${tierLen} tier${tierLen === 1 ? '' : 's'}`);
			opts.push({
				value: p.id,
				label: p.name,
				badge: p.id,
				description: descParts.join(' · ') || undefined
			});
		}
		for (const id of profileIds) {
			if (!seen.has(id)) {
				opts.push({ value: id, label: id, description: 'Attached profile' });
			}
		}
		return opts;
	});

	let attachedProfiles = $derived(availableProfiles.filter((p) => profileIds.includes(p.id)));
	let attachedProfilesWithTiers = $derived(
		attachedProfiles.filter((p) => (p.rate_limit_tiers?.length ?? 0) > 0)
	);
	let inheritedTierCount = $derived(
		attachedProfilesWithTiers.reduce((sum, p) => sum + (p.rate_limit_tiers?.length ?? 0), 0)
	);
	let hasUnverifiedPool = $derived(
		Number(rlUnverifiedGlobalRps) > 0 ||
			Number(rlUnverifiedGlobalBurst) > 0 ||
			Number(rlUnverifiedPerIpRps) > 0 ||
			Number(rlUnverifiedPerIpBurst) > 0
	);

	// Live summary pills for the collapsible accordion sections
	let botsSummary = $derived.by(() => {
		const exemptCount = [
			exemptStaticAssets,
			exemptWellKnown,
			exemptMachineMetadata,
			exemptApiFromPow,
			exemptNonGetFromPow,
			exemptAcceptFromRateLimit
		].filter(Boolean).length;
		const customCount =
			splitLinesOrCommas(extraDropUAs).length +
			splitLinesOrCommas(allowCidrs).length +
			splitLinesOrCommas(allowUserAgents).length +
			splitLinesOrCommas(allowPathPrefixes).length +
			splitLinesOnly(allowPathRegexes).length +
			splitLinesOrCommas(exemptAcceptHeaders).length;
		const parts = [dropAiScrapers ? 'AI scrapers blocked' : 'AI scrapers allowed'];
		if (profileIds.length > 0) {
			parts.push(`${profileIds.length} profile${profileIds.length === 1 ? '' : 's'}`);
		}
		parts.push(`${exemptCount} exemptions`);
		if (customCount > 0) parts.push(`${customCount} custom entries`);
		return parts.join(' · ');
	});

	let rateSummary = $derived.by(() => {
		if (!rlEnabled) return 'Off';
		const parts = [
			'ON',
			`${rlScope === 'cluster' ? 'Cluster' : 'Node'} by ${rlKeyBy}`,
			`${rlPerIpRps} req/s (burst ${rlPerIpBurst})`
		];
		if (hasUnverifiedPool) parts.push('Unverified pool');
		if (rlTiers.length > 0) parts.push(`${rlTiers.length} tier${rlTiers.length === 1 ? '' : 's'}`);
		if (inheritedTierCount > 0) {
			parts.push(`+${inheritedTierCount} from profile${attachedProfilesWithTiers.length === 1 ? '' : 's'}`);
		}
		return parts.join(' · ');
	});

	let powSummary = $derived.by(() => {
		if (!powEnabled) return 'Off';
		return `ON · Difficulty ${powDifficulty} (max ${powMaxDifficulty}) · ${powClearanceHours}h clearance · Headless: ${powHeadlessAction}`;
	});

	let authSummary = $derived.by(() => {
		if (!authEnabled) return authInjectBridge ? 'SPA bridge ON' : 'Off';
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

	let privacyPassSummary = $derived.by(() => {
		if (!ppEnabled) return 'Off';
		const extCount = splitLinesOrCommas(ppExternalIssuersText).length;
		const parts = ['ON'];
		if (ppSelfIssuerEnabled) parts.push(`Self-issuer (${ppBatchSize} tokens)`);
		if (extCount > 0) parts.push(`${extCount} external issuer${extCount === 1 ? '' : 's'}`);
		return parts.join(' · ');
	});

	let behaviouralSummary = $derived.by(() => {
		if (!behEnabled) return 'Off';
		const parts = ['ON'];
		if (behHoneypotEnabled) parts.push('Honeypot');
		if (behTimingEnabled) parts.push(`Dwell ≥${behMinDwellMs}ms`);
		if (behTorSafeMode) parts.push('A11y/Tor safe');
		return parts.join(' · ');
	});

	let formGateSummary = $derived.by(() => {
		if (!fgEnabled) return 'Off';
		const pathCount = splitLinesOrCommas(fgProtectedPathsText).length;
		const parts = ['ON', fgDefaultMode];
		if (pathCount > 0) parts.push(`${pathCount} protected path${pathCount === 1 ? '' : 's'}`);
		return parts.join(' · ');
	});

	let hasLegacyShieldAssetPath = $derived(
		themeLogoUrl.includes('/_edge/shield/') ||
			themeDoneLogoUrl.includes('/_edge/shield/') ||
			themeCustomChallengeHtml.includes('/_edge/shield/') ||
			themeCustom429Html.includes('/_edge/shield/')
	);

	let ppDirectoryUrl = $derived(`https://${domainName}/.well-known/private-token-issuer-directory`);

	let formGateSnippet = $derived(
		`<script src="https://${domainName}/.edge/gate.js" async defer><\/script>\n<div class="flaron-gate" data-sitekey="${fgSiteKey.trim() || 'AUTO_GENERATED_ON_SAVE'}" data-mode="${fgDefaultMode}"></div>`
	);

	async function copyText(key: string, value: string, label: string) {
		try {
			await navigator.clipboard.writeText(value);
			copiedKey = key;
			toastStore.success(`Copied ${label}.`);
			setTimeout(() => {
				if (copiedKey === key) copiedKey = '';
			}, 1800);
		} catch {
			toastStore.error(`Failed to copy ${label}.`);
		}
	}

	async function rotateGateSecret() {
		const ok = await confirmStore.ask({
			title: 'Rotate Form-Gate Secret Key',
			message: `Generate a new Form-Gate secret key for ${domainName}? Existing backend /.edge/siteverify integrations using the old secret will fail until updated.`,
			confirmLabel: 'Rotate Secret',
			danger: true
		});
		if (!ok) return;
		rotatingGateSecret = true;
		try {
			const res = await api.post<{ site_key?: string; secret_key?: string }>(
				`/api/v1/domains/${enc(domainName)}/shield/rotate-gate-secret`
			);
			if (res?.site_key) fgSiteKey = res.site_key;
			if (res?.secret_key) {
				fgSecretKey = res.secret_key;
				fgHasSecretKey = true;
				fgShowSecret = true;
			}
			initialSnap = JSON.stringify(buildConfigPayload());
			toastStore.success('Form-Gate secret rotated. Copy and store the new secret now.');
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to rotate Form-Gate secret.'
			);
		} finally {
			rotatingGateSecret = false;
		}
	}

	const tierKeys = new WeakMap<RateLimitTier, number>();
	let nextTierKey = 1;
	function tierKey(t: RateLimitTier): number {
		let k = tierKeys.get(t);
		if (k === undefined) {
			k = nextTierKey++;
			tierKeys.set(t, k);
		}
		return k;
	}

	function addTier() {
		rlTiers = [
			...rlTiers,
			{
				name: '',
				path_regex: '',
				query_regex: '',
				scope: rlScope,
				key_by: rlKeyBy,
				global_rps: 0,
				global_burst: 0,
				per_ip_rps: 0,
				per_ip_burst: 0,
				ua_classes: [],
				pow_verified: '',
				user_agent_regex: '',
				asns: [],
				exempt_reasons: [],
				isolated: false,
				bypass: false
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

				<!-- Master Switch + Enforcement Mode + Challenge Mode -->
				<div class="grid grid-cols-1 gap-4 lg:grid-cols-3">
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
					<div>
						<label class="label" for="sh-challenge-mode">Challenge Mode</label>
						<FilterableSelect
							id="sh-challenge-mode"
							disabled={!enabled}
							value={challengeMode}
							options={CHALLENGE_MODE_OPTIONS}
							onchange={(v) =>
								(challengeMode =
									v === 'passive' || v === 'off' || v === 'interstitial'
										? v
										: 'interstitial')}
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
			subtitle="Shared Shield profiles, AI scraper blocking, safe static/API exemptions, and custom allow/drop lists."
			summary={botsSummary}
			summaryTone={dropAiScrapers ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secBotsOpen}
		>
			<div class="space-y-4">
				<!-- Attached Shield Profiles sub-panel -->
				<div
					class="space-y-2.5 rounded-[5px] border p-3.5"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<div class="flex flex-wrap items-center justify-between gap-2">
						<label class="label mb-0! text-xs font-semibold" for="sh-profile-ids">
							Attached Shield Profiles
						</label>
						<a href="/security/profiles" class="btn btn-sm btn-secondary rounded-[3px]!">
							<span>Manage Profiles</span>
							<ExternalLink class="h-3.5 w-3.5" />
						</a>
					</div>
					<FilterableMultiSelect
						id="sh-profile-ids"
						options={profileOptions}
						selected={profileIds}
						placeholder="Attach reusable Shield profiles…"
						searchPlaceholder="Filter profiles…"
						emptyOptionsText="No Shield profiles created yet"
						disabled={!enabled}
						onchange={(next) => (profileIds = normalizeProfileIds(next))}
					/>
					<p class="field-hint mt-0!">
						Attached profile allowlists and blocked User-Agents are union-merged with this site's rules. Profile rate-limit tiers run after site-specific tiers.
					</p>
				</div>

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

				<!-- 3 balanced textarea pairs -->
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="sh-allow-cidrs">Always Allowed CIDRs / IPs (one per line)</label>
						<textarea
							id="sh-allow-cidrs"
							rows="2"
							class="textarea rounded-[3px]! font-mono text-xs"
							placeholder="198.51.100.0/24&#10;2001:db8::/48"
							bind:value={allowCidrs}
						></textarea>
						<p class="field-hint">Bypasses Browser Check and rate limiting for trusted networks.</p>
					</div>
					<div>
						<label class="label" for="sh-allow-uas">Always Allowed User-Agents (one per line)</label>
						<textarea
							id="sh-allow-uas"
							rows="2"
							class="textarea rounded-[3px]! font-mono text-xs"
							placeholder="ExampleRelay/1.0"
							bind:value={allowUserAgents}
						></textarea>
					</div>
					<div>
						<label class="label" for="sh-allow-paths">Always Allowed Path Prefixes (one per line)</label>
						<textarea
							id="sh-allow-paths"
							rows="2"
							class="textarea rounded-[3px]! font-mono text-xs"
							placeholder="/api/health&#10;/webhooks/"
							bind:value={allowPathPrefixes}
						></textarea>
					</div>
					<div>
						<label class="label" for="sh-allow-path-regexes">Always Allowed Path Regexes (one per line)</label>
						<textarea
							id="sh-allow-path-regexes"
							rows="2"
							class="textarea rounded-[3px]! font-mono text-xs"
							placeholder="^/feeds/.*/rss$"
							bind:value={allowPathRegexes}
						></textarea>
						<p class="field-hint">RE2 syntax. Evaluated after AI-scraper &amp; blocked User-Agent drops.</p>
					</div>
					<div>
						<label class="label" for="sh-drop-uas">Extra Blocked User-Agents (one per line)</label>
						<textarea
							id="sh-drop-uas"
							rows="2"
							class="textarea rounded-[3px]! font-mono text-xs"
							placeholder="BadScraper/1.0"
							bind:value={extraDropUAs}
						></textarea>
					</div>
					<div class="space-y-2">
						<div>
							<label class="label" for="sh-exempt-accept">Exempt Accept Headers (one per line)</label>
							<textarea
								id="sh-exempt-accept"
								rows="2"
								class="textarea rounded-[3px]! font-mono text-xs"
								placeholder="application/activity+json&#10;application/ld+json"
								bind:value={exemptAcceptHeaders}
							></textarea>
						</div>
						<label class="flex items-center gap-2 text-xs" style="color: var(--text-primary);">
							<input
								id="sh-exempt-accept-rl"
								type="checkbox"
								bind:checked={exemptAcceptFromRateLimit}
							/>
							<span>Also bypass rate limiting for matching Accept headers</span>
						</label>
						{#if exemptAcceptFromRateLimit}
							<div
								class="rounded-[5px] border px-3 py-2 text-xs"
								style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
								role="note"
							>
								Any client can send a matching <code class="font-mono">Accept</code> header to skip rate limits. Prefer allowlisted CIDRs or path regexes for untrusted traffic.
							</div>
						{/if}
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
				<div
					class="flex flex-wrap items-center justify-between gap-3 rounded-[5px] border p-3.5"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<ToggleSwitch
						bind:checked={rlEnabled}
						tone="success"
						label="Enable Unauthenticated Rate Limiting"
						description="Logged-in visitors verified by Auth Bypass are never slowed down."
					/>
					<button type="button" class="btn btn-sm btn-secondary rounded-[3px]!" onclick={addTier}>
						<Plus class="h-3.5 w-3.5" /> Add Rate-Limit Tier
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
								class="input rounded-[3px]! font-mono"
								bind:value={rlStrictFactor}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
						<div>
							<label class="label text-xs" for="rl-grps">Site-Wide Req/s</label>
							<input id="rl-grps" type="number" step="0.1" min="0" disabled={!rlEnabled} class="input rounded-[3px]! font-mono" bind:value={rlGlobalRps} />
						</div>
						<div>
							<label class="label text-xs" for="rl-gburst">Site-Wide Burst</label>
							<input id="rl-gburst" type="number" min="0" disabled={!rlEnabled} class="input rounded-[3px]! font-mono" bind:value={rlGlobalBurst} />
						</div>
						<div>
							<label class="label text-xs" for="rl-iprps">Per-Key Req/s</label>
							<input id="rl-iprps" type="number" step="0.1" min="0" disabled={!rlEnabled} class="input rounded-[3px]! font-mono" bind:value={rlPerIpRps} />
						</div>
						<div>
							<label class="label text-xs" for="rl-ipburst">Per-Key Burst</label>
							<input id="rl-ipburst" type="number" min="0" disabled={!rlEnabled} class="input rounded-[3px]! font-mono" bind:value={rlPerIpBurst} />
						</div>
					</div>

					<!-- Collapsible Dedicated Unverified Traffic Pool -->
					<div
						class="rounded-[5px] border"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<button
							type="button"
							class="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-xs font-semibold"
							style="color: var(--text-primary);"
							aria-expanded={unverifiedPoolOpen}
							aria-controls="rl-unverified-pool"
							onclick={() => (unverifiedPoolOpen = !unverifiedPoolOpen)}
						>
							<span class="inline-flex items-center gap-2">
								<ChevronRight
									class="h-3.5 w-3.5 shrink-0 transition-transform duration-150 {unverifiedPoolOpen
										? 'rotate-90'
										: ''}"
									style="color: var(--text-muted);"
								/>
								<span>Dedicated Unverified Traffic Pool</span>
							</span>
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium"
								style={hasUnverifiedPool
									? 'background: var(--accent-muted); color: var(--accent-text); border-color: var(--accent-text);'
									: 'background: var(--bg-surface); color: var(--text-muted); border-color: var(--border-strong);'}
							>
								{hasUnverifiedPool ? 'Active' : 'Shared pool'}
							</span>
						</button>

						{#if unverifiedPoolOpen}
							<div
								id="rl-unverified-pool"
								class="space-y-3 border-t p-3.5"
								style="border-color: var(--border);"
							>
								<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
									<div>
										<label class="label text-xs" for="rl-uv-grps">Unverified Global Req/s</label>
										<input
											id="rl-uv-grps"
											type="number"
											step="0.1"
											min="0"
											disabled={!rlEnabled}
											class="input rounded-[3px]! font-mono text-xs"
											bind:value={rlUnverifiedGlobalRps}
										/>
									</div>
									<div>
										<label class="label text-xs" for="rl-uv-gburst">Unverified Global Burst</label>
										<input
											id="rl-uv-gburst"
											type="number"
											min="0"
											disabled={!rlEnabled}
											class="input rounded-[3px]! font-mono text-xs"
											bind:value={rlUnverifiedGlobalBurst}
										/>
									</div>
									<div>
										<label class="label text-xs" for="rl-uv-iprps">Unverified Per-Key Req/s</label>
										<input
											id="rl-uv-iprps"
											type="number"
											step="0.1"
											min="0"
											disabled={!rlEnabled}
											class="input rounded-[3px]! font-mono text-xs"
											bind:value={rlUnverifiedPerIpRps}
										/>
									</div>
									<div>
										<label class="label text-xs" for="rl-uv-ipburst">Unverified Per-Key Burst</label>
										<input
											id="rl-uv-ipburst"
											type="number"
											min="0"
											disabled={!rlEnabled}
											class="input rounded-[3px]! font-mono text-xs"
											bind:value={rlUnverifiedPerIpBurst}
										/>
									</div>
								</div>
								<p class="field-hint mt-0!">
									Isolates unverified visitors so they cannot drain the bucket used by Browser-Check-verified or exempt traffic. Leave at 0 to share the main site bucket.
								</p>
							</div>
						{/if}
					</div>

					<div class="max-w-xs">
						<DurationInput
							id="rl-retry"
							label="Retry-After Header Duration"
							disabled={!rlEnabled}
							bind:value={rlRetryAfter}
						/>
					</div>

					{#if inheritedTierCount > 0}
						<div
							class="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border px-3 py-2 text-xs"
							style="background: var(--accent-muted); border-color: var(--accent-text); color: var(--text-primary);"
							role="note"
						>
							<span>
								Inheriting <strong>{inheritedTierCount}</strong> shared tier{inheritedTierCount === 1 ? '' : 's'} from
								{attachedProfilesWithTiers.map((p) => p.name).join(', ')}. Site-specific tiers below run first.
							</span>
							<a href="/security/profiles" class="font-medium underline" style="color: var(--accent-text);">
								Manage Profiles
							</a>
						</div>
					{/if}

					{#each rlTiers as tier, idx (tierKey(tier))}
						<RateLimitTierCard
							bind:tier={rlTiers[idx]}
							index={idx}
							defaultScope={rlScope}
							defaultKeyBy={rlKeyBy}
							idPrefix="site-tier"
							disabled={!rlEnabled}
							onRemove={() => (rlTiers = rlTiers.filter((_, i) => i !== idx))}
						/>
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
			summaryTone={authEnabled ? 'success' : authInjectBridge ? 'primary' : 'neutral'}
			disabled={!enabled}
			bind:open={secAuthOpen}
		>
			<div class="space-y-4">
				<div
					class="rounded-[5px] border p-3.5"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<ToggleSwitch
						compact
						bind:checked={authInjectBridge}
						label="Inject SPA Shield Bridge (/.edge/spa-bridge.js)"
						description="Silently renews expired Browser Check clearance (418) and replays the request so drafts, modals, and scroll position stay intact. Refreshes proactively via /.edge/clearance-status when returning to a tab, falling back to a 30s-guarded reload if silent renewal fails."
					/>
				</div>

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
				{#if hasLegacyShieldAssetPath}
					<div
						class="flex items-start gap-2 rounded-[5px] border px-3 py-2.5 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
						role="alert"
					>
						<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
						<span>
							Legacy <code class="font-mono">/_edge/shield/</code> path detected in your logo URL or custom HTML template. Replace it with <code class="font-mono">/.edge/assets/</code> to ensure assets load properly.
						</span>
					</div>
				{/if}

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
						<input id="th-logo" type="text" class="input font-mono" placeholder="/.edge/assets/logo.svg" bind:value={themeLogoUrl} />
					</div>
					<div>
						<label class="label text-xs" for="th-dlogo">Verified / Done Logo URL</label>
						<input id="th-dlogo" type="text" class="input font-mono" placeholder="/.edge/assets/done.webp" bind:value={themeDoneLogoUrl} />
					</div>
				</div>

				<!-- Uploaded Branding Assets with One-Click "Use as Logo" -->
				<div class="space-y-3 rounded-xl border p-4" style="background: var(--bg-raised); border-color: var(--border);">
					<div>
						<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-primary);">
							Site Branding Assets (max 512 KiB each)
						</h3>
						<p class="text-xs" style="color: var(--text-muted);">
							Served strictly on <code class="font-mono">{domainName}</code> at <code class="font-mono">/.edge/assets/&lt;name&gt;</code>.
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
								{@const assetUrl = `/.edge/assets/${name}`}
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
			title="6. Tor Browser &amp; Onion Visitors"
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

		<!-- Accordion 7: Privacy Pass (RFC 9576) -->
		<CollapsibleSection
			title="7. Privacy Pass (RFC 9576)"
			subtitle="Accept unlinkable blind-signed tokens so verified browsers skip repeat challenges without tracking cookies."
			summary={privacyPassSummary}
			summaryTone={ppEnabled ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secPrivacyPassOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
						<ToggleSwitch
							id="pp-enabled"
							compact
							tone="success"
							disabled={!enabled}
							bind:checked={ppEnabled}
							label="Enable Privacy Pass"
							description="Advertise PrivateToken challenges and redeem RFC 9576 Blind RSA tokens on this site."
						/>
					</div>
					<div
						class="rounded-xl border p-3.5 {!ppEnabled ? 'opacity-55' : ''}"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<ToggleSwitch
							id="pp-self-issuer"
							compact
							disabled={!enabled || !ppEnabled}
							bind:checked={ppSelfIssuerEnabled}
							label="Self-Hosted Issuer"
							description="Mint Privacy Pass tokens locally after visitors pass Shield or Halo authentication."
						/>
					</div>
				</div>

				<div class="space-y-4 {!ppEnabled ? 'opacity-55' : ''}">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label text-xs" for="pp-batch">Token Batch Size (1–20)</label>
							<input
								id="pp-batch"
								type="number"
								min="1"
								max="20"
								disabled={!enabled || !ppEnabled || !ppSelfIssuerEnabled}
								class="input font-mono"
								bind:value={ppBatchSize}
							/>
							<p class="field-hint">
								Number of single-use tokens issued per verified visit.
							</p>
						</div>

						<div>
							<span class="label text-xs">Issuer Directory Endpoint</span>
							<div
								class="flex items-center justify-between gap-2 rounded-lg border px-3 py-2"
								style="background: var(--bg-inset); border-color: var(--border);"
							>
								<code class="truncate font-mono text-xs" style="color: var(--text-primary);">
									{ppDirectoryUrl}
								</code>
								<button
									type="button"
									class="btn btn-sm btn-ghost shrink-0 !px-2"
									aria-label="Copy Privacy Pass issuer directory URL"
									onclick={() => copyText('pp-dir', ppDirectoryUrl, 'issuer directory URL')}
								>
									{#if copiedKey === 'pp-dir'}
										<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
									{:else}
										<Copy class="h-3.5 w-3.5" />
									{/if}
								</button>
							</div>
							<p class="field-hint">RFC 9578 public key directory served automatically when Self-Hosted Issuer is active.</p>
						</div>
					</div>

					<div>
						<label class="label text-xs" for="pp-external-urls">
							External Issuer Directory URLs (optional, one HTTPS URL per line)
						</label>
						<textarea
							id="pp-external-urls"
							rows="2"
							class="textarea font-mono text-xs"
							disabled={!enabled || !ppEnabled}
							placeholder="https://issuer.example.com/.well-known/private-token-issuer-directory"
							bind:value={ppExternalIssuersText}
						></textarea>
						<p class="field-hint">
							Opt-in third-party RFC 9578 issuer directories trusted for token redemption.
						</p>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Accordion 8: Behavioural & Form Signals -->
		<CollapsibleSection
			title="8. Behavioural &amp; Form Signals"
			subtitle="Detect automated form submissions using ephemeral timing and signed honeypot signals with zero raw keystroke or PII capture."
			summary={behaviouralSummary}
			summaryTone={behEnabled ? 'primary' : 'neutral'}
			disabled={!enabled}
			bind:open={secBehaviouralOpen}
		>
			<div class="space-y-4">
				<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<ToggleSwitch
						id="beh-enabled"
						compact
						tone="success"
						disabled={!enabled}
						bind:checked={behEnabled}
						label="Enable Behavioural Scoring"
						description="Score form interactions ephemerally at verification time without persisting raw coordinates or keystrokes."
					/>
				</div>

				<div class="space-y-4 {!behEnabled ? 'opacity-55' : ''}">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
							<ToggleSwitch
								id="beh-honeypot"
								compact
								disabled={!enabled || !behEnabled}
								bind:checked={behHoneypotEnabled}
								label="Dynamic Signed Honeypot"
								description="Rotates hidden decoy field names per challenge to catch credential-stuffing bots."
							/>
						</div>
						<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
							<ToggleSwitch
								id="beh-timing"
								compact
								disabled={!enabled || !behEnabled}
								bind:checked={behTimingEnabled}
								label="Form Dwell Timing"
								description="Flags superhuman instant submissions while exempting autofill and accessibility flows."
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						{#if behTimingEnabled}
							<div>
								<label class="label text-xs" for="beh-dwell">Minimum Form Dwell (ms)</label>
								<input
									id="beh-dwell"
									type="number"
									min="0"
									max="60000"
									step="100"
									disabled={!enabled || !behEnabled}
									class="input font-mono"
									bind:value={behMinDwellMs}
								/>
								<p class="field-hint">Submissions faster than this threshold (non-autofill) raise risk score.</p>
							</div>
						{/if}

						<div>
							<label class="label text-xs" for="beh-entropy">Entropy Threshold (0–100)</label>
							<input
								id="beh-entropy"
								type="number"
								min="0"
								max="100"
								disabled={!enabled || !behEnabled}
								class="input font-mono"
								bind:value={behEntropyThreshold}
							/>
							<p class="field-hint">Score above which Shield escalates to interactive check or harder PoW.</p>
						</div>
					</div>

					<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
						<ToggleSwitch
							id="beh-tor-safe"
							compact
							disabled={!enabled || !behEnabled}
							bind:checked={behTorSafeMode}
							label="Accessibility, Autofill &amp; Tor Safe Mode"
							description="Never penalizes keyboard-only users, screen readers, password managers, or Tor Browser ResistFingerprinting."
						/>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Accordion 9: Form-Gate Widget (POST Protection) -->
		<CollapsibleSection
			title="9. Form-Gate Widget (POST Protection)"
			subtitle="Protect login, signup, and contact forms with an embeddable Shadow-DOM widget and server-side /.edge/siteverify validation."
			summary={formGateSummary}
			summaryTone={fgEnabled ? 'success' : 'neutral'}
			disabled={!enabled}
			bind:open={secFormGateOpen}
		>
			<div class="space-y-4">
				<div class="rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<ToggleSwitch
						id="fg-enabled"
						compact
						tone="success"
						disabled={!enabled}
						bind:checked={fgEnabled}
						label="Enable Form-Gate Widget &amp; POST Protection"
						description="Mint single-use signed tokens via /.edge/gate.js and optionally enforce them at the edge on POST paths."
					/>
				</div>

				<div class="space-y-4 {!fgEnabled ? 'opacity-55' : ''}">
					<!-- 3-button Widget Mode segmented control -->
					<div>
						<span class="label text-xs">Widget Mode</span>
						<div class="grid grid-cols-1 gap-2 sm:grid-cols-3" role="radiogroup" aria-label="Form-Gate widget mode">
							{#each FORM_GATE_MODES as opt (opt.value)}
								{@const active = fgDefaultMode === opt.value}
								<button
									type="button"
									role="radio"
									aria-checked={active}
									disabled={!enabled || !fgEnabled}
									onclick={() => (fgDefaultMode = opt.value)}
									class="rounded-xl border px-3 py-2.5 text-left transition-colors"
									style={active
										? 'background: var(--accent-muted); border-color: var(--accent-text); color: var(--text-primary);'
										: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);'}
								>
									<div class="text-xs font-semibold" style="color: var(--text-primary);">{opt.label}</div>
									<div class="mt-0.5 text-[11px]" style="color: var(--text-muted);">{opt.desc}</div>
								</button>
							{/each}
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label text-xs" for="fg-paths">
								Edge-Enforced Protected POST Paths (one prefix per line)
							</label>
							<textarea
								id="fg-paths"
								rows="3"
								class="textarea font-mono text-xs"
								disabled={!enabled || !fgEnabled}
								placeholder="/contact&#10;/api/signup&#10;/comments"
								bind:value={fgProtectedPathsText}
							></textarea>
							<p class="field-hint">
								POST requests to these paths require a valid <code class="font-mono">_flaron_gate</code> field or <code class="font-mono">X-Edge-Gate-Token</code> header.
							</p>
						</div>

						<div>
							<DurationInput
								id="fg-ttl"
								label="Form-Gate Token TTL"
								disabled={!enabled || !fgEnabled}
								defaultUnit="s"
								min={30}
								hint="Maximum age of a minted single-use Form-Gate token before expiry."
								bind:value={fgTokenTtlSeconds}
							/>
						</div>
					</div>

					<!-- Site Key & Masked Secret Key + Rotate -->
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<span class="label text-xs">Site Key (Public)</span>
							<div
								class="flex items-center justify-between gap-2 rounded-lg border px-3 py-2"
								style="background: var(--bg-inset); border-color: var(--border);"
							>
								<code class="truncate font-mono text-xs" style="color: var(--text-primary);">
									{fgSiteKey || 'Auto-generated on first save'}
								</code>
								{#if fgSiteKey}
									<button
										type="button"
										class="btn btn-sm btn-ghost shrink-0 !px-2"
										aria-label="Copy Form-Gate site key"
										onclick={() => copyText('fg-site', fgSiteKey, 'site key')}
									>
										{#if copiedKey === 'fg-site'}
											<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
										{:else}
											<Copy class="h-3.5 w-3.5" />
										{/if}
									</button>
								{/if}
							</div>
						</div>

						<div>
							<span class="label text-xs">Secret Key (Server-Side Verification)</span>
							<div
								class="flex items-center justify-between gap-1.5 rounded-lg border px-3 py-2"
								style="background: var(--bg-inset); border-color: var(--border);"
							>
								<code class="truncate font-mono text-xs" style="color: var(--text-primary);">
									{#if fgSecretKey}
										{fgShowSecret ? fgSecretKey : '••••••••••••••••••••••••'}
									{:else if fgHasSecretKey}
										Configured (rotate to generate &amp; reveal new secret)
									{:else}
										Auto-generated on first save
									{/if}
								</code>
								<div class="flex shrink-0 items-center gap-1">
									{#if fgSecretKey}
										<button
											type="button"
											class="btn btn-sm btn-ghost !px-1.5"
											aria-label={fgShowSecret ? 'Hide secret key' : 'Reveal secret key'}
											onclick={() => (fgShowSecret = !fgShowSecret)}
										>
											{#if fgShowSecret}
												<EyeOff class="h-3.5 w-3.5" />
											{:else}
												<Eye class="h-3.5 w-3.5" />
											{/if}
										</button>
										<button
											type="button"
											class="btn btn-sm btn-ghost !px-1.5"
											aria-label="Copy Form-Gate secret key"
											onclick={() => copyText('fg-secret', fgSecretKey, 'secret key')}
										>
											{#if copiedKey === 'fg-secret'}
												<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
											{:else}
												<Copy class="h-3.5 w-3.5" />
											{/if}
										</button>
									{/if}
									{#if fgHasSecretKey || fgSiteKey}
										<button
											type="button"
											class="btn btn-sm btn-secondary !px-2"
											disabled={!enabled || !fgEnabled || rotatingGateSecret}
											onclick={rotateGateSecret}
										>
											<KeyRound class="h-3.5 w-3.5" />
											<span>{rotatingGateSecret ? 'Rotating…' : 'Rotate'}</span>
										</button>
									{/if}
								</div>
							</div>
						</div>
					</div>

					<!-- Embed Snippet & siteverify hint -->
					<div class="space-y-2 rounded-xl border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="text-xs font-semibold" style="color: var(--text-primary);">
								Embed Widget Snippet
							</span>
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => copyText('fg-snippet', formGateSnippet, 'embed snippet')}
							>
								{#if copiedKey === 'fg-snippet'}
									<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
									<span>Copied</span>
								{:else}
									<Copy class="h-3.5 w-3.5" />
									<span>Copy Snippet</span>
								{/if}
							</button>
						</div>
						<pre
							class="overflow-x-auto rounded-lg border p-2.5 font-mono text-[11px]"
							style="background: var(--bg-inset); border-color: var(--border); color: var(--text-primary);"
						>{formGateSnippet}</pre>
						<p class="text-[11px]" style="color: var(--text-muted);">
							Verify submitted tokens from your origin backend with
							<code class="font-mono">POST https://{domainName}/.edge/siteverify</code>
							sending <code class="font-mono">secret</code> and <code class="font-mono">response</code>.
						</p>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Password Hygiene (Domain-scoped, independent API) -->
		<CollapsibleSection
			title="Password Hygiene"
			subtitle="Serve /.edge/pw-meter.js, k-anonymity HIBP range proxy, and /.edge/pw-verify for your own signup or reset forms."
			summary={pwHygieneSummary}
			summaryTone={pwEnabled ? 'success' : 'neutral'}
			bind:open={secPwOpen}
		>
			<div class="space-y-4">
				{#if pwError}
					<div
						class="rounded-[5px] border px-3 py-2 text-xs"
						style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
						role="alert"
					>
						{pwError}
					</div>
				{/if}

				<ToggleSwitch
					id="pw-enabled"
					compact
					label="Enable domain password policy & /.edge/pw-verify"
					description="Applies this policy on /.edge/pw-policy and enables authenticated server-side verification at /.edge/pw-verify."
					disabled={pwLoading}
					bind:checked={pwEnabled}
				/>

				<!-- Quick Presets -->
				<div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Password policy presets">
					<span class="text-[11px]" style="color: var(--text-muted);">Presets</span>
					{#each PW_PRESETS as preset (preset.id)}
						<button
							type="button"
							class="btn btn-sm rounded-[3px]! px-2! py-1! text-xs {activePwPresetId === preset.id
								? 'btn-primary'
								: 'btn-secondary'}"
							aria-pressed={activePwPresetId === preset.id}
							onclick={() => applyPwPreset(preset)}
						>
							{preset.label}
						</button>
					{/each}
				</div>

				<!-- Min Length & Strength Floor -->
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="dpw-min-len">Minimum Length</label>
						<input
							id="dpw-min-len"
							type="number"
							min="6"
							max="64"
							class="input rounded-[3px]! font-mono"
							bind:value={pwMinLength}
						/>
						<p class="field-hint">6–64 characters (default 12).</p>
					</div>
					<div>
						<label class="label" for="dpw-strength">Minimum Quality Score</label>
						<FilterableSelect
							id="dpw-strength"
							value={String(pwMinStrength)}
							options={PW_STRENGTH_OPTIONS}
							onchange={(v) => (pwMinStrength = Math.min(4, Math.max(0, Number(v) || 0)))}
						/>
					</div>
				</div>

				{#if pwShowShortWarning}
					<div
						class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
						role="note"
					>
						<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<span>
							Passwords shorter than 8 characters are vulnerable to offline brute-force attacks. Recommended: 12+ characters.
						</span>
					</div>
				{/if}

				<!-- Character Class Mix -->
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="dpw-classes">Minimum Classes Required</label>
						<FilterableSelect
							id="dpw-classes"
							value={String(pwMinCharClasses)}
							options={PW_MIN_CLASSES_OPTIONS}
							onchange={(v) => (pwMinCharClasses = Math.min(4, Math.max(0, Number(v) || 0)))}
						/>
					</div>
					{#if pwClassRulesActive}
						<div>
							<label class="label" for="dpw-per-class">Min Characters per Class</label>
							<input
								id="dpw-per-class"
								type="number"
								min="1"
								max="8"
								class="input rounded-[3px]! font-mono"
								bind:value={pwMinCharsPerClass}
							/>
						</div>
					{/if}
				</div>

				<div class="space-y-1.5">
					<span class="label mb-0!">Required Classes (optional)</span>
					<div
						class="grid grid-cols-2 gap-2 rounded-[5px] border p-3 sm:grid-cols-4"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						{#each PW_CHAR_CLASSES as cls (cls.id)}
							<label class="flex cursor-pointer items-center gap-2 text-xs">
								<input
									type="checkbox"
									checked={pwRequiredClasses.includes(cls.id)}
									onchange={() => togglePwRequiredClass(cls.id)}
								/>
								<span>{cls.label}</span>
							</label>
						{/each}
					</div>
				</div>

				{#if pwShowFloorNote}
					<div
						class="rounded-[5px] border px-3 py-2 text-xs"
						style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
						role="note"
					>
						Note: {pwEffectiveClassCount} classes × {pwPerClassVal} chars/class requires at least {pwClassFloor} characters (exceeds Minimum Length {pwMinLenVal}).
					</div>
				{/if}

				{#if pwShowComboRule}
					<div class="space-y-1.5">
						<span class="label mb-0!">Combination Rule</span>
						<div
							class="inline-grid grid-cols-2 gap-1 rounded-[5px] border p-1"
							style="background: var(--bg-surface); border-color: var(--border);"
							role="group"
							aria-label="Password quality and character class combination rule"
						>
							<button
								type="button"
								class="rounded-[3px] px-3 py-1.5 text-xs font-medium"
								style={pwComboMode === 'and'
									? 'background: var(--accent); color: var(--on-accent);'
									: 'color: var(--text-secondary);'}
								aria-pressed={pwComboMode === 'and'}
								onclick={() => (pwComboMode = 'and')}
							>
								Require BOTH (AND)
							</button>
							<button
								type="button"
								class="rounded-[3px] px-3 py-1.5 text-xs font-medium"
								style={pwComboMode === 'or'
									? 'background: var(--accent); color: var(--on-accent);'
									: 'color: var(--text-secondary);'}
								aria-pressed={pwComboMode === 'or'}
								onclick={() => (pwComboMode = 'or')}
							>
								Either passes (OR)
							</button>
						</div>
						<p class="field-hint">
							Minimum length and breach checks are always enforced regardless of AND/OR.
						</p>
					</div>
				{/if}

				<!-- Live Plain-English Summary -->
				<div
					class="rounded-[5px] border px-3 py-2.5 text-xs"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
					role="note"
				>
					{pwSummarySentence}
				</div>

				<!-- Breach & Context Toggles -->
				<div class="space-y-3 rounded-[5px] border p-3" style="border-color: var(--border);">
					<ToggleSwitch
						id="dpw-breached-offline"
						compact
						label="Check offline top-100K breached passwords"
						description="Blocks common leaked passwords locally with zero outbound network requests."
						bind:checked={pwCheckBreachedOffline}
					/>
					<div class="space-y-2">
						<ToggleSwitch
							id="dpw-hibp"
							compact
							label="Check Have I Been Pwned (HIBP k-anonymity)"
							description="Opt-in. Uses same-origin /.edge/hibp-range/ proxy sending only 5 SHA-1 hex chars (Add-Padding: true); fails open if unreachable."
							bind:checked={pwCheckHibp}
						/>
						{#if pwCheckHibp}
							<div class="pl-12">
								<label class="label" for="dpw-hibp-min">Minimum Breach Count</label>
								<input
									id="dpw-hibp-min"
									type="number"
									min="1"
									class="input rounded-[3px]! w-32 font-mono"
									bind:value={pwHibpMinCount}
								/>
							</div>
						{/if}
					</div>
					<ToggleSwitch
						id="dpw-context"
						compact
						label="Penalize username / email in password"
						description="Penalizes or rejects passwords containing the user's username, email, or context strings."
						bind:checked={pwRejectUserContext}
					/>
				</div>

				<!-- Verify Secret (masked + reveal/copy/rotate) -->
				<div>
					<span class="label text-xs">Verify Secret (Server-Side /.edge/pw-verify)</span>
					<div
						class="flex items-center justify-between gap-1.5 rounded-[5px] border px-3 py-2"
						style="background: var(--bg-inset); border-color: var(--border);"
					>
						<code class="truncate font-mono text-xs" style="color: var(--text-primary);">
							{#if pwVerifySecret}
								{pwShowSecret ? pwVerifySecret : '••••••••••••••••••••••••'}
							{:else if pwHasVerifySecret}
								Configured (rotate to generate &amp; reveal new secret)
							{:else}
								Auto-generated on enable
							{/if}
						</code>
						<div class="flex shrink-0 items-center gap-1">
							{#if pwVerifySecret}
								<button
									type="button"
									class="btn btn-sm btn-ghost rounded-[3px]! px-1.5!"
									aria-label={pwShowSecret ? 'Hide verify secret' : 'Reveal verify secret'}
									onclick={() => (pwShowSecret = !pwShowSecret)}
								>
									{#if pwShowSecret}
										<EyeOff class="h-3.5 w-3.5" />
									{:else}
										<Eye class="h-3.5 w-3.5" />
									{/if}
								</button>
								<button
									type="button"
									class="btn btn-sm btn-ghost rounded-[3px]! px-1.5!"
									aria-label="Copy verify secret"
									onclick={() => copyText('pw-secret', pwVerifySecret, 'verify secret')}
								>
									{#if copiedKey === 'pw-secret'}
										<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
									{:else}
										<Copy class="h-3.5 w-3.5" />
									{/if}
								</button>
							{/if}
							{#if pwHasVerifySecret || pwEnabled}
								<button
									type="button"
									class="btn btn-sm btn-secondary rounded-[3px]! px-2!"
									disabled={!pwEnabled || pwRotatingSecret}
									onclick={rotatePasswordSecret}
								>
									<KeyRound class="h-3.5 w-3.5" />
									<span>{pwRotatingSecret ? 'Rotating…' : 'Rotate'}</span>
								</button>
							{/if}
						</div>
					</div>
				</div>

				<!-- Embed Snippet -->
				<div class="space-y-2 rounded-[5px] border p-3.5" style="background: var(--bg-raised); border-color: var(--border);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-xs font-semibold" style="color: var(--text-primary);">
							Embed Password Meter Snippet
						</span>
						<button
							type="button"
							class="btn btn-sm btn-secondary rounded-[3px]!"
							onclick={() => copyText('pw-snippet', pwEmbedSnippet, 'embed snippet')}
						>
							{#if copiedKey === 'pw-snippet'}
								<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
								<span>Copied</span>
							{:else}
								<Copy class="h-3.5 w-3.5" />
								<span>Copy Snippet</span>
							{/if}
						</button>
					</div>
					<pre
						class="overflow-x-auto rounded-[3px] border p-2.5 font-mono text-[11px]"
						style="background: var(--bg-inset); border-color: var(--border); color: var(--text-primary);"
					>{pwEmbedSnippet}</pre>
					<p class="text-[11px]" style="color: var(--text-muted);">
						Listen for <code class="font-mono">flaron:pw-change</code> events on the container, and verify server-side with
						<code class="font-mono">POST https://{domainName}/.edge/pw-verify</code>
						using <code class="font-mono">Authorization: Bearer &lt;secret&gt;</code>.
					</p>
				</div>

				<!-- Independent Save Button -->
				<div class="flex items-center justify-end border-t pt-3" style="border-color: var(--border);">
					<button
						type="button"
						class="btn btn-primary rounded-[3px]!"
						disabled={pwSaving || pwLoading}
						onclick={savePasswordPolicy}
					>
						<Save class="h-4 w-4" />
						<span>{pwSaving ? 'Saving…' : 'Save Password Policy'}</span>
					</button>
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
