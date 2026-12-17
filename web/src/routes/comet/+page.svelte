<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Sparkles,
		Plus,
		Pencil,
		Trash2,
		RefreshCw,
		Flame,
		HardDrive,
		ArrowUp,
		ArrowDown,
		Shield,
		AlertTriangle,
		Globe,
		Layers,
		Lock,
		X
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DataTable,
		DurationInput,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		PageHeader,
		SectionTabs,
		SlideOver,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem, SelectOption } from '$lib/components';
	import type {
		CometNodeStats,
		CometProfile,
		CometPurgeResponse,
		CometStats,
		EdgeNode,
		OriginServer,
		QuasarBucket
	} from '$lib/types';

	const STORAGE_TABS: SectionTabItem[] = [
		{ id: 'quasar', label: 'Object Storage (Quasar)', href: '/quasar' },
		{ id: 'comet', label: 'Media Cache (Comet)', href: '/comet' }
	];

	const SOURCE_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'origin', label: 'Backend Origin', description: 'Pull via origin://<name> with Origin TLS & timeouts' },
		{ value: 'quasar', label: 'Quasar Bucket', description: 'Pull via quasar://<bucket_id> object storage' },
		{ value: 'url', label: 'Custom URL', description: 'Direct https:// or http:// upstream endpoint' }
	];

	const ERROR_STATUS_OPTIONS: SelectOption[] = [
		{ value: '403', label: '403 — Forbidden' },
		{ value: '404', label: '404 — Not Found' },
		{ value: '410', label: '410 — Gone' },
		{ value: '500', label: '500 — Internal Server Error' },
		{ value: '502', label: '502 — Bad Gateway' },
		{ value: '503', label: '503 — Service Unavailable' },
		{ value: '504', label: '504 — Gateway Timeout' }
	];

	const MIME_QUICK_CHIPS = ['image/', 'video/', 'audio/'] as const;

	interface EditableUpstream {
		_id: number;
		type: 'origin' | 'quasar' | 'url';
		target: string;
		prefix: string;
		rawUrl: string;
	}

	interface ErrorBodyRow {
		_id: number;
		status: string;
		body: string;
	}

	let nextRowId = 1;
	function makeUpstream(partial?: Partial<Omit<EditableUpstream, '_id'>>): EditableUpstream {
		return {
			_id: nextRowId++,
			type: partial?.type ?? 'url',
			target: partial?.target ?? '',
			prefix: partial?.prefix ?? '',
			rawUrl: partial?.rawUrl ?? ''
		};
	}

	function makeErrorBody(status: string, body = ''): ErrorBodyRow {
		return { _id: nextRowId++, status, body };
	}

	type ProfileRow = CometProfile & Record<string, unknown>;

	const EMPTY_TOTALS: CometNodeStats = {
		hits: 0,
		peer_hits: 0,
		misses: 0,
		neg_hits: 0,
		errors: 0,
		bytes_served: 0,
		bytes_saved: 0,
		cached_files: 0,
		cached_bytes: 0,
		max_bytes: 0,
		max_files: 0,
		evictions: 0,
		hit_rate: 0
	};

	let profiles = $state<ProfileRow[]>([]);
	let stats = $state<CometStats | null>(null);
	let edges = $state<EdgeNode[]>([]);
	let origins = $state<OriginServer[]>([]);
	let buckets = $state<QuasarBucket[]>([]);
	let loading = $state(true);
	let refreshingStats = $state(false);

	// Create / Edit SlideOver state
	let drawerOpen = $state(false);
	let editingProfile = $state<ProfileRow | null>(null);
	let saving = $state(false);
	let formError = $state('');
	let activePreset = $state<string>('');

	// Collapsed progressive-disclosure sections
	let normOpen = $state(false);
	let negShieldOpen = $state(false);
	let advancedOpen = $state(false);

	// Form fields
	let fName = $state('');
	let fDescription = $state('');
	let fEnabled = $state(true);
	let fUpstreams = $state<EditableUpstream[]>([makeUpstream({ type: 'origin' })]);
	let fPathPrefix = $state('');
	let fStripQuery = $state(false);
	let fMaxObjectBytes = $state(268_435_456);
	let fMaxAgeSeconds = $state(604_800);
	let fClientCacheTtlSeconds = $state(86_400);
	let fNegCacheEnabled = $state(true);
	let fNegCacheTtlSeconds = $state(120);
	let fPeerShieldEnabled = $state(true);
	let fShieldNodeIds = $state<string[]>([]);
	let fUpstreamTimeoutSeconds = $state(30);
	let fAllowedContentTypesText = $state('');
	let fErrorBodies = $state<ErrorBodyRow[]>([]);
	let fHasUpstreamSecret = $state(false);
	let fUpstreamOriginSecret = $state('');
	let fClearUpstreamSecret = $state(false);
	let fCorsAllowOrigins = $state<string[]>([]);
	let fCorsInput = $state('');

	// Purge Modal state
	let purgeOpen = $state(false);
	let purgeProfile = $state('');
	let purgePrefix = $state('');
	let purging = $state(false);
	let purgeError = $state('');

	let totals = $derived<CometNodeStats>(stats?.totals ?? EMPTY_TOTALS);
	let nodeStats = $derived<CometNodeStats[]>(
		[...(stats?.nodes ?? [])].sort((a, b) => (a.node_id ?? '').localeCompare(b.node_id ?? ''))
	);
	let peerErrors = $derived(stats?.peer_errors ?? []);

	let nodeOptions = $derived<SelectOption[]>(
		edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: [e.location, e.country, e.continent].filter(Boolean).join(' · ') || undefined
		}))
	);

	let originSelectOptions = $derived<SelectOption[]>(
		origins.map((o) => ({
			value: o.name,
			label: o.name,
			description: `${o.address}:${o.port || (o.tls ? 443 : 80)}`
		}))
	);

	let bucketSelectOptions = $derived<SelectOption[]>(
		buckets
			.map((b) => {
				const id = b.id || b.bucket_id || '';
				return {
					value: id,
					label: b.name ? `${b.name} (${id})` : id,
					description: b.backend_type || b.backend || undefined
				};
			})
			.filter((opt) => opt.value !== '')
	);

	let purgeProfileOptions = $derived<SelectOption[]>([
		{ value: '', label: 'All Comet Profiles', description: 'Purge matching objects across every profile' },
		...profiles.map((p) => ({
			value: p.name,
			label: p.name,
			description: p.description || `${p.upstream_urls?.length ?? 0} upstream(s)`
		}))
	]);

	let normSummary = $derived.by(() => {
		const parts: string[] = [];
		if (fPathPrefix.trim()) parts.push(`Strip ${fPathPrefix.trim()}`);
		if (fStripQuery) parts.push('Strip query');
		return parts.length > 0 ? parts.join(' · ') : 'Pass paths & query as-is';
	});

	let negShieldSummary = $derived.by(() => {
		const parts: string[] = [];
		parts.push(
			fNegCacheEnabled
				? `Neg cache: ${fNegCacheTtlSeconds > 0 ? formatTTL(fNegCacheTtlSeconds) : '120s'}`
				: 'Neg cache: Off'
		);
		if (fPeerShieldEnabled && fShieldNodeIds.length > 0) {
			parts.push(`${fShieldNodeIds.length} pinned shield(s)`);
		} else if (fPeerShieldEnabled) {
			parts.push('Auto shield nodes');
		}
		return parts.join(' · ');
	});

	let advancedSummary = $derived.by(() => {
		const parts: string[] = [];
		const cts = splitLinesOrCommas(fAllowedContentTypesText);
		if (cts.length > 0) parts.push(`${cts.length} MIME filter(s)`);
		if (fClearUpstreamSecret) {
			parts.push('Clearing secret');
		} else if (fUpstreamOriginSecret.trim() || fHasUpstreamSecret) {
			parts.push('Origin secret');
		}
		if (fCorsAllowOrigins.length > 0) {
			parts.push(
				fCorsAllowOrigins.includes('*') ? 'CORS: *' : `${fCorsAllowOrigins.length} CORS origin(s)`
			);
		}
		const errs = fErrorBodies.filter((e) => e.status.trim() !== '').length;
		if (errs > 0) parts.push(`${errs} error bod${errs === 1 ? 'y' : 'ies'}`);
		if (fUpstreamTimeoutSeconds > 0 && fUpstreamTimeoutSeconds !== 30) {
			parts.push(`Timeout ${fUpstreamTimeoutSeconds}s`);
		}
		return parts.length > 0 ? parts.join(' · ') : 'Optional';
	});

	function parseUpstreamUrl(raw: string): EditableUpstream {
		const trimmed = raw.trim();
		if (trimmed.startsWith('origin://')) {
			const rest = trimmed.slice('origin://'.length);
			const slash = rest.indexOf('/');
			return makeUpstream({
				type: 'origin',
				target: slash === -1 ? rest : rest.slice(0, slash),
				prefix: slash === -1 ? '' : rest.slice(slash),
				rawUrl: ''
			});
		}
		if (trimmed.startsWith('quasar://')) {
			const rest = trimmed.slice('quasar://'.length);
			const slash = rest.indexOf('/');
			return makeUpstream({
				type: 'quasar',
				target: slash === -1 ? rest : rest.slice(0, slash),
				prefix: slash === -1 ? '' : rest.slice(slash),
				rawUrl: ''
			});
		}
		return makeUpstream({ type: 'url', target: '', prefix: '', rawUrl: trimmed });
	}

	function serializeUpstream(u: EditableUpstream): string {
		if (u.type === 'origin' || u.type === 'quasar') {
			const target = u.target.trim();
			if (!target) return '';
			const rawPrefix = u.prefix.trim();
			const normPrefix = rawPrefix ? (rawPrefix.startsWith('/') ? rawPrefix : `/${rawPrefix}`) : '';
			return `${u.type}://${target}${normPrefix}`;
		}
		return u.rawUrl.trim();
	}

	function applyPreset(preset: 'media' | 'archive' | 'shield') {
		activePreset = preset;
		if (preset === 'media') {
			fMaxObjectBytes = 256 * 1024 * 1024;
			fMaxAgeSeconds = 7 * 86_400;
			fClientCacheTtlSeconds = 86_400;
			fStripQuery = true;
			fPeerShieldEnabled = true;
			fNegCacheEnabled = true;
			fNegCacheTtlSeconds = 120;
			fAllowedContentTypesText = 'image/\nvideo/\naudio/';
		} else if (preset === 'archive') {
			fMaxObjectBytes = 1024 * 1024 * 1024;
			fMaxAgeSeconds = 30 * 86_400;
			fClientCacheTtlSeconds = 7 * 86_400;
			fStripQuery = false;
			fPeerShieldEnabled = true;
			fNegCacheEnabled = true;
			fNegCacheTtlSeconds = 120;
			fAllowedContentTypesText = '';
		} else {
			fMaxObjectBytes = 100 * 1024 * 1024;
			fMaxAgeSeconds = 86_400;
			fClientCacheTtlSeconds = 3_600;
			fStripQuery = false;
			fPeerShieldEnabled = true;
			fNegCacheEnabled = true;
			fNegCacheTtlSeconds = 60;
			fAllowedContentTypesText = '';
		}
	}

	function addMimeChip(prefix: string) {
		const current = splitLinesOrCommas(fAllowedContentTypesText);
		if (!current.includes(prefix)) {
			fAllowedContentTypesText = joinLines([...current, prefix]);
		}
	}

	function addCorsOrigin(raw?: string) {
		const candidate = (raw ?? fCorsInput).trim();
		if (!candidate) return;
		if (candidate !== '*' && !/^https?:\/\/(\*\.)?[a-z0-9.-]+(:\d{1,5})?$/i.test(candidate)) {
			formError = `Invalid CORS origin "${candidate}". Use "*", "https://app.example.com", or "https://*.example.com".`;
			return;
		}
		formError = '';
		if (!fCorsAllowOrigins.includes(candidate)) {
			fCorsAllowOrigins = [...fCorsAllowOrigins, candidate];
		}
		if (raw === undefined) {
			fCorsInput = '';
		}
	}

	function removeCorsOrigin(origin: string) {
		fCorsAllowOrigins = fCorsAllowOrigins.filter((o) => o !== origin);
	}

	async function loadAll() {
		loading = true;
		try {
			const [profList, statsResp, edgeList, originList, bucketResp] = await Promise.all([
				api.get<CometProfile[]>('/api/v1/comet/profiles').catch(() => [] as CometProfile[]),
				authStore.isAdmin
					? api.get<CometStats>('/api/v1/comet/stats?node=all').catch(() => null)
					: Promise.resolve(null),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[]),
				api.get<OriginServer[]>('/api/v1/origins').catch(() => [] as OriginServer[]),
				authStore.isAdmin
					? api
							.get<QuasarBucket[] | { buckets?: QuasarBucket[] }>('/api/v1/quasar/buckets')
							.catch(() => [] as QuasarBucket[])
					: Promise.resolve([] as QuasarBucket[])
			]);
			profiles = (Array.isArray(profList) ? profList : []).map((p) => ({ ...p }));
			stats = statsResp;
			edges = Array.isArray(edgeList) ? edgeList : [];
			origins = Array.isArray(originList) ? originList : [];
			buckets = Array.isArray(bucketResp) ? bucketResp : (bucketResp?.buckets ?? []);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Comet media cache');
		} finally {
			loading = false;
		}
	}

	async function refreshStatsOnly() {
		if (!authStore.isAdmin) {
			await loadAll();
			return;
		}
		refreshingStats = true;
		try {
			const [profList, statsResp] = await Promise.all([
				api.get<CometProfile[]>('/api/v1/comet/profiles').catch(() => [] as CometProfile[]),
				api.get<CometStats>('/api/v1/comet/stats?node=all').catch(() => null)
			]);
			profiles = (profList ?? []).map((p) => ({ ...p }));
			stats = statsResp;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to refresh Comet stats');
		} finally {
			refreshingStats = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function openCreateProfile() {
		editingProfile = null;
		formError = '';
		activePreset = 'media';
		fName = '';
		fDescription = '';
		fEnabled = true;
		fUpstreams = [
			origins.length > 0
				? makeUpstream({ type: 'origin', target: origins[0].name })
				: makeUpstream({ type: 'url' })
		];
		fPathPrefix = '';
		fShieldNodeIds = [];
		fUpstreamTimeoutSeconds = 30;
		fErrorBodies = [];
		fHasUpstreamSecret = false;
		fUpstreamOriginSecret = '';
		fClearUpstreamSecret = false;
		fCorsAllowOrigins = [];
		fCorsInput = '';
		applyPreset('media');
		normOpen = false;
		negShieldOpen = false;
		advancedOpen = false;
		drawerOpen = true;
	}

	function openEditProfile(p: ProfileRow) {
		editingProfile = p;
		formError = '';
		activePreset = '';
		fName = p.name;
		fDescription = p.description ?? '';
		fEnabled = Boolean(p.enabled);
		fUpstreams = p.upstream_urls?.length
			? p.upstream_urls.map(parseUpstreamUrl)
			: [makeUpstream({ type: 'url' })];
		fPathPrefix = p.path_prefix ?? '';
		fStripQuery = Boolean(p.strip_query);
		fMaxObjectBytes = p.max_object_bytes ?? 0;
		fMaxAgeSeconds = p.max_age_seconds ?? 0;
		fClientCacheTtlSeconds = p.client_cache_ttl_seconds ?? 0;
		if (p.negative_cache_ttl_seconds !== undefined && p.negative_cache_ttl_seconds < 0) {
			fNegCacheEnabled = false;
			fNegCacheTtlSeconds = 120;
		} else {
			fNegCacheEnabled = true;
			fNegCacheTtlSeconds = p.negative_cache_ttl_seconds ?? 120;
		}
		fPeerShieldEnabled = Boolean(p.peer_shield_enabled);
		fShieldNodeIds = [...(p.shield_node_ids ?? [])];
		fUpstreamTimeoutSeconds = p.upstream_timeout_seconds ?? 30;
		fAllowedContentTypesText = joinLines(p.allowed_content_types);
		fErrorBodies = Object.entries(p.custom_error_bodies ?? {})
			.sort(([a], [b]) => a.localeCompare(b))
			.map(([status, body]) => makeErrorBody(status, body));
		fHasUpstreamSecret = Boolean(p.has_upstream_secret);
		fUpstreamOriginSecret = '';
		fClearUpstreamSecret = false;
		fCorsAllowOrigins = [...(p.cors_allow_origins ?? [])];
		fCorsInput = '';
		normOpen = Boolean(p.path_prefix || p.strip_query);
		negShieldOpen = Boolean(!fNegCacheEnabled || (p.shield_node_ids?.length ?? 0) > 0);
		advancedOpen = Boolean(
			(p.allowed_content_types?.length ?? 0) > 0 ||
				fErrorBodies.length > 0 ||
				fHasUpstreamSecret ||
				fCorsAllowOrigins.length > 0 ||
				(p.upstream_timeout_seconds && p.upstream_timeout_seconds !== 30)
		);
		drawerOpen = true;
	}

	function addUpstreamRow() {
		fUpstreams = [...fUpstreams, makeUpstream({ type: 'url' })];
	}

	function removeUpstreamRow(idx: number) {
		const next = fUpstreams.filter((_, i) => i !== idx);
		fUpstreams = next.length > 0 ? next : [makeUpstream({ type: 'url' })];
	}

	function moveUpstream(idx: number, delta: -1 | 1) {
		const target = idx + delta;
		if (target < 0 || target >= fUpstreams.length) return;
		const copy = [...fUpstreams];
		const tmp = copy[idx];
		copy[idx] = copy[target];
		copy[target] = tmp;
		fUpstreams = copy;
	}

	function addErrorBodyRow() {
		const used = new Set(fErrorBodies.map((r) => r.status));
		const nextStatus = ['404', '403', '500', '503', '504'].find((c) => !used.has(c)) ?? '404';
		fErrorBodies = [...fErrorBodies, makeErrorBody(nextStatus, '')];
	}

	function removeErrorBodyRow(idx: number) {
		fErrorBodies = fErrorBodies.filter((_, i) => i !== idx);
	}

	async function handleSaveProfile(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		const name = fName.trim();
		if (!editingProfile && !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) {
			formError = 'Profile name must match ^[a-z0-9][a-z0-9._-]{0,63}$ (lowercase alphanumeric, dots, dashes, underscores).';
			return;
		}
		const cleanUpstreams = fUpstreams.map(serializeUpstream).filter(Boolean);
		if (cleanUpstreams.length === 0) {
			formError = 'At least one upstream source is required (Backend Origin, Quasar Bucket, or https:// URL).';
			return;
		}

		const customErrorBodies: Record<string, string> = {};
		for (const row of fErrorBodies) {
			const codeStr = row.status.trim();
			if (!codeStr) continue;
			const code = Number(codeStr);
			if (!Number.isInteger(code) || code < 400 || code > 599) {
				formError = `Custom error status "${codeStr}" must be an HTTP status between 400 and 599.`;
				return;
			}
			customErrorBodies[String(code)] = row.body;
		}

		// Flush any pending CORS input typed without pressing Enter/Add
		if (fCorsInput.trim()) {
			const pending = fCorsInput.trim();
			if (pending !== '*' && !/^https?:\/\/(\*\.)?[a-z0-9.-]+(:\d{1,5})?$/i.test(pending)) {
				formError = `Invalid CORS origin "${pending}". Use "*", "https://app.example.com", or "https://*.example.com".`;
				return;
			}
			if (!fCorsAllowOrigins.includes(pending)) {
				fCorsAllowOrigins = [...fCorsAllowOrigins, pending];
			}
			fCorsInput = '';
		}

		const payload: CometProfile = {
			name,
			description: fDescription.trim(),
			enabled: fEnabled,
			upstream_urls: cleanUpstreams,
			path_prefix: fPathPrefix.trim(),
			strip_query: fStripQuery,
			max_object_bytes: Math.max(0, Number(fMaxObjectBytes) || 0),
			max_age_seconds: Math.max(0, Number(fMaxAgeSeconds) || 0),
			client_cache_ttl_seconds: Math.max(0, Number(fClientCacheTtlSeconds) || 0),
			negative_cache_ttl_seconds: fNegCacheEnabled
				? Math.max(0, Number(fNegCacheTtlSeconds) || 0)
				: -1,
			peer_shield_enabled: fPeerShieldEnabled,
			shield_node_ids: fPeerShieldEnabled ? fShieldNodeIds : [],
			allowed_content_types: splitLinesOrCommas(fAllowedContentTypesText),
			custom_error_bodies: customErrorBodies,
			upstream_timeout_seconds: Math.max(0, Number(fUpstreamTimeoutSeconds) || 0),
			cors_allow_origins: fCorsAllowOrigins
		};

		if (editingProfile && fClearUpstreamSecret) {
			payload.clear_upstream_secret = true;
		} else if (fUpstreamOriginSecret.trim()) {
			payload.upstream_origin_secret = fUpstreamOriginSecret.trim();
		}

		saving = true;
		try {
			if (editingProfile) {
				await api.put(`/api/v1/comet/profiles/${enc(editingProfile.name)}`, payload);
				toastStore.success(`Updated Comet profile "${editingProfile.name}" across the fleet.`);
			} else {
				await api.post('/api/v1/comet/profiles', payload);
				toastStore.success(`Created Comet profile "${name}" across the fleet.`);
			}
			drawerOpen = false;
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save Comet profile';
		} finally {
			saving = false;
		}
	}

	async function handleDeleteProfile(p: ProfileRow) {
		const boundCount = p.domains?.length ?? 0;
		const ok = await confirmStore.ask({
			title: `Delete Comet profile "${p.name}"?`,
			message:
				boundCount > 0
					? `This profile is currently bound to ${boundCount} site(s) (${p.domains?.join(', ')}). Unbind it from those sites under Sites & Domains → Edge Cache before deleting.`
					: `Remove pull-through media cache profile "${p.name}" from the cluster?`,
			confirmLabel: 'Delete Profile',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/comet/profiles/${enc(p.name)}`);
			toastStore.success(`Deleted Comet profile "${p.name}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete Comet profile');
		}
	}

	function openPurgeModal(profileName = '') {
		purgeProfile = profileName;
		purgePrefix = '';
		purgeError = '';
		purgeOpen = true;
	}

	async function handlePurgeSubmit(e: SubmitEvent) {
		e.preventDefault();
		purgeError = '';
		purging = true;
		try {
			const body: { profile?: string; path_prefix?: string } = {};
			if (purgeProfile.trim()) body.profile = purgeProfile.trim();
			if (purgePrefix.trim()) body.path_prefix = purgePrefix.trim();
			const res = await api.post<CometPurgeResponse>('/api/v1/comet/purge', body);
			const edgeCount = Object.keys(res?.edges ?? {}).length;
			const count = res?.purged_entries ?? 0;
			toastStore.success(
				`Purged ${count.toLocaleString()} cached object(s)${edgeCount > 0 ? ` across ${edgeCount} edge node(s)` : ''}.`
			);
			purgeOpen = false;
			await refreshStatsOnly();
		} catch (err) {
			purgeError = err instanceof ApiError ? err.message : 'Failed to purge Comet cache';
		} finally {
			purging = false;
		}
	}

	function diskPct(used: number, max: number): number {
		if (!max || max <= 0) return 0;
		return Math.min(100, Math.round((used / max) * 100));
	}

	function formatTTL(secs?: number): string {
		if (!secs || secs <= 0) return '';
		if (secs % 86400 === 0) return `${secs / 86400}d`;
		if (secs % 3600 === 0) return `${secs / 3600}h`;
		if (secs % 60 === 0) return `${secs / 60}m`;
		return `${secs}s`;
	}

	const profileColumns: ColumnDef<ProfileRow>[] = [
		{ key: 'name', label: 'Profile', sortable: true },
		{ key: 'enabled', label: 'Status', sortable: true, sortValue: (r) => (r.enabled ? 1 : 0) },
		{
			key: 'upstreams',
			label: 'Upstreams',
			sortValue: (r) => r.upstream_urls?.length ?? 0
		},
		{ key: 'ttls', label: 'Disk / Client TTL', hideOnMobile: true },
		{ key: 'shield', label: 'Peer Shield', hideOnMobile: true },
		{
			key: 'domains',
			label: 'Bound Sites',
			sortable: true,
			sortValue: (r) => r.domains?.length ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const profileFacets: FacetChip<ProfileRow>[] = [
		{ id: 'enabled', label: 'Enabled', predicate: (r) => Boolean(r.enabled) },
		{ id: 'paused', label: 'Paused', predicate: (r) => !r.enabled },
		{ id: 'shield', label: 'Peer Shield', predicate: (r) => Boolean(r.peer_shield_enabled) },
		{ id: 'bound', label: 'Bound to Sites', predicate: (r) => (r.domains?.length ?? 0) > 0 }
	];
</script>

<svelte:head>
	<title>Media Cache (Comet) · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Storage & Media Cache"
		subtitle="Comet is a disk-backed pull-through media CDN for large images, video (206 Range seeking), and files with peer origin-shielding — separate from Edge RAM Cache and Quasar Object Storage."
	>
		{#snippet actions()}
			<button
				type="button"
				class="btn btn-secondary"
				disabled={loading || refreshingStats}
				onclick={refreshStatsOnly}
			>
				<RefreshCw class="h-4 w-4 {loading || refreshingStats ? 'animate-spin' : ''}" />
				Refresh
			</button>
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-secondary" onclick={() => openPurgeModal('')}>
					<Flame class="h-4 w-4" />
					Purge Cache
				</button>
				<button type="button" class="btn btn-primary" onclick={openCreateProfile}>
					<Plus class="h-4 w-4" />
					New Profile
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={STORAGE_TABS} activeId="comet" ariaLabel="Edge storage sections" />

	<!-- Fleet KPI Strip (Admin telemetry) -->
	{#if authStore.isAdmin}
		<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
			<StatCard
				label="Hit Rate"
				value="{totals.hit_rate.toFixed(1)}%"
				sub="{totals.hits.toLocaleString()} disk · {totals.misses.toLocaleString()} miss · {totals.neg_hits.toLocaleString()} neg"
				tone={totals.hit_rate >= 70 ? 'success' : totals.hits + totals.misses > 0 ? 'warning' : 'default'}
			>
				{#snippet icon()}<Sparkles class="h-4 w-4" />{/snippet}
			</StatCard>
			<StatCard
				label="Origin Egress Saved"
				value={formatBytes(totals.bytes_saved)}
				sub="{formatBytes(totals.bytes_served)} served to visitors"
				tone="success"
			>
				{#snippet icon()}<Layers class="h-4 w-4" />{/snippet}
			</StatCard>
			<StatCard
				label="Fleet Disk Used / Quota"
				value={formatBytes(totals.cached_bytes)}
				sub="{totals.cached_files.toLocaleString()} files{totals.max_bytes > 0 ? ` · ${formatBytes(totals.max_bytes)} quota` : ''}"
			>
				{#snippet icon()}<HardDrive class="h-4 w-4" />{/snippet}
			</StatCard>
			<StatCard
				label="Peer Shield Hits"
				value={totals.peer_hits.toLocaleString()}
				sub="{totals.evictions.toLocaleString()} evictions · {totals.errors.toLocaleString()} errors"
				tone={totals.errors > 0 ? 'warning' : 'default'}
			>
				{#snippet icon()}<Shield class="h-4 w-4" />{/snippet}
			</StatCard>
		</div>

		{#if peerErrors.length > 0}
			<div
				class="flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs"
				style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
				role="alert"
			>
				<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
				<div>
					<span class="font-semibold">Partial fleet telemetry:</span>
					{peerErrors.map((e) => `${e.node_id} (${e.error})`).join('; ')}
				</div>
			</div>
		{/if}
	{/if}

	<!-- Comet Profiles Table -->
	<div class="space-y-3">
		<div>
			<h2 class="text-sm font-semibold">Comet Profiles ({profiles.length})</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Bind any profile to a site under <strong>Sites &amp; Domains → Edge Cache</strong>. Matching Comet routes bypass Edge RAM Cache automatically so large media never evicts hot HTML/JSON.
			</p>
		</div>

		<DataTable
			rows={profiles}
			columns={profileColumns}
			facets={profileFacets}
			rowKey={(r) => r.name}
			defaultSort="name"
			searchPlaceholder="Filter profiles by name, upstream URL, path prefix, or bound site…"
			searchText={(r) =>
				[
					r.name,
					r.description ?? '',
					r.path_prefix ?? '',
					...(r.upstream_urls ?? []),
					...(r.domains ?? [])
				].join(' ')}
			{loading}
			emptyTitle="No Comet media cache profiles yet"
			emptyDescription="Create a pull-through profile with one or more ordered upstreams (Backend Origin, Quasar bucket, or HTTPS URL) to cache large images, video, and files on edge SSDs."
		>
			{#snippet emptyAction()}
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-primary" onclick={openCreateProfile}>
						<Plus class="h-4 w-4" />
						Create Your First Profile
					</button>
				{/if}
			{/snippet}

			{#snippet rowSnippet(row)}
				<td class="px-4 py-3">
					<div class="font-mono text-sm font-semibold">{row.name}</div>
					{#if row.description}
						<div class="max-w-xs truncate text-xs" style="color: var(--text-muted);">
							{row.description}
						</div>
					{/if}
				</td>
				<td class="px-4 py-3">
					<Badge variant={row.enabled ? 'success' : 'neutral'} dot>
						{row.enabled ? 'Active' : 'Paused'}
					</Badge>
				</td>
				<td class="px-4 py-3 text-xs">
					<div class="flex flex-wrap items-center gap-1.5">
						<Badge variant="neutral" mono>{row.upstream_urls?.length ?? 0} upstream(s)</Badge>
						{#if row.path_prefix}
							<Badge variant="neutral" mono>strip:{row.path_prefix}</Badge>
						{/if}
						{#if row.has_upstream_secret}
							<Badge variant="success">
								<Lock class="h-3 w-3" />
								Origin Auth
							</Badge>
						{/if}
						{#if row.cors_allow_origins?.length}
							<Badge variant="neutral" mono>
								CORS{row.cors_allow_origins.includes('*') ? ' *' : ` (${row.cors_allow_origins.length})`}
							</Badge>
						{/if}
					</div>
					{#if row.upstream_urls?.[0]}
						<div class="mt-0.5 max-w-xs truncate font-mono text-[11px]" style="color: var(--text-muted);">
							{row.upstream_urls[0]}
						</div>
					{/if}
				</td>
				<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-secondary);">
					<div>Disk: {row.max_age_seconds ? formatTTL(row.max_age_seconds) : '7d (def)'}</div>
					<div style="color: var(--text-muted);">
						Client: {row.client_cache_ttl_seconds ? formatTTL(row.client_cache_ttl_seconds) : '24h (def)'}
					</div>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					{#if row.peer_shield_enabled}
						<Badge variant="primary">
							<Shield class="h-3 w-3" />
							{row.shield_node_ids?.length ? `${row.shield_node_ids.length} node(s)` : 'Auto Fleet'}
						</Badge>
					{:else}
						<Badge variant="neutral">Off</Badge>
					{/if}
				</td>
				<td class="px-4 py-3">
					{#if row.domains?.length}
						<div class="flex flex-wrap items-center gap-1">
							{#each row.domains.slice(0, 2) as dom, idx (`${row.name}-${dom}-${idx}`)}
								<a
									href="/domains/{enc(dom)}"
									class="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] hover:underline"
									style="border-color: var(--border); color: var(--accent-text);"
								>
									<Globe class="h-3 w-3" />
									{dom}
								</a>
							{/each}
							{#if row.domains.length > 2}
								<Badge variant="neutral">+{row.domains.length - 2}</Badge>
							{/if}
						</div>
					{:else}
						<span class="text-xs" style="color: var(--text-muted);">Unbound</span>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						{#if authStore.isAdmin}
							<button
								type="button"
								class="btn btn-sm btn-ghost"
								title="Purge cached objects for {row.name}"
								onclick={() => openPurgeModal(row.name)}
							>
								<Flame class="h-3.5 w-3.5" />
								Purge
							</button>
							<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEditProfile(row)}>
								<Pencil class="h-3.5 w-3.5" />
								Edit
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								disabled={(row.domains?.length ?? 0) > 0}
								title={(row.domains?.length ?? 0) > 0
									? `Unbind from ${(row.domains ?? []).join(', ')} under Sites & Domains → Edge Cache before deleting`
									: `Delete Comet profile ${row.name}`}
								aria-label="Delete Comet profile {row.name}"
								onclick={() => handleDeleteProfile(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						{/if}
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>

	<!-- Per-Node Disk & Hit Stats Table (Admin) -->
	{#if authStore.isAdmin}
		<div class="card overflow-hidden">
			<div class="card-header">
				<div>
					<h2 class="text-sm font-semibold">Per-Node Disk &amp; Hit Stats ({nodeStats.length})</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Live disk utilization, hit rates, and origin egress saved per edge PoP. Tune per-node SSD quotas under
						<a href="/nodes" class="underline" style="color: var(--accent-text);">Edge Nodes</a>.
					</p>
				</div>
			</div>
			<div class="overflow-x-auto">
				<table class="w-full border-collapse text-left text-xs">
					<thead>
						<tr
							class="border-b uppercase tracking-wider"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
						>
							<th class="px-4 py-2.5">Edge Node</th>
							<th class="px-4 py-2.5">Status</th>
							<th class="px-4 py-2.5">Disk Used / Quota</th>
							<th class="px-4 py-2.5 text-right">Files</th>
							<th class="px-4 py-2.5 text-right">Hit Rate</th>
							<th class="hidden px-4 py-2.5 text-right md:table-cell">Hits / Peer / Miss / Neg</th>
							<th class="hidden px-4 py-2.5 text-right sm:table-cell">Saved</th>
							<th class="hidden px-4 py-2.5 text-right lg:table-cell">Evictions</th>
						</tr>
					</thead>
					<tbody class="divide-y" style="border-color: var(--border);">
						{#if nodeStats.length === 0}
							<tr>
								<td colspan="8" class="px-4 py-6 text-center" style="color: var(--text-muted);">
									{loading ? 'Loading fleet disk telemetry…' : 'No edge nodes have reported Comet telemetry yet.'}
								</td>
							</tr>
						{:else}
							{#each nodeStats as ns, idx (`${ns.node_id ?? 'node'}-${idx}`)}
								{@const pct = diskPct(ns.cached_bytes, ns.max_bytes)}
								<tr>
									<td class="px-4 py-2.5 font-mono font-semibold">{ns.node_id ?? 'local'}</td>
									<td class="px-4 py-2.5">
										<Badge variant={ns.enabled !== false ? 'success' : 'neutral'} dot>
											{ns.enabled !== false ? 'Enabled' : 'Disabled'}
										</Badge>
									</td>
									<td class="px-4 py-2.5">
										<div class="flex items-center gap-2">
											<div class="h-1.5 w-24 overflow-hidden rounded-full" style="background: var(--bg-inset);">
												<div
													class="h-full rounded-full"
													style="width: {pct}%; background: {pct >= 90 ? 'var(--danger-text)' : pct >= 75 ? 'var(--warning-text)' : 'var(--accent)'};"
												></div>
											</div>
											<span class="font-mono">
												{formatBytes(ns.cached_bytes)}
												{#if ns.max_bytes > 0}
													/ {formatBytes(ns.max_bytes)}
												{/if}
											</span>
										</div>
									</td>
									<td class="px-4 py-2.5 text-right font-mono">
										{ns.cached_files.toLocaleString()}
										{#if ns.max_files > 0}
											<span style="color: var(--text-muted);">/ {ns.max_files.toLocaleString()}</span>
										{/if}
									</td>
									<td class="px-4 py-2.5 text-right font-mono font-semibold">
										{ns.hit_rate.toFixed(1)}%
									</td>
									<td class="hidden px-4 py-2.5 text-right font-mono md:table-cell" style="color: var(--text-secondary);">
										{ns.hits.toLocaleString()} / {ns.peer_hits.toLocaleString()} / {ns.misses.toLocaleString()} / {ns.neg_hits.toLocaleString()}
									</td>
									<td class="hidden px-4 py-2.5 text-right font-mono sm:table-cell" style="color: var(--success-text);">
										{formatBytes(ns.bytes_saved)}
									</td>
									<td class="hidden px-4 py-2.5 text-right font-mono lg:table-cell" style="color: var(--text-muted);">
										{ns.evictions.toLocaleString()}
									</td>
								</tr>
							{/each}
						{/if}
					</tbody>
				</table>
			</div>
		</div>
	{/if}
</div>

<!-- Create / Edit Comet Profile SlideOver -->
<SlideOver
	open={drawerOpen}
	title={editingProfile ? `Edit Profile "${editingProfile.name}"` : 'New Comet Media Cache Profile'}
	subtitle="Pull-through disk cache profile with ordered upstream fallbacks, TTLs, and peer origin-shielding."
	wide
	onClose={() => (drawerOpen = false)}
>
	<form id="comet-profile-form" class="space-y-5" onsubmit={handleSaveProfile}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- 1-Click Presets (never clobbers Name or Upstreams) -->
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-xs font-medium" style="color: var(--text-muted);">Quick presets:</span>
			<button
				type="button"
				class="btn btn-sm {activePreset === 'media' ? 'btn-primary' : 'btn-secondary'}"
				onclick={() => applyPreset('media')}
			>
				Media CDN (Images &amp; Video)
			</button>
			<button
				type="button"
				class="btn btn-sm {activePreset === 'archive' ? 'btn-primary' : 'btn-secondary'}"
				onclick={() => applyPreset('archive')}
			>
				Large Files &amp; Archives
			</button>
			<button
				type="button"
				class="btn btn-sm {activePreset === 'shield' ? 'btn-primary' : 'btn-secondary'}"
				onclick={() => applyPreset('shield')}
			>
				Origin Shield Only
			</button>
		</div>

		<!-- Essentials -->
		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="cp-name">Profile Name</label>
				<input
					id="cp-name"
					class="input font-mono"
					placeholder="media-main"
					disabled={Boolean(editingProfile)}
					required
					bind:value={fName}
				/>
				<p class="field-hint">Lowercase letters, digits, dots, dashes, or underscores.</p>
			</div>
			<div>
				<label class="label" for="cp-desc">Description</label>
				<input
					id="cp-desc"
					class="input"
					placeholder="Primary media pull-through cache"
					bind:value={fDescription}
				/>
			</div>
		</div>

		<ToggleSwitch
			id="cp-enabled"
			label="Enable Profile"
			description="When paused, bound sites bypass Comet and fall through to normal origin proxying."
			bind:checked={fEnabled}
		/>

		<!-- Ordered Upstream Fallback Chain -->
		<div class="space-y-2.5 border-t pt-4" style="border-color: var(--border);">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Ordered Upstream Fallback Chain ({fUpstreams.length})
					</h3>
					<p class="text-xs" style="color: var(--text-muted);">
						Tried in order; healthy 404/403 responses are preserved rather than masked by fallback errors.
					</p>
				</div>
				<button type="button" class="btn btn-sm btn-secondary" onclick={addUpstreamRow}>
					<Plus class="h-3.5 w-3.5" />
					Add Upstream
				</button>
			</div>

			<div class="space-y-2.5">
				{#each fUpstreams as u, idx (u._id)}
					<div
						class="space-y-2 rounded-lg border p-2.5"
						style="border-color: var(--border); background: var(--bg-raised);"
					>
						<div class="flex items-center justify-between gap-2">
							<div class="flex items-center gap-2">
								<span
									class="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full font-mono text-[11px] font-bold"
									style="background: var(--bg-surface); color: var(--text-muted);"
								>
									{idx + 1}
								</span>
								<div class="w-44">
									<FilterableSelect
										id="cp-src-type-{u._id}"
										size="sm"
										options={SOURCE_TYPE_OPTIONS}
										bind:value={u.type}
										onchange={() => {
											u.target = '';
											u.prefix = '';
											u.rawUrl = '';
										}}
									/>
								</div>
							</div>
							<div class="flex items-center gap-1">
								<button
									type="button"
									class="btn btn-sm btn-ghost !px-1.5"
									disabled={idx === 0}
									aria-label="Move upstream {idx + 1} up"
									onclick={() => moveUpstream(idx, -1)}
								>
									<ArrowUp class="h-3.5 w-3.5" />
								</button>
								<button
									type="button"
									class="btn btn-sm btn-ghost !px-1.5"
									disabled={idx === fUpstreams.length - 1}
									aria-label="Move upstream {idx + 1} down"
									onclick={() => moveUpstream(idx, 1)}
								>
									<ArrowDown class="h-3.5 w-3.5" />
								</button>
								<button
									type="button"
									class="btn btn-sm btn-danger-ghost !px-1.5"
									aria-label="Remove upstream {idx + 1}"
									onclick={() => removeUpstreamRow(idx)}
								>
									<Trash2 class="h-3.5 w-3.5" />
								</button>
							</div>
						</div>

						{#if u.type === 'origin'}
							<div class="grid grid-cols-1 gap-2 sm:grid-cols-12">
								<div class="sm:col-span-7">
									<FilterableSelect
										id="cp-origin-{idx}"
										size="sm"
										mono
										allowCustom
										customLabel="Use origin name"
										placeholder="Select Backend Origin…"
										options={originSelectOptions}
										bind:value={u.target}
									/>
								</div>
								<div class="sm:col-span-5">
									<input
										id="cp-origin-prefix-{idx}"
										aria-label="Optional upstream path prefix for upstream {idx + 1}"
										class="input font-mono text-xs"
										placeholder="/uploads (optional prefix)"
										bind:value={u.prefix}
									/>
								</div>
							</div>
						{:else if u.type === 'quasar'}
							<div class="grid grid-cols-1 gap-2 sm:grid-cols-12">
								<div class="sm:col-span-7">
									<FilterableSelect
										id="cp-bucket-{idx}"
										size="sm"
										mono
										allowCustom
										customLabel="Use bucket ID"
										placeholder="Select Quasar Bucket…"
										options={bucketSelectOptions}
										bind:value={u.target}
									/>
								</div>
								<div class="sm:col-span-5">
									<input
										id="cp-bucket-prefix-{idx}"
										aria-label="Optional bucket prefix for upstream {idx + 1}"
										class="input font-mono text-xs"
										placeholder="/media (optional prefix)"
										bind:value={u.prefix}
									/>
								</div>
							</div>
						{:else}
							<input
								id="cp-url-{idx}"
								aria-label="Custom upstream URL #{idx + 1}"
								class="input font-mono text-xs"
								placeholder="https://storage.example.com/media"
								bind:value={u.rawUrl}
							/>
						{/if}
					</div>
				{/each}
			</div>
		</div>

		<!-- Core Retention & Peer Shield (Visible by Default) -->
		<div class="space-y-4 border-t pt-4" style="border-color: var(--border);">
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
				<DurationInput
					id="cp-disk-ttl"
					label="Disk Retention TTL"
					defaultUnit="d"
					min={0}
					hint="0 = default (7 days)."
					bind:value={fMaxAgeSeconds}
				/>
				<DurationInput
					id="cp-client-ttl"
					label="Client Cache TTL"
					defaultUnit="h"
					min={0}
					hint="Browser Cache-Control max-age."
					bind:value={fClientCacheTtlSeconds}
				/>
				<ByteInput
					id="cp-max-obj"
					label="Max Cached File Size"
					defaultUnit="MiB"
					allowZeroDefault
					hint="0 = default (256 MiB)."
					bind:value={fMaxObjectBytes}
				/>
			</div>

			<ToggleSwitch
				id="cp-peer-shield"
				label="Enable Peer Origin-Shield"
				description="Pull cache misses from a designated sibling edge node over mTLS (:4648) before hitting upstream."
				bind:checked={fPeerShieldEnabled}
			/>
		</div>

		<!-- Progressive Disclosure 1: Path & Query Normalization -->
		<CollapsibleSection
			title="Path & Query Normalization"
			subtitle="Strip a leading URL path prefix before fetching upstreams, or ignore query strings in cache keys."
			summary={normSummary}
			bind:open={normOpen}
		>
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="cp-path-prefix">Path Prefix Strip</label>
					<input
						id="cp-path-prefix"
						class="input font-mono"
						placeholder="/media"
						bind:value={fPathPrefix}
					/>
					<p class="field-hint">Optional leading path removed before appending to upstream URLs.</p>
				</div>
				<div class="pt-4">
					<ToggleSwitch
						id="cp-strip-query"
						label="Strip Query Strings"
						description="Ignore query parameters when computing cache keys and fetching upstreams."
						compact
						bind:checked={fStripQuery}
					/>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Progressive Disclosure 2: Negative Caching & Shield Nodes -->
		<CollapsibleSection
			title="Negative Caching & Shield Nodes"
			subtitle="Cache upstream 403/404/410 responses briefly and optionally pin preferred origin-shield PoPs."
			summary={negShieldSummary}
			bind:open={negShieldOpen}
		>
			<div class="space-y-4">
				<ToggleSwitch
					id="cp-neg-enabled"
					label="Enable Negative Caching (403 / 404 / 410)"
					description="Briefly cache missing/forbidden responses so repeated 404 requests don't hammer your upstream."
					compact
					bind:checked={fNegCacheEnabled}
				/>

				{#if fNegCacheEnabled}
					<div class="max-w-xs">
						<DurationInput
							id="cp-neg-ttl"
							label="Negative Cache TTL"
							defaultUnit="s"
							min={0}
							hint="0 = default (120s)."
							bind:value={fNegCacheTtlSeconds}
						/>
					</div>
				{/if}

				{#if fPeerShieldEnabled}
					<div class="border-t pt-3" style="border-color: var(--border);">
						<label class="label" for="cp-shield-nodes">Preferred Shield Nodes (Optional)</label>
						<FilterableMultiSelect
							id="cp-shield-nodes"
							mono
							placeholder="Leave empty to auto-select from shield-eligible edge nodes…"
							options={nodeOptions}
							bind:selected={fShieldNodeIds}
						/>
						<p class="field-hint">
							Pin specific PoPs close to your origin, or leave blank to use all eligible edge nodes automatically.
						</p>
					</div>
				{/if}
			</div>
		</CollapsibleSection>

		<!-- Progressive Disclosure 3: Origin Auth Secret, CORS, Content-Type Filter, Custom Error Bodies & Timeout -->
		<CollapsibleSection
			title="Origin Auth, CORS, Content-Type Filter & Error Bodies"
			subtitle="Attach a shared secret header to upstream fetches, emit CORS headers, restrict MIME prefixes, override timeout, and customize error bodies."
			summary={advancedSummary}
			bind:open={advancedOpen}
		>
			<div class="space-y-4">
				<!-- Origin Auth Secret (write-only) -->
				<div class="space-y-2.5 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<label class="label !mb-0" for="cp-origin-secret">
							Upstream Origin Secret (<code class="font-mono text-[11px]">X-Comet-Origin-Secret</code>)
						</label>
						{#if editingProfile && fHasUpstreamSecret && !fClearUpstreamSecret}
							<Badge variant="success">
								<Lock class="h-3 w-3" />
								Configured — enter new value to rotate
							</Badge>
						{:else if fClearUpstreamSecret}
							<Badge variant="warning">Will be cleared on save</Badge>
						{/if}
					</div>
					<input
						id="cp-origin-secret"
						type="password"
						autocomplete="new-password"
						class="input font-mono text-xs"
						disabled={fClearUpstreamSecret}
						placeholder={editingProfile && fHasUpstreamSecret
							? 'Leave blank to keep existing secret, or type new secret to rotate…'
							: 'Optional shared secret sent only on upstream fetches'}
						bind:value={fUpstreamOriginSecret}
					/>
					<p class="field-hint">
						Sent only to your upstream origin (stripped on cross-host redirects, never returned to clients or peers).
					</p>
					{#if editingProfile && fHasUpstreamSecret}
						<ToggleSwitch
							id="cp-clear-secret"
							label="Clear Stored Origin Secret"
							description="Remove the saved upstream secret when saving this profile."
							compact
							tone="danger"
							bind:checked={fClearUpstreamSecret}
							onchange={(v) => {
								if (v) fUpstreamOriginSecret = '';
							}}
						/>
					{/if}
				</div>

				<!-- CORS Allowed Origins -->
				<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<label class="label !mb-0" for="cp-cors-input">CORS Allowed Origins</label>
						<button
							type="button"
							class="rounded border px-1.5 py-0.5 font-mono text-[10px] hover:underline"
							style="border-color: var(--border); background: var(--bg-raised); color: var(--text-secondary);"
							onclick={() => addCorsOrigin('*')}
						>
							+ * (Any Origin)
						</button>
					</div>
					<div class="flex items-center gap-2">
						<input
							id="cp-cors-input"
							class="input flex-1 font-mono text-xs"
							placeholder="https://app.example.com or https://*.example.com"
							bind:value={fCorsInput}
							onkeydown={(e) => {
								if (e.key === 'Enter') {
									e.preventDefault();
									addCorsOrigin();
								}
							}}
						/>
						<button type="button" class="btn btn-sm btn-secondary" onclick={() => addCorsOrigin()}>
							<Plus class="h-3.5 w-3.5" />
							Add
						</button>
					</div>
					{#if fCorsAllowOrigins.length > 0}
						<div class="flex flex-wrap gap-1.5 pt-1">
							{#each fCorsAllowOrigins as orig (orig)}
								<span
									class="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-xs"
									style="border-color: var(--border); background: var(--bg-raised);"
								>
									{orig}
									<button
										type="button"
										class="ml-0.5 rounded p-0.5 hover:opacity-75"
										aria-label="Remove CORS origin {orig}"
										onclick={() => removeCorsOrigin(orig)}
									>
										<X class="h-3 w-3" />
									</button>
								</span>
							{/each}
						</div>
					{/if}
					<p class="field-hint">
						When configured, Comet emits CORS headers on cached responses and answers <code class="font-mono">OPTIONS</code> preflight requests natively (<code class="font-mono">204</code>).
					</p>
				</div>

				<div class="grid grid-cols-1 gap-4 border-t pt-3 sm:grid-cols-2" style="border-color: var(--border);">
					<DurationInput
						id="cp-upstream-to"
						label="Upstream Fetch Timeout"
						defaultUnit="s"
						min={0}
						hint="0 = default (30s)."
						bind:value={fUpstreamTimeoutSeconds}
					/>
					<div>
						<div class="mb-1 flex flex-wrap items-center justify-between gap-1">
							<label class="label !mb-0" for="cp-mime-types">Allowed Content-Type Prefixes</label>
							<div class="flex items-center gap-1">
								{#each MIME_QUICK_CHIPS as chip (chip)}
									<button
										type="button"
										class="rounded border px-1.5 py-0.5 font-mono text-[10px] hover:underline"
										style="border-color: var(--border); background: var(--bg-raised); color: var(--text-secondary);"
										onclick={() => addMimeChip(chip)}
									>
										+ {chip}
									</button>
								{/each}
							</div>
						</div>
						<textarea
							id="cp-mime-types"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="image/&#10;video/&#10;audio/"
							bind:value={fAllowedContentTypesText}
						></textarea>
						<p class="field-hint">One prefix per line or comma-separated. Empty = allow all MIME types.</p>
					</div>
				</div>

				<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
					<div class="flex items-center justify-between">
						<span class="label !mb-0">Custom Error Bodies ({fErrorBodies.length})</span>
						<button type="button" class="btn btn-sm btn-secondary" onclick={addErrorBodyRow}>
							<Plus class="h-3.5 w-3.5" />
							Add Status Body
						</button>
					</div>
					{#if fErrorBodies.length === 0}
						<p class="text-xs" style="color: var(--text-muted);">
							No custom error bodies configured. Standard HTTP status text is returned for 403/404/5xx errors.
						</p>
					{:else}
						<div class="space-y-2">
							{#each fErrorBodies as eb, i (eb._id)}
								<div class="grid grid-cols-12 items-start gap-2">
									<div class="col-span-4">
										<FilterableSelect
											id="cp-err-code-{eb._id}"
											size="sm"
											mono
											allowCustom
											options={ERROR_STATUS_OPTIONS}
											bind:value={eb.status}
										/>
									</div>
									<div class="col-span-7">
										<input
											id="cp-err-body-{eb._id}"
											aria-label="Error body for status {eb.status}"
											class="input text-xs"
											placeholder="Media not found"
											bind:value={eb.body}
										/>
									</div>
									<div class="col-span-1 text-right">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost !px-1.5"
											aria-label="Remove custom error body {i + 1}"
											onclick={() => removeErrorBodyRow(i)}
										>
											<Trash2 class="h-3.5 w-3.5" />
										</button>
									</div>
								</div>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (drawerOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="comet-profile-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Saving…' : editingProfile ? 'Save Profile' : 'Create Profile'}
		</button>
	{/snippet}
</SlideOver>

<!-- Purge Cache Modal -->
<Modal
	open={purgeOpen}
	title="Purge Comet Media Cache"
	subtitle="Evicts cached disk objects across all edge nodes immediately."
	size="md"
	onClose={() => (purgeOpen = false)}
>
	<form id="comet-purge-form" class="space-y-4" onsubmit={handlePurgeSubmit}>
		{#if purgeError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{purgeError}
			</div>
		{/if}

		<div>
			<label class="label" for="purge-profile">Target Profile</label>
			<FilterableSelect
				id="purge-profile"
				mono
				options={purgeProfileOptions}
				bind:value={purgeProfile}
			/>
		</div>

		<div>
			<label class="label" for="purge-prefix">Path Prefix (Optional)</label>
			<input
				id="purge-prefix"
				class="input font-mono"
				placeholder="/uploads/avatars/"
				bind:value={purgePrefix}
			/>
			<p class="field-hint">
				Leave blank to purge every cached object in the selected profile(s) across the fleet.
			</p>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (purgeOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="comet-purge-form" class="btn btn-danger" disabled={purging}>
			<Flame class="h-4 w-4" />
			{purging ? 'Purging…' : 'Purge Across Fleet'}
		</button>
	{/snippet}
</Modal>
