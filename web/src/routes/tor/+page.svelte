<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Shield,
		Plus,
		RefreshCw,
		Copy,
		Check,
		Pencil,
		Trash2,
		PauseCircle,
		PlayCircle,
		Upload,
		KeyRound,
		Eye,
		EyeOff,
		AlertTriangle,
		Server,
		Globe,
		X
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { nodeColor } from '$lib/theme.svelte';
	import { formatNodeRegion, formatNumber, formatRelativeTime } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		FilterableMultiSelect,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		SlideOver,
		SovereigntyPolicyEditor,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem, SelectOption } from '$lib/components';
	import type {
		DomainConfig,
		EdgeNode,
		EdgeSovereigntyPolicy,
		OnionServiceConfig,
		OnionServiceRequest,
		SovereigntyPolicyGroup,
		TorFleetStatus,
		TorOnionBalanceStatus
	} from '$lib/types';

	type OnionServiceRow = OnionServiceConfig & Record<string, unknown>;

	interface AliasEntry {
		_id: number;
		subdomain: string;
		targetHost: string;
	}

	const TORRC_SNIPPET = `SocksPort 0
HiddenServiceSingleHopMode 1
HiddenServiceNonAnonymousMode 1
ControlSocket /run/tor/control GroupWritable RelaxDirModeCheck
CookieAuthentication 1
CookieAuthFile /run/tor/control.authcookie
CookieAuthFileGroupReadable 1`;

	const OB_TORRC_SNIPPET = `HiddenServiceDir /var/lib/tor/flaron-ob-backend
HiddenServicePort 80 127.0.0.1:8053
HiddenServiceDirGroupReadable 1
HiddenServiceOnionBalanceInstance 1`;

	let topSectionTabs = $derived<SectionTabItem[]>([
		{ id: 'security', label: 'Threats & Bot Defense', href: '/security' },
		{ id: 'profiles', label: 'Shield Profiles', href: '/security/profiles' },
		...(authStore.isAdmin
			? [{ id: 'waf', label: 'Global Firewall (WAF)', href: '/waf' }]
			: []),
		{ id: 'tor', label: 'Tor & Onion Services', href: '/tor' }
	]);

	let loading = $state(true);
	let loadingStatus = $state(false);
	let services = $state<OnionServiceConfig[]>([]);
	let fleetStatus = $state<TorFleetStatus | null>(null);
	let domains = $state<DomainConfig[]>([]);
	let groups = $state<SovereigntyPolicyGroup[]>([]);
	let edges = $state<EdgeNode[]>([]);

	let copiedAddressId = $state<string | null>(null);
	let copiedObNodeId = $state<string | null>(null);
	let copiedTorrc = $state(false);
	let copiedObTorrc = $state(false);
	let busyServiceId = $state<string | null>(null);
	let setupGuideOpen = $state(false);
	let setupGuideInitialized = $state(false);

	// SlideOver form state
	let slideOverOpen = $state(false);
	let slideOverKey = $state(0);
	let editingService = $state<OnionServiceConfig | null>(null);
	let saving = $state(false);
	let formError = $state('');

	let formId = $state('');
	let formName = $state('');
	let formEnabled = $state(true);
	let formBaseDomain = $state('');
	let formAdvertiseOnionLocation = $state(true);
	let formIncludeSubdomains = $state(true);
	let formRewriteResponseBodies = $state(false);
	let formOnionBalanceEnabled = $state(false);
	let formOnionBalanceNodes = $state<string[]>([]);

	// Key management state (write-only; cleared on close/save)
	let formRotateKey = $state(false);
	let formKeyMode = $state<'generate' | 'import'>('generate');
	let formPrivateKeyB64 = $state('');
	let formShowKey = $state(false);
	let formUploadedFileName = $state('');
	let formUploadedFileBytes = $state(0);
	let fileInputEl = $state<HTMLInputElement | null>(null);

	// Advanced collapsible sections
	let aliasesSectionOpen = $state(false);
	let sovereigntySectionOpen = $state(false);
	let nextAliasId = 1;
	let formAliases = $state<AliasEntry[]>([]);
	let formSovereignty = $state<EdgeSovereigntyPolicy | null>(null);
	let formSovereigntyGroupId = $state('');
	let formForceEmptyFleet = $state(false);
	let formZeroCompliantBlocked = $state(false);

	function isServiceSovereigntyProtected(svc: OnionServiceConfig): boolean {
		const effMode = svc.effective_sovereignty?.policy?.mode;
		if (effMode === 'allow' || effMode === 'deny') return true;
		if (svc.sovereignty_group_id) return true;
		if (svc.sovereignty && (svc.sovereignty.mode === 'allow' || svc.sovereignty.mode === 'deny')) {
			return true;
		}
		return false;
	}

	function aliasCount(svc: OnionServiceConfig): number {
		return Object.keys(svc.domain_aliases ?? {}).length;
	}

	function sovereigntyBadgeLabel(svc: OnionServiceConfig): string {
		const eff = svc.effective_sovereignty;
		if (eff?.group_name) return `Group: ${eff.group_name}`;
		if (svc.sovereignty_group_id) {
			const match = groups.find((g) => g.id === svc.sovereignty_group_id);
			return match ? `Group: ${match.name}` : 'Policy Group';
		}
		const mode = eff?.policy?.mode || svc.sovereignty?.mode || '';
		if (mode === 'allow') return 'Allowlist';
		if (mode === 'deny') return 'Denylist';
		return '';
	}

	function findOnionBalanceStatus(svcId: string): TorOnionBalanceStatus | null {
		for (const node of fleetStatus?.nodes ?? []) {
			for (const active of node.active_services ?? []) {
				if (active.id === svcId && active.onionbalance) {
					return active.onionbalance;
				}
			}
		}
		return null;
	}

	function formatObTooltip(svc: OnionServiceConfig, ob: TorOnionBalanceStatus | null): string {
		if (!ob) {
			const nodes = svc.effective_backend_nodes?.length
				? svc.effective_backend_nodes.join(', ')
				: 'auto top 4 compliant edges';
			return `OnionBalance v3 pending initial publish (${nodes})`;
		}
		const parts: string[] = [];
		if (ob.coordinator_node_id) parts.push(`Coordinator: ${ob.coordinator_node_id}`);
		parts.push(`${ob.healthy_backends}/${ob.backend_count} healthy backends`);
		parts.push(`${ob.intro_point_count} introduction points`);
		if (ob.last_published_at) parts.push(`Published ${formatRelativeTime(ob.last_published_at)}`);
		return parts.join(' · ');
	}

	function isEdgeCompliantWithPolicy(
		edge: EdgeNode,
		pol: EdgeSovereigntyPolicy | null | undefined
	): boolean {
		if (!pol || !pol.mode || pol.mode === 'unrestricted') return true;
		const countries = new Set((pol.countries ?? []).map((c) => c.trim().toUpperCase()).filter(Boolean));
		const continents = new Set(
			(pol.continents ?? []).map((c) => c.trim().toUpperCase()).filter(Boolean)
		);
		const nodeIds = new Set((pol.node_ids ?? []).map((n) => n.trim()).filter(Boolean));
		const edgeCountry = (edge.country ?? '').trim().toUpperCase();
		const edgeContinent = (edge.continent ?? '').trim().toUpperCase();
		const hasGeo = Boolean(edgeCountry || edgeContinent);

		if (pol.mode === 'allow') {
			if (nodeIds.has(edge.id)) return true;
			if (!hasGeo && pol.fail_closed_unknown_geo) return false;
			if (edgeCountry && countries.has(edgeCountry)) return true;
			if (edgeContinent && continents.has(edgeContinent)) return true;
			return countries.size === 0 && continents.size === 0 && nodeIds.size === 0;
		}
		if (pol.mode === 'deny') {
			if (nodeIds.has(edge.id)) return false;
			if (!hasGeo && pol.fail_closed_unknown_geo) return false;
			if (edgeCountry && countries.has(edgeCountry)) return false;
			if (edgeContinent && continents.has(edgeContinent)) return false;
			return true;
		}
		return true;
	}

	let activeFormSovereigntyPolicy = $derived.by<EdgeSovereigntyPolicy | null>(() => {
		if (formSovereigntyGroupId) {
			return groups.find((g) => g.id === formSovereigntyGroupId)?.policy ?? null;
		}
		if (formSovereignty && formSovereignty.mode) {
			return formSovereignty;
		}
		const baseDom = domains.find((d) => d.domain === formBaseDomain);
		if (baseDom?.effective_sovereignty?.policy) {
			return baseDom.effective_sovereignty.policy;
		}
		if (editingService?.effective_sovereignty?.policy) {
			return editingService.effective_sovereignty.policy;
		}
		return null;
	});

	let obEligibleNodeOptions = $derived.by<SelectOption[]>(() => {
		const statusByNode = new Map((fleetStatus?.nodes ?? []).map((n) => [n.node_id, n]));
		const pol = activeFormSovereigntyPolicy;
		const opts: SelectOption[] = [];
		for (const edge of edges) {
			if (edge.tor_onion_eligible === 'disabled') continue;
			if (!isEdgeCompliantWithPolicy(edge, pol)) continue;
			const st = statusByNode.get(edge.id);
			const region = formatNodeRegion(edge);
			const descParts: string[] = [];
			if (region && region !== '—') descParts.push(region);
			if (st?.ob_backend_address) descParts.push('OnionBalance backend ready');
			else if (st?.connected) descParts.push('Tor connected');
			opts.push({
				value: edge.id,
				label: edge.id,
				description: descParts.join(' · ') || undefined,
				badge: st?.ob_backend_address ? 'Backend Ready' : st?.single_onion_mode ? 'Single Onion' : undefined
			});
		}
		return opts.sort((a, b) => a.label.localeCompare(b.label));
	});

	let obExcludedSelectedNodes = $derived.by<string[]>(() => {
		if (!formOnionBalanceEnabled || formOnionBalanceNodes.length === 0) return [];
		const allowed = new Set(obEligibleNodeOptions.map((o) => o.value));
		return formOnionBalanceNodes.filter((id) => !allowed.has(id));
	});

	let enabledCount = $derived(services.filter((s) => s.enabled).length);
	let sovereigntyProtectedCount = $derived(
		services.filter((s) => isServiceSovereigntyProtected(s)).length
	);
	let singleOnionCount = $derived(
		(fleetStatus?.nodes ?? []).filter((n) => n.connected && n.single_onion_mode).length
	);

	let domainOptions = $derived.by<SelectOption[]>(() => {
		const seen = new Set<string>();
		const opts: SelectOption[] = [];
		for (const d of domains) {
			if (!d.domain || seen.has(d.domain)) continue;
			seen.add(d.domain);
			opts.push({
				value: d.domain,
				label: d.domain,
				description: d.origin ? `Origin: ${d.origin}` : undefined
			});
		}
		if (formBaseDomain && !seen.has(formBaseDomain)) {
			opts.unshift({
				value: formBaseDomain,
				label: formBaseDomain,
				description: 'Currently configured site'
			});
		}
		return opts;
	});

	let aliasesSummary = $derived.by(() => {
		const count = formAliases.filter((a) => a.subdomain.trim() && a.targetHost.trim()).length;
		const parts: string[] = [];
		if (count > 0) parts.push(`${count} alias${count === 1 ? '' : 'es'}`);
		if (formRewriteResponseBodies) parts.push('Body rewrite on');
		return parts.length > 0 ? parts.join(' · ') : 'None configured';
	});

	let sovereigntySummary = $derived.by(() => {
		if (formSovereigntyGroupId) {
			const g = groups.find((item) => item.id === formSovereigntyGroupId);
			return g ? `Group: ${g.name}` : 'Named policy group';
		}
		if (formSovereignty?.mode === 'allow') return 'Custom allowlist';
		if (formSovereignty?.mode === 'deny') return 'Custom denylist';
		if (formSovereignty?.mode === 'unrestricted') return 'Unrestricted';
		return 'Inherit base site / cluster default';
	});

	let tableRows = $derived(services as OnionServiceRow[]);

	const columns: ColumnDef<OnionServiceRow>[] = [
		{
			key: 'name',
			label: 'Service',
			sortable: true,
			sortValue: (r) => `${r.name || ''} ${r.id || ''}`.toLowerCase()
		},
		{
			key: 'onion_address',
			label: 'Onion Address',
			sortable: true,
			sortValue: (r) => r.onion_address || ''
		},
		{
			key: 'base_domain',
			label: 'Target Site',
			sortable: true,
			sortValue: (r) => r.base_domain || ''
		},
		{
			key: 'active_node_id',
			label: 'Active Node',
			sortable: true,
			hideOnMobile: true,
			sortValue: (r) => r.active_node_id || ''
		},
		{
			key: 'options',
			label: 'Options',
			hideOnMobile: true
		},
		{
			key: 'status',
			label: 'Status',
			sortable: true,
			sortValue: (r) => (r.has_key === false ? 0 : r.enabled ? 2 : 1)
		},
		{
			key: 'actions',
			label: 'Actions',
			align: 'right'
		}
	];

	const facets: FacetChip<OnionServiceRow>[] = [
		{ id: 'active', label: 'Active', predicate: (r) => Boolean(r.enabled && r.has_key !== false) },
		{ id: 'paused', label: 'Paused', predicate: (r) => !r.enabled },
		{
			id: 'onionbalance',
			label: 'OnionBalance',
			predicate: (r) => Boolean(r.onionbalance_enabled)
		},
		{
			id: 'onion-location',
			label: 'Onion-Location',
			predicate: (r) => Boolean(r.advertise_onion_location)
		},
		{
			id: 'sovereignty',
			label: 'Sovereignty',
			predicate: (r) => isServiceSovereigntyProtected(r)
		}
	];

	function clearKeyInputs() {
		formPrivateKeyB64 = '';
		formShowKey = false;
		formUploadedFileName = '';
		formUploadedFileBytes = 0;
		if (fileInputEl) {
			fileInputEl.value = '';
		}
	}

	function closeSlideOver() {
		slideOverOpen = false;
		editingService = null;
		formError = '';
		clearKeyInputs();
	}

	function openCreateModal() {
		editingService = null;
		formError = '';
		formId = '';
		formName = '';
		formEnabled = true;
		formBaseDomain = domains[0]?.domain ?? '';
		formAdvertiseOnionLocation = true;
		formIncludeSubdomains = true;
		formRewriteResponseBodies = false;
		formOnionBalanceEnabled = false;
		formOnionBalanceNodes = [];
		formRotateKey = false;
		formKeyMode = 'generate';
		clearKeyInputs();
		formAliases = [];
		formSovereignty = null;
		formSovereigntyGroupId = '';
		formForceEmptyFleet = false;
		formZeroCompliantBlocked = false;
		aliasesSectionOpen = false;
		sovereigntySectionOpen = false;
		slideOverKey += 1;
		slideOverOpen = true;
	}

	function openEditModal(svc: OnionServiceConfig) {
		editingService = svc;
		formError = '';
		formId = svc.id;
		formName = svc.name || '';
		formEnabled = Boolean(svc.enabled);
		formBaseDomain = svc.base_domain || '';
		formAdvertiseOnionLocation = Boolean(svc.advertise_onion_location);
		formIncludeSubdomains = Boolean(svc.include_subdomains);
		formRewriteResponseBodies = Boolean(svc.rewrite_response_bodies);
		formOnionBalanceEnabled = Boolean(svc.onionbalance_enabled);
		formOnionBalanceNodes = [...(svc.onionbalance_nodes ?? [])];
		formRotateKey = false;
		formKeyMode = 'generate';
		clearKeyInputs();

		const entries = Object.entries(svc.domain_aliases ?? {}).map(([subdomain, targetHost]) => ({
			_id: nextAliasId++,
			subdomain,
			targetHost
		}));
		formAliases = entries;
		formSovereignty = svc.sovereignty ? structuredClone(svc.sovereignty) : null;
		formSovereigntyGroupId = svc.sovereignty_group_id ?? '';
		formForceEmptyFleet = false;
		formZeroCompliantBlocked = false;
		aliasesSectionOpen = entries.length > 0 || Boolean(svc.rewrite_response_bodies);
		sovereigntySectionOpen = Boolean(
			svc.sovereignty_group_id ||
				(svc.sovereignty &&
					(svc.sovereignty.mode === 'allow' ||
						svc.sovereignty.mode === 'deny' ||
						svc.sovereignty.mode === 'unrestricted'))
		);
		slideOverKey += 1;
		slideOverOpen = true;
	}

	function addAliasRow() {
		formAliases = [...formAliases, { _id: nextAliasId++, subdomain: '', targetHost: '' }];
	}

	function removeAliasRow(id: number) {
		formAliases = formAliases.filter((a) => a._id !== id);
	}

	function arrayBufferToBase64(buffer: ArrayBuffer): string {
		const bytes = new Uint8Array(buffer);
		let binary = '';
		const chunkSize = 0x8000;
		for (let i = 0; i < bytes.length; i += chunkSize) {
			const slice = bytes.subarray(i, i + chunkSize);
			binary += String.fromCharCode(...slice);
		}
		return btoa(binary);
	}

	async function handleKeyFileChange(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;
		if (file.size > 16384) {
			formError = 'Key file is too large. Expected a 96-byte hs_ed25519_secret_key file.';
			input.value = '';
			return;
		}
		formError = '';
		try {
			const buf = await file.arrayBuffer();
			formPrivateKeyB64 = arrayBufferToBase64(buf);
			formUploadedFileName = file.name;
			formUploadedFileBytes = file.size;
		} catch {
			formError = 'Could not read the selected key file.';
		}
	}

	function clearUploadedFile() {
		formUploadedFileName = '';
		formUploadedFileBytes = 0;
		formPrivateKeyB64 = '';
		if (fileInputEl) {
			fileInputEl.value = '';
		}
	}

	async function loadAll() {
		loading = true;
		loadingStatus = authStore.isAdmin;
		try {
			const [svcList, domList, grpList, edgeList, torStatus] = await Promise.all([
				api.get<OnionServiceConfig[]>('/api/v1/tor/services').catch(() => [] as OnionServiceConfig[]),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[]),
				api
					.get<SovereigntyPolicyGroup[]>('/api/v1/sovereignty/groups')
					.catch(() => [] as SovereigntyPolicyGroup[]),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[]),
				authStore.isAdmin
					? api.get<TorFleetStatus>('/api/v1/tor/status?node=all').catch(() => null)
					: Promise.resolve(null)
			]);
			services = Array.isArray(svcList) ? svcList : [];
			domains = Array.isArray(domList) ? domList : [];
			groups = Array.isArray(grpList) ? grpList : [];
			edges = Array.isArray(edgeList) ? edgeList : [];
			fleetStatus = torStatus;
			if (!setupGuideInitialized && torStatus) {
				setupGuideInitialized = true;
				setupGuideOpen = torStatus.connected_nodes === 0;
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Tor & Onion services');
		} finally {
			loading = false;
			loadingStatus = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	async function copyAddress(svc: OnionServiceConfig) {
		if (!svc.onion_address) return;
		try {
			await navigator.clipboard.writeText(svc.onion_address);
			copiedAddressId = svc.id;
			setTimeout(() => {
				if (copiedAddressId === svc.id) copiedAddressId = null;
			}, 1500);
		} catch {
			toastStore.error('Failed to copy address to clipboard.');
		}
	}

	async function copyObBackendAddress(nodeId: string, addr: string) {
		if (!addr) return;
		try {
			await navigator.clipboard.writeText(addr);
			copiedObNodeId = nodeId;
			setTimeout(() => {
				if (copiedObNodeId === nodeId) copiedObNodeId = null;
			}, 1500);
		} catch {
			toastStore.error('Failed to copy OB backend address to clipboard.');
		}
	}

	async function copyTorrcSnippet() {
		try {
			await navigator.clipboard.writeText(TORRC_SNIPPET);
			copiedTorrc = true;
			setTimeout(() => (copiedTorrc = false), 1500);
		} catch {
			toastStore.error('Failed to copy torrc snippet.');
		}
	}

	async function copyObTorrcSnippet() {
		try {
			await navigator.clipboard.writeText(OB_TORRC_SNIPPET);
			copiedObTorrc = true;
			setTimeout(() => (copiedObTorrc = false), 1500);
		} catch {
			toastStore.error('Failed to copy OnionBalance torrc snippet.');
		}
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		const cleanId = formId.trim().toLowerCase();
		const cleanName = formName.trim();
		const cleanBaseDomain = formBaseDomain.trim();

		if (!editingService) {
			if (!cleanId) {
				formError = 'Service ID is required (lowercase letters, digits, hyphens).';
				return;
			}
			if (!/^[a-z0-9][a-z0-9._-]{0,62}$/.test(cleanId)) {
				formError =
					'Service ID must start with a letter or digit and use only lowercase letters, digits, dots, underscores, or hyphens.';
				return;
			}
		}
		if (!cleanName) {
			formError = 'Display Name is required.';
			return;
		}
		if (!cleanBaseDomain) {
			formError = 'Please choose a Base Site for this Onion Service.';
			return;
		}

		const isRotatingOrCreating = !editingService || formRotateKey;
		if (isRotatingOrCreating && formKeyMode === 'import' && !formPrivateKeyB64.trim()) {
			formError =
				'Upload an hs_ed25519_secret_key file or paste an ED25519-V3 / base64 private key to import.';
			return;
		}

		const domainAliases: Record<string, string> = {};
		for (const row of formAliases) {
			const sub = row.subdomain.trim().toLowerCase();
			const target = row.targetHost.trim().toLowerCase();
			if (!sub && !target) continue;
			if (!sub || !target) {
				formError = 'Each domain alias must specify both a subdomain label and a target hostname.';
				return;
			}
			domainAliases[sub] = target;
		}

		if (formOnionBalanceEnabled && formOnionBalanceNodes.length > 10) {
			formError = 'OnionBalance v3 supports at most 10 backend edge nodes per service.';
			return;
		}
		if (formOnionBalanceEnabled && obExcludedSelectedNodes.length > 0) {
			formError = `Remove ineligible or sovereignty-excluded backend node(s): ${obExcludedSelectedNodes.join(', ')}.`;
			return;
		}

		const payload: OnionServiceRequest = {
			name: cleanName,
			enabled: formEnabled,
			base_domain: cleanBaseDomain,
			domain_aliases: domainAliases,
			advertise_onion_location: formAdvertiseOnionLocation,
			rewrite_response_bodies: formRewriteResponseBodies,
			include_subdomains: formIncludeSubdomains,
			onionbalance_enabled: formOnionBalanceEnabled,
			onionbalance_nodes: formOnionBalanceEnabled ? formOnionBalanceNodes : [],
			sovereignty: formSovereigntyGroupId ? null : formSovereignty,
			sovereignty_group_id: formSovereigntyGroupId,
			force_empty_fleet: formForceEmptyFleet
		};

		if (!editingService) {
			payload.id = cleanId;
			payload.key_mode = formKeyMode;
			if (formKeyMode === 'import') {
				payload.private_key_b64 = formPrivateKeyB64.trim();
			}
		} else if (formRotateKey) {
			payload.key_mode = formKeyMode;
			if (formKeyMode === 'import') {
				payload.private_key_b64 = formPrivateKeyB64.trim();
			}
		}

		saving = true;
		try {
			if (editingService) {
				const updated = await api.put<OnionServiceConfig>(
					`/api/v1/tor/services/${enc(editingService.id)}`,
					payload
				);
				toastStore.success(
					formRotateKey
						? `Updated "${updated.name}" and rotated v3 key to v${updated.key_version ?? 1}.`
						: `Updated Onion Service "${updated.name}".`
				);
			} else {
				const created = await api.post<OnionServiceConfig>('/api/v1/tor/services', payload);
				toastStore.success(`Created Onion Service "${created.name}" (${created.onion_address}).`);
			}
			closeSlideOver();
			await loadAll();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save Onion Service';
		} finally {
			saving = false;
		}
	}

	async function handleToggleEnabled(svc: OnionServiceConfig) {
		const nextEnabled = !svc.enabled;
		busyServiceId = svc.id;
		try {
			const payload: OnionServiceRequest = {
				name: svc.name,
				enabled: nextEnabled,
				base_domain: svc.base_domain,
				domain_aliases: svc.domain_aliases ?? {},
				advertise_onion_location: Boolean(svc.advertise_onion_location),
				rewrite_response_bodies: Boolean(svc.rewrite_response_bodies),
				include_subdomains: Boolean(svc.include_subdomains),
				onionbalance_enabled: Boolean(svc.onionbalance_enabled),
				onionbalance_nodes: svc.onionbalance_nodes ?? [],
				sovereignty: svc.sovereignty_group_id ? null : (svc.sovereignty ?? null),
				sovereignty_group_id: svc.sovereignty_group_id ?? ''
			};
			await api.put<OnionServiceConfig>(`/api/v1/tor/services/${enc(svc.id)}`, payload);
			toastStore.success(
				nextEnabled ? `Enabled Onion Service "${svc.name}".` : `Paused Onion Service "${svc.name}".`
			);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update Onion Service');
		} finally {
			busyServiceId = null;
		}
	}

	async function handleDelete(svc: OnionServiceConfig) {
		const ok = await confirmStore.ask({
			title: `Delete Onion Service "${svc.name}"?`,
			message: `Removes ${svc.onion_address || svc.id}, sends DEL_ONION to active Tor daemons, and permanently zero-scrubs the encrypted v3 private key across all edge nodes. This cannot be undone.`,
			confirmLabel: 'Delete Onion Service',
			danger: true
		});
		if (!ok) return;

		busyServiceId = svc.id;
		try {
			await api.del(`/api/v1/tor/services/${enc(svc.id)}`);
			toastStore.success(`Deleted Onion Service "${svc.name}" and scrubbed keys.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete Onion Service');
		} finally {
			busyServiceId = null;
		}
	}

	function shortOnion(addr: string): string {
		if (!addr) return 'Pending key…';
		if (addr.length <= 28) return addr;
		return `${addr.slice(0, 14)}…${addr.slice(-12)}`;
	}
</script>

<svelte:head>
	<title>Tor &amp; Onion Services · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Tor & Onion Services"
		subtitle="Publish native v3 .onion Single Onion addresses for your sites and monitor Tor exit-node awareness across your edge fleet."
	>
		{#snippet actions()}
			<button type="button" class="btn btn-secondary" disabled={loading} onclick={loadAll}>
				<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateModal}>
					<Plus class="h-4 w-4" />
					Add Onion Service
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={topSectionTabs} activeId="tor" ariaLabel="Security sections" />

	<!-- 4-Card KPI Strip -->
	<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
		<StatCard
			label="Active Onion Services"
			value={loading ? '…' : `${enabledCount} / ${services.length}`}
			sub={services.length === 0
				? 'No .onion services configured'
				: `${services.length - enabledCount} paused`}
			tone={enabledCount > 0 ? 'success' : 'default'}
		>
			{#snippet icon()}
				<Globe class="h-4 w-4" />
			{/snippet}
		</StatCard>
		<StatCard
			label="Tor-Ready Edge Nodes"
			value={loading || loadingStatus
				? '…'
				: authStore.isAdmin
					? `${fleetStatus?.connected_nodes ?? 0} / ${fleetStatus?.total_nodes ?? 0}`
					: 'Admin Only'}
			sub={authStore.isAdmin
				? fleetStatus
					? `${singleOnionCount} Single Onion (Fast)`
					: 'Daemon telemetry unavailable'
				: 'Daemon status requires admin role'}
			tone={authStore.isAdmin && (fleetStatus?.connected_nodes ?? 0) > 0 ? 'success' : 'default'}
		>
			{#snippet icon()}
				<Server class="h-4 w-4" />
			{/snippet}
		</StatCard>
		<StatCard
			label="Known Tor Exit IPs"
			value={loading || loadingStatus
				? '…'
				: !authStore.isAdmin
					? 'Cluster Managed'
					: fleetStatus && !fleetStatus.exit_list_enabled
						? 'Disabled'
						: formatNumber(fleetStatus?.exit_list_count ?? 0)}
			sub={!authStore.isAdmin
				? 'Synced automatically across PoPs'
				: fleetStatus && !fleetStatus.exit_list_enabled
					? 'Re-enable in Cluster Settings'
					: fleetStatus?.exit_list_updated_at
						? `Updated ${formatRelativeTime(fleetStatus.exit_list_updated_at)}`
						: 'Waiting for initial sync'}
			tone={authStore.isAdmin && fleetStatus && !fleetStatus.exit_list_enabled ? 'warning' : 'default'}
		>
			{#snippet icon()}
				<Shield class="h-4 w-4" />
			{/snippet}
		</StatCard>
		<StatCard
			label="Sovereignty Protected"
			value={loading ? '…' : String(sovereigntyProtectedCount)}
			sub={sovereigntyProtectedCount > 0
				? 'Key residency restricted by jurisdiction'
				: 'Using default cluster PoPs'}
			tone={sovereigntyProtectedCount > 0 ? 'primary' : 'default'}
		>
			{#snippet icon()}
				<KeyRound class="h-4 w-4" />
			{/snippet}
		</StatCard>
	</div>

	<!-- Partial Fleet Peer Errors -->
	{#if authStore.isAdmin && (fleetStatus?.peer_errors?.length ?? 0) > 0}
		<div
			class="flex items-start gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
			<div class="space-y-1">
				<div class="font-semibold">
					Partial Tor status: {fleetStatus?.peer_errors?.length} edge node(s) could not be reached.
				</div>
				<ul class="list-disc pl-4">
					{#each fleetStatus?.peer_errors ?? [] as pe (pe.node_id)}
						<li><span class="font-mono font-semibold">{pe.node_id}</span>: {pe.error}</li>
					{/each}
				</ul>
			</div>
		</div>
	{/if}

	<!-- Onion Services Table -->
	<div class="space-y-3">
		<div class="flex items-center justify-between gap-2">
			<h2 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
				v3 Onion Services ({services.length})
			</h2>
		</div>

		<DataTable
			rows={tableRows}
			{columns}
			rowKey={(r) => r.id}
			searchText={(r) =>
				`${r.id} ${r.name} ${r.onion_address} ${r.base_domain} ${r.active_node_id ?? ''}`}
			searchPlaceholder="Search by service name, ID, .onion address, or site…"
			{facets}
			defaultSort="name"
			{loading}
			emptyTitle="No Onion Services published yet"
			emptyDescription="Tor exit-node awareness works automatically across Shield once enabled in Cluster Settings. Add an Onion Service here to publish a fast v3 Single Onion (.onion) mirror for any site without exposing your origin IP."
		>
			{#snippet emptyAction()}
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-primary" onclick={openCreateModal}>
						<Plus class="h-4 w-4" />
						Add Onion Service
					</button>
				{/if}
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const aliases = aliasCount(row)}
				{@const sovLabel = sovereigntyBadgeLabel(row)}
				{@const obStatus = row.onionbalance_enabled ? findOnionBalanceStatus(row.id) : null}
				{@const displayNodeId = obStatus?.coordinator_node_id || row.active_node_id}
				{@const obTargetCount = obStatus?.backend_count ?? row.effective_backend_nodes?.length ?? 0}
				<td class="px-4 py-3">
					<div class="font-medium">{row.name}</div>
					<div class="font-mono text-xs" style="color: var(--text-muted);">{row.id}</div>
				</td>
				<td class="px-4 py-3">
					<div class="flex items-center gap-1.5">
						<span
							class="font-mono text-xs"
							title={row.onion_address || 'No .onion address assigned yet'}
						>
							{shortOnion(row.onion_address)}
						</span>
						{#if row.onion_address}
							<button
								type="button"
								class="btn btn-xs btn-ghost px-1.5"
								title="Copy full .onion address"
								aria-label="Copy .onion address for {row.name}"
								onclick={() => copyAddress(row)}
							>
								{#if copiedAddressId === row.id}
									<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
								{:else}
									<Copy class="h-3.5 w-3.5" />
								{/if}
							</button>
						{/if}
						<Badge variant="neutral" mono>v{row.key_version ?? 1}</Badge>
					</div>
				</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap items-center gap-1.5">
						<a
							href="/domains/{enc(row.base_domain)}"
							class="font-mono text-xs font-medium hover:underline"
							style="color: var(--accent);"
						>
							{row.base_domain}
						</a>
						{#if aliases > 0}
							<Badge variant="neutral">+{aliases} alias{aliases === 1 ? '' : 'es'}</Badge>
						{/if}
						{#if row.include_subdomains}
							<Badge variant="neutral" mono>*.subdomains</Badge>
						{/if}
					</div>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					{#if displayNodeId}
						<div class="space-y-0.5">
							<div class="inline-flex items-center gap-1.5 font-mono text-xs">
								<span
									class="h-2 w-2 rounded-full"
									style="background: {nodeColor(displayNodeId)};"
								></span>
								{displayNodeId}
							</div>
							{#if row.onionbalance_enabled}
								<div class="text-[11px]" style="color: var(--text-muted);">
									Coordinator{obTargetCount > 0 ? ` · ${obTargetCount} backend${obTargetCount === 1 ? '' : 's'}` : ''}
								</div>
							{/if}
						</div>
					{:else}
						<Badge variant="warning" dot>Unassigned</Badge>
					{/if}
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					<div class="flex flex-wrap gap-1">
						{#if row.onionbalance_enabled}
							<span title={formatObTooltip(row, obStatus)}>
								{#if obStatus && obStatus.healthy_backends > 0}
									<Badge variant="success" dot>
										OnionBalance · {obStatus.healthy_backends}/{obStatus.backend_count} nodes · {obStatus.intro_point_count} intro {obStatus.intro_point_count === 1 ? 'pt' : 'pts'}
									</Badge>
								{:else if obStatus && obStatus.backend_count > 0}
									<Badge variant="warning" dot>
										OnionBalance · 0/{obStatus.backend_count} nodes
									</Badge>
								{:else}
									<Badge variant="primary" dot>OnionBalance · Pending</Badge>
								{/if}
							</span>
						{/if}
						{#if row.advertise_onion_location}
							<Badge variant="primary">Onion-Location</Badge>
						{/if}
						{#if row.rewrite_response_bodies}
							<Badge variant="warning">Body Rewrite</Badge>
						{/if}
						{#if sovLabel}
							<Badge variant="neutral">{sovLabel}</Badge>
						{/if}
						{#if !row.onionbalance_enabled && !row.advertise_onion_location && !row.rewrite_response_bodies && !sovLabel}
							<span class="text-xs" style="color: var(--text-muted);">Standard</span>
						{/if}
					</div>
				</td>
				<td class="px-4 py-3">
					{#if row.has_key === false}
						<Badge variant="danger" dot>No Key</Badge>
					{:else if row.enabled}
						<Badge variant="success" dot>Active</Badge>
					{:else}
						<Badge variant="neutral" dot>Paused</Badge>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					{#if authStore.isAdmin}
						<div class="inline-flex items-center justify-end gap-1">
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								title="Edit Onion Service"
								aria-label="Edit {row.name}"
								onclick={() => openEditModal(row)}
							>
								<Pencil class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								disabled={busyServiceId === row.id}
								title={row.enabled ? 'Pause Onion Service' : 'Enable Onion Service'}
								aria-label="{row.enabled ? 'Pause' : 'Enable'} {row.name}"
								onclick={() => handleToggleEnabled(row)}
							>
								{#if row.enabled}
									<PauseCircle class="h-3.5 w-3.5" />
								{:else}
									<PlayCircle class="h-3.5 w-3.5" />
								{/if}
							</button>
							<button
								type="button"
								class="btn btn-xs btn-danger-ghost"
								disabled={busyServiceId === row.id}
								title="Delete Onion Service"
								aria-label="Delete {row.name}"
								onclick={() => handleDelete(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						</div>
					{:else}
						<span class="text-xs" style="color: var(--text-muted);">Read-only</span>
					{/if}
				</td>
			{/snippet}
		</DataTable>
	</div>

	<!-- Admin-Only Per-Node Tor Daemon Status Card -->
	{#if authStore.isAdmin}
		<div class="card overflow-hidden">
			<div class="card-header flex flex-wrap items-center justify-between gap-2">
				<div>
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Server class="h-4 w-4" />
						Per-Node Tor Daemon Status
					</h2>
					<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
						Live control-socket status, Single Onion mode, hosted services, and exit-list sync per edge PoP.
					</p>
				</div>
				{#if fleetStatus}
					<div class="flex flex-wrap items-center gap-1.5">
						<Badge variant={fleetStatus.connected_nodes > 0 ? 'success' : 'neutral'} dot>
							{fleetStatus.connected_nodes} / {fleetStatus.total_nodes} Connected
						</Badge>
						<Badge variant="neutral">
							{fleetStatus.active_onion_count} Hosted
						</Badge>
					</div>
				{/if}
			</div>

			{#if loadingStatus && !fleetStatus}
				<div class="p-6 text-center text-sm" style="color: var(--text-muted);">
					Querying Tor daemon status across edge nodes…
				</div>
			{:else if !fleetStatus || (fleetStatus.nodes?.length ?? 0) === 0}
				<div class="p-6 text-center text-sm" style="color: var(--text-muted);">
					No edge nodes reported Tor status yet.
				</div>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-sm">
						<thead>
							<tr
								class="border-b text-[11px] font-semibold uppercase tracking-wider"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2.5">Edge Node</th>
								<th class="px-4 py-2.5">Eligible</th>
								<th class="px-4 py-2.5">Tor Daemon</th>
								<th class="px-4 py-2.5">Version</th>
								<th class="px-4 py-2.5">OnionBalance</th>
								<th class="px-4 py-2.5">Active Services</th>
								<th class="px-4 py-2.5 text-right">Exit List</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each fleetStatus.nodes as node (node.node_id)}
								{@const activeList = node.active_services ?? []}
								<tr class="transition-colors hover:bg-[var(--bg-raised)]/60">
									<td class="whitespace-nowrap px-4 py-3">
										<div class="inline-flex items-center gap-2 font-mono text-xs font-semibold">
											<span
												class="h-2.5 w-2.5 shrink-0 rounded-full"
												style="background: {nodeColor(node.node_id)};"
											></span>
											{node.node_id}
										</div>
									</td>
									<td class="whitespace-nowrap px-4 py-3">
										{#if node.tor_onion_eligible === 'enabled'}
											<Badge variant="success">Enabled</Badge>
										{:else if node.tor_onion_eligible === 'disabled'}
											<Badge variant="danger">Disabled</Badge>
										{:else}
											<Badge variant="neutral">Inherit</Badge>
										{/if}
									</td>
									<td class="px-4 py-3">
										<div class="space-y-1">
											{#if node.connected && node.single_onion_mode}
												<Badge variant="success" dot>Single Onion (Fast)</Badge>
											{:else if node.connected}
												<Badge variant="warning" dot>3-Hop Onion</Badge>
											{:else}
												<Badge variant="neutral" dot>Not Installed</Badge>
											{/if}
											{#if !node.connected && node.error}
												<div class="max-w-xs truncate text-xs" style="color: var(--text-muted);" title={node.error}>
													{node.error}
												</div>
											{/if}
										</div>
									</td>
									<td class="whitespace-nowrap px-4 py-3 font-mono text-xs tabular-nums">
										{node.tor_version || '—'}
									</td>
									<td class="whitespace-nowrap px-4 py-3">
										{#if node.ob_backend_address}
											<div class="inline-flex items-center gap-1.5">
												<span title={node.ob_backend_address}>
													<Badge variant="success" dot>Ready</Badge>
												</span>
												<button
													type="button"
													class="btn btn-xs btn-ghost px-1.5"
													title="Copy OnionBalance backend address ({shortOnion(node.ob_backend_address)})"
													aria-label="Copy OnionBalance backend address for {node.node_id}"
													onclick={() =>
														copyObBackendAddress(node.node_id, node.ob_backend_address ?? '')}
												>
													{#if copiedObNodeId === node.node_id}
														<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
													{:else}
														<Copy class="h-3.5 w-3.5" />
													{/if}
												</button>
											</div>
										{:else}
											<span class="text-xs" style="color: var(--text-muted);">—</span>
										{/if}
									</td>
									<td class="px-4 py-3">
										{#if activeList.length === 0}
											<span class="text-xs" style="color: var(--text-muted);">0 active</span>
										{:else}
											<div class="flex flex-wrap gap-1">
												{#each activeList as svc (svc.id)}
													<Badge
														variant={svc.active && !svc.error ? 'success' : 'danger'}
														mono
													>
														{svc.id}{svc.onionbalance ? ' · Balanced' : ''}
													</Badge>
												{/each}
											</div>
										{/if}
									</td>
									<td class="whitespace-nowrap px-4 py-3 text-right tabular-nums">
										<div class="font-mono text-xs font-medium">{formatNumber(node.exit_list_count ?? 0)}</div>
										{#if node.exit_list_updated_at}
											<div class="text-[11px]" style="color: var(--text-muted);">
												{formatRelativeTime(node.exit_list_updated_at)}
											</div>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>

		<!-- Setup Hint (auto-expanded only when connected_nodes === 0) -->
		<CollapsibleSection
			title="Setup Tor Single Onion on an Edge PoP"
			subtitle="Install Tor alongside Flaron on any eligible edge node to publish low-latency 1-hop v3 .onion services."
			summary={fleetStatus && fleetStatus.connected_nodes === 0
				? 'No Tor daemons connected yet'
				: 'torrc reference'}
			bind:open={setupGuideOpen}
		>
			<div class="space-y-3 text-xs" style="color: var(--text-muted);">
				<p>
					Install the <code class="font-mono">tor</code> daemon on your edge node, add the following
					lines to <code class="font-mono">/etc/tor/torrc</code>, restart Tor, and ensure the
					<code class="font-mono">flaron</code> service user can access
					<code class="font-mono">/run/tor/control</code> (or set
					<code class="font-mono">FLARON_TOR_CONTROL_ADDR</code>):
				</p>
				<div class="relative">
					<pre
						class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
						style="background: var(--bg-surface); border-color: var(--border); color: var(--text-primary);">{TORRC_SNIPPET}</pre>
					<button
						type="button"
						class="btn btn-xs btn-secondary absolute right-2 top-2"
						onclick={copyTorrcSnippet}
					>
						{#if copiedTorrc}
							<Check class="h-3.5 w-3.5" />
							Copied
						{:else}
							<Copy class="h-3.5 w-3.5" />
							Copy
						{/if}
					</button>
				</div>
				<p>
					Single Onion mode reduces latency from 6 hops to 3 hops for non-anonymous CDN mirrors while
					preserving end-to-end Tor encryption and origin IP hiding.
				</p>

				<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
					<div class="font-semibold" style="color: var(--text-primary);">
						Optional: OnionBalance v3 Backend Instance (Multi-Node HA)
					</div>
					<p>
						To enable multi-node load balancing across edge PoPs, append the following block to
						<code class="font-mono">/etc/tor/torrc</code> on each backend PoP and restart Tor:
					</p>
					<div class="relative">
						<pre
							class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
							style="background: var(--bg-surface); border-color: var(--border); color: var(--text-primary);">{OB_TORRC_SNIPPET}</pre>
						<button
							type="button"
							class="btn btn-xs btn-secondary absolute right-2 top-2"
							onclick={copyObTorrcSnippet}
						>
							{#if copiedObTorrc}
								<Check class="h-3.5 w-3.5" />
								Copied
							{:else}
								<Copy class="h-3.5 w-3.5" />
								Copy
							{/if}
						</button>
					</div>
					<p>
						Symlink the Flaron-managed master allowlist into the backend directory once:
						<code class="font-mono">ln -s /var/lib/flaron/tor/ob_config /var/lib/tor/flaron-ob-backend/ob_config</code>.
					</p>
				</div>
			</div>
		</CollapsibleSection>
	{/if}
</div>

<!-- Create / Edit Onion Service SlideOver -->
<SlideOver
	open={slideOverOpen}
	title={editingService ? `Edit ${editingService.name}` : 'Add Onion Service'}
	subtitle={editingService
		? `Manage routing, headers, key rotation, and jurisdiction residency for ${editingService.id}.`
		: 'Publish a v3 .onion address backed by any configured site in Flaron.'}
	wide
	onClose={closeSlideOver}
>
	<form id="onion-service-form" class="space-y-5" onsubmit={handleSave}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Essentials -->
		<div class="space-y-4">
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="tor-svc-id">Service ID</label>
					<input
						id="tor-svc-id"
						class="input font-mono"
						placeholder="main-onion"
						required
						disabled={Boolean(editingService)}
						bind:value={formId}
					/>
					<p class="field-hint">
						{editingService
							? 'Immutable identifier used for key distribution and Raft config.'
							: 'Unique lowercase slug (e.g. main-onion).'}
					</p>
				</div>
				<div>
					<label class="label" for="tor-svc-name">Display Name</label>
					<input
						id="tor-svc-name"
						class="input"
						placeholder="Primary Example Onion"
						required
						bind:value={formName}
					/>
				</div>
			</div>

			<div>
				<label class="label" for="tor-svc-domain">Base Site</label>
				<FilterableSelect
					id="tor-svc-domain"
					placeholder="Select target site…"
					options={domainOptions}
					bind:value={formBaseDomain}
				/>
				<p class="field-hint">
					Requests arriving on the .onion address are routed through this site's Shield, WAF, cache, and origin configuration.
				</p>
			</div>

			<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border);">
				<ToggleSwitch
					id="tor-svc-enabled"
					label="Enabled"
					description="Publish this .onion address on an eligible Tor-connected edge node."
					bind:checked={formEnabled}
				/>
				<ToggleSwitch
					id="tor-svc-onion-loc"
					label="Advertise Onion-Location Header"
					description="Adds the Onion-Location header on HTTPS responses so Tor Browser offers a 1-click .onion badge."
					bind:checked={formAdvertiseOnionLocation}
				/>
				<ToggleSwitch
					id="tor-svc-subdomains"
					label="Include Subdomains"
					description="Automatically maps <sublabel>.<address>.onion to <sublabel>.<base_domain>."
					bind:checked={formIncludeSubdomains}
				/>
			</div>

			<!-- Multi-Node Load Balancing (OnionBalance v3) -->
			<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border);">
				<ToggleSwitch
					id="tor-svc-onionbalance"
					label="Multi-Node Load Balancing (OnionBalance v3)"
					description="Distributes introduction points across multiple compliant edge PoPs for high availability and zero single-node failover downtime."
					bind:checked={formOnionBalanceEnabled}
				/>
				{#if formOnionBalanceEnabled}
					<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
						<label class="label" for="tor-svc-ob-nodes">Backend Edge Nodes (Optional)</label>
						<FilterableMultiSelect
							id="tor-svc-ob-nodes"
							mono
							placeholder="Auto-select up to 4 compliant edges…"
							searchPlaceholder="Filter compliant edge nodes…"
							emptyLabel="Auto (top 4 compliant edges)"
							emptyOptionsText="No compliant, Tor-eligible edge nodes available"
							options={obEligibleNodeOptions}
							bind:selected={formOnionBalanceNodes}
						/>
						<p class="field-hint">
							Leave empty to automatically balance across up to 4 compliant edges.
						</p>
						{#if obExcludedSelectedNodes.length > 0}
							<div
								class="flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs"
								style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
								role="alert"
							>
								<div class="flex items-start gap-2">
									<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
									<span>
										Excluded by sovereignty or Tor eligibility:
										<span class="font-mono font-semibold">{obExcludedSelectedNodes.join(', ')}</span>.
									</span>
								</div>
								<button
									type="button"
									class="btn btn-xs btn-secondary shrink-0"
									onclick={() =>
										(formOnionBalanceNodes = formOnionBalanceNodes.filter(
											(id) => !obExcludedSelectedNodes.includes(id)
										))}
								>
									Remove excluded
								</button>
							</div>
						{/if}
					</div>
				{/if}
			</div>
		</div>

		<!-- v3 .onion Key Section -->
		<div class="space-y-3 border-t pt-4" style="border-color: var(--border);">
			<div class="flex items-center justify-between gap-2">
				<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					v3 .onion Identity Key
				</h3>
				{#if editingService}
					{#if editingService.has_key !== false}
						<Badge variant="success" dot>Key Configured · v{editingService.key_version ?? 1}</Badge>
					{:else}
						<Badge variant="danger" dot>Missing Key</Badge>
					{/if}
				{/if}
			</div>

			{#if editingService}
				<div
					class="rounded-lg border p-3 text-xs"
					style="background: var(--bg-surface); border-color: var(--border);"
				>
					<div style="color: var(--text-muted);">Current .onion address</div>
					<div class="mt-1 break-all font-mono font-medium">
						{editingService.onion_address || 'Not yet assigned'}
					</div>
				</div>

				<ToggleSwitch
					id="tor-svc-rotate-key"
					label="Replace / Rotate Key"
					description="Leave off to preserve your existing .onion address while updating routing or headers."
					tone="danger"
					bind:checked={formRotateKey}
				/>
			{/if}

			{#if !editingService || formRotateKey}
				{#if editingService && formRotateKey}
					<div
						class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					>
						<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<span>
							Rotating the private key replaces the current .onion address across the fleet and increments
							the key version.
						</span>
					</div>
				{/if}

				<!-- 2-button segmented control -->
				<div
					class="grid grid-cols-2 gap-1 rounded-lg border p-1"
					style="background: var(--bg-surface); border-color: var(--border);"
					role="group"
					aria-label="v3 key provisioning mode"
				>
					<button
						type="button"
						class="rounded-md px-3 py-2 text-xs font-medium transition-colors"
						style={formKeyMode === 'generate'
							? 'background: var(--accent); color: #fff;'
							: 'color: var(--text-secondary);'}
						aria-pressed={formKeyMode === 'generate'}
						onclick={() => {
							formKeyMode = 'generate';
							clearKeyInputs();
						}}
					>
						{editingService ? 'Generate New v3 Key' : 'Auto-Generate v3 Key'}
					</button>
					<button
						type="button"
						class="rounded-md px-3 py-2 text-xs font-medium transition-colors"
						style={formKeyMode === 'import'
							? 'background: var(--accent); color: #fff;'
							: 'color: var(--text-secondary);'}
						aria-pressed={formKeyMode === 'import'}
						onclick={() => (formKeyMode = 'import')}
					>
						Import Vanity Key
					</button>
				</div>

				{#if formKeyMode === 'generate'}
					<p class="field-hint">
						Flaron generates a fresh Ed25519 v3 keypair on the cluster leader, encrypts it at rest with
						AES-256-GCM, and distributes it only to sovereignty-compliant edge nodes over mTLS.
					</p>
				{:else}
					<div
						class="space-y-3 rounded-lg border p-3.5"
						style="background: var(--bg-surface); border-color: var(--border);"
					>
						<div>
							<label class="label" for="tor-key-file">Upload hs_ed25519_secret_key File</label>
							<div class="flex flex-wrap items-center gap-2">
								<label
									for="tor-key-file"
									class="btn btn-sm btn-secondary cursor-pointer"
								>
									<Upload class="h-3.5 w-3.5" />
									Choose Key File
								</label>
								<input
									bind:this={fileInputEl}
									id="tor-key-file"
									type="file"
									class="sr-only"
									onchange={handleKeyFileChange}
								/>
								{#if formUploadedFileName}
									<span class="inline-flex items-center gap-1.5 font-mono text-xs">
										<Badge variant="success">{formUploadedFileName} ({formUploadedFileBytes} B)</Badge>
										<button
											type="button"
											class="btn btn-xs btn-ghost px-1"
											aria-label="Clear uploaded key file"
											onclick={clearUploadedFile}
										>
											<X class="h-3.5 w-3.5" />
										</button>
									</span>
								{:else}
									<span class="text-xs" style="color: var(--text-muted);">
										96-byte binary Tor secret key (e.g. from mkp224o)
									</span>
								{/if}
							</div>
						</div>

						<div>
							<label class="label" for="tor-key-paste">
								Or Paste ED25519-V3 / Base64 Key (Write-Only)
							</label>
							<div class="flex items-center gap-2">
								<input
									id="tor-key-paste"
									type={formShowKey ? 'text' : 'password'}
									autocomplete="new-password"
									spellcheck="false"
									class="input font-mono text-xs"
									placeholder="ED25519-V3:... or base64-encoded hs_ed25519_secret_key"
									bind:value={formPrivateKeyB64}
									oninput={() => {
										formUploadedFileName = '';
										formUploadedFileBytes = 0;
									}}
								/>
								<button
									type="button"
									class="btn btn-sm btn-secondary shrink-0"
									aria-label={formShowKey ? 'Hide private key' : 'Show private key'}
									onclick={() => (formShowKey = !formShowKey)}
								>
									{#if formShowKey}
										<EyeOff class="h-3.5 w-3.5" />
									{:else}
										<Eye class="h-3.5 w-3.5" />
									{/if}
								</button>
							</div>
							<p class="field-hint">
								Private keys are write-only and are never returned by the API after saving.
							</p>
						</div>
					</div>
				{/if}
			{/if}
		</div>

		<!-- Advanced: Domain Aliases & Body Rewriting -->
		<CollapsibleSection
			title="Domain Aliases & Body Rewriting"
			subtitle="Map extra hostnames to subdomains of this .onion address and optionally rewrite clearnet URLs in responses."
			summary={aliasesSummary}
			bind:open={aliasesSectionOpen}
		>
			<div class="space-y-4">
				<div class="space-y-2">
					<div class="flex items-center justify-between gap-2">
						<span class="label mb-0">Subdomain Aliases</span>
						<button type="button" class="btn btn-xs btn-secondary" onclick={addAliasRow}>
							<Plus class="h-3.5 w-3.5" />
							Add Alias
						</button>
					</div>
					<p class="field-hint">
						Map a subdomain label (e.g. <code class="font-mono">media</code>) so
						<code class="font-mono">media.&lt;address&gt;.onion</code> routes to a specific target host
						(e.g. <code class="font-mono">media.example.com</code>).
					</p>

					{#if formAliases.length === 0}
						<div
							class="rounded-lg border border-dashed px-3 py-3 text-center text-xs"
							style="border-color: var(--border); color: var(--text-muted);"
						>
							No subdomain aliases configured.
						</div>
					{:else}
						<div class="space-y-2">
							{#each formAliases as alias (alias._id)}
								<div class="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1.4fr_auto]">
									<input
										aria-label="Onion subdomain label"
										class="input font-mono text-xs"
										placeholder="media"
										bind:value={alias.subdomain}
									/>
									<input
										aria-label="Target clearnet hostname"
										class="input font-mono text-xs"
										placeholder="media.example.com"
										bind:value={alias.targetHost}
									/>
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost"
										aria-label="Remove alias"
										onclick={() => removeAliasRow(alias._id)}
									>
										<Trash2 class="h-3.5 w-3.5" />
									</button>
								</div>
							{/each}
						</div>
					{/if}
				</div>

				<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
					<ToggleSwitch
						id="tor-svc-rewrite-bodies"
						label="Rewrite Response Bodies"
						description="Replace base_domain and alias URLs with the .onion address inside text responses."
						bind:checked={formRewriteResponseBodies}
					/>
					<div
						class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					>
						<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<span>
							Rewrites clearnet URLs in HTML/CSS/JS; automatically skips ActivityPub
							<code class="font-mono">application/activity+json</code> &amp;
							<code class="font-mono">application/ld+json</code>.
						</span>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Advanced: Edge Sovereignty & Key Residency -->
		<CollapsibleSection
			title="Edge Sovereignty & Key Residency"
			subtitle="Control which jurisdictions are permitted to receive and host this .onion private key."
			summary={sovereigntySummary}
			bind:open={sovereigntySectionOpen}
		>
			<div class="space-y-3">
				<p class="text-xs" style="color: var(--text-muted);">
					Excluded PoPs never receive or store this service's <code class="font-mono">.onion</code> private key.
				</p>
				{#key slideOverKey}
					<SovereigntyPolicyEditor
						scope="domain"
						domainName={formBaseDomain}
						{groups}
						{edges}
						effectiveSummary={editingService?.effective_sovereignty ?? null}
						idPrefix="tor-sov"
						bind:policy={formSovereignty}
						bind:groupId={formSovereigntyGroupId}
						bind:forceEmptyFleet={formForceEmptyFleet}
						bind:zeroCompliantBlocked={formZeroCompliantBlocked}
					/>
				{/key}
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={closeSlideOver}>
			Cancel
		</button>
		<button
			type="submit"
			form="onion-service-form"
			class="btn btn-primary"
			disabled={saving || (formZeroCompliantBlocked && !formForceEmptyFleet)}
		>
			{saving ? 'Saving…' : editingService ? 'Save Onion Service' : 'Create Onion Service'}
		</button>
	{/snippet}
</SlideOver>
