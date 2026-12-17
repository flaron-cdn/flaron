<script lang="ts">
	import { onMount, untrack } from 'svelte';
	import {
		Plus,
		Save,
		Trash2,
		Pencil,
		Sparkles,
		Info,
		AlertTriangle,
		ArrowRight,
		Activity,
		Layers,
		ExternalLink
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		DirtyGuard,
		DurationInput,
		FilterableSelect,
		Modal,
		SovereigntyPolicyEditor,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SelectOption } from '$lib/components';
	import type {
		DNSPool,
		DNSRecord,
		DNSRRLConfig,
		DNSZone,
		EdgeNode,
		EdgeSovereigntyPolicy,
		GeoRoutingRule,
		GeoTarget,
		NameserverGroup,
		SovereigntyPolicyGroup,
		TriState
	} from '$lib/types';

	export interface CreateRecordTrigger {
		nonce: number;
		type?: string;
		poolName?: string;
	}

	interface Props {
		zone: DNSZone;
		records: DNSRecord[];
		pools: DNSPool[];
		nsGroups: NameserverGroup[];
		edges: EdgeNode[];
		openCreateRequest?: CreateRecordTrigger | null;
		onConsumeCreateRequest?: () => void;
		onReload: () => Promise<void>;
		onZoneUpdated: (updated: DNSZone) => void;
		onSwitchTab?: (tabId: 'records' | 'pools' | 'transfers' | 'dnssec' | 'tokens') => void;
		onDirtyChange?: (dirty: boolean) => void;
	}

	let {
		zone,
		records,
		pools,
		nsGroups,
		edges,
		openCreateRequest = null,
		onConsumeCreateRequest,
		onReload,
		onZoneUpdated,
		onSwitchTab,
		onDirtyChange
	}: Props = $props();

	type RecordRow = DNSRecord & Record<string, unknown> & { _rowKey: string };

	interface EditableGeoTarget {
		_id: number;
		datacenter: string;
		ipsText: string;
		continentsText: string;
		countriesText: string;
	}

	interface EditableZoneGeoRule extends GeoRoutingRule {
		_id: number;
	}

	interface EditableSvcbParam {
		_id: number;
		key: string;
		value: string;
	}

	let nextRowId = 1;
	function uid(): number {
		return nextRowId++;
	}

	// Common-first order per Stage-1 UX guardrails (#454)
	const RECORD_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'A', label: 'A — IPv4 Address', description: 'Points hostname to an IPv4 address (e.g. 192.0.2.10)', group: 'Common' },
		{ value: 'AAAA', label: 'AAAA — IPv6 Address', description: 'Points hostname to an IPv6 address (e.g. 2001:db8::10)', group: 'Common' },
		{ value: 'CNAME', label: 'CNAME — Canonical Alias', description: 'Aliases a subdomain to another canonical hostname', group: 'Common' },
		{ value: 'ALIAS', label: 'ALIAS — Flattened Apex Alias', description: 'Resolves target FQDN into live A/AAAA at @ or any owner alongside MX/TXT', group: 'Common' },
		{ value: 'MX', label: 'MX — Mail Server', description: 'Routes incoming email with priority and exchange hostname', group: 'Common' },
		{ value: 'TXT', label: 'TXT — Text / SPF / Verification', description: 'Text payload for SPF, DKIM, DMARC, or domain verification', group: 'Common' },
		{ value: 'DYNA', label: 'DYNA — Geo-Routed Smart Record', description: 'Answers with the nearest healthy edge node using Geo-Routing policy', group: 'Smart & Failover' },
		{ value: 'POOL', label: 'POOL — Failover / Weighted Pool', description: 'Routes answers across a health-checked multi-IP DNSPool', group: 'Smart & Failover' },
		{ value: 'CAA', label: 'CAA — Certificate Authority Auth', description: 'Restricts which Certificate Authorities may issue TLS certificates', group: 'Security & Modern' },
		{ value: 'HTTPS', label: 'HTTPS — HTTPS Service Binding', description: 'Publishes HTTP/3 ALPN, IP hints, and ECH parameters for HTTPS', group: 'Security & Modern' },
		{ value: 'SVCB', label: 'SVCB — Service Binding', description: 'General service binding parameters for non-HTTPS protocols', group: 'Security & Modern' },
		{ value: 'TLSA', label: 'TLSA — DANE Certificate Pin', description: 'Associates a TLS certificate or public key with a port/protocol', group: 'Security & Modern' },
		{ value: 'SSHFP', label: 'SSHFP — SSH Host Key Fingerprint', description: 'Publishes SSH host public key fingerprints verified via DNSSEC', group: 'Security & Modern' },
		{ value: 'SRV', label: 'SRV — Service Locator', description: 'Specifies host, port, priority, and weight for a service', group: 'Delegation & Other' },
		{ value: 'NS', label: 'NS — Subzone Nameserver', description: 'Delegates a subdomain to external authoritative nameservers', group: 'Delegation & Other' },
		{ value: 'PTR', label: 'PTR — Reverse DNS Pointer', description: 'Maps a reverse-DNS IP name back to a canonical hostname', group: 'Delegation & Other' }
	];

	const CAA_FLAGS_OPTIONS: SelectOption[] = [
		{ value: '0', label: '0 — Non-critical (Standard)', description: 'Standard CAA property flag used by most CAs' },
		{ value: '128', label: '128 — Critical', description: 'CAs must understand this tag or refuse issuance' }
	];

	const CAA_TAG_OPTIONS: SelectOption[] = [
		{ value: 'issue', label: 'issue — Authorize Single-Host CA', description: 'Allow a CA to issue certificates for this domain' },
		{ value: 'issuewild', label: 'issuewild — Authorize Wildcard CA', description: 'Allow a CA to issue wildcard (*.example.com) certificates' },
		{ value: 'iodef', label: 'iodef — Violation Report URL/Email', description: 'mailto: or https:// endpoint for policy violation reports' },
		{ value: 'contactemail', label: 'contactemail — Contact Email', description: 'Domain contact email address for CA validation' },
		{ value: 'contactphone', label: 'contactphone — Contact Phone', description: 'Domain contact phone number for CA validation' }
	];

	const CAA_QUICK_CHIPS = [
		{ label: "Let's Encrypt", value: 'letsencrypt.org' },
		{ label: 'Google Trust', value: 'pki.goog' },
		{ label: 'DigiCert', value: 'digicert.com' },
		{ label: 'Forbid All (;)', value: ';' }
	];

	const TLSA_USAGE_OPTIONS: SelectOption[] = [
		{ value: '3', label: '3 — DANE-EE (Recommended)', description: 'Domain-issued end-entity certificate match without CA chain check' },
		{ value: '2', label: '2 — DANE-TA', description: 'Trust anchor assertion (private/pinned CA)' },
		{ value: '1', label: '1 — PKIX-EE', description: 'Service certificate constraint with PKIX chain validation' },
		{ value: '0', label: '0 — PKIX-TA', description: 'CA constraint with PKIX chain validation' }
	];

	const TLSA_SELECTOR_OPTIONS: SelectOption[] = [
		{ value: '1', label: '1 — SPKI (Recommended)', description: 'SubjectPublicKeyInfo (survives cert renewal with same key)' },
		{ value: '0', label: '0 — Full Certificate', description: 'Full DER-encoded X.509 certificate' }
	];

	const TLSA_MATCHING_OPTIONS: SelectOption[] = [
		{ value: '1', label: '1 — SHA-256 (Recommended)', description: 'SHA-256 hash of selected data (64 hex chars)' },
		{ value: '2', label: '2 — SHA-512', description: 'SHA-512 hash of selected data (128 hex chars)' },
		{ value: '0', label: '0 — Exact Match', description: 'Full unhashed binary hex content' }
	];

	const SSHFP_ALGO_OPTIONS: SelectOption[] = [
		{ value: '4', label: '4 — Ed25519 (Recommended)', description: 'Ed25519 SSH host key' },
		{ value: '3', label: '3 — ECDSA', description: 'ECDSA SSH host key' },
		{ value: '1', label: '1 — RSA', description: 'RSA SSH host key' },
		{ value: '6', label: '6 — Ed448', description: 'Ed448 SSH host key' },
		{ value: '2', label: '2 — DSA (Legacy)', description: 'Legacy DSA key' }
	];

	const SSHFP_FPTYPE_OPTIONS: SelectOption[] = [
		{ value: '2', label: '2 — SHA-256 (Recommended)', description: 'SHA-256 fingerprint (64 hex chars)' },
		{ value: '1', label: '1 — SHA-1 (Legacy)', description: 'Legacy SHA-1 fingerprint (40 hex chars)' }
	];

	const CONTINENT_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Any Continent' },
		{ value: 'AF', label: 'Africa', badge: 'AF' },
		{ value: 'AN', label: 'Antarctica', badge: 'AN' },
		{ value: 'AS', label: 'Asia', badge: 'AS' },
		{ value: 'EU', label: 'Europe', badge: 'EU' },
		{ value: 'NA', label: 'North America', badge: 'NA' },
		{ value: 'OC', label: 'Oceania', badge: 'OC' },
		{ value: 'SA', label: 'South America', badge: 'SA' }
	];

	const ZONE_RRL_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit Cluster Default', description: 'Follow the global RRL setting configured on the DNS overview page' },
		{ value: 'enabled', label: 'Enabled (Zone Override)', description: 'Force DNS Response Rate Limiting on for this zone with custom limits' },
		{ value: 'disabled', label: 'Disabled (Exempt Zone)', description: 'Disable RRL for this zone even if cluster-wide RRL is enabled' }
	];

	// Derived table rows
	let recordRows = $derived<RecordRow[]>(
		(records ?? []).map((r, idx) => ({
			...r,
			_rowKey: `${r.name}|${r.type}|${r.id || ''}|${idx}`
		}))
	);

	let poolByName = $derived(new Map(pools.map((p) => [p.name, p])));

	let poolOptions = $derived<SelectOption[]>(
		pools.map((p) => {
			const h = p.health;
			const healthText =
				h && h.total_count > 0
					? `${h.healthy_count}/${h.total_count} healthy`
					: `${p.endpoints?.length ?? 0} endpoint${(p.endpoints?.length ?? 0) === 1 ? '' : 's'}`;
			return {
				value: p.name,
				label: p.name,
				description: [p.description, `${p.strategy} · ${healthText}`].filter(Boolean).join(' — '),
				badge: p.strategy
			};
		})
	);

	let datacenterOptions = $derived<SelectOption[]>([
		{ value: '', label: 'Inherit Global Default' },
		...edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: [e.location, e.country, e.continent].filter(Boolean).join(' · ') || undefined
		}))
	]);

	let nsGroupOptions = $derived<SelectOption[]>([
		{ value: '', label: 'None (use custom nameservers)' },
		...nsGroups.map((g) => ({
			value: g.name,
			label: g.name,
			description: g.nameservers.join(', '),
			badge: `${g.nameservers.length} NS`
		}))
	]);

	// --- Zone Settings (collapsed below Records table) ---
	let zoneSettingsOpen = $state(false);
	let savingZone = $state(false);
	let primaryNs = $state('');
	let adminEmail = $state('');
	let refresh = $state(3600);
	let retry = $state(900);
	let expire = $state(1209600);
	let minTtl = $state(300);
	let defaultTtl = $state(0);
	let defaultDatacenter = $state('');
	let cnameFlattening = $state(false);
	let geoOverrideEnabled = $state(false);
	let geoOverrideDefaultDc = $state('');
	let geoOverrideRules = $state<EditableZoneGeoRule[]>([]);
	let nsGroup = $state('');
	let nameserversText = $state('');

	// Per-zone RRL override
	let rrlMode = $state<TriState>('');
	let rrlRps = $state(50);
	let rrlEps = $state(25);
	let rrlWindow = $state(5);
	let rrlSlipRatio = $state(2);
	let rrlV4Prefix = $state(24);
	let rrlV6Prefix = $state(56);
	let rrlExemptText = $state('');

	// Per-zone Edge Sovereignty override
	let sovGroups = $state<SovereigntyPolicyGroup[]>([]);
	let sovPolicy = $state<EdgeSovereigntyPolicy | null>(null);
	let sovGroupId = $state('');
	let sovForceEmpty = $state(false);
	let sovZeroBlocked = $state(false);

	let zoneInitialSnapshot = $state('');

	onMount(async () => {
		try {
			const res = await api.get<SovereigntyPolicyGroup[]>('/api/v1/sovereignty/groups');
			sovGroups = Array.isArray(res) ? res : [];
		} catch {
			sovGroups = [];
		}
	});

	function buildRrlOverridePayload(): DNSRRLConfig | null {
		if (!rrlMode) return null;
		if (rrlMode === 'disabled') {
			return { enabled: 'disabled' };
		}
		return {
			enabled: 'enabled',
			responses_per_second: Math.max(0, Number(rrlRps) || 0),
			errors_per_second: Math.max(0, Number(rrlEps) || 0),
			window_seconds: Math.max(1, Number(rrlWindow) || 5),
			slip_ratio: Math.max(0, Number(rrlSlipRatio) || 0),
			ipv4_prefix_len: Math.min(32, Math.max(8, Number(rrlV4Prefix) || 24)),
			ipv6_prefix_len: Math.min(128, Math.max(16, Number(rrlV6Prefix) || 56)),
			exempt_cidrs: splitLinesOrCommas(rrlExemptText)
		};
	}

	function buildZonePayload() {
		const payload: Record<string, unknown> = {
			primary_ns: primaryNs.trim(),
			admin_email: adminEmail.trim(),
			refresh: Number(refresh) || 0,
			retry: Number(retry) || 0,
			expire: Number(expire) || 0,
			min_ttl: Number(minTtl) || 0,
			default_ttl: Math.max(0, Number(defaultTtl) || 0),
			default_datacenter: defaultDatacenter.trim(),
			cname_flattening: cnameFlattening,
			geo_routing_override: geoOverrideEnabled
				? {
						default_datacenter: geoOverrideDefaultDc.trim() || defaultDatacenter.trim(),
						rules: geoOverrideRules
							.filter((r) => r.datacenter.trim() !== '')
							.map((r, idx) => ({
								continent: (r.continent ?? '').trim().toUpperCase(),
								country: (r.country ?? '').trim().toUpperCase(),
								datacenter: r.datacenter.trim(),
								priority: Number(r.priority) || (idx + 1) * 10
							}))
					}
				: null,
			nameserver_group: nsGroup.trim(),
			nameservers: nsGroup.trim() ? [] : splitLinesOrCommas(nameserversText),
			rrl_override: buildRrlOverridePayload()
		};
		if (authStore.isAdmin) {
			payload.sovereignty_group_id = sovGroupId.trim();
			payload.sovereignty = sovGroupId.trim()
				? null
				: sovPolicy && sovPolicy.mode
					? sovPolicy
					: null;
			if (sovForceEmpty) {
				payload.force_empty_fleet = true;
			}
		}
		return payload;
	}

	function zoneSnapshot(): string {
		return JSON.stringify(buildZonePayload());
	}

	function hydrateZone(z: DNSZone) {
		primaryNs = z.primary_ns ?? '';
		adminEmail = z.admin_email ?? '';
		refresh = z.refresh ?? 3600;
		retry = z.retry ?? 900;
		expire = z.expire ?? 1209600;
		minTtl = z.min_ttl ?? 300;
		defaultTtl = z.default_ttl ?? 0;
		defaultDatacenter = z.default_datacenter ?? '';
		cnameFlattening = Boolean(z.cname_flattening);
		if (
			z.geo_routing_override &&
			((z.geo_routing_override.rules?.length ?? 0) > 0 || z.geo_routing_override.default_datacenter)
		) {
			geoOverrideEnabled = true;
			geoOverrideDefaultDc = z.geo_routing_override.default_datacenter ?? '';
			geoOverrideRules = (z.geo_routing_override.rules ?? []).map((r) => ({
				_id: uid(),
				continent: r.continent ?? '',
				country: r.country ?? '',
				datacenter: r.datacenter ?? '',
				priority: r.priority ?? 10
			}));
		} else {
			geoOverrideEnabled = false;
			geoOverrideDefaultDc = '';
			geoOverrideRules = [];
		}
		nsGroup = z.nameserver_group ?? '';
		nameserversText = joinLines(z.nameservers);

		const rrl = z.rrl_override;
		rrlMode = (rrl?.enabled ?? '') as TriState;
		rrlRps = rrl?.responses_per_second ?? 50;
		rrlEps = rrl?.errors_per_second ?? 25;
		rrlWindow = rrl?.window_seconds ?? 5;
		rrlSlipRatio = rrl?.slip_ratio ?? 2;
		rrlV4Prefix = rrl?.ipv4_prefix_len ?? 24;
		rrlV6Prefix = rrl?.ipv6_prefix_len ?? 56;
		rrlExemptText = joinLines(rrl?.exempt_cidrs);

		sovGroupId = z.sovereignty_group_id ?? '';
		sovPolicy = z.sovereignty?.mode
			? {
					mode: z.sovereignty.mode,
					countries: [...(z.sovereignty.countries ?? [])],
					continents: [...(z.sovereignty.continents ?? [])],
					node_ids: [...(z.sovereignty.node_ids ?? [])],
					strict_cert_residency: Boolean(z.sovereignty.strict_cert_residency),
					strict_cache_residency: Boolean(z.sovereignty.strict_cache_residency),
					blocked_http_status: z.sovereignty.blocked_http_status || 451,
					fail_closed_unknown_geo: z.sovereignty.fail_closed_unknown_geo !== false
				}
			: null;
		sovForceEmpty = false;

		zoneInitialSnapshot = zoneSnapshot();
	}

	let zoneDirty = $derived(zoneInitialSnapshot !== '' && zoneSnapshot() !== zoneInitialSnapshot);

	$effect(() => {
		onDirtyChange?.(zoneDirty);
	});

	let lastHydratedZoneKey = $state('');
	$effect(() => {
		const z = zone;
		const key = `${z.zone}|${z.serial ?? ''}|${z.cname_flattening ? 1 : 0}|${z.nameserver_group ?? ''}|${JSON.stringify(z.rrl_override ?? null)}|${z.sovereignty_group_id ?? ''}|${JSON.stringify(z.sovereignty ?? null)}`;
		untrack(() => {
			if (!zoneDirty || lastHydratedZoneKey === '' || !lastHydratedZoneKey.startsWith(`${z.zone}|`)) {
				hydrateZone(z);
				lastHydratedZoneKey = key;
			}
		});
	});

	function addZoneGeoRule() {
		const nextPriority = (geoOverrideRules.length + 1) * 10;
		geoOverrideRules = [
			...geoOverrideRules,
			{
				_id: uid(),
				continent: '',
				country: '',
				datacenter: edges[0]?.id ?? '',
				priority: nextPriority
			}
		];
	}

	function removeZoneGeoRule(id: number) {
		geoOverrideRules = geoOverrideRules.filter((r) => r._id !== id);
	}

	async function handleSaveZone() {
		if (authStore.isAdmin && sovZeroBlocked) {
			toastStore.error('Check the force-save confirmation to save a sovereignty policy with 0 compliant PoPs.');
			return;
		}
		savingZone = true;
		try {
			const updated = await api.patch<DNSZone>(
				`/api/v1/dns/zones/${enc(zone.zone)}`,
				buildZonePayload()
			);
			hydrateZone(updated);
			onZoneUpdated(updated);
			toastStore.success(`Zone "${zone.zone}" settings saved.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update zone settings');
		} finally {
			savingZone = false;
		}
	}

	let zoneSettingsSummary = $derived.by(() => {
		const parts: string[] = [];
		parts.push(
			nsGroup
				? `NS Group: ${nsGroup}`
				: `${splitLinesOrCommas(nameserversText).length} custom NS`
		);
		if (cnameFlattening) parts.push('CNAME Flatten');
		if (defaultTtl > 0) parts.push(`TTL ${defaultTtl}s`);
		if (geoOverrideEnabled) parts.push(`Geo Override (${geoOverrideRules.length})`);
		else if (defaultDatacenter) parts.push(`DC: ${defaultDatacenter}`);
		if (rrlMode === 'enabled') parts.push(`RRL ${rrlRps}/s`);
		else if (rrlMode === 'disabled') parts.push('RRL Exempt');
		if (sovGroupId) parts.push(`Sovereignty: ${sovGroupId}`);
		else if (sovPolicy?.mode && sovPolicy.mode !== 'unrestricted') {
			parts.push(`Sovereignty: ${sovPolicy.mode}`);
		} else if (sovPolicy?.mode === 'unrestricted') {
			parts.push('Sovereignty: Unrestricted');
		}
		return parts.join(' · ');
	});

	// --- Record Create / Edit Modal ---
	let recModalOpen = $state(false);
	let editingRecord = $state<RecordRow | null>(null);
	let savingRecord = $state(false);
	let recError = $state('');

	let recName = $state('@');
	let recType = $state<string>('A');
	let recTtl = $state(300);
	let recValue = $state('');
	let recPriority = $state(10);
	let recExchange = $state('');
	let recWeight = $state(10);
	let recPort = $state(443);
	let recTarget = $state('');

	// DYNA
	let recDynaMode = $state<'auto' | 'custom'>('auto');
	let recDynaTargets = $state<EditableGeoTarget[]>([]);
	let recDynaFallback = $state('');

	// CAA
	let recCaaFlags = $state('0');
	let recCaaTag = $state('issue');
	let recCaaValue = $state('');

	// HTTPS / SVCB
	let recSvcbPriority = $state(1);
	let recSvcbTarget = $state('.');
	let recSvcbParams = $state<EditableSvcbParam[]>([]);

	// TLSA
	let recTlsaUsage = $state('3');
	let recTlsaSelector = $state('1');
	let recTlsaMatching = $state('1');
	let recTlsaCert = $state('');

	// SSHFP
	let recSshfpAlgo = $state('4');
	let recSshfpFpType = $state('2');
	let recSshfpFingerprint = $state('');

	function resetTypeSpecificFields(nextType: string) {
		recError = '';
		recValue = '';
		recPriority = 10;
		recExchange = '';
		recWeight = 10;
		recPort = 443;
		recTarget = '';
		recDynaMode = 'auto';
		recDynaTargets = [
			{ _id: uid(), datacenter: 'us-east', ipsText: '', continentsText: 'NA', countriesText: '' }
		];
		recDynaFallback = '';
		recCaaFlags = '0';
		recCaaTag = 'issue';
		recCaaValue = '';
		recSvcbPriority = 1;
		recSvcbTarget = '.';
		recSvcbParams = nextType === 'HTTPS' ? [{ _id: uid(), key: 'alpn', value: 'h3,h2' }] : [];
		recTlsaUsage = '3';
		recTlsaSelector = '1';
		recTlsaMatching = '1';
		recTlsaCert = '';
		recSshfpAlgo = '4';
		recSshfpFpType = '2';
		recSshfpFingerprint = '';
	}

	function handleRecordTypeChange(nextType: string) {
		if (!editingRecord) {
			resetTypeSpecificFields(nextType);
		}
	}

	function switchApexCnameToAlias() {
		const preservedTarget = recValue;
		recType = 'ALIAS';
		resetTypeSpecificFields('ALIAS');
		recValue = preservedTarget;
	}

	function openCreateRecord(initialType = 'A', initialPoolName = '') {
		editingRecord = null;
		recName = '@';
		recType = initialType;
		recTtl = zone.default_ttl || zone.min_ttl || 300;
		resetTypeSpecificFields(initialType);
		if (initialType === 'POOL' && initialPoolName) {
			recValue = initialPoolName;
		}
		recModalOpen = true;
	}

	let lastTriggerNonce = $state(0);
	$effect(() => {
		const req = openCreateRequest;
		if (req && req.nonce !== lastTriggerNonce) {
			untrack(() => {
				lastTriggerNonce = req.nonce;
				openCreateRecord(req.type ?? 'A', req.poolName ?? '');
				onConsumeCreateRequest?.();
			});
		}
	});

	function openEditRecord(r: RecordRow) {
		editingRecord = r;
		resetTypeSpecificFields(r.type);
		recName = r.name;
		recType = r.type;
		recTtl = r.ttl ?? 300;
		recValue = r.value ?? '';
		recPriority = r.priority ?? 10;
		recExchange = r.exchange ?? '';
		recWeight = r.weight ?? 0;
		recPort = r.port ?? 443;
		recTarget = r.target ?? '';

		if (r.type === 'DYNA') {
			recDynaMode = isAutoManagedDyna(r) ? 'auto' : 'custom';
			recDynaTargets = (r.dyna?.targets ?? []).map((t: GeoTarget) => ({
				_id: uid(),
				datacenter: t.datacenter ?? '',
				ipsText: (t.ips ?? []).join(', '),
				continentsText: (t.continents ?? []).join(', '),
				countriesText: (t.countries ?? []).join(', ')
			}));
			if (recDynaTargets.length === 0) {
				recDynaTargets = [
					{ _id: uid(), datacenter: '', ipsText: '', continentsText: '', countriesText: '' }
				];
			}
			recDynaFallback = joinLines(r.dyna?.fallback_ips);
		} else if (r.type === 'CAA' && r.caa) {
			recCaaFlags = String(r.caa.flags ?? 0);
			recCaaTag = r.caa.tag || 'issue';
			recCaaValue = r.caa.value ?? '';
		} else if ((r.type === 'HTTPS' || r.type === 'SVCB') && r.svcb) {
			recSvcbPriority = r.svcb.priority ?? 1;
			recSvcbTarget = r.svcb.target || '.';
			recSvcbParams = Object.entries(r.svcb.params ?? {}).map(([k, v]) => ({
				_id: uid(),
				key: k,
				value: v
			}));
		} else if (r.type === 'TLSA' && r.tlsa) {
			recTlsaUsage = String(r.tlsa.usage ?? 3);
			recTlsaSelector = String(r.tlsa.selector ?? 1);
			recTlsaMatching = String(r.tlsa.matching_type ?? 1);
			recTlsaCert = r.tlsa.certificate ?? '';
		} else if (r.type === 'SSHFP' && r.sshfp) {
			recSshfpAlgo = String(r.sshfp.algorithm ?? 4);
			recSshfpFpType = String(r.sshfp.fp_type ?? 2);
			recSshfpFingerprint = r.sshfp.fingerprint ?? '';
		}
		recModalOpen = true;
	}

	function addDynaTarget() {
		recDynaTargets = [
			...recDynaTargets,
			{ _id: uid(), datacenter: '', ipsText: '', continentsText: '', countriesText: '' }
		];
	}

	function removeDynaTarget(id: number) {
		recDynaTargets = recDynaTargets.filter((t) => t._id !== id);
	}

	function addSvcbParam(key = '', value = '') {
		const existing = key ? recSvcbParams.find((p) => p.key.trim().toLowerCase() === key.toLowerCase()) : null;
		if (existing) {
			existing.value = value;
			recSvcbParams = [...recSvcbParams];
			return;
		}
		recSvcbParams = [...recSvcbParams, { _id: uid(), key, value }];
	}

	function removeSvcbParam(id: number) {
		recSvcbParams = recSvcbParams.filter((p) => p._id !== id);
	}

	function buildRecordPayload(): Record<string, unknown> {
		const base: Record<string, unknown> = {
			name: recName.trim() || '@',
			type: recType,
			ttl: Number(recTtl) || 300
		};
		if (recType === 'MX') {
			base.priority = Number(recPriority) || 0;
			base.exchange = recExchange.trim();
		} else if (recType === 'SRV') {
			base.priority = Number(recPriority) || 0;
			base.weight = Number(recWeight) || 0;
			base.port = Number(recPort) || 0;
			base.target = recTarget.trim();
		} else if (recType === 'DYNA') {
			if (recDynaMode === 'auto') {
				base.dyna = { targets: [], fallback_ips: [] };
			} else {
				base.dyna = {
					targets: recDynaTargets
						.filter((t) => t.datacenter.trim() !== '' || splitLinesOrCommas(t.ipsText).length > 0)
						.map((t) => ({
							datacenter: t.datacenter.trim(),
							ips: splitLinesOrCommas(t.ipsText),
							continents: splitLinesOrCommas(t.continentsText).map((s) => s.toUpperCase()),
							countries: splitLinesOrCommas(t.countriesText).map((s) => s.toUpperCase())
						})),
					fallback_ips: splitLinesOrCommas(recDynaFallback)
				};
			}
		} else if (recType === 'CAA') {
			base.caa = {
				flags: Number(recCaaFlags) || 0,
				tag: recCaaTag.trim() || 'issue',
				value: recCaaValue.trim()
			};
		} else if (recType === 'HTTPS' || recType === 'SVCB') {
			const priority = Math.max(0, Number(recSvcbPriority) || 0);
			const params: Record<string, string> = {};
			if (priority > 0) {
				for (const p of recSvcbParams) {
					const k = p.key.trim();
					if (k) params[k] = p.value.trim();
				}
			}
			base.svcb = {
				priority,
				target: recSvcbTarget.trim() || '.',
				params
			};
		} else if (recType === 'TLSA') {
			base.tlsa = {
				usage: Number(recTlsaUsage) || 0,
				selector: Number(recTlsaSelector) || 0,
				matching_type: Number(recTlsaMatching) || 0,
				certificate: recTlsaCert.replace(/\s+/g, '').toLowerCase()
			};
		} else if (recType === 'SSHFP') {
			base.sshfp = {
				algorithm: Number(recSshfpAlgo) || 0,
				fp_type: Number(recSshfpFpType) || 0,
				fingerprint: recSshfpFingerprint.replace(/\s+/g, '').toLowerCase()
			};
		} else {
			base.value = recValue.trim();
		}
		return base;
	}

	function serializeOriginalRecord(r: RecordRow): Record<string, unknown> {
		const out: Record<string, unknown> = {
			name: r.name,
			type: r.type,
			ttl: r.ttl
		};
		if (r.type === 'MX') {
			out.priority = r.priority ?? 0;
			out.exchange = r.exchange ?? '';
		} else if (r.type === 'SRV') {
			out.priority = r.priority ?? 0;
			out.weight = r.weight ?? 0;
			out.port = r.port ?? 0;
			out.target = r.target ?? '';
		} else if (r.type === 'DYNA') {
			out.dyna = r.dyna;
		} else if (r.type === 'CAA' && r.caa) {
			out.caa = r.caa;
		} else if ((r.type === 'HTTPS' || r.type === 'SVCB') && r.svcb) {
			out.svcb = r.svcb;
		} else if (r.type === 'TLSA' && r.tlsa) {
			out.tlsa = r.tlsa;
		} else if (r.type === 'SSHFP' && r.sshfp) {
			out.sshfp = r.sshfp;
		} else {
			out.value = r.value ?? '';
		}
		return out;
	}

	async function handleSaveRecord(e: SubmitEvent) {
		e.preventDefault();
		recError = '';
		const payload = buildRecordPayload();

		if (recType === 'MX' && !recExchange.trim()) {
			recError = 'MX exchange hostname is required.';
			return;
		}
		if (recType === 'SRV' && !recTarget.trim()) {
			recError = 'SRV target hostname is required.';
			return;
		}
		if (recType === 'CAA' && !recCaaValue.trim()) {
			recError = 'CAA value is required (e.g. letsencrypt.org or ;).';
			return;
		}
		if ((recType === 'HTTPS' || recType === 'SVCB') && !recSvcbTarget.trim()) {
			recError = 'Target hostname is required (use "." for current host).';
			return;
		}
		if (recType === 'TLSA' && !recTlsaCert.replace(/\s+/g, '')) {
			recError = 'TLSA hex certificate association data is required.';
			return;
		}
		if (recType === 'SSHFP' && !recSshfpFingerprint.replace(/\s+/g, '')) {
			recError = 'SSHFP hex fingerprint is required.';
			return;
		}
		if (recType === 'POOL' && !recValue.trim()) {
			recError = 'Select a failover pool to bind.';
			return;
		}
		if (
			!['MX', 'SRV', 'DYNA', 'CAA', 'HTTPS', 'SVCB', 'TLSA', 'SSHFP', 'POOL'].includes(recType) &&
			!recValue.trim()
		) {
			recError = `Record value is required for ${recType}.`;
			return;
		}

		savingRecord = true;
		try {
			if (editingRecord) {
				await api.put(
					`/api/v1/dns/zones/${enc(zone.zone)}/records/${enc(editingRecord.name)}/${enc(editingRecord.type)}`,
					{
						...payload,
						match_id: editingRecord.id,
						old_record: serializeOriginalRecord(editingRecord)
					}
				);
				toastStore.success(`Updated ${recType} record for ${recName}.`);
			} else {
				await api.post(`/api/v1/dns/zones/${enc(zone.zone)}/records`, payload);
				toastStore.success(`Created ${recType} record for ${recName}.`);
			}
			recModalOpen = false;
			await onReload();
		} catch (err) {
			recError = err instanceof ApiError ? err.message : 'Failed to save DNS record';
		} finally {
			savingRecord = false;
		}
	}

	async function handleDeleteRecord(r: RecordRow) {
		const summary = formatRdata(r);
		const ok = await confirmStore.ask({
			title: `Delete ${r.type} record "${r.name}"?`,
			message: `Only this specific record (${summary}) will be deleted; sibling records with the same name and type are preserved.`,
			confirmLabel: 'Delete Record',
			danger: true
		});
		if (!ok) return;

		try {
			const qs = r.id ? `?id=${enc(r.id)}` : '';
			await api.del(
				`/api/v1/dns/zones/${enc(zone.zone)}/records/${enc(r.name)}/${enc(r.type)}${qs}`
			);
			toastStore.success(`Deleted ${r.type} record "${r.name}".`);
			await onReload();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete record');
		}
	}

	function isAutoManagedDyna(r: RecordRow): boolean {
		if (r.type !== 'DYNA') return false;
		if (r.auto_managed !== undefined) return Boolean(r.auto_managed);
		return (r.dyna?.targets?.length ?? 0) === 0 && (r.dyna?.fallback_ips?.length ?? 0) === 0;
	}

	function formatRdata(r: RecordRow): string {
		if (r.type === 'MX') return `${r.priority ?? 0} ${r.exchange ?? ''}`;
		if (r.type === 'SRV') {
			return `${r.priority ?? 0} ${r.weight ?? 0} ${r.port ?? 0} ${r.target ?? ''}`;
		}
		if (r.type === 'DYNA') {
			if (isAutoManagedDyna(r)) return 'Automatic nearest healthy edge node';
			const tCount = r.dyna?.targets?.length ?? 0;
			const fCount = r.dyna?.fallback_ips?.length ?? 0;
			const dcs = (r.dyna?.targets ?? []).map((t) => t.datacenter).filter(Boolean).join(', ');
			return `${tCount} geo target(s)${dcs ? ` [${dcs}]` : ''} · ${fCount} fallback IP(s)`;
		}
		if (r.type === 'CAA' && r.caa) {
			return `${r.caa.flags} ${r.caa.tag} "${r.caa.value}"`;
		}
		if ((r.type === 'HTTPS' || r.type === 'SVCB') && r.svcb) {
			const paramsStr = Object.entries(r.svcb.params ?? {})
				.map(([k, v]) => (v ? `${k}="${v}"` : k))
				.join(' ');
			return `${r.svcb.priority} ${r.svcb.target}${paramsStr ? ` ${paramsStr}` : ''}`;
		}
		if (r.type === 'TLSA' && r.tlsa) {
			const cert = r.tlsa.certificate ?? '';
			const preview = cert.length > 24 ? `${cert.slice(0, 24)}…` : cert;
			return `${r.tlsa.usage} ${r.tlsa.selector} ${r.tlsa.matching_type} ${preview}`;
		}
		if (r.type === 'SSHFP' && r.sshfp) {
			const fp = r.sshfp.fingerprint ?? '';
			const preview = fp.length > 24 ? `${fp.slice(0, 24)}…` : fp;
			return `${r.sshfp.algorithm} ${r.sshfp.fp_type} ${preview}`;
		}
		return r.value ?? '';
	}

	let showApexCnameNudge = $derived(
		recType === 'CNAME' && (recName.trim() === '@' || recName.trim() === '')
	);

	const columns: ColumnDef<RecordRow>[] = [
		{ key: 'name', label: 'Name', sortable: true },
		{ key: 'type', label: 'Type', sortable: true },
		{ key: 'value', label: 'Value / Target', sortValue: (r) => formatRdata(r) },
		{ key: 'ttl', label: 'TTL', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	// 5 grouped type facet chips per Stage-1 UX guardrails (#454)
	const facets: FacetChip<RecordRow>[] = [
		{
			id: 'web',
			label: 'Web (A/AAAA/CNAME/ALIAS)',
			predicate: (r) => ['A', 'AAAA', 'CNAME', 'ALIAS'].includes(r.type)
		},
		{
			id: 'smart',
			label: 'Smart (DYNA/POOL)',
			predicate: (r) => ['DYNA', 'POOL'].includes(r.type)
		},
		{
			id: 'mail',
			label: 'Mail (MX/TXT)',
			predicate: (r) => ['MX', 'TXT'].includes(r.type)
		},
		{
			id: 'security',
			label: 'Security & TLS (CAA/HTTPS/SVCB/TLSA/SSHFP)',
			predicate: (r) => ['CAA', 'HTTPS', 'SVCB', 'TLSA', 'SSHFP'].includes(r.type)
		},
		{
			id: 'delegation',
			label: 'Delegation (NS/SRV/PTR)',
			predicate: (r) => ['NS', 'SRV', 'PTR'].includes(r.type)
		}
	];
</script>

<div class="space-y-6">
	{#if zone.secondary?.enabled}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--bg-raised); border-color: var(--accent-text);"
			role="status"
		>
			<div class="flex items-start gap-2.5">
				<Info class="mt-0.5 h-4 w-4 shrink-0" style="color: var(--accent-text);" />
				<div>
					<p class="font-semibold" style="color: var(--text-primary);">
						Inbound Secondary Zone — Records Mirrored from Primary
					</p>
					<p class="mt-0.5" style="color: var(--text-muted);">
						This zone pulls records via AXFR/IXFR from
						<span class="font-mono">{(zone.secondary.primary_servers ?? []).join(', ') || 'configured primary'}</span>.
						Manual edits here may be overwritten on the next sync.
					</p>
				</div>
			</div>
			{#if onSwitchTab}
				<button
					type="button"
					class="btn btn-sm btn-secondary shrink-0"
					onclick={() => onSwitchTab('transfers')}
				>
					<span>Manage Sync</span>
					<ArrowRight class="h-3.5 w-3.5" />
				</button>
			{/if}
		</div>
	{/if}

	<DataTable
		rows={recordRows}
		{columns}
		{facets}
		rowKey={(r) => r._rowKey}
		defaultSort="name"
		searchPlaceholder="Filter records by name, type, IP, pool, exchange, or target…"
		searchText={(r) => [r.name, r.type, formatRdata(r), r.value ?? ''].join(' ')}
		emptyTitle="No DNS records in this zone"
		emptyDescription="Add A, AAAA, CNAME, ALIAS, MX, TXT, CAA, HTTPS, SVCB, SRV, TLSA, SSHFP, PTR, DYNA, or health-checked POOL records."
	>
		{#snippet emptyAction()}
			<button type="button" class="btn btn-primary" onclick={() => openCreateRecord('A')}>
				<Plus class="h-4 w-4" />
				Add Your First Record
			</button>
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-3 font-mono text-xs font-semibold">{row.name}</td>
			<td class="px-4 py-3">
				<div class="flex flex-wrap items-center gap-1.5">
					<Badge variant="neutral" mono>{row.type}</Badge>
					{#if row.type === 'DYNA'}
						{#if isAutoManagedDyna(row)}
							<Badge variant="success">
								<Sparkles class="h-3 w-3" />
								Auto Geo
							</Badge>
						{:else}
							<Badge variant="warning">Custom Geo</Badge>
						{/if}
					{:else if row.type === 'ALIAS'}
						<Badge variant="primary">
							<Layers class="h-3 w-3" />
							Flattened
						</Badge>
					{:else if row.type === 'POOL'}
						{@const linkedPool = row.value ? poolByName.get(row.value) : null}
						{#if linkedPool?.health && linkedPool.health.total_count > 0}
							<Badge
								variant={linkedPool.health.healthy_count === linkedPool.health.total_count
									? 'success'
									: linkedPool.health.healthy_count > 0
										? 'warning'
										: 'danger'}
							>
								<Activity class="h-3 w-3" />
								{linkedPool.health.healthy_count}/{linkedPool.health.total_count}
							</Badge>
						{:else if linkedPool}
							<Badge variant="primary">{linkedPool.strategy}</Badge>
						{/if}
					{/if}
				</div>
			</td>
			<td class="max-w-md px-4 py-3 font-mono text-xs" style="color: var(--text-secondary);">
				<span class="break-all">{formatRdata(row)}</span>
			</td>
			<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-muted);">
				{row.ttl}s
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					<button
						type="button"
						class="btn btn-sm btn-ghost"
						aria-label="Edit {row.type} record {row.name}"
						onclick={() => openEditRecord(row)}
					>
						<Pencil class="h-3.5 w-3.5" />
						Edit
					</button>
					<button
						type="button"
						class="btn btn-sm btn-danger-ghost"
						aria-label="Delete {row.type} record {row.name}"
						onclick={() => handleDeleteRecord(row)}
					>
						<Trash2 class="h-3.5 w-3.5" />
					</button>
				</div>
			</td>
		{/snippet}
	</DataTable>

	<!-- Collapsed Zone Settings BELOW Records Table per Stage-1 UX Guardrails (#454) -->
	<CollapsibleSection
		title="Zone Settings (SOA, Nameservers, CNAME Flattening, Geo, RRL &amp; Sovereignty)"
		subtitle="Configure authoritative nameservers, SOA timers, apex CNAME flattening, per-zone default TTL, Geo-Routing policy, DNS RRL, and Edge Sovereignty."
		summary={zoneSettingsSummary}
		bind:open={zoneSettingsOpen}
	>
		{#snippet actions()}
			{#if zoneSettingsOpen}
				<button
					type="button"
					class="btn btn-sm btn-primary"
					disabled={savingZone || !zoneDirty || (authStore.isAdmin && sovZeroBlocked)}
					onclick={handleSaveZone}
				>
					<Save class="h-3.5 w-3.5" />
					{savingZone ? 'Saving…' : 'Save Zone'}
				</button>
			{/if}
		{/snippet}

		<div class="space-y-5">
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
				<div>
					<label class="label" for="edit-primary-ns">Primary NS (SOA)</label>
					<input id="edit-primary-ns" class="input font-mono" bind:value={primaryNs} />
				</div>
				<div>
					<label class="label" for="edit-admin-email">Hostmaster Email (SOA)</label>
					<input id="edit-admin-email" class="input font-mono" bind:value={adminEmail} />
				</div>
				<div>
					<label class="label" for="edit-ns-group">Nameserver Group</label>
					<FilterableSelect
						id="edit-ns-group"
						options={nsGroupOptions}
						bind:value={nsGroup}
					/>
				</div>
			</div>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
				<DurationInput id="edit-refresh" label="Refresh" defaultUnit="h" bind:value={refresh} />
				<DurationInput id="edit-retry" label="Retry" defaultUnit="m" bind:value={retry} />
				<DurationInput id="edit-expire" label="Expire" defaultUnit="d" bind:value={expire} />
				<DurationInput id="edit-minttl" label="Min TTL (SOA)" defaultUnit="m" bind:value={minTtl} />
			</div>

			{#if !nsGroup}
				<div>
					<label class="label" for="edit-nameservers">Custom Nameservers</label>
					<textarea
						id="edit-nameservers"
						rows="2"
						class="textarea font-mono text-xs"
						placeholder="ns1.example.com&#10;ns2.example.com"
						bind:value={nameserversText}
					></textarea>
				</div>
			{/if}

			<!-- Apex CNAME Flattening -->
			<div class="border-t pt-4" style="border-color: var(--border);">
				<ToggleSwitch
					id="edit-cname-flattening"
					label="Enable Apex CNAME Flattening"
					description="Automatically resolves CNAME records at the zone apex (@) into live A/AAAA answers while preserving MX, TXT, NS, SOA, CAA, and HTTPS records. Explicit ALIAS records always flatten."
					compact
					bind:checked={cnameFlattening}
				/>
			</div>

			<!-- Per-Zone DNS & Geo-Routing Overrides -->
			<div class="space-y-4 border-t pt-4" style="border-color: var(--border);">
				<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Per-Zone TTL &amp; Geo-Routing Overrides
				</h3>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<DurationInput
						id="edit-default-ttl"
						label="Zone Default Record TTL"
						defaultUnit="m"
						min={0}
						hint="0 = inherit cluster default TTL from Settings."
						bind:value={defaultTtl}
					/>
					<div>
						<label class="label" for="edit-default-dc">Default Fallback Datacenter</label>
						<FilterableSelect
							id="edit-default-dc"
							mono
							allowCustom
							clearable
							customLabel="Use custom datacenter"
							placeholder="Inherit global Geo-Routing default"
							options={datacenterOptions}
							bind:value={defaultDatacenter}
						/>
						<p class="field-hint">Optional zone-level fallback edge node / datacenter for DYNA lookups.</p>
					</div>
				</div>

				<ToggleSwitch
					id="edit-geo-override"
					label="Override Global Geo-Routing Policy for This Zone"
					description="Define custom continent/country routing rules scoped exclusively to this DNS zone."
					compact
					bind:checked={geoOverrideEnabled}
				/>

				{#if geoOverrideEnabled}
					<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
						<div class="flex flex-wrap items-end justify-between gap-3">
							<div class="min-w-0 max-w-sm flex-1">
								<label class="label" for="edit-geo-ov-dc">Override Fallback Datacenter</label>
								<FilterableSelect
									id="edit-geo-ov-dc"
									size="sm"
									mono
									allowCustom
									clearable
									options={datacenterOptions}
									placeholder="Fallback datacenter for unmatched regions"
									bind:value={geoOverrideDefaultDc}
								/>
							</div>
							<button type="button" class="btn btn-sm btn-secondary" onclick={addZoneGeoRule}>
								<Plus class="h-3.5 w-3.5" />
								Add Routing Rule
							</button>
						</div>

						{#if geoOverrideRules.length === 0}
							<p class="text-xs" style="color: var(--text-muted);">
								No per-zone rules added yet. Add a rule to route specific continents or countries to a preferred edge datacenter.
							</p>
						{:else}
							<div class="space-y-2">
								{#each geoOverrideRules as rule, idx (rule._id)}
									<div class="grid grid-cols-1 items-end gap-2 sm:grid-cols-12">
										<div class="sm:col-span-3">
											<label class="label" for="zgeo-cont-{rule._id}">Continent</label>
											<FilterableSelect
												id="zgeo-cont-{rule._id}"
												size="sm"
												options={CONTINENT_OPTIONS}
												bind:value={rule.continent}
											/>
										</div>
										<div class="sm:col-span-2">
											<label class="label" for="zgeo-ctry-{rule._id}">Country</label>
											<input
												id="zgeo-ctry-{rule._id}"
												class="input font-mono text-xs uppercase"
												maxlength="2"
												placeholder="US"
												bind:value={rule.country}
											/>
										</div>
										<div class="sm:col-span-4">
											<label class="label" for="zgeo-dc-{rule._id}">Target Datacenter</label>
											<FilterableSelect
												id="zgeo-dc-{rule._id}"
												size="sm"
												mono
												allowCustom
												options={datacenterOptions.filter((o) => o.value !== '')}
												placeholder="edge-eu-1"
												bind:value={rule.datacenter}
											/>
										</div>
										<div class="sm:col-span-2">
											<label class="label" for="zgeo-prio-{rule._id}">Priority</label>
											<input
												id="zgeo-prio-{rule._id}"
												type="number"
												class="input font-mono text-xs"
												bind:value={rule.priority}
											/>
										</div>
										<div class="text-right sm:col-span-1">
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost !px-1.5"
												aria-label="Remove zone geo rule {idx + 1}"
												onclick={() => removeZoneGeoRule(rule._id)}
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

			<!-- Per-Zone DNS Response Rate Limiting (RRL) Override -->
			<div class="space-y-4 border-t pt-4" style="border-color: var(--border);">
				<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Per-Zone Response Rate Limiting (RRL) Override
				</h3>

				<div class="max-w-md">
					<label class="label" for="zone-rrl-mode">Zone RRL Policy</label>
					<FilterableSelect
						id="zone-rrl-mode"
						options={ZONE_RRL_OPTIONS}
						bind:value={rrlMode}
					/>
				</div>

				{#if rrlMode === 'enabled'}
					<div class="space-y-4 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
							<div>
								<label class="label text-xs" for="zone-rrl-rps">Responses / sec</label>
								<input id="zone-rrl-rps" type="number" min="1" class="input font-mono text-xs" bind:value={rrlRps} />
							</div>
							<div>
								<label class="label text-xs" for="zone-rrl-eps">Errors / sec</label>
								<input id="zone-rrl-eps" type="number" min="1" class="input font-mono text-xs" bind:value={rrlEps} />
							</div>
							<div>
								<label class="label text-xs" for="zone-rrl-window">Window (sec)</label>
								<input id="zone-rrl-window" type="number" min="1" max="60" class="input font-mono text-xs" bind:value={rrlWindow} />
							</div>
							<div>
								<label class="label text-xs" for="zone-rrl-slip">TC Slip Ratio (1:N)</label>
								<input id="zone-rrl-slip" type="number" min="0" max="10" class="input font-mono text-xs" bind:value={rrlSlipRatio} />
							</div>
						</div>
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
							<div>
								<label class="label text-xs" for="zone-rrl-v4">IPv4 Prefix Len</label>
								<input id="zone-rrl-v4" type="number" min="8" max="32" class="input font-mono text-xs" bind:value={rrlV4Prefix} />
							</div>
							<div>
								<label class="label text-xs" for="zone-rrl-v6">IPv6 Prefix Len</label>
								<input id="zone-rrl-v6" type="number" min="16" max="128" class="input font-mono text-xs" bind:value={rrlV6Prefix} />
							</div>
							<div>
								<label class="label text-xs" for="zone-rrl-exempt">Exempt CIDRs</label>
								<textarea
									id="zone-rrl-exempt"
									rows="2"
									class="textarea font-mono text-xs"
									placeholder="192.0.2.0/24"
									bind:value={rrlExemptText}
								></textarea>
							</div>
						</div>
					</div>
				{/if}
			</div>

			<!-- Per-Zone Edge Sovereignty & Jurisdiction Policy -->
			<div class="space-y-3 border-t pt-4" style="border-color: var(--border);">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div>
						<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
							Edge Sovereignty &amp; Jurisdiction
						</h3>
						<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
							Applies to <code class="font-mono">{zone.zone}</code> and all subdomains unless overridden per site.
						</p>
					</div>
					<a
						href="/sovereignty"
						class="inline-flex items-center gap-1 text-xs font-medium hover:underline"
						style="color: var(--accent-text);"
					>
						Manage Policy Groups
						<ExternalLink class="h-3 w-3" />
					</a>
				</div>

				<SovereigntyPolicyEditor
					scope="zone"
					bind:policy={sovPolicy}
					bind:groupId={sovGroupId}
					bind:forceEmptyFleet={sovForceEmpty}
					bind:zeroCompliantBlocked={sovZeroBlocked}
					groups={sovGroups}
					{edges}
					zoneName={zone.zone}
					effectiveSummary={zone.effective_sovereignty ?? null}
					disabled={!authStore.isAdmin}
					idPrefix="zone-sov"
				/>
			</div>
		</div>
	</CollapsibleSection>

	<DirtyGuard
		dirty={zoneDirty}
		saving={savingZone}
		message="You have unsaved Zone Settings changes."
		onSave={handleSaveZone}
		onReset={() => hydrateZone(zone)}
	/>
</div>

<Modal
	open={recModalOpen}
	title={editingRecord ? `Edit ${editingRecord.type} Record` : 'Add DNS Record'}
	subtitle={editingRecord
		? 'Sibling records with the same name and type are preserved safely.'
		: `Add a DNS record to ${zone.zone}.`}
	size={recType === 'DYNA' || recType === 'HTTPS' || recType === 'SVCB' ? 'xl' : 'lg'}
	onClose={() => (recModalOpen = false)}
>
	<form id="dns-record-form" class="space-y-4" onsubmit={handleSaveRecord}>
		{#if recError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{recError}
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-12">
			<div class="sm:col-span-4">
				<label class="label" for="rec-name">Host / Name</label>
				<input
					id="rec-name"
					class="input font-mono"
					placeholder="@ or www"
					disabled={Boolean(editingRecord)}
					required
					bind:value={recName}
				/>
				<p class="field-hint">Use <code>@</code> for the zone apex.</p>
			</div>
			<div class="sm:col-span-5">
				<label class="label" for="rec-type">Record Type</label>
				<FilterableSelect
					id="rec-type"
					options={RECORD_TYPE_OPTIONS}
					disabled={Boolean(editingRecord)}
					onchange={handleRecordTypeChange}
					bind:value={recType}
				/>
			</div>
			<div class="sm:col-span-3">
				<DurationInput id="rec-ttl" label="TTL" defaultUnit="s" min={1} bind:value={recTtl} />
			</div>
		</div>

		{#if showApexCnameNudge}
			<div
				class="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs"
				style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
				role="status"
			>
				<div class="flex items-start gap-2">
					<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
					<div>
						<p class="font-semibold">Apex CNAME Notice</p>
						<p class="mt-0.5">
							Raw CNAMEs at <code>@</code> conflict with SOA, NS, MX, and TXT records.
							{#if cnameFlattening}
								Apex CNAME Flattening is enabled on this zone, or switch to an explicit <strong>ALIAS</strong> record.
							{:else}
								Switch to <strong>ALIAS</strong> (recommended) or enable <strong>Apex CNAME Flattening</strong> in Zone Settings.
							{/if}
						</p>
					</div>
				</div>
				{#if !editingRecord}
					<button
						type="button"
						class="btn btn-sm btn-secondary shrink-0"
						onclick={switchApexCnameToAlias}
					>
						Switch to ALIAS
					</button>
				{/if}
			</div>
		{/if}

		{#if recType === 'MX'}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
				<div>
					<label class="label" for="rec-mx-prio">Priority</label>
					<input
						id="rec-mx-prio"
						type="number"
						min="0"
						max="65535"
						class="input font-mono"
						bind:value={recPriority}
					/>
				</div>
				<div class="sm:col-span-2">
					<label class="label" for="rec-mx-exch">Mail Exchange Hostname</label>
					<input
						id="rec-mx-exch"
						class="input font-mono"
						placeholder="mail.example.com"
						required
						bind:value={recExchange}
					/>
				</div>
			</div>
		{:else if recType === 'SRV'}
			<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
				<div>
					<label class="label" for="rec-srv-prio">Priority</label>
					<input id="rec-srv-prio" type="number" min="0" max="65535" class="input font-mono" bind:value={recPriority} />
				</div>
				<div>
					<label class="label" for="rec-srv-weight">Weight</label>
					<input id="rec-srv-weight" type="number" min="0" max="65535" class="input font-mono" bind:value={recWeight} />
				</div>
				<div>
					<label class="label" for="rec-srv-port">Port</label>
					<input id="rec-srv-port" type="number" min="0" max="65535" class="input font-mono" bind:value={recPort} />
				</div>
				<div>
					<label class="label" for="rec-srv-target">Target Host</label>
					<input id="rec-srv-target" class="input font-mono" placeholder="svc.example.com" required bind:value={recTarget} />
				</div>
			</div>
		{:else if recType === 'ALIAS'}
			<div>
				<label class="label" for="rec-alias-target">Target Hostname (FQDN)</label>
				<input
					id="rec-alias-target"
					class="input font-mono"
					placeholder="app.provider.example.com"
					required
					bind:value={recValue}
				/>
				<p class="field-hint">
					Safe at the zone apex (<code>@</code>) alongside MX, TXT, NS, SOA, CAA, and HTTPS records. Flaron flattens this target into live A/AAAA answers automatically.
				</p>
			</div>
		{:else if recType === 'POOL'}
			<div class="space-y-2">
				<label class="label" for="rec-pool-select">Failover / Weighted Pool</label>
				<FilterableSelect
					id="rec-pool-select"
					options={poolOptions}
					placeholder={pools.length > 0 ? 'Select a health-checked pool…' : 'No failover pools created yet'}
					emptyText="No failover pools available"
					bind:value={recValue}
				/>
				<p class="field-hint">
					Answers dynamically with healthy endpoints from the selected pool.
					{#if pools.length === 0 && onSwitchTab}
						<button
							type="button"
							class="ml-1 font-medium underline"
							style="color: var(--accent-text);"
							onclick={() => {
								recModalOpen = false;
								onSwitchTab('pools');
							}}
						>
							Create a pool in Pools &amp; Failover →
						</button>
					{/if}
				</p>
			</div>
		{:else if recType === 'CAA'}
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="rec-caa-flags">Flags</label>
						<FilterableSelect
							id="rec-caa-flags"
							options={CAA_FLAGS_OPTIONS}
							bind:value={recCaaFlags}
						/>
					</div>
					<div>
						<label class="label" for="rec-caa-tag">Property Tag</label>
						<FilterableSelect
							id="rec-caa-tag"
							options={CAA_TAG_OPTIONS}
							bind:value={recCaaTag}
						/>
					</div>
				</div>
				<div>
					<label class="label" for="rec-caa-val">Authority / Policy Value</label>
					<input
						id="rec-caa-val"
						class="input font-mono"
						placeholder={recCaaTag === 'iodef' ? 'mailto:security@example.com' : 'letsencrypt.org'}
						required
						bind:value={recCaaValue}
					/>
					{#if recCaaTag === 'issue' || recCaaTag === 'issuewild'}
						<div class="mt-2 flex flex-wrap items-center gap-1.5">
							<span class="text-[11px]" style="color: var(--text-muted);">Quick CA presets:</span>
							{#each CAA_QUICK_CHIPS as chip (chip.value)}
								<button
									type="button"
									class="rounded-full border px-2 py-0.5 font-mono text-[11px] transition-colors hover:border-[var(--accent-text)]"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
									onclick={() => (recCaaValue = chip.value)}
								>
									{chip.label}
								</button>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		{:else if recType === 'HTTPS' || recType === 'SVCB'}
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
					<div>
						<label class="label" for="rec-svcb-prio">Priority</label>
						<input
							id="rec-svcb-prio"
							type="number"
							min="0"
							max="65535"
							class="input font-mono"
							bind:value={recSvcbPriority}
						/>
						<p class="field-hint"><code>0</code> = AliasMode; <code>1+</code> = ServiceMode.</p>
					</div>
					<div class="sm:col-span-2">
						<label class="label" for="rec-svcb-target">Target Name</label>
						<input
							id="rec-svcb-target"
							class="input font-mono"
							placeholder=". (self) or target.example.com"
							required
							bind:value={recSvcbTarget}
						/>
						<p class="field-hint">Use <code>.</code> for ServiceMode pointing to the record's own hostname.</p>
					</div>
				</div>

				{#if Number(recSvcbPriority) > 0}
					<div class="space-y-2.5 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
								Service Parameters (SvcParams)
							</span>
							<button type="button" class="btn btn-sm btn-secondary" onclick={() => addSvcbParam('', '')}>
								<Plus class="h-3.5 w-3.5" />
								Add Param
							</button>
						</div>

						<div class="flex flex-wrap items-center gap-1.5">
							<span class="text-[11px]" style="color: var(--text-muted);">Quick params:</span>
							<button
								type="button"
								class="rounded-full border px-2 py-0.5 font-mono text-[11px] hover:border-[var(--accent-text)]"
								style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
								onclick={() => addSvcbParam('alpn', 'h3,h2')}
							>
								alpn="h3,h2"
							</button>
							<button
								type="button"
								class="rounded-full border px-2 py-0.5 font-mono text-[11px] hover:border-[var(--accent-text)]"
								style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
								onclick={() => addSvcbParam('ipv4hint', '192.0.2.10')}
							>
								ipv4hint
							</button>
							<button
								type="button"
								class="rounded-full border px-2 py-0.5 font-mono text-[11px] hover:border-[var(--accent-text)]"
								style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
								onclick={() => addSvcbParam('ipv6hint', '2001:db8::10')}
							>
								ipv6hint
							</button>
							<button
								type="button"
								class="rounded-full border px-2 py-0.5 font-mono text-[11px] hover:border-[var(--accent-text)]"
								style="background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);"
								onclick={() => addSvcbParam('port', '443')}
							>
								port=443
							</button>
						</div>

						{#if recSvcbParams.length > 0}
							<div class="space-y-2">
								{#each recSvcbParams as param (param._id)}
									<div class="grid grid-cols-1 items-end gap-2 sm:grid-cols-12">
										<div class="sm:col-span-4">
											<label class="label text-xs" for="svcb-k-{param._id}">Key</label>
											<input
												id="svcb-k-{param._id}"
												class="input font-mono text-xs"
												placeholder="alpn"
												bind:value={param.key}
											/>
										</div>
										<div class="sm:col-span-7">
											<label class="label text-xs" for="svcb-v-{param._id}">Value</label>
											<input
												id="svcb-v-{param._id}"
												class="input font-mono text-xs"
												placeholder="h3,h2"
												bind:value={param.value}
											/>
										</div>
										<div class="text-right sm:col-span-1">
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost !px-1.5"
												aria-label="Remove parameter {param.key || 'row'}"
												onclick={() => removeSvcbParam(param._id)}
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
		{:else if recType === 'TLSA'}
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
					<div>
						<label class="label" for="rec-tlsa-usage">Certificate Usage</label>
						<FilterableSelect
							id="rec-tlsa-usage"
							options={TLSA_USAGE_OPTIONS}
							bind:value={recTlsaUsage}
						/>
					</div>
					<div>
						<label class="label" for="rec-tlsa-selector">Selector</label>
						<FilterableSelect
							id="rec-tlsa-selector"
							options={TLSA_SELECTOR_OPTIONS}
							bind:value={recTlsaSelector}
						/>
					</div>
					<div>
						<label class="label" for="rec-tlsa-matching">Matching Type</label>
						<FilterableSelect
							id="rec-tlsa-matching"
							options={TLSA_MATCHING_OPTIONS}
							bind:value={recTlsaMatching}
						/>
					</div>
				</div>
				<div>
					<label class="label" for="rec-tlsa-cert">Certificate Association Data (Hex)</label>
					<textarea
						id="rec-tlsa-cert"
						rows="3"
						class="textarea font-mono text-xs"
						placeholder="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
						required
						bind:value={recTlsaCert}
					></textarea>
					<p class="field-hint">Typically placed on owner names like <code>_443._tcp.www</code> or <code>_25._tcp.mail</code>.</p>
				</div>
			</div>
		{:else if recType === 'SSHFP'}
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="rec-sshfp-algo">Key Algorithm</label>
						<FilterableSelect
							id="rec-sshfp-algo"
							options={SSHFP_ALGO_OPTIONS}
							bind:value={recSshfpAlgo}
						/>
					</div>
					<div>
						<label class="label" for="rec-sshfp-fptype">Fingerprint Type</label>
						<FilterableSelect
							id="rec-sshfp-fptype"
							options={SSHFP_FPTYPE_OPTIONS}
							bind:value={recSshfpFpType}
						/>
					</div>
				</div>
				<div>
					<label class="label" for="rec-sshfp-fp">Fingerprint (Hex)</label>
					<input
						id="rec-sshfp-fp"
						class="input font-mono text-xs"
						placeholder="64-character SHA-256 hex digest from ssh-keygen -r host.example.com"
						required
						bind:value={recSshfpFingerprint}
					/>
				</div>
			</div>
		{:else if recType === 'DYNA'}
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2" role="radiogroup" aria-label="Geo-routing mode">
					<label
						class="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors"
						style={recDynaMode === 'auto'
							? 'border-color: var(--accent); background: var(--accent-muted);'
							: 'border-color: var(--border); background: var(--bg-raised);'}
					>
						<input
							type="radio"
							name="dyna-mode"
							value="auto"
							class="mt-0.5"
							checked={recDynaMode === 'auto'}
							onchange={() => (recDynaMode = 'auto')}
						/>
						<span>
							<span class="block text-sm font-semibold">Automatic Edge Routing (Recommended)</span>
							<span class="mt-0.5 block text-xs" style="color: var(--text-muted);">
								Automatically answers with the closest healthy Flaron edge node using your cluster Geo-Routing policy.
							</span>
						</span>
					</label>

					<label
						class="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors"
						style={recDynaMode === 'custom'
							? 'border-color: var(--accent); background: var(--accent-muted);'
							: 'border-color: var(--border); background: var(--bg-raised);'}
					>
						<input
							type="radio"
							name="dyna-mode"
							value="custom"
							class="mt-0.5"
							checked={recDynaMode === 'custom'}
							onchange={() => (recDynaMode = 'custom')}
						/>
						<span>
							<span class="block text-sm font-semibold">Custom Geo-Targets</span>
							<span class="mt-0.5 block text-xs" style="color: var(--text-muted);">
								Specify custom datacenter IP pools per continent/country plus fallback IPs.
							</span>
						</span>
					</label>
				</div>

				{#if recDynaMode === 'custom'}
					<div class="space-y-3">
						<div class="flex items-center justify-between">
							<span class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
								Custom Geo Targets ({recDynaTargets.length})
							</span>
							<button type="button" class="btn btn-sm btn-secondary" onclick={addDynaTarget}>
								<Plus class="h-3.5 w-3.5" />
								Add Target
							</button>
						</div>

						{#each recDynaTargets as target, i (target._id)}
							<div
								class="space-y-3 rounded-lg border p-3"
								style="border-color: var(--border); background: var(--bg-raised);"
							>
								<div class="flex items-center justify-between">
									<span class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
										Target #{i + 1}
									</span>
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost"
										aria-label="Remove geo target {i + 1}"
										onclick={() => removeDynaTarget(target._id)}
									>
										<Trash2 class="h-3.5 w-3.5" />
									</button>
								</div>
								<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
									<div>
										<label class="label" for="dyna-dc-{target._id}">Datacenter</label>
										<input
											id="dyna-dc-{target._id}"
											class="input font-mono text-xs"
											placeholder="us-east"
											bind:value={target.datacenter}
										/>
									</div>
									<div>
										<label class="label" for="dyna-ips-{target._id}">IPs (comma-separated IPv4/IPv6)</label>
										<input
											id="dyna-ips-{target._id}"
											class="input font-mono text-xs"
											placeholder="192.0.2.10, 2001:db8::10"
											bind:value={target.ipsText}
										/>
									</div>
									<div>
										<label class="label" for="dyna-cont-{target._id}">Continents (ISO codes)</label>
										<input
											id="dyna-cont-{target._id}"
											class="input font-mono text-xs"
											placeholder="NA, EU, OC"
											bind:value={target.continentsText}
										/>
									</div>
									<div>
										<label class="label" for="dyna-ctry-{target._id}">Countries (ISO-2)</label>
										<input
											id="dyna-ctry-{target._id}"
											class="input font-mono text-xs"
											placeholder="US, CA, AU"
											bind:value={target.countriesText}
										/>
									</div>
								</div>
							</div>
						{/each}

						<div>
							<label class="label" for="dyna-fallback">Fallback IPs (one per line or comma-separated)</label>
							<textarea
								id="dyna-fallback"
								rows="2"
								class="textarea font-mono text-xs"
								placeholder="198.51.100.1&#10;2001:db8::1"
								bind:value={recDynaFallback}
							></textarea>
						</div>
					</div>
				{/if}
			</div>
		{:else}
			<div>
				<label class="label" for="rec-value">
					{recType === 'A'
						? 'IPv4 Address'
						: recType === 'AAAA'
							? 'IPv6 Address'
							: recType === 'CNAME'
								? 'Canonical Target Hostname'
								: recType === 'NS'
									? 'Delegated Nameserver Hostname'
									: recType === 'PTR'
										? 'Reverse Pointer Target Hostname (FQDN)'
										: 'TXT Record Content'}
				</label>
				{#if recType === 'TXT'}
					<textarea
						id="rec-value"
						rows="3"
						class="textarea font-mono text-xs"
						placeholder="v=spf1 include:_spf.example.com ~all"
						required
						bind:value={recValue}
					></textarea>
				{:else}
					<input
						id="rec-value"
						class="input font-mono"
						placeholder={recType === 'A'
							? '192.0.2.10'
							: recType === 'AAAA'
								? '2001:db8::10'
								: recType === 'NS'
									? 'ns1.sub.example.com'
									: recType === 'PTR'
										? 'host.example.com'
										: 'target.example.com'}
						required
						bind:value={recValue}
					/>
				{/if}
			</div>
		{/if}
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (recModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="dns-record-form" class="btn btn-primary" disabled={savingRecord}>
			{savingRecord ? 'Saving…' : editingRecord ? 'Update Record' : 'Add Record'}
		</button>
	{/snippet}
</Modal>
