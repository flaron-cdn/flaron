<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { goto } from '$app/navigation';
	import {
		Plus,
		Trash2,
		ExternalLink,
		RefreshCw,
		Shield,
		Lock,
		AlertTriangle,
		Server,
		Cloud,
		ArrowRight,
		Check,
		ChevronLeft
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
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
		ToggleSwitch,
		type ColumnDef,
		type FacetChip,
		type SelectOption
	} from '$lib/components';
	import type {
		DNSZone,
		DomainBulkUpdateRequest,
		DomainConfig,
		EdgeNode,
		ExtraPort,
		OriginServer
	} from '$lib/types';

	let domains = $state<DomainConfig[]>([]);
	let origins = $state<OriginServer[]>([]);
	let edges = $state<EdgeNode[]>([]);
	let dnsZones = $state<DNSZone[]>([]);
	let loading = $state(true);
	let selected = $state<string[]>([]);
	let bulkBusy = $state(false);

	// 3-step Add Website Wizard state
	type SiteMode = 'proxy' | 'static' | 'redirect';
	type ProtectionPreset = 'standard' | 'high_security' | 'api';

	let showCreate = $state(false);
	let wizardStep = $state<1 | 2 | 3>(1);
	let creating = $state(false);
	let createError = $state('');

	let siteMode = $state<SiteMode>('proxy');
	let formDomain = $state('');
	let formOrigin = $state('');
	let formRedirectTo = $state('');
	let formRedirectStatus = $state('301');
	let formSpaFallback = $state(true);
	let formCreateDynaDns = $state(true);

	// Inline create-origin subform inside Step 2
	let showInlineOrigin = $state(false);
	let inlineOrigName = $state('');
	let inlineOrigAddr = $state('');
	let inlineOrigPort = $state(443);
	let inlineOrigTls = $state(true);
	let inlineOrigSaving = $state(false);

	// Step 3: Protection Preset + Advanced (100% DB fields preserved)
	let preset = $state<ProtectionPreset>('standard');
	let advancedOpen = $state(false);
	let formWebsocket = $state(false);
	let formIPv6 = $state(false);
	let formCache = $state(true);
	let formWaf = $state(true);
	let formWafParanoia = $state('1');
	let formWafDetectOnly = $state(false);
	let formProbeInject = $state(false);
	let formProbeExcludes = $state('');
	let formMaxBodyBytes = $state(0);
	let formAllowedEdges = $state<string[]>([]);
	let formExtraPorts = $state<ExtraPort[]>([]);
	let formHCPath = $state('');
	let formHCInterval = $state(30);
	let formHCTimeout = $state(5);
	let formHCFailures = $state(3);

	const REDIRECT_STATUS_OPTIONS: SelectOption[] = [
		{ value: '301', label: '301 Permanent Redirect', description: 'Cached by browsers and search engines' },
		{ value: '302', label: '302 Temporary Redirect (Found)' },
		{ value: '307', label: '307 Temporary (Preserve Method)' },
		{ value: '308', label: '308 Permanent (Preserve Method)' }
	];

	const WAF_LEVEL_OPTIONS: SelectOption[] = [
		{ value: '1', label: 'Level 1 — Standard (Recommended)', description: 'Low false positives for general web apps' },
		{ value: '2', label: 'Level 2 — Strict', description: 'Adds deeper SQLi/XSS & protocol checks' },
		{ value: '3', label: 'Level 3 — High Sensitivity' },
		{ value: '4', label: 'Level 4 — Maximum Paranoia' }
	];

	const PROTOCOL_OPTIONS: SelectOption[] = [
		{ value: 'https', label: 'HTTPS' },
		{ value: 'http', label: 'HTTP' }
	];

	async function loadAll() {
		loading = true;
		const [domRes, origRes, edgeRes, zoneRes] = await Promise.allSettled([
			api.get<DomainConfig[]>('/api/v1/domains'),
			api.get<OriginServer[]>('/api/v1/origins'),
			api.get<EdgeNode[]>('/api/v1/edges'),
			api.get<DNSZone[]>('/api/v1/dns/zones')
		]);
		if (domRes.status === 'fulfilled') {
			domains = Array.isArray(domRes.value) ? domRes.value : [];
		} else {
			toastStore.error(
				domRes.reason instanceof ApiError ? domRes.reason.message : 'Failed to load websites.'
			);
		}
		if (origRes.status === 'fulfilled') origins = Array.isArray(origRes.value) ? origRes.value : [];
		if (edgeRes.status === 'fulfilled') edges = Array.isArray(edgeRes.value) ? edgeRes.value : [];
		if (zoneRes.status === 'fulfilled') dnsZones = Array.isArray(zoneRes.value) ? zoneRes.value : [];
		loading = false;
	}

	onMount(async () => {
		await loadAll();
		if ($page.url.searchParams.get('new') === '1') {
			openCreateModal();
		}
	});

	let originNamesSet = $derived(new Set(origins.map((o) => o.name)));

	let originOptions = $derived<SelectOption[]>(
		origins.map((o) => ({
			value: o.name,
			label: o.name,
			description: `${o.tls ? 'HTTPS' : 'HTTP'} · ${o.address}:${o.port || (o.tls ? 443 : 80)}`
		}))
	);

	let edgeOptions = $derived<SelectOption[]>(
		edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: e.location || [e.continent, e.country].filter(Boolean).join(' / ') || undefined
		}))
	);

	// Detect matching parent DNS zone for auto-DYNA creation
	let matchedDnsZone = $derived.by<DNSZone | null>(() => {
		const clean = formDomain.trim().toLowerCase().replace(/^\*\./, '');
		if (!clean || dnsZones.length === 0) return null;
		const matches = dnsZones
			.filter((z) => {
				const zn = z.zone.toLowerCase().replace(/\.$/, '');
				return clean === zn || clean.endsWith('.' + zn);
			})
			.sort((a, b) => b.zone.length - a.zone.length);
		return matches[0] ?? null;
	});

	function applyPreset(next: ProtectionPreset) {
		preset = next;
		if (next === 'standard') {
			formCache = true;
			formWaf = true;
			formWafParanoia = '1';
			formWafDetectOnly = false;
			formWebsocket = false;
		} else if (next === 'high_security') {
			formCache = true;
			formWaf = true;
			formWafParanoia = '2';
			formWafDetectOnly = false;
			formWebsocket = false;
		} else {
			formCache = false;
			formWaf = true;
			formWafParanoia = '1';
			formWafDetectOnly = false;
			formWebsocket = true;
		}
	}

	function openCreateModal() {
		createError = '';
		wizardStep = 1;
		siteMode = 'proxy';
		formDomain = '';
		formOrigin = origins[0]?.name ?? '';
		formRedirectTo = '';
		formRedirectStatus = '301';
		formSpaFallback = true;
		formCreateDynaDns = true;
		showInlineOrigin = origins.length === 0;
		inlineOrigName = '';
		inlineOrigAddr = '';
		inlineOrigPort = 443;
		inlineOrigTls = true;
		advancedOpen = false;
		applyPreset('standard');
		formIPv6 = false;
		formProbeInject = false;
		formProbeExcludes = '';
		formMaxBodyBytes = 0;
		formAllowedEdges = [];
		formExtraPorts = [];
		formHCPath = '';
		formHCInterval = 30;
		formHCTimeout = 5;
		formHCFailures = 3;
		showCreate = true;
	}

	async function createInlineOrigin() {
		const name = inlineOrigName.trim();
		const addr = inlineOrigAddr.trim();
		if (!name || !addr) {
			createError = 'Origin name and host/IP address are required.';
			return;
		}
		createError = '';
		inlineOrigSaving = true;
		try {
			const created = await api.post<OriginServer>('/api/v1/origins', {
				name,
				address: addr,
				port: Number(inlineOrigPort) || (inlineOrigTls ? 443 : 80),
				tls: inlineOrigTls
			});
			origins = [...origins, created];
			formOrigin = created.name;
			showInlineOrigin = false;
			inlineOrigName = '';
			inlineOrigAddr = '';
			toastStore.success(`Created backend origin "${created.name}".`);
		} catch (err) {
			createError = err instanceof ApiError ? err.message : 'Failed to create backend origin.';
		} finally {
			inlineOrigSaving = false;
		}
	}

	function nextStep() {
		createError = '';
		if (wizardStep === 1) {
			if (!formDomain.trim()) {
				createError = 'Please enter a domain name (e.g. app.example.com).';
				return;
			}
			wizardStep = 2;
		} else if (wizardStep === 2) {
			if (siteMode === 'proxy' && !formOrigin.trim()) {
				createError = 'Select an existing backend origin or create one below.';
				return;
			}
			if (siteMode === 'redirect' && !formRedirectTo.trim()) {
				createError = 'Please enter a redirect destination URL.';
				return;
			}
			wizardStep = 3;
		}
	}

	async function handleCreate(e: SubmitEvent) {
		e.preventDefault();
		createError = '';
		const d = formDomain.trim().toLowerCase();
		if (!d) {
			createError = 'Domain name is required.';
			return;
		}
		if (siteMode === 'redirect' && !formRedirectTo.trim()) {
			createError = 'Redirect target URL is required.';
			return;
		}
		if (siteMode === 'proxy' && !formOrigin.trim()) {
			createError = 'Backend origin server is required for Reverse Proxy mode.';
			return;
		}

		creating = true;
		try {
			const payload: Record<string, unknown> = {
				domain: d,
				origin: siteMode === 'proxy' ? formOrigin.trim() : '',
				redirect_to: siteMode === 'redirect' ? formRedirectTo.trim() : '',
				redirect_status: siteMode === 'redirect' ? Number(formRedirectStatus) || 301 : 0,
				websocket: siteMode === 'proxy' ? formWebsocket : false,
				ipv6_preferred: siteMode === 'proxy' ? formIPv6 : false,
				cache_enabled: siteMode === 'redirect' ? false : formCache,
				waf_enabled: siteMode === 'redirect' ? false : formWaf,
				waf_paranoia_level: Number(formWafParanoia) || 1,
				waf_detection_only: formWafDetectOnly,
				probe_inject: siteMode === 'proxy' ? formProbeInject : false,
				probe_inject_exclude_prefixes: splitLinesOrCommas(formProbeExcludes),
				max_body_bytes: Number(formMaxBodyBytes) || 0,
				allowed_edges: formAllowedEdges,
				extra_ports: formExtraPorts
					.filter((ep) => ep.port > 0)
					.map((ep) => ({
						port: Number(ep.port),
						origin_port: ep.origin_port ? Number(ep.origin_port) : 0,
						protocol: ep.protocol || 'https'
					}))
			};
			if (siteMode === 'proxy' && formHCPath.trim()) {
				payload.health_check = {
					path: formHCPath.trim(),
					interval_seconds: Number(formHCInterval) || 30,
					timeout_seconds: Number(formHCTimeout) || 5,
					failure_threshold: Number(formHCFailures) || 3
				};
			}

			await api.post('/api/v1/domains', payload);

			// Optional follow-ups: Nebula static hosting config, High-Security Shield preset, Auto DYNA DNS
			const followUps: Array<{ label: string; promise: Promise<unknown> }> = [];
			if (siteMode === 'static' && authStore.isAdmin) {
				followUps.push({
					label: 'Nebula static hosting configuration',
					promise: api.put(`/api/v1/sites/${enc(d)}/nebula/config`, {
						enabled: true,
						overlay_mode: false,
						spa_fallback_path: formSpaFallback ? '/index.html' : ''
					})
				});
			}
			if (siteMode !== 'redirect' && preset === 'high_security') {
				followUps.push({
					label: 'Bot Shield high-security preset',
					promise: api.put(`/api/v1/domains/${enc(d)}/shield`, {
						enabled: true,
						mode: 'enforce',
						drop_ai_scrapers: true,
						exempt_api_from_pow: true,
						exempt_static_assets: true,
						exempt_well_known: true,
						exempt_machine_metadata: true,
						exempt_non_get_from_pow: true,
						rate_limit: {
							enabled: true,
							scope: 'cluster',
							key_by: 'ip',
							global_rps: 25,
							global_burst: 50,
							per_ip_rps: 5,
							per_ip_burst: 15,
							retry_after_seconds: 15
						},
						pow: {
							enabled: true,
							difficulty: 20,
							max_difficulty: 24,
							clearance_ttl_hours: 168,
							challenge_http_code: 418,
							cookie_binding: 'subnet',
							headless_threshold: 60,
							headless_action: 'bump_pow',
							headless_pow_bonus: 4
						}
					})
				});
			}
			if (formCreateDynaDns && matchedDnsZone && !d.startsWith('*.')) {
				const zn = matchedDnsZone.zone.toLowerCase().replace(/\.$/, '');
				const recName = d === zn ? '@' : d.slice(0, -(zn.length + 1));
				followUps.push({
					label: `DYNA DNS record in ${matchedDnsZone.zone}`,
					promise: api.post(`/api/v1/dns/zones/${enc(matchedDnsZone.zone)}/records`, {
						name: recName,
						type: 'DYNA',
						ttl: 300,
						dyna: { targets: [], fallback_ips: [] }
					})
				});
			}

			if (followUps.length > 0) {
				const settled = await Promise.allSettled(followUps.map((f) => f.promise));
				const failed: string[] = [];
				settled.forEach((res, idx) => {
					if (res.status === 'rejected') {
						const reason =
							res.reason instanceof ApiError ? res.reason.message : 'request failed';
						failed.push(`${followUps[idx].label}: ${reason}`);
					}
				});
				if (failed.length > 0) {
					toastStore.warning(`Website ${d} created, but follow-up failed — ${failed.join('; ')}`);
				}
			}

			toastStore.success(`Added website ${d}.`);
			showCreate = false;
			await goto(`/domains/${enc(d)}`);
		} catch (err) {
			createError = err instanceof ApiError ? err.message : 'Failed to add website.';
		} finally {
			creating = false;
		}
	}

	async function deleteDomain(domain: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Website',
			message: `Permanently delete ${domain} and its routing, Shield, and Cache settings from the cluster?`,
			confirmLabel: 'Delete Website',
			danger: true,
			requireText: domain
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domain)}`);
			toastStore.success(`Deleted ${domain}.`);
			selected = selected.filter((k) => k !== domain);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : `Failed to delete ${domain}.`);
		}
	}

	async function runBulk(
		patch: Omit<DomainBulkUpdateRequest, 'domains'>,
		label: string,
		keys: string[],
		clear: () => void
	) {
		const ok = await confirmStore.ask({
			title: `Bulk Action: ${label}`,
			message: `Apply "${label}" to ${keys.length} selected ${keys.length === 1 ? 'website' : 'websites'}?`,
			confirmLabel: 'Apply'
		});
		if (!ok) return;
		bulkBusy = true;
		try {
			await api.post('/api/v1/domains/bulk', { domains: keys, ...patch });
			toastStore.success(`Applied "${label}" to ${keys.length} websites.`);
			clear();
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Bulk update failed.');
		} finally {
			bulkBusy = false;
		}
	}

	type DomainRow = DomainConfig & Record<string, unknown>;

	const columns: ColumnDef<DomainRow>[] = [
		{ key: 'domain', label: 'Website / Domain', sortable: true },
		{
			key: 'origin',
			label: 'Destination',
			sortable: true,
			sortValue: (r) => r.redirect_to || r.origin || ''
		},
		{ key: 'protections', label: 'Protection & Features', hideOnMobile: true },
		{ key: 'cert', label: 'HTTPS / TLS', sortable: true, sortValue: (r) => (r.has_cert ? 1 : 0) },
		{ key: 'actions', label: '', align: 'right' }
	];

	const facets: FacetChip<DomainRow>[] = [
		{ id: 'shield', label: 'Bot Shield', predicate: (r) => Boolean(r.shield_enabled) },
		{ id: 'waf', label: 'Firewall (WAF)', predicate: (r) => Boolean(r.waf_enabled) },
		{ id: 'cache', label: 'Edge Cache', predicate: (r) => Boolean(r.cache_enabled) },
		{ id: 'redirect', label: 'Redirects', predicate: (r) => Boolean(r.redirect_to) },
		{ id: 'nocert', label: 'TLS Pending', predicate: (r) => !r.has_cert }
	];

	let tableRows = $derived(domains as DomainRow[]);
</script>

<svelte:head>
	<title>Sites &amp; Domains · Flaron</title>
</svelte:head>

<div class="space-y-5">
	<PageHeader
		title="Sites & Domains"
		subtitle="Public hostnames served by Flaron — reverse proxies, static sites, and HTTP redirects."
	>
		{#snippet actions()}
			<button type="button" class="btn btn-sm btn-secondary" onclick={loadAll} disabled={loading}>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				<span>Refresh</span>
			</button>
			<button type="button" class="btn btn-sm btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				<span>Add Website</span>
			</button>
		{/snippet}
	</PageHeader>

	<DataTable
		rows={tableRows}
		{columns}
		{facets}
		rowKey={(r) => r.domain}
		searchText={(r) => `${r.domain} ${r.origin} ${r.redirect_to ?? ''} ${(r.allowed_edges ?? []).join(' ')}`}
		searchPlaceholder="Filter websites, origins, redirects…"
		defaultSort="domain"
		selectable={authStore.isAdmin}
		bind:selectedKeys={selected}
		{loading}
		emptyTitle="No websites configured yet"
		emptyDescription="Add your first website to route traffic through Flaron with automatic HTTPS, caching, and bot protection."
	>
		{#snippet emptyAction()}
			<button type="button" class="btn btn-sm btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				<span>Add Your First Website</span>
			</button>
		{/snippet}

		{#snippet bulkActions(keys, clear)}
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() =>
					runBulk({ shield_enabled: true, shield_mode: 'enforce' }, 'Enable Bot Shield (Enforce)', keys, clear)}
			>
				Shield Enforce
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ shield_enabled: false }, 'Disable Bot Shield', keys, clear)}
			>
				Shield Off
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ waf_enabled: true }, 'Enable Firewall (WAF)', keys, clear)}
			>
				WAF On
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ cache_enabled: true }, 'Enable Edge Cache', keys, clear)}
			>
				Cache On
			</button>
			<button
				type="button"
				class="btn btn-sm btn-secondary"
				disabled={bulkBusy}
				onclick={() => runBulk({ cache_enabled: false }, 'Disable Edge Cache', keys, clear)}
			>
				Cache Off
			</button>
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-2.5">
				<div class="flex flex-wrap items-center gap-2">
					<a
						href="/domains/{enc(row.domain)}"
						class="font-mono font-semibold hover:underline"
						style="color: var(--accent-text);"
					>
						{row.domain}
					</a>
					{#if row.wildcard || row.domain.startsWith('*.')}
						<Badge variant="neutral">Wildcard</Badge>
					{/if}
					{#if row.extra_ports && row.extra_ports.length > 0}
						<Badge variant="neutral" mono>+{row.extra_ports.map((p) => p.port).join(',')}</Badge>
					{/if}
				</div>
			</td>

			<td class="px-4 py-2.5">
				{#if row.redirect_to}
					<div class="flex items-center gap-1.5 text-xs">
						<Badge variant="neutral">{row.redirect_status || 301}</Badge>
						<span class="max-w-[220px] truncate font-mono" style="color: var(--text-secondary);">
							→ {row.redirect_to}
						</span>
					</div>
				{:else if row.origin && originNamesSet.has(row.origin)}
					<a
						href="/origins/{enc(row.origin)}"
						class="inline-flex items-center gap-1 font-mono text-xs hover:underline"
						style="color: var(--text-secondary);"
					>
						<Server class="h-3 w-3" style="color: var(--text-muted);" />
						<span>{row.origin}</span>
					</a>
				{:else if row.origin}
					<span class="font-mono text-xs" style="color: var(--text-secondary);">{row.origin}</span>
				{:else if row.nebula_enabled}
					<a
						href="/nebula"
						class="inline-flex items-center gap-1 text-xs hover:underline"
						style="color: var(--text-secondary);"
					>
						<Cloud class="h-3.5 w-3.5" style="color: var(--text-muted);" />
						<span>Static Hosting (Nebula)</span>
					</a>
				{:else}
					<span class="text-xs" style="color: var(--text-muted);">—</span>
				{/if}
			</td>

			<td class="hidden px-4 py-2.5 md:table-cell">
				<div class="flex flex-wrap items-center gap-1.5">
					{#if row.shield_enabled}
						<Badge variant={row.shield_mode === 'monitor' ? 'warning' : 'success'}>
							<Shield class="h-3 w-3" />
							{row.shield_mode === 'monitor' ? 'Shield Monitor' : 'Shield'}
						</Badge>
					{/if}
					{#if row.waf_enabled}
						<Badge variant={row.waf_detection_only ? 'warning' : 'neutral'}>
							{row.waf_detection_only ? 'WAF Log' : 'WAF'}
						</Badge>
					{/if}
					{#if row.cache_enabled}
						<Badge variant="neutral">Cache</Badge>
					{/if}
					{#if row.websocket}
						<Badge variant="neutral">WS</Badge>
					{/if}
					{#if row.halo_enabled}
						<Badge variant="neutral">Halo</Badge>
					{/if}
					{#if row.nebula_enabled && row.origin}
						<Badge variant="neutral">Nebula</Badge>
					{/if}
				</div>
			</td>

			<td class="px-4 py-2.5">
				<a href="/certs/{enc(row.domain)}" class="inline-block hover:opacity-80">
					{#if row.has_cert}
						<Badge variant="success">
							<Lock class="h-3 w-3" /> Valid
						</Badge>
					{:else}
						<Badge variant="warning">
							<AlertTriangle class="h-3 w-3" /> Pending
						</Badge>
					{/if}
				</a>
			</td>

			<td class="px-4 py-2.5 text-right">
				<div class="inline-flex items-center gap-1">
					<a href="/domains/{enc(row.domain)}" class="btn btn-sm btn-secondary">
						<span>Manage</span>
						<ExternalLink class="h-3 w-3" />
					</a>
					<button
						type="button"
						class="btn btn-sm btn-danger-ghost"
						aria-label="Delete {row.domain}"
						onclick={() => deleteDomain(row.domain)}
					>
						<Trash2 class="h-3.5 w-3.5" />
					</button>
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<!-- 3-Step Guided "Add Website" Wizard Modal -->
<Modal
	open={showCreate}
	title="Add Website"
	subtitle="Step {wizardStep} of 3 — {wizardStep === 1
		? 'Domain & hosting type'
		: wizardStep === 2
			? 'Content destination & DNS'
			: 'Protection preset & advanced options'}"
	size="lg"
	onClose={() => (showCreate = false)}
>
	<!-- Stepper indicator -->
	<div class="mb-5 grid grid-cols-3 gap-2">
		{#each [
			{ step: 1, label: '1. Website & Type' },
			{ step: 2, label: '2. Destination & DNS' },
			{ step: 3, label: '3. Protection & Launch' }
		] as s (s.step)}
			<button
				type="button"
				disabled={s.step > wizardStep}
				onclick={() => {
					if (s.step < wizardStep) wizardStep = s.step as 1 | 2 | 3;
				}}
				class="flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-2 text-xs font-medium transition-colors"
				style={wizardStep === s.step
					? 'background: var(--accent-muted); border-color: var(--accent); color: var(--accent-text);'
					: wizardStep > s.step
						? 'background: var(--success-bg); border-color: transparent; color: var(--success-text);'
						: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);'}
			>
				{#if wizardStep > s.step}
					<Check class="h-3.5 w-3.5" />
				{/if}
				<span>{s.label}</span>
			</button>
		{/each}
	</div>

	<form id="create-domain-form" class="space-y-5" onsubmit={handleCreate}>
		{#if createError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{createError}
			</div>
		{/if}

		{#if wizardStep === 1}
			<div class="space-y-4">
				<div>
					<label class="label" for="create-domain-name">Domain Name</label>
					<input
						id="create-domain-name"
						type="text"
						class="input font-mono"
						placeholder="app.example.com or *.example.com"
						bind:value={formDomain}
						required
					/>
					<p class="field-hint">
						Enter the public hostname visitors will type in their browser.
					</p>
				</div>

				<div>
					<span class="label">How should Flaron serve this website?</span>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
						<button
							type="button"
							onclick={() => (siteMode = 'proxy')}
							class="rounded-xl border p-3.5 text-left transition-colors"
							style={siteMode === 'proxy'
								? 'background: var(--accent-muted); border-color: var(--accent);'
								: 'background: var(--bg-raised); border-color: var(--border);'}
						>
							<Server class="mb-2 h-4 w-4" style="color: var(--accent-text);" />
							<div class="text-sm font-semibold" style="color: var(--text-primary);">Reverse Proxy</div>
							<p class="mt-1 text-xs leading-relaxed" style="color: var(--text-muted);">
								Forward traffic to your backend server with edge caching, WAF &amp; Bot Shield.
							</p>
						</button>

						<button
							type="button"
							onclick={() => (siteMode = 'static')}
							class="rounded-xl border p-3.5 text-left transition-colors"
							style={siteMode === 'static'
								? 'background: var(--accent-muted); border-color: var(--accent);'
								: 'background: var(--bg-raised); border-color: var(--border);'}
						>
							<Cloud class="mb-2 h-4 w-4" style="color: var(--accent-text);" />
							<div class="text-sm font-semibold" style="color: var(--text-primary);">
								Static Site (Nebula)
							</div>
							<p class="mt-1 text-xs leading-relaxed" style="color: var(--text-muted);">
								Host HTML, CSS, JS, or SPAs directly at the edge with zero origin server.
							</p>
						</button>

						<button
							type="button"
							onclick={() => (siteMode = 'redirect')}
							class="rounded-xl border p-3.5 text-left transition-colors"
							style={siteMode === 'redirect'
								? 'background: var(--accent-muted); border-color: var(--accent);'
								: 'background: var(--bg-raised); border-color: var(--border);'}
						>
							<ArrowRight class="mb-2 h-4 w-4" style="color: var(--accent-text);" />
							<div class="text-sm font-semibold" style="color: var(--text-primary);">HTTP Redirect</div>
							<p class="mt-1 text-xs leading-relaxed" style="color: var(--text-muted);">
								Forward visitors to another domain or URL with a 301/302/307/308 status.
							</p>
						</button>
					</div>
				</div>
			</div>
		{:else if wizardStep === 2}
			<div class="space-y-4">
				{#if siteMode === 'proxy'}
					<div class="space-y-3">
						<div class="flex items-center justify-between gap-2">
							<label class="label !mb-0" for="create-origin">Backend Server (Origin)</label>
							<button
								type="button"
								class="text-xs font-medium hover:underline"
								style="color: var(--accent-text);"
								onclick={() => (showInlineOrigin = !showInlineOrigin)}
							>
								{showInlineOrigin ? 'Hide new origin form' : '+ Create New Origin'}
							</button>
						</div>

						<FilterableSelect
							id="create-origin"
							mono
							allowCustom
							customLabel={(q) => `Use direct host "${q}"`}
							placeholder="Choose a backend origin or type host:port…"
							bind:value={formOrigin}
							options={originOptions}
						/>

						{#if showInlineOrigin}
							<div
								class="space-y-3 rounded-xl border p-4"
								style="background: var(--bg-raised); border-color: var(--border-strong);"
							>
								<div class="text-xs font-semibold" style="color: var(--text-primary);">
									Create New Backend Origin
								</div>
								<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
									<div>
										<label class="label text-xs" for="inl-orig-name">Origin Name</label>
										<input
											id="inl-orig-name"
											type="text"
											class="input font-mono"
											placeholder="app-backend"
											bind:value={inlineOrigName}
										/>
									</div>
									<div>
										<label class="label text-xs" for="inl-orig-addr">Host or IP Address</label>
										<input
											id="inl-orig-addr"
											type="text"
											class="input font-mono"
											placeholder="203.0.113.10"
											bind:value={inlineOrigAddr}
										/>
									</div>
									<div>
										<label class="label text-xs" for="inl-orig-port">Port</label>
										<input
											id="inl-orig-port"
											type="number"
											min="1"
											max="65535"
											class="input font-mono"
											bind:value={inlineOrigPort}
										/>
									</div>
								</div>
								<div class="flex flex-wrap items-center justify-between gap-3">
									<ToggleSwitch
										compact
										bind:checked={inlineOrigTls}
										label="Connect over HTTPS (TLS)"
									/>
									<button
										type="button"
										class="btn btn-sm btn-primary"
										disabled={inlineOrigSaving}
										onclick={createInlineOrigin}
									>
										{inlineOrigSaving ? 'Creating…' : 'Save & Select Origin'}
									</button>
								</div>
							</div>
						{/if}
					</div>
				{:else if siteMode === 'static'}
					<div
						class="space-y-3 rounded-xl border p-4"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<div class="text-sm font-semibold" style="color: var(--text-primary);">
							Static Hosting (Nebula)
						</div>
						<p class="text-xs leading-relaxed" style="color: var(--text-muted);">
							This site will be hosted directly on Flaron's edge nodes with no origin server required.
							After creating it, upload a <code class="font-mono">.tar</code> bundle or deploy via CI from
							<strong>Static Hosting (Nebula)</strong>.
						</p>
						<ToggleSwitch
							bind:checked={formSpaFallback}
							label="Enable Single-Page App (SPA) fallback (/index.html)"
							description="Recommended for React, Vue, Svelte, and client-side routed apps."
						/>
					</div>
				{:else}
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<div class="sm:col-span-2">
							<label class="label" for="create-redirect-to">Redirect Destination URL</label>
							<input
								id="create-redirect-to"
								type="text"
								class="input font-mono"
								placeholder="https://canonical.example.com"
								bind:value={formRedirectTo}
								required
							/>
						</div>
						<div>
							<label class="label" for="create-redirect-status">HTTP Status</label>
							<FilterableSelect
								id="create-redirect-status"
								bind:value={formRedirectStatus}
								options={REDIRECT_STATUS_OPTIONS}
							/>
						</div>
					</div>
				{/if}

				<!-- DNS & HTTPS Auto-Detection Box -->
				<div
					class="space-y-2.5 rounded-xl border p-4 text-xs"
					style="background: var(--bg-raised); border-color: var(--border);"
				>
					<div class="font-semibold" style="color: var(--text-primary);">DNS &amp; Automatic HTTPS</div>
					{#if matchedDnsZone && !formDomain.trim().startsWith('*.')}
						<label class="flex items-start gap-2" style="color: var(--text-primary);">
							<input type="checkbox" class="mt-0.5" bind:checked={formCreateDynaDns} />
							<span>
								Create automatic geo-routed DNS record (<code class="font-mono">DYNA</code>) in zone
								<strong class="font-mono">{matchedDnsZone.zone}</strong>
							</span>
						</label>
					{:else}
						<p style="color: var(--text-muted);">
							Point your domain's DNS record to Flaron (or add an authoritative zone under
							<a href="/dns" class="underline" style="color: var(--accent-text);">DNS &amp; Routing</a>).
						</p>
					{/if}
					<p style="color: var(--text-muted);">
						An automatic Let's Encrypt TLS certificate will be issued once DNS resolves to your edge nodes.
					</p>
				</div>
			</div>
		{:else}
			<!-- Step 3: Protection & Speed Preset + Collapsible Advanced -->
			<div class="space-y-4">
				{#if siteMode !== 'redirect'}
					<div>
						<span class="label">Protection &amp; Caching Preset</span>
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-3">
							<button
								type="button"
								onclick={() => applyPreset('standard')}
								class="rounded-xl border p-3 text-left transition-colors"
								style={preset === 'standard'
									? 'background: var(--accent-muted); border-color: var(--accent);'
									: 'background: var(--bg-raised); border-color: var(--border);'}
							>
								<div class="text-xs font-semibold" style="color: var(--text-primary);">
									Standard Website
								</div>
								<p class="mt-1 text-[11px]" style="color: var(--text-muted);">
									Edge Cache ON · Firewall L1 · Recommended default.
								</p>
							</button>

							<button
								type="button"
								onclick={() => applyPreset('high_security')}
								class="rounded-xl border p-3 text-left transition-colors"
								style={preset === 'high_security'
									? 'background: var(--accent-muted); border-color: var(--accent);'
									: 'background: var(--bg-raised); border-color: var(--border);'}
							>
								<div class="text-xs font-semibold" style="color: var(--text-primary);">
									High-Security / Anti-Scraper
								</div>
								<p class="mt-1 text-[11px]" style="color: var(--text-muted);">
									Cache ON · Firewall L2 · Bot Shield + Browser Check (PoW 20).
								</p>
							</button>

							<button
								type="button"
								onclick={() => applyPreset('api')}
								class="rounded-xl border p-3 text-left transition-colors"
								style={preset === 'api'
									? 'background: var(--accent-muted); border-color: var(--accent);'
									: 'background: var(--bg-raised); border-color: var(--border);'}
							>
								<div class="text-xs font-semibold" style="color: var(--text-primary);">
									API / WebSocket
								</div>
								<p class="mt-1 text-[11px]" style="color: var(--text-muted);">
									Cache OFF · Firewall L1 · WebSocket passthrough ON.
								</p>
							</button>
						</div>
					</div>
				{/if}

				<!-- Collapsible Advanced (100% of DB fields preserved) -->
				<CollapsibleSection
					title="Advanced Routing, Limits & Health Checks"
					subtitle="Optional tuning — all settings can also be changed anytime later."
					summary={[
						formCache ? 'Cache ON' : 'Cache OFF',
						formWaf ? `WAF L${formWafParanoia}` : 'WAF OFF',
						formWebsocket ? 'WS' : '',
						formAllowedEdges.length > 0 ? `${formAllowedEdges.length} edges` : 'All edges'
					]
						.filter(Boolean)
						.join(' · ')}
					bind:open={advancedOpen}
				>
					<div class="space-y-4">
						{#if siteMode !== 'redirect'}
							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
								<ToggleSwitch compact bind:checked={formCache} label="Edge Cache" />
								<ToggleSwitch compact bind:checked={formWaf} label="Firewall (WAF)" />
								<ToggleSwitch
									compact
									bind:checked={formWafDetectOnly}
									disabled={!formWaf}
									label="Firewall Log-Only Mode"
								/>
								{#if siteMode === 'proxy'}
									<ToggleSwitch compact bind:checked={formWebsocket} label="WebSocket Passthrough" />
									<ToggleSwitch compact bind:checked={formIPv6} label="Prefer IPv6 Origin" />
									<ToggleSwitch compact bind:checked={formProbeInject} label="RUM Speed Probe Inject" />
								{/if}
							</div>

							<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
								{#if formWaf}
									<div>
										<label class="label" for="create-waf-paranoia">Firewall Sensitivity Level</label>
										<FilterableSelect
											id="create-waf-paranoia"
											bind:value={formWafParanoia}
											options={WAF_LEVEL_OPTIONS}
										/>
									</div>
								{/if}

								<ByteInput
									id="create-max-body"
									label="Max Upload / Request Body Size"
									bind:value={formMaxBodyBytes}
									defaultUnit="MiB"
								/>
							</div>

							{#if formProbeInject}
								<div>
									<label class="label" for="create-probe-excludes">
										Probe Exclude Path Prefixes (comma or newline)
									</label>
									<input
										id="create-probe-excludes"
										type="text"
										class="input font-mono"
										placeholder="/api/, /admin/"
										bind:value={formProbeExcludes}
									/>
								</div>
							{/if}
						{/if}

						{#if edges.length > 0}
							<div>
								<label class="label" for="create-edges">
									Restrict to Specific Edge Nodes (leave empty for all nodes)
								</label>
								<FilterableMultiSelect
									id="create-edges"
									mono
									placeholder="All edge nodes (default)"
									bind:selected={formAllowedEdges}
									options={edgeOptions}
								/>
							</div>
						{/if}

						{#if siteMode === 'proxy'}
							<!-- Extra Ports -->
							<div>
								<div class="mb-2 flex items-center justify-between">
									<span class="label !mb-0">Extra Listener Ports</span>
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										onclick={() =>
											(formExtraPorts = [
												...formExtraPorts,
												{ port: 8448, origin_port: 443, protocol: 'https' }
											])}
									>
										<Plus class="h-3.5 w-3.5" /> Add Port
									</button>
								</div>
								{#each formExtraPorts as ep, idx}
									<div class="mb-2 grid grid-cols-1 gap-2 sm:grid-cols-4">
										<input
											type="number"
											class="input font-mono"
											placeholder="Listen port"
											aria-label="Listen port"
											bind:value={ep.port}
										/>
										<input
											type="number"
											class="input font-mono"
											placeholder="Origin port (0=same)"
											aria-label="Origin port"
											bind:value={ep.origin_port}
										/>
										<FilterableSelect
											ariaLabel="Port protocol"
											value={ep.protocol || 'https'}
											options={PROTOCOL_OPTIONS}
											onchange={(v) => (ep.protocol = v || 'https')}
										/>
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost"
											onclick={() => (formExtraPorts = formExtraPorts.filter((_, i) => i !== idx))}
										>
											Remove
										</button>
									</div>
								{/each}
							</div>

							<!-- Active Origin Health Check -->
							<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border);">
								<div
									class="text-xs font-semibold uppercase tracking-wider"
									style="color: var(--text-muted);"
								>
									Active Origin Health Check (Optional)
								</div>
								<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
									<div>
										<label class="label" for="create-hc-path">Probe Path</label>
										<input
											id="create-hc-path"
											type="text"
											class="input font-mono"
											placeholder="/healthz"
											bind:value={formHCPath}
										/>
									</div>
									<div>
										<label class="label" for="create-hc-failures">Failure Threshold</label>
										<input
											id="create-hc-failures"
											type="number"
											min="1"
											class="input font-mono"
											bind:value={formHCFailures}
										/>
									</div>
									<DurationInput
										id="create-hc-interval"
										label="Check Interval"
										bind:value={formHCInterval}
										min={1}
									/>
									<DurationInput
										id="create-hc-timeout"
										label="Probe Timeout"
										bind:value={formHCTimeout}
										min={1}
									/>
								</div>
							</div>
						{/if}
					</div>
				</CollapsibleSection>
			</div>
		{/if}
	</form>

	{#snippet footer()}
		<div class="flex w-full items-center justify-between gap-2">
			<div>
				{#if wizardStep > 1}
					<button
						type="button"
						class="btn btn-secondary"
						onclick={() => (wizardStep = (wizardStep - 1) as 1 | 2)}
					>
						<ChevronLeft class="h-4 w-4" />
						<span>Back</span>
					</button>
				{:else}
					<button type="button" class="btn btn-secondary" onclick={() => (showCreate = false)}>
						Cancel
					</button>
				{/if}
			</div>

			<div class="flex items-center gap-2">
				{#if wizardStep < 3}
					<button type="button" class="btn btn-primary" onclick={nextStep}>
						<span>Continue</span>
						<ArrowRight class="h-4 w-4" />
					</button>
				{:else}
					<button type="submit" form="create-domain-form" class="btn btn-primary" disabled={creating}>
						{creating ? 'Creating Website…' : 'Create Website'}
					</button>
				{/if}
			</div>
		</div>
	{/snippet}
</Modal>
