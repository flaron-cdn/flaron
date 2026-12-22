<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Save, Trash2, Globe, Lock, AlertTriangle, Shield, ExternalLink } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DirtyGuard,
		DurationInput,
		FilterableMultiSelect,
		FilterableSelect,
		PageHeader,
		ToggleSwitch
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import type {
		GlobalSettings,
		IssuedOriginCert,
		OriginACMEEAB,
		OriginMTLSMode,
		OriginServer,
		OriginTunnelStatus,
		OriginTunnelToken,
		TrustedOriginCA
	} from '$lib/types';

	const MTLS_MODE_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Off (Default)', description: 'Do not present a client certificate to this origin.' },
		{ value: 'off', label: 'Off', description: 'Explicitly disable edge-to-origin mTLS.' },
		{ value: 'cluster', label: 'Cluster Edge mTLS CA', description: 'Present a short-lived client cert signed by the shared cluster mTLS CA.' },
		{ value: 'per_origin', label: 'Per-Origin mTLS CA', description: 'Present a dedicated client cert signed by a CA unique to this origin.' }
	];

	interface TrustedCAItem {
		id: string;
		name?: string;
		subject?: string;
		sha256_fingerprint?: string;
	}

	const CA_TRUST_POLICY_OPTIONS: SelectOption[] = [
		{
			value: '',
			label: 'Default (System + Cluster Private CAs)',
			description: 'Trust system root CAs plus all cluster-wide Trusted Origin CAs.'
		},
		{
			value: 'system_and_cluster',
			label: 'System + All Cluster Private CAs',
			description: 'Explicitly trust system roots and every CA listed under Trusted Origin CAs.'
		},
		{
			value: 'pinned_only',
			label: 'Pinned Private CAs Only',
			description: 'Strict least-privilege: trust ONLY the specific private CA(s) selected below.'
		},
		{
			value: 'system_only',
			label: 'System Root CAs Only',
			description: 'Verify exclusively against OS public roots; ignore all cluster private CAs.'
		},
		{
			value: 'flaron_ca_only',
			label: 'Flaron Origin CA Only',
			description: 'Accept only certificates signed by the Flaron-managed Origin Root CA.'
		}
	];

	const HTTP_PROTOCOL_OPTIONS: SelectOption[] = [
		{ value: 'auto', label: 'Auto (Prefer HTTP/2)', description: 'Negotiate HTTP/2 over ALPN with HTTP/1.1 fallback' },
		{ value: 'http1', label: 'HTTP/1.1 Only', description: 'Force HTTP/1.1 for backends incompatible with HTTP/2' },
		{ value: 'http2', label: 'HTTP/2 Only', description: 'Require HTTP/2 upstream connections' }
	];

	const IPV6_PREF_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit Default', description: 'Use default IPv4/IPv6 selection (can be overridden per site)' },
		{ value: 'enabled', label: 'Prefer IPv6', description: 'Dial IPv6 first on edge nodes with IPv6 egress' },
		{ value: 'disabled', label: 'Prefer IPv4', description: 'Prefer IPv4 even if IPv6 addresses exist' }
	];

	let originName = $derived(decodeURIComponent(page.params.name ?? ''));

	let loading = $state(true);
	let saving = $state(false);
	let notFound = $state(false);
	let original = $state<OriginServer | null>(null);
	let referencingDomains = $state<string[]>([]);
	let trustedCAs = $state<TrustedCAItem[]>([]);
	let clusterSettings = $state<GlobalSettings | null>(null);

	// Section expansion states
	let caSectionOpen = $state(false);
	let acmeSectionOpen = $state(false);
	let mtlsSectionOpen = $state(false);
	let pkiSectionOpen = $state(false);
	let tunnelSectionOpen = $state(false);
	let netSectionOpen = $state(false);
	let timeoutsSectionOpen = $state(false);
	let healthSectionOpen = $state(false);

	// Origin Isolation fields
	let acmeHttp01Passthrough = $state(false);
	let acmeHttp01Port = $state(0);
	let mtlsMode = $state<OriginMTLSMode>('');
	let tunnelEnabled = $state(false);

	// Managed PKI / ACME EAB / Scoped Pin / Tunnel runtime state
	let pinnedCAs = $state<TrustedOriginCA[]>([]);
	let pinName = $state('');
	let pinPem = $state('');
	let mintResult = $state<IssuedOriginCert | null>(null);
	let acmeEABs = $state<OriginACMEEAB[]>([]);
	let newEAB = $state<OriginACMEEAB | null>(null);
	let eabLabel = $state('');
	let tunnelTokens = $state<OriginTunnelToken[]>([]);
	let newTunnelToken = $state<OriginTunnelToken | null>(null);
	let tunnelLabel = $state('');
	let tunnelStatus = $state<OriginTunnelStatus | null>(null);
	let pkiBusy = $state('');

	// Core Connection fields
	let address = $state('');
	let port = $state(443);
	let tls = $state(true);
	let tlsVerifyMode = $state('');
	let caTrustPolicy = $state('');
	let trustedCaIds = $state<string[]>([]);

	// Networking & Protocol fields
	let httpProtocol = $state('auto');
	let ipv6Preferred = $state('');
	let sniHostname = $state('');
	let ipv4Text = $state('');
	let ipv6Text = $state('');

	// Timeouts, Pool & Body Limit fields
	let dialTimeoutSeconds = $state(0);
	let tlsHandshakeTimeoutSeconds = $state(0);
	let responseHeaderTimeoutSeconds = $state(0);
	let idleConnTimeoutSeconds = $state(0);
	let maxIdleConnsPerHost = $state(0);
	let maxBodyBytes = $state(0);

	// Origin Health Check fields
	let hcEnabled = $state(false);
	let hcPath = $state('/healthz');
	let hcIntervalSeconds = $state(0);
	let hcTimeoutSeconds = $state(5);
	let hcFailureThreshold = $state(3);

	let clusterDefaultTlsLabel = $derived.by(() => {
		const m = clusterSettings?.default_origin_tls_verify_mode;
		if (m === 'permissive_warn') return 'Permissive';
		if (m === 'insecure') return 'Insecure';
		return 'Strict';
	});

	let tlsVerifyOptions = $derived<SelectOption[]>([
		{
			value: '',
			label: `Inherit Cluster Default (${clusterDefaultTlsLabel})`,
			description: 'Follows Default Origin TLS Verification in Cluster Settings.'
		},
		{
			value: 'strict',
			label: 'Strict (Recommended)',
			description: 'Enforce full X.509 certificate chain + SNI validation; reject untrusted certs.'
		},
		{
			value: 'permissive_warn',
			label: 'Permissive (Log & Capture CAs)',
			description: 'Allow untrusted certs while capturing issuers in Trusted Origin CAs for onboarding.'
		},
		{
			value: 'insecure',
			label: 'Insecure (Skip Verification — Dev Only)',
			description: 'Silently skip TLS certificate verification for this origin.'
		}
	]);

	let caOptions = $derived<SelectOption[]>(
		trustedCAs.map((ca) => ({
			value: ca.id,
			label: ca.name || ca.subject || ca.id,
			description: ca.subject || ca.sha256_fingerprint?.slice(0, 20),
			badge: ca.sha256_fingerprint ? ca.sha256_fingerprint.slice(0, 8) : undefined
		}))
	);

	function buildPayload() {
		return {
			name: originName,
			address: address.trim(),
			port: Number(port) || 0,
			tls,
			tls_verify_mode: tls ? tlsVerifyMode : '',
			ca_trust_policy: tls ? caTrustPolicy : '',
			trusted_ca_ids: tls ? trustedCaIds : [],
			http_protocol: httpProtocol === 'auto' ? '' : httpProtocol,
			ipv6_preferred: ipv6Preferred,
			sni_hostname: sniHostname.trim(),
			ipv4_addresses: splitLinesOrCommas(ipv4Text),
			ipv6_addresses: splitLinesOrCommas(ipv6Text),
			dial_timeout_seconds: Math.max(0, Number(dialTimeoutSeconds) || 0),
			tls_handshake_timeout_seconds: Math.max(0, Number(tlsHandshakeTimeoutSeconds) || 0),
			response_header_timeout_seconds: Math.max(0, Number(responseHeaderTimeoutSeconds) || 0),
			idle_conn_timeout_seconds: Math.max(0, Number(idleConnTimeoutSeconds) || 0),
			max_idle_conns_per_host: Math.max(0, Number(maxIdleConnsPerHost) || 0),
			max_body_bytes: Math.max(0, Number(maxBodyBytes) || 0),
			acme_http01_passthrough: acmeHttp01Passthrough,
			acme_http01_port: Math.max(0, Number(acmeHttp01Port) || 0),
			mtls_mode: mtlsMode,
			tunnel_enabled: tunnelEnabled,
			health_check: hcEnabled
				? {
						path: hcPath.trim() || '/',
						interval_seconds: Math.max(0, Number(hcIntervalSeconds) || 0),
						timeout_seconds: Math.max(0, Number(hcTimeoutSeconds) || 0),
						failure_threshold: Math.max(0, Number(hcFailureThreshold) || 0)
					}
				: null
		};
	}

	function snapshotPayload() {
		return JSON.stringify(buildPayload());
	}

	let initialSnapshot = $state('');
	let dirty = $derived(initialSnapshot !== '' && snapshotPayload() !== initialSnapshot);

	let caSummary = $derived.by(() => {
		if (caTrustPolicy === 'flaron_ca_only') return 'Flaron Origin CA Only';
		if (caTrustPolicy === 'pinned_only') return `Pinned Only (${trustedCaIds.length} CA)`;
		if (caTrustPolicy === 'system_only') return 'System Roots Only';
		if (caTrustPolicy === 'system_and_cluster') return 'System + Cluster CAs';
		return 'Default (System + Cluster CAs)';
	});

	let netSummary = $derived.by(() => {
		const parts: string[] = [];
		if (httpProtocol && httpProtocol !== 'auto') parts.push(httpProtocol === 'http1' ? 'HTTP/1.1' : 'HTTP/2');
		if (ipv6Preferred === 'enabled') parts.push('Prefer IPv6');
		if (ipv6Preferred === 'disabled') parts.push('Prefer IPv4');
		if (sniHostname.trim()) parts.push(`SNI: ${sniHostname.trim()}`);
		const v4 = splitLinesOrCommas(ipv4Text).length;
		const v6 = splitLinesOrCommas(ipv6Text).length;
		if (v4) parts.push(`${v4} IPv4`);
		if (v6) parts.push(`${v6} IPv6`);
		return parts.length > 0 ? parts.join(' · ') : 'Auto HTTP/2 · DNS resolved';
	});

	let timeoutsSummary = $derived.by(() => {
		const parts: string[] = [];
		if (dialTimeoutSeconds > 0) parts.push(`Dial ${dialTimeoutSeconds}s`);
		if (responseHeaderTimeoutSeconds > 0) parts.push(`Header ${responseHeaderTimeoutSeconds}s`);
		if (maxIdleConnsPerHost > 0) parts.push(`Pool ${maxIdleConnsPerHost}`);
		if (maxBodyBytes > 0) parts.push(`Max ${formatBytes(maxBodyBytes)}`);
		return parts.length > 0 ? parts.join(' · ') : 'Inheriting cluster defaults';
	});

	let healthSummary = $derived(
		hcEnabled
			? `${hcPath.trim() || '/'} · ${hcIntervalSeconds > 0 ? `${hcIntervalSeconds}s` : 'cluster interval'}`
			: 'Disabled'
	);

	function applyFromOrigin(o: OriginServer) {
		original = o;
		address = o.address ?? '';
		port = o.port ?? (o.tls ? 443 : 80);
		tls = Boolean(o.tls);
		tlsVerifyMode = o.tls_verify_mode ?? '';
		caTrustPolicy = o.ca_trust_policy ?? '';
		trustedCaIds = [...(o.trusted_ca_ids ?? [])];
		httpProtocol = o.http_protocol || 'auto';
		ipv6Preferred = o.ipv6_preferred ?? '';
		sniHostname = o.sni_hostname ?? '';
		ipv4Text = joinLines(o.ipv4_addresses);
		ipv6Text = joinLines(o.ipv6_addresses);
		dialTimeoutSeconds = o.dial_timeout_seconds ?? 0;
		tlsHandshakeTimeoutSeconds = o.tls_handshake_timeout_seconds ?? 0;
		responseHeaderTimeoutSeconds = o.response_header_timeout_seconds ?? 0;
		idleConnTimeoutSeconds = o.idle_conn_timeout_seconds ?? 0;
		maxIdleConnsPerHost = o.max_idle_conns_per_host ?? 0;
		maxBodyBytes = o.max_body_bytes ?? 0;
		acmeHttp01Passthrough = Boolean(o.acme_http01_passthrough);
		acmeHttp01Port = o.acme_http01_port ?? 0;
		mtlsMode = (o.mtls_mode as OriginMTLSMode) ?? '';
		tunnelEnabled = Boolean(o.tunnel_enabled);

		if (o.health_check && (o.health_check.path || o.health_check.interval_seconds || o.health_check.timeout_seconds || o.health_check.failure_threshold)) {
			hcEnabled = true;
			hcPath = o.health_check.path || '/healthz';
			hcIntervalSeconds = o.health_check.interval_seconds ?? 0;
			hcTimeoutSeconds = o.health_check.timeout_seconds ?? 5;
			hcFailureThreshold = o.health_check.failure_threshold ?? 3;
		} else {
			hcEnabled = false;
			hcPath = '/healthz';
			hcIntervalSeconds = 0;
			hcTimeoutSeconds = 5;
			hcFailureThreshold = 3;
		}

		referencingDomains = o.domains ?? [];
		caSectionOpen = Boolean(o.ca_trust_policy || (o.trusted_ca_ids?.length ?? 0) > 0);
		netSectionOpen = Boolean(
			o.sni_hostname ||
				(o.http_protocol && o.http_protocol !== 'auto') ||
				o.ipv6_preferred ||
				(o.ipv4_addresses?.length ?? 0) > 0 ||
				(o.ipv6_addresses?.length ?? 0) > 0
		);
		timeoutsSectionOpen = Boolean(
			o.dial_timeout_seconds ||
				o.tls_handshake_timeout_seconds ||
				o.response_header_timeout_seconds ||
				o.idle_conn_timeout_seconds ||
				o.max_idle_conns_per_host ||
				o.max_body_bytes
		);
		healthSectionOpen = hcEnabled;
		initialSnapshot = snapshotPayload();
	}

	async function loadOrigin() {
		loading = true;
		notFound = false;
		try {
			const [data, caResp, settingsResp] = await Promise.all([
				api.get<OriginServer>(`/api/v1/origins/${enc(originName)}`),
				api
					.get<{ trusted_cas?: TrustedCAItem[] }>('/api/v1/origin-cas')
					.catch(() => ({ trusted_cas: [] })),
				api.get<GlobalSettings>('/api/v1/settings').catch(() => null)
			]);
			trustedCAs = caResp?.trusted_cas ?? [];
			clusterSettings = settingsResp;
			applyFromOrigin(data);
			void loadIsolationState();
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				notFound = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load origin');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadOrigin();
	});

	async function loadIsolationState() {
		try {
			const [pinRes, eabRes, tokRes, stRes] = await Promise.all([
				api.get<{ pinned_cas?: TrustedOriginCA[] }>(`/api/v1/origins/${enc(originName)}/pinned-cas`).catch(() => ({ pinned_cas: [] })),
				authStore.canManage
					? api.get<OriginACMEEAB[]>(`/api/v1/origins/${enc(originName)}/acme-eab`).catch(() => [])
					: Promise.resolve([]),
				authStore.canManage
					? api.get<OriginTunnelToken[]>(`/api/v1/origins/${enc(originName)}/tunnel-tokens`).catch(() => [])
					: Promise.resolve([]),
				api.get<OriginTunnelStatus>(`/api/v1/origins/${enc(originName)}/tunnel-status`).catch(() => null)
			]);
			pinnedCAs = pinRes?.pinned_cas ?? [];
			acmeEABs = Array.isArray(eabRes) ? eabRes : [];
			tunnelTokens = Array.isArray(tokRes) ? tokRes : [];
			tunnelStatus = stRes;
		} catch {
			// non-fatal
		}
	}

	async function copyText(val: string, label: string) {
		try {
			await navigator.clipboard.writeText(val);
			toastStore.success(`${label} copied.`);
		} catch {
			toastStore.error(`Failed to copy ${label}.`);
		}
	}

	async function copyCAPEM(url: string, label: string) {
		try {
			const res = await fetch(url, { credentials: 'same-origin' });
			if (!res.ok) throw new Error(`HTTP ${res.status}`);
			await copyText(await res.text(), label);
		} catch {
			toastStore.error(`${label} is not initialized yet.`);
		}
	}

	async function handleRotatePerOriginMTLS() {
		pkiBusy = 'mtls';
		try {
			await api.post(`/api/v1/origins/${enc(originName)}/mtls-ca/rotate`);
			toastStore.success('Per-origin mTLS CA rotated.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rotate mTLS CA');
		} finally {
			pkiBusy = '';
		}
	}

	async function handleMintOriginCert() {
		pkiBusy = 'mint';
		try {
			mintResult = await api.post<IssuedOriginCert>(`/api/v1/origins/${enc(originName)}/origin-cert`, {
				ttl_days: 365
			});
			toastStore.success('Origin certificate issued.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to issue origin certificate');
		} finally {
			pkiBusy = '';
		}
	}

	async function handleCreateEAB() {
		pkiBusy = 'eab';
		try {
			newEAB = await api.post<OriginACMEEAB>(`/api/v1/origins/${enc(originName)}/acme-eab`, {
				label: eabLabel.trim()
			});
			eabLabel = '';
			await loadIsolationState();
			toastStore.success('ACME EAB credential created.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to create ACME EAB credential');
		} finally {
			pkiBusy = '';
		}
	}

	async function handleDeleteEAB(kid: string) {
		try {
			await api.delete(`/api/v1/origins/${enc(originName)}/acme-eab/${enc(kid)}`);
			await loadIsolationState();
			toastStore.success('ACME EAB credential revoked.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke EAB credential');
		}
	}

	async function handlePinScopedCA() {
		if (!pinPem.trim()) return;
		pkiBusy = 'pin';
		try {
			await api.post(`/api/v1/origins/${enc(originName)}/pinned-cas`, {
				name: pinName.trim(),
				pem: pinPem.trim(),
				enforce_pinned_only: true
			});
			pinName = '';
			pinPem = '';
			await loadOrigin();
			toastStore.success('Scoped CA pinned to this origin.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to pin scoped CA');
		} finally {
			pkiBusy = '';
		}
	}

	async function handleUnpinScopedCA(id: string) {
		try {
			await api.delete(`/api/v1/origins/${enc(originName)}/pinned-cas/${enc(id)}`);
			await loadOrigin();
			toastStore.success('CA unpinned.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to unpin CA');
		}
	}

	async function handleCreateTunnelToken() {
		pkiBusy = 'tunnel';
		try {
			newTunnelToken = await api.post<OriginTunnelToken>(`/api/v1/origins/${enc(originName)}/tunnel-tokens`, {
				label: tunnelLabel.trim()
			});
			tunnelLabel = '';
			await loadIsolationState();
			toastStore.success('Tunnel token created.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to create tunnel token');
		} finally {
			pkiBusy = '';
		}
	}

	async function handleDeleteTunnelToken(id: string) {
		try {
			await api.delete(`/api/v1/origins/${enc(originName)}/tunnel-tokens/${enc(id)}`);
			await loadIsolationState();
			toastStore.success('Tunnel token revoked.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke tunnel token');
		}
	}

	async function handleSave() {
		if (!address.trim()) {
			toastStore.error('Origin address is required.');
			return;
		}
		if (port < 1 || port > 65535) {
			toastStore.error('Port must be between 1 and 65535.');
			return;
		}
		if (tls && caTrustPolicy === 'pinned_only' && trustedCaIds.length === 0) {
			toastStore.error('Select at least one Trusted Origin CA when using Pinned Private CAs Only.');
			return;
		}

		saving = true;
		try {
			const updated = await api.put<OriginServer>(
				`/api/v1/origins/${enc(originName)}`,
				buildPayload()
			);
			applyFromOrigin({ ...updated, domains: updated.domains ?? referencingDomains });
			toastStore.success(`Backend origin "${originName}" updated and hot-reloaded across edges.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update origin');
		} finally {
			saving = false;
		}
	}

	function handleReset() {
		if (original) applyFromOrigin(original);
	}

	async function handleDelete() {
		const ok = await confirmStore.ask({
			title: `Delete backend origin "${originName}"?`,
			message:
				referencingDomains.length > 0
					? `This origin is currently used by ${referencingDomains.length} site(s). Reassign them before deleting.`
					: 'This upstream server configuration will be permanently removed.',
			confirmLabel: 'Delete Origin',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/origins/${enc(originName)}`);
			initialSnapshot = '';
			toastStore.success(`Deleted backend origin "${originName}".`);
			await goto('/origins');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete origin');
		}
	}
</script>

<svelte:head>
	<title>{originName} · Backend Origins · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title={originName}
		monoTitle
		subtitle="Upstream server transport, TLS verification, timeouts, health checks, and referencing sites."
		breadcrumbs={[
			{ label: 'Backend Origins', href: '/origins' },
			{ label: originName }
		]}
	>
		{#snippet badges()}
			{#if !loading && !notFound}
				<Badge variant={tls ? 'success' : 'neutral'}>
					{#if tls}<Lock class="h-3 w-3" />{/if}
					{tls ? 'HTTPS' : 'Plain HTTP'}
				</Badge>
				{#if tls && tlsVerifyMode === 'insecure'}
					<Badge variant="danger" dot>Insecure TLS</Badge>
				{:else if tls && tlsVerifyMode === 'permissive_warn'}
					<Badge variant="warning" dot>Permissive TLS</Badge>
				{/if}
				{#if tls && caTrustPolicy === 'pinned_only'}
					<Badge variant="primary">
						<Shield class="h-3 w-3" />
						{trustedCaIds.length} Pinned CA{trustedCaIds.length === 1 ? '' : 's'}
					</Badge>
				{/if}
			{/if}
		{/snippet}
		{#snippet actions()}
			{#if authStore.isAdmin && !loading && !notFound}
				<button type="button" class="btn btn-danger-ghost" onclick={handleDelete}>
					<Trash2 class="h-4 w-4" />
					Delete
				</button>
				<button
					type="button"
					class="btn btn-primary"
					disabled={saving || !dirty}
					onclick={handleSave}
				>
					<Save class="h-4 w-4" />
					{saving ? 'Saving…' : 'Save Changes'}
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if loading}
		<div class="card p-6">
			<div class="h-32 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">Origin "{originName}" was not found.</p>
			<a href="/origins" class="btn btn-secondary mt-4">Back to Backend Origins</a>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-3">
			<div class="space-y-4 lg:col-span-2">
				<!-- Core Connection Details -->
				<div class="card">
					<div class="card-header">
						<h2 class="text-sm font-semibold">Connection Details</h2>
					</div>
					<form
						class="card-body space-y-4"
						onsubmit={(e) => {
							e.preventDefault();
							handleSave();
						}}
					>
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div>
								<label class="label" for="detail-name">Origin Name</label>
								<input id="detail-name" class="input font-mono" value={originName} disabled />
								<p class="field-hint">Origin name cannot be renamed after creation.</p>
							</div>
							<div>
								<label class="label" for="detail-address">Server Hostname or IP</label>
								<input
									id="detail-address"
									class="input font-mono"
									disabled={!authStore.isAdmin}
									required
									bind:value={address}
								/>
							</div>
						</div>

						<div class="grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
							<div>
								<label class="label" for="detail-port">Port</label>
								<input
									id="detail-port"
									type="number"
									min="1"
									max="65535"
									class="input font-mono"
									disabled={!authStore.isAdmin}
									bind:value={port}
								/>
							</div>
							<div class="pt-4">
								<ToggleSwitch
									id="detail-tls"
									label="Connect over HTTPS (TLS)"
									description="Encrypt upstream traffic between edge nodes and this origin."
									disabled={!authStore.isAdmin}
									bind:checked={tls}
								/>
							</div>
						</div>

						{#if tls}
							<div class="border-t pt-4" style="border-color: var(--border);">
								<label class="label" for="detail-tls-verify">TLS Certificate Verification</label>
								<FilterableSelect
									id="detail-tls-verify"
									options={tlsVerifyOptions}
									disabled={!authStore.isAdmin}
									bind:value={tlsVerifyMode}
								/>
								<p class="field-hint">
									Applied live across proxy, WebSocket, Shield verification, and health checks without restarting edge nodes.
								</p>

								{#if tlsVerifyMode === 'insecure' || tlsVerifyMode === 'permissive_warn'}
									<div
										class="mt-2.5 flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
										style={tlsVerifyMode === 'insecure'
											? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
											: 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);'}
										role="status"
									>
										<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
										<span>
											{#if tlsVerifyMode === 'insecure'}
												<strong>Verification disabled:</strong> TLS certificates from this origin are not checked. Prefer trusting its private CA under
												<a href="/certs/origin-cas" class="underline">Trusted Origin CAs</a> and switching to Strict.
											{:else}
												<strong>Permissive capture mode:</strong> untrusted certificates are allowed while their issuer is recorded under
												<a href="/certs/origin-cas" class="underline">Trusted Origin CAs</a>. Trust the issuer and switch back to Strict for full protection.
											{/if}
										</span>
									</div>
								{/if}
							</div>
						{/if}
					</form>
				</div>

				<!-- CA Trust Scope & Pinned CAs -->
				{#if tls}
					<CollapsibleSection
						title="CA Trust Scope & Pinned CAs"
						subtitle="Control whether this origin trusts system roots, all cluster private CAs, or only pinned CAs."
						summary={caSummary}
						summaryTone={caTrustPolicy === 'pinned_only' ? 'primary' : 'neutral'}
						bind:open={caSectionOpen}
					>
						<div class="space-y-4">
							<div>
								<label class="label" for="detail-ca-policy">CA Trust Policy</label>
								<FilterableSelect
									id="detail-ca-policy"
									options={CA_TRUST_POLICY_OPTIONS}
									disabled={!authStore.isAdmin}
									bind:value={caTrustPolicy}
								/>
							</div>

							{#if caTrustPolicy === 'pinned_only' || trustedCaIds.length > 0}
								<div>
									<div class="mb-1 flex items-center justify-between">
										<label class="label !mb-0" for="detail-pinned-cas">Pinned Trusted Origin CAs</label>
										<a
											href="/certs/origin-cas"
											class="inline-flex items-center gap-1 text-xs font-medium hover:underline"
											style="color: var(--accent-text);"
										>
											Manage Origin CAs
											<ExternalLink class="h-3 w-3" />
										</a>
									</div>
									<FilterableMultiSelect
										id="detail-pinned-cas"
										placeholder={caOptions.length > 0
											? 'Select private CA(s) to pin to this origin…'
											: 'No cluster private CAs yet — add one under Trusted Origin CAs'}
										options={caOptions}
										disabled={!authStore.isAdmin}
										bind:selected={trustedCaIds}
									/>
									<p class="field-hint">
										{#if caTrustPolicy === 'pinned_only'}
											Only certificates chaining to these selected CA(s) will be accepted for this origin.
										{:else}
											Pinned CA IDs are enforced when CA Trust Policy is set to <strong>Pinned Private CAs Only</strong>.
										{/if}
									</p>
								</div>
							{:else}
								<div class="text-xs" style="color: var(--text-muted);">
									To pin a private CA exclusively to this origin, select <strong>Pinned Private CAs Only</strong> above or pin from
									<a href="/certs/origin-cas" class="underline" style="color: var(--accent-text);">Trusted Origin CAs</a>.
								</div>
							{/if}
						</div>
					</CollapsibleSection>
				{/if}

				<!-- ACME HTTP-01 Passthrough -->
				<CollapsibleSection
					title="ACME HTTP-01 Passthrough"
					subtitle="Let origins behind Flaron obtain and renew public TLS certificates via HTTP-01."
					summary={acmeHttp01Passthrough ? `Enabled (port ${acmeHttp01Port || 80})` : 'Disabled'}
					summaryTone={acmeHttp01Passthrough ? 'primary' : 'neutral'}
					bind:open={acmeSectionOpen}
				>
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<ToggleSwitch
							id="detail-acme-http01"
							label="Enable HTTP-01 Passthrough"
							description="Only strictly validated GET/HEAD /.well-known/acme-challenge/* requests are forwarded."
							disabled={!authStore.canManage}
							bind:checked={acmeHttp01Passthrough}
						/>
						{#if acmeHttp01Passthrough}
							<div>
								<label class="label" for="detail-acme-http01-port">Origin HTTP-01 Port (0 = 80)</label>
								<input
									id="detail-acme-http01-port"
									type="number"
									min="0"
									max="65535"
									class="input font-mono"
									disabled={!authStore.canManage}
									bind:value={acmeHttp01Port}
								/>
							</div>
						{/if}
					</div>
				</CollapsibleSection>

				<!-- Authenticated Origin Pulls (mTLS) -->
				{#if tls}
					<CollapsibleSection
						title="Authenticated Origin Pulls (mTLS)"
						subtitle="Present a short-lived edge client certificate so your origin rejects direct internet traffic."
						summary={mtlsMode === 'per_origin' ? 'Per-Origin CA' : mtlsMode === 'cluster' ? 'Cluster CA' : 'Off'}
						summaryTone={mtlsMode === 'cluster' || mtlsMode === 'per_origin' ? 'primary' : 'neutral'}
						bind:open={mtlsSectionOpen}
					>
						<div class="space-y-4">
							<div>
								<label class="label" for="detail-mtls-mode">Client Certificate Mode</label>
								<FilterableSelect
									id="detail-mtls-mode"
									options={MTLS_MODE_OPTIONS}
									disabled={!authStore.canManage}
									bind:value={mtlsMode}
								/>
							</div>
							<div class="flex flex-wrap gap-2">
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => copyCAPEM('/api/v1/origin-mtls/ca.pem', 'Cluster mTLS CA PEM')}
								>
									Copy Cluster mTLS CA
								</button>
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => copyCAPEM(`/api/v1/origins/${enc(originName)}/mtls-ca.pem`, 'Per-Origin mTLS CA PEM')}
								>
									Copy Per-Origin mTLS CA
								</button>
								{#if authStore.canManage}
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										disabled={pkiBusy === 'mtls'}
										onclick={handleRotatePerOriginMTLS}
									>
										Init / Rotate Per-Origin CA
									</button>
								{/if}
							</div>
						</div>
					</CollapsibleSection>

					<!-- Flaron Origin Certs, Internal ACME (EAB) & Scoped Pinned CAs -->
					<CollapsibleSection
						title="Flaron Origin Certificates, ACME (EAB) &amp; Scoped CAs"
						subtitle="Mint Flaron Origin CA certs, issue RFC 8555 EAB credentials, or pin a CA strictly to this origin."
						summary={`${pinnedCAs.length} scoped CA · ${acmeEABs.length} EAB`}
						bind:open={pkiSectionOpen}
					>
						<div class="space-y-5">
							{#if authStore.canManage}
								<div class="flex flex-wrap items-center gap-2">
									<button type="button" class="btn btn-sm btn-primary" disabled={pkiBusy === 'mint'} onclick={handleMintOriginCert}>
										Mint Origin Cert (1y)
									</button>
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										onclick={() => copyCAPEM('/api/v1/origin-ca/root.pem', 'Origin Root CA PEM')}
									>
										Copy Origin Root CA
									</button>
								</div>
							{/if}

							{#if mintResult}
								<div class="space-y-2 border p-3 text-xs" style="border-color: var(--border); background: var(--bg-raised); border-radius: 5px;">
									<div class="flex items-center justify-between">
										<span class="font-semibold">Issued Certificate ({mintResult.sans.join(', ')})</span>
										<button type="button" class="btn btn-sm btn-ghost" onclick={() => (mintResult = null)}>Close</button>
									</div>
									<div class="flex flex-wrap gap-2">
										<button type="button" class="btn btn-sm btn-secondary" onclick={() => copyText(mintResult!.chain_pem, 'Cert Chain PEM')}>Copy Chain PEM</button>
										<button type="button" class="btn btn-sm btn-secondary" onclick={() => copyText(mintResult!.key_pem, 'Private Key PEM')}>Copy Private Key</button>
									</div>
									<p style="color: var(--text-muted);">Save the private key now — Flaron does not store issued leaf keys.</p>
								</div>
							{/if}

							{#if authStore.canManage}
								<div class="space-y-2 border-t pt-4" style="border-color: var(--border);">
									<div class="text-xs font-semibold" style="color: var(--text-primary);">Internal ACME (EAB) Credentials</div>
									<div class="flex flex-wrap gap-2">
										<input class="input max-w-xs" placeholder="Label (e.g. caddy)" bind:value={eabLabel} />
										<button type="button" class="btn btn-sm btn-secondary" disabled={pkiBusy === 'eab'} onclick={handleCreateEAB}>
											Create EAB Credential
										</button>
									</div>
									{#if newEAB}
										<div class="space-y-1.5 border p-3 font-mono text-[11px]" style="border-color: var(--border); background: var(--bg-raised); border-radius: 5px;">
											<div>Directory: {newEAB.directory_url}</div>
											<div>KID: {newEAB.kid}</div>
											<div>HMAC: {newEAB.hmac_key}</div>
											<button type="button" class="btn btn-sm btn-ghost mt-1" onclick={() => (newEAB = null)}>Dismiss</button>
										</div>
									{/if}
									{#if acmeEABs.length > 0}
										<ul class="space-y-1.5 text-xs">
											{#each acmeEABs as eab (eab.kid)}
												<li class="flex items-center justify-between gap-2 border px-3 py-1.5" style="border-color: var(--border); border-radius: 3px;">
													<span class="font-mono">{eab.kid} {eab.label ? `(${eab.label})` : ''}</span>
													<button type="button" class="btn btn-sm btn-danger-ghost" onclick={() => handleDeleteEAB(eab.kid)}>Revoke</button>
												</li>
											{/each}
										</ul>
									{/if}
								</div>

								<div class="space-y-2 border-t pt-4" style="border-color: var(--border);">
									<div class="text-xs font-semibold" style="color: var(--text-primary);">Pin CA Strictly to This Origin</div>
									<input class="input max-w-xs" placeholder="CA Label" bind:value={pinName} />
									<textarea class="input font-mono text-xs" rows="4" placeholder="-----BEGIN CERTIFICATE-----" bind:value={pinPem}></textarea>
									<button type="button" class="btn btn-sm btn-secondary" disabled={pkiBusy === 'pin' || !pinPem.trim()} onclick={handlePinScopedCA}>
										Pin Scoped CA
									</button>
									{#if pinnedCAs.length > 0}
										<ul class="space-y-1.5 text-xs">
											{#each pinnedCAs as pca (pca.id)}
												<li class="flex items-center justify-between gap-2 border px-3 py-1.5" style="border-color: var(--border); border-radius: 3px;">
													<span>{pca.name} {#if pca.scoped_origin}<Badge variant="neutral" mono>scoped</Badge>{/if}</span>
													<button type="button" class="btn btn-sm btn-danger-ghost" onclick={() => handleUnpinScopedCA(pca.id)}>Unpin</button>
												</li>
											{/each}
										</ul>
									{/if}
								</div>
							{/if}
						</div>
					</CollapsibleSection>
				{/if}

				<!-- Outbound Origin Tunnel -->
				<CollapsibleSection
					title="Outbound Origin Tunnel"
					subtitle="Serve this origin with zero open inbound ports using flaron-tunnel."
					summary={tunnelEnabled ? (tunnelStatus?.connected ? `Connected (${tunnelStatus.total_count})` : 'Enabled · Offline') : 'Disabled'}
					summaryTone={tunnelEnabled && tunnelStatus?.connected ? 'primary' : 'neutral'}
					bind:open={tunnelSectionOpen}
				>
					<div class="space-y-4">
						<ToggleSwitch
							id="detail-tunnel-enabled"
							label="Enable Outbound Tunnel"
							description="Route HTTP and WebSocket traffic through connected flaron-tunnel agents."
							disabled={!authStore.canManage}
							bind:checked={tunnelEnabled}
						/>
						{#if tunnelStatus}
							<div class="flex flex-wrap items-center gap-2 text-xs">
								<Badge variant={tunnelStatus.connected ? 'success' : 'neutral'} dot>
									{tunnelStatus.connected ? `${tunnelStatus.total_count} active` : 'No active agents'}
								</Badge>
								{#each tunnelStatus.connected_nodes ?? [] as nid (nid)}
									<Badge variant="neutral" mono>{nid}</Badge>
								{/each}
							</div>
						{/if}
						{#if authStore.canManage}
							<div class="flex flex-wrap gap-2">
								<input class="input max-w-xs" placeholder="Token label (e.g. primary-vm)" bind:value={tunnelLabel} />
								<button type="button" class="btn btn-sm btn-secondary" disabled={pkiBusy === 'tunnel'} onclick={handleCreateTunnelToken}>
									Mint Tunnel Token
								</button>
							</div>
							{#if newTunnelToken}
								<div class="space-y-1.5 border p-3 font-mono text-[11px]" style="border-color: var(--border); background: var(--bg-raised); border-radius: 5px;">
									<div>Token: {newTunnelToken.token}</div>
									<div class="break-all">Command: {newTunnelToken.command}</div>
									<div class="flex gap-2 pt-1">
										<button type="button" class="btn btn-sm btn-secondary" onclick={() => copyText(newTunnelToken!.command ?? '', 'Tunnel command')}>Copy Command</button>
										<button type="button" class="btn btn-sm btn-ghost" onclick={() => (newTunnelToken = null)}>Dismiss</button>
									</div>
								</div>
							{/if}
							{#if tunnelTokens.length > 0}
								<ul class="space-y-1.5 text-xs">
									{#each tunnelTokens as tok (tok.id)}
										<li class="flex items-center justify-between gap-2 border px-3 py-1.5" style="border-color: var(--border); border-radius: 3px;">
											<span class="font-mono">{tok.id} {tok.label ? `(${tok.label})` : ''}</span>
											<button type="button" class="btn btn-sm btn-danger-ghost" onclick={() => handleDeleteTunnelToken(tok.id)}>Revoke</button>
										</li>
									{/each}
								</ul>
							{/if}
						{/if}
					</div>
				</CollapsibleSection>

				<!-- HTTP Protocol, IPv6, SNI & Static IP Pools -->
				<CollapsibleSection
					title="HTTP Protocol, IPv6 & Static IP Pools"
					subtitle="Choose upstream HTTP protocol, IPv6 dialing preference, TLS SNI override, and static IP pools."
					summary={netSummary}
					bind:open={netSectionOpen}
				>
					<div class="space-y-4">
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div>
								<label class="label" for="detail-http-proto">HTTP Protocol</label>
								<FilterableSelect
									id="detail-http-proto"
									options={HTTP_PROTOCOL_OPTIONS}
									disabled={!authStore.isAdmin}
									bind:value={httpProtocol}
								/>
							</div>
							<div>
								<label class="label" for="detail-ipv6-pref">IPv6 Preference</label>
								<FilterableSelect
									id="detail-ipv6-pref"
									options={IPV6_PREF_OPTIONS}
									disabled={!authStore.isAdmin}
									bind:value={ipv6Preferred}
								/>
								<p class="field-hint">Honored by both site routing and Aurora origin routes (when edge node supports IPv6).</p>
							</div>
						</div>

						<div>
							<label class="label" for="detail-sni">TLS SNI Hostname Override</label>
							<input
								id="detail-sni"
								class="input font-mono"
								placeholder="Optional TLS SNI override"
								disabled={!authStore.isAdmin || !tls}
								bind:value={sniHostname}
							/>
						</div>

						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div>
								<label class="label" for="detail-ipv4">Pinned IPv4 Addresses</label>
								<textarea
									id="detail-ipv4"
									rows="4"
									class="textarea font-mono text-xs"
									placeholder="192.0.2.10&#10;192.0.2.11"
									disabled={!authStore.isAdmin}
									bind:value={ipv4Text}
								></textarea>
								<p class="field-hint">One IPv4 per line or comma-separated.</p>
							</div>
							<div>
								<label class="label" for="detail-ipv6">Pinned IPv6 Addresses</label>
								<textarea
									id="detail-ipv6"
									rows="4"
									class="textarea font-mono text-xs"
									placeholder="2001:db8::10&#10;2001:db8::11"
									disabled={!authStore.isAdmin}
									bind:value={ipv6Text}
								></textarea>
								<p class="field-hint">One IPv6 per line or comma-separated.</p>
							</div>
						</div>
					</div>
				</CollapsibleSection>

				<!-- Upstream Timeouts, Connection Pool & Body Limit -->
				<CollapsibleSection
					title="Upstream Timeouts, Pool & Body Limit"
					subtitle="Override dial, TLS handshake, response header, idle keep-alive timeouts, pool size, and origin max request size."
					summary={timeoutsSummary}
					bind:open={timeoutsSectionOpen}
				>
					<div class="space-y-4">
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<DurationInput
								id="detail-dial-to"
								label="TCP Dial Timeout"
								defaultUnit="s"
								min={0}
								hint="0 = inherit cluster proxy timeout ({clusterSettings?.proxy_timeout_seconds || 30}s)."
								disabled={!authStore.isAdmin}
								bind:value={dialTimeoutSeconds}
							/>
							<DurationInput
								id="detail-tls-to"
								label="TLS Handshake Timeout"
								defaultUnit="s"
								min={0}
								hint="0 = default (10s)."
								disabled={!authStore.isAdmin || !tls}
								bind:value={tlsHandshakeTimeoutSeconds}
							/>
							<DurationInput
								id="detail-hdr-to"
								label="Response Header Timeout"
								defaultUnit="s"
								min={0}
								hint="0 = no header timeout (good for slow streaming / SSE backends)."
								disabled={!authStore.isAdmin}
								bind:value={responseHeaderTimeoutSeconds}
							/>
							<DurationInput
								id="detail-idle-to"
								label="Idle Keep-Alive Timeout"
								defaultUnit="s"
								min={0}
								hint="0 = default (90s)."
								disabled={!authStore.isAdmin}
								bind:value={idleConnTimeoutSeconds}
							/>
						</div>

						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div>
								<label class="label" for="detail-max-idle">Max Idle Connections / Host</label>
								<input
									id="detail-max-idle"
									type="number"
									min="0"
									max="4096"
									class="input font-mono"
									disabled={!authStore.isAdmin}
									bind:value={maxIdleConnsPerHost}
								/>
								<p class="field-hint">0 = default (16 idle connections per edge node).</p>
							</div>
							<ByteInput
								id="detail-max-body"
								label="Origin Max Request Body Size"
								defaultUnit="MiB"
								allowZeroDefault
								hint="0 = inherit cluster default (sites can still override)."
								disabled={!authStore.isAdmin}
								bind:value={maxBodyBytes}
							/>
						</div>
					</div>
				</CollapsibleSection>

				<!-- Origin Health Check -->
				<CollapsibleSection
					title="Origin Health Check"
					subtitle="Canonical active probe for this backend origin (individual sites can still override if needed)."
					summary={healthSummary}
					summaryTone={hcEnabled ? 'success' : 'neutral'}
					bind:open={healthSectionOpen}
				>
					<div class="space-y-4">
						<ToggleSwitch
							id="detail-hc-enabled"
							label="Enable Origin Health Check"
							description="Periodically probe this origin using its configured TLS & CA trust settings."
							disabled={!authStore.isAdmin}
							bind:checked={hcEnabled}
						/>

						{#if hcEnabled}
							<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
								<div>
									<label class="label" for="detail-hc-path">Probe Path</label>
									<input
										id="detail-hc-path"
										class="input font-mono"
										placeholder="/healthz"
										disabled={!authStore.isAdmin}
										bind:value={hcPath}
									/>
								</div>
								<div>
									<label class="label" for="detail-hc-thresh">Failure Threshold</label>
									<input
										id="detail-hc-thresh"
										type="number"
										min="1"
										max="100"
										class="input font-mono"
										disabled={!authStore.isAdmin}
										bind:value={hcFailureThreshold}
									/>
									<p class="field-hint">Consecutive failures before marking origin unhealthy.</p>
								</div>
								<DurationInput
									id="detail-hc-int"
									label="Probe Interval"
									defaultUnit="s"
									min={0}
									hint="0 = inherit cluster interval ({clusterSettings?.health_check_interval_seconds || 30}s)."
									disabled={!authStore.isAdmin}
									bind:value={hcIntervalSeconds}
								/>
								<DurationInput
									id="detail-hc-to"
									label="Probe Timeout"
									defaultUnit="s"
									min={1}
									disabled={!authStore.isAdmin}
									bind:value={hcTimeoutSeconds}
								/>
							</div>
						{/if}
					</div>
				</CollapsibleSection>
			</div>

			<div class="card h-fit">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Globe class="h-4 w-4" />
						Sites Using This Origin ({referencingDomains.length})
					</h2>
				</div>
				<div class="card-body">
					{#if referencingDomains.length === 0}
						<p class="text-sm" style="color: var(--text-muted);">
							No sites currently point to this backend origin.
						</p>
					{:else}
						<ul class="space-y-2">
							{#each referencingDomains as dom, idx (`${dom}-${idx}`)}
								<li
									class="flex items-center justify-between rounded-lg border px-3 py-2"
									style="border-color: var(--border); background: var(--bg-raised);"
								>
									<a
										href="/domains/{enc(dom)}"
										class="font-mono text-xs font-medium hover:underline"
										style="color: var(--accent-text);"
									>
										{dom}
									</a>
									<Badge variant="neutral">Site</Badge>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			</div>
		</div>

		<DirtyGuard {dirty} {saving} onSave={handleSave} onReset={handleReset} />
	{/if}
</div>
