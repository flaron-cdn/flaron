<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ShieldCheck,
		ShieldAlert,
		Plus,
		Trash2,
		Eye,
		CheckCircle2,
		RefreshCw,
		AlertTriangle,
		Info,
		Copy,
		Check,
		Upload
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { daysUntil, formatDateTime, formatRelativeTime } from '$lib/format';
	import {
		Badge,
		CodeEditor,
		DataTable,
		Modal,
		PageHeader,
		SectionTabs,
		SlideOver,
		StatCard
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem } from '$lib/components';

	interface TrustedOriginCA {
		id: string;
		name: string;
		pem: string;
		subject: string;
		issuer: string;
		sha256_fingerprint: string;
		not_before?: string;
		not_after?: string;
		added_at?: string;
		added_by?: string;
	}

	interface RejectedOriginCA {
		sha256_fingerprint: string;
		subject: string;
		issuer: string;
		is_ca: boolean;
		not_before?: string;
		not_after?: string;
		pem: string;
		origin_host: string;
		sni?: string;
		error_reason?: string;
		mode: 'rejected' | 'permissive_warning' | string;
		first_seen?: string;
		last_seen?: string;
		hit_count: number;
		node_ids?: string[];
	}

	interface PeerError {
		node_id: string;
		error: string;
	}

	type TrustedRow = TrustedOriginCA & Record<string, unknown> & { _rowKey: string };
	type RejectedRow = RejectedOriginCA & Record<string, unknown> & { _rowKey: string };

	let trustedCAs = $state<TrustedRow[]>([]);
	let rejectedCAs = $state<RejectedRow[]>([]);
	let insecureSkipVerify = $state(false);
	let peerErrors = $state<PeerError[]>([]);
	let loading = $state(true);
	let trustingFp = $state<string | null>(null);

	// Add CA modal
	let addOpen = $state(false);
	let addName = $state('');
	let addPem = $state('');
	let addError = $state('');
	let saving = $state(false);

	// Inspect PEM SlideOver (works for both trusted & observed rejected issuers)
	let inspectedTrusted = $state<TrustedRow | null>(null);
	let inspectedRejected = $state<RejectedRow | null>(null);
	let copiedField = $state<string>('');

	let certTabs = $derived<SectionTabItem[]>([
		{ id: 'certs', label: 'Site Certificates', href: '/certs' },
		{
			id: 'origin-cas',
			label: 'Trusted Origin CAs',
			href: '/certs/origin-cas',
			badge: rejectedCAs.length > 0 ? rejectedCAs.length : undefined
		}
	]);

	let totalUntrustedHits = $derived(
		rejectedCAs.reduce((sum, item) => sum + (Number(item.hit_count) || 0), 0)
	);

	async function loadAll() {
		loading = true;
		try {
			const [trustedResp, rejectedResp] = await Promise.all([
				api.get<{ trusted_cas?: TrustedOriginCA[]; insecure_skip_verify?: boolean }>(
					'/api/v1/origin-cas'
				),
				api
					.get<{
						rejected?: RejectedOriginCA[];
						insecure_skip_verify?: boolean;
						peer_errors?: PeerError[];
					}>('/api/v1/origin-cas/rejected')
					.catch(() => ({ rejected: [], insecure_skip_verify: false, peer_errors: [] }))
			]);

			trustedCAs = (trustedResp?.trusted_cas ?? []).map((ca, idx) => ({
				...ca,
				_rowKey: `${ca.id || ca.sha256_fingerprint}|${idx}`
			}));
			rejectedCAs = (rejectedResp?.rejected ?? []).map((rej, idx) => ({
				...rej,
				_rowKey: `${rej.sha256_fingerprint}|${rej.origin_host || ''}|${idx}`
			}));
			insecureSkipVerify = Boolean(
				trustedResp?.insecure_skip_verify || rejectedResp?.insecure_skip_verify
			);
			peerErrors = rejectedResp?.peer_errors ?? [];
		} catch (err) {
			toastStore.error(
				err instanceof ApiError ? err.message : 'Failed to load trusted origin CAs'
			);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function openAddModal() {
		addName = '';
		addPem = '';
		addError = '';
		addOpen = true;
	}

	async function handlePemFileUpload(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;
		try {
			addPem = await file.text();
			if (!addName.trim()) {
				addName = file.name.replace(/\.(pem|crt|cer)$/i, '');
			}
		} catch {
			addError = 'Could not read selected file.';
		}
	}

	async function handleAddSubmit(e: SubmitEvent) {
		e.preventDefault();
		addError = '';
		if (!addPem.trim()) {
			addError = 'Certificate PEM is required.';
			return;
		}

		saving = true;
		try {
			const created = await api.post<TrustedOriginCA>('/api/v1/origin-cas', {
				name: addName.trim() || undefined,
				pem: addPem.trim()
			});
			toastStore.success(
				`Trusted origin CA "${created.name || created.subject}" added across the cluster.`
			);
			addOpen = false;
			addName = '';
			addPem = '';
			await loadAll();
		} catch (err) {
			addError = err instanceof ApiError ? err.message : 'Failed to add private CA';
		} finally {
			saving = false;
		}
	}

	async function handleTrustObserved(rej: RejectedRow) {
		const defaultLabel = rej.subject || rej.sni || rej.origin_host || 'Observed Private CA';
		const ok = await confirmStore.ask({
			title: `Trust observed origin issuer?`,
			message: `Add "${defaultLabel}" (SHA-256: ${rej.sha256_fingerprint.slice(0, 20)}…) to the cluster Trusted Origin CA pool. All edge nodes will immediately trust HTTPS origins signed by this certificate.`,
			confirmLabel: 'Trust Issuer'
		});
		if (!ok) return;

		trustingFp = rej.sha256_fingerprint;
		try {
			await api.post(
				`/api/v1/origin-cas/rejected/${enc(rej.sha256_fingerprint)}/trust`,
				{ name: defaultLabel }
			);
			toastStore.success(`Trusted issuer "${defaultLabel}" across the fleet.`);
			if (inspectedRejected?.sha256_fingerprint === rej.sha256_fingerprint) {
				inspectedRejected = null;
			}
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to trust issuer');
		} finally {
			trustingFp = null;
		}
	}

	async function handleDeleteTrusted(ca: TrustedRow) {
		const ok = await confirmStore.ask({
			title: `Remove trusted CA "${ca.name || ca.subject}"?`,
			message:
				'Edge nodes will immediately stop trusting HTTPS origins that rely on this private CA certificate.',
			confirmLabel: 'Remove CA',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/origin-cas/${enc(ca.id)}`);
			toastStore.success(`Removed trusted CA "${ca.name || ca.subject}".`);
			if (inspectedTrusted?.id === ca.id) inspectedTrusted = null;
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to remove CA');
		}
	}

	async function copyText(key: string, val: string) {
		await navigator.clipboard.writeText(val);
		copiedField = key;
		setTimeout(() => {
			if (copiedField === key) copiedField = '';
		}, 1500);
	}

	const rejectedColumns: ColumnDef<RejectedRow>[] = [
		{ key: 'origin_host', label: 'Origin / SNI', sortable: true },
		{ key: 'subject', label: 'Observed Certificate', sortable: true },
		{ key: 'mode', label: 'Mode', sortable: true },
		{ key: 'hit_count', label: 'Hits & Last Seen', sortable: true },
		{ key: 'node_ids', label: 'Edge Nodes', hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const rejectedFacets: FacetChip<RejectedRow>[] = [
		{ id: 'rejected', label: 'Rejected', predicate: (r) => r.mode === 'rejected' },
		{
			id: 'permissive',
			label: 'Permissive Warning',
			predicate: (r) => r.mode === 'permissive_warning'
		},
		{ id: 'ca', label: 'CA Certs', predicate: (r) => Boolean(r.is_ca) },
		{ id: 'leaf', label: 'Self-Signed / Leaf', predicate: (r) => !r.is_ca }
	];

	const trustedColumns: ColumnDef<TrustedRow>[] = [
		{ key: 'name', label: 'Name & Subject', sortable: true },
		{ key: 'issuer', label: 'Issuer', sortable: true, hideOnMobile: true },
		{ key: 'sha256_fingerprint', label: 'SHA-256 Fingerprint', hideOnMobile: true },
		{
			key: 'not_after',
			label: 'Expires',
			sortable: true,
			sortValue: (r) => (r.not_after ? Date.parse(r.not_after) : 0)
		},
		{ key: 'added_by', label: 'Added By', hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	let activeInspect = $derived(inspectedTrusted ?? inspectedRejected);
</script>

<svelte:head>
	<title>Trusted Origin CAs · TLS Certificates · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="TLS Certificates"
		subtitle="Manage trusted private Certificate Authorities for HTTPS origins and review untrusted issuers observed across edge nodes."
	>
		{#snippet badges()}
			<Badge variant={insecureSkipVerify ? 'warning' : 'success'} dot>
				{insecureSkipVerify ? 'Origin TLS: Permissive' : 'Origin TLS: Strict'}
			</Badge>
		{/snippet}
		{#snippet actions()}
			<button type="button" class="btn btn-secondary" disabled={loading} onclick={loadAll}>
				<RefreshCw class="h-4 w-4 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
			{#if authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openAddModal}>
					<Plus class="h-4 w-4" />
					Add Private CA
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={certTabs} activeId="origin-cas" ariaLabel="Certificate sections" />

	{#if insecureSkipVerify}
		<div
			class="flex items-start gap-3 rounded-xl border px-4 py-3 text-xs leading-relaxed"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="status"
		>
			<Info class="mt-0.5 h-4 w-4 shrink-0" />
			<div>
				<div class="font-semibold">
					Permissive Origin TLS Mode Active (<code>FLARON_ORIGIN_TLS_INSECURE=true</code>)
				</div>
				<p class="mt-0.5 opacity-90">
					Edge nodes are currently allowing untrusted origin certificates while passively capturing
					their issuers below as <strong>Permissive Warnings</strong>. For zero-downtime hardening:
					review the observed issuers below, click <strong>Trust Issuer</strong> on each legitimate
					private CA, and then set <code>FLARON_ORIGIN_TLS_INSECURE=false</code> across your fleet.
				</p>
			</div>
		</div>
	{/if}

	{#if peerErrors.length > 0}
		<div
			class="flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
			<div>
				<span class="font-semibold">Partial fleet report:</span>
				{peerErrors.map((e) => `${e.node_id} (${e.error})`).join('; ')}
			</div>
		</div>
	{/if}

	<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
		<StatCard label="Trusted Private CAs" value={trustedCAs.length} tone="success">
			{#snippet icon()}<ShieldCheck class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Observed Untrusted"
			value={rejectedCAs.length}
			tone={rejectedCAs.length > 0 ? (insecureSkipVerify ? 'warning' : 'danger') : 'default'}
		>
			{#snippet icon()}<ShieldAlert class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Untrusted Connections"
			value={totalUntrustedHits.toLocaleString()}
			sub="Across reporting edge nodes"
		/>
		<StatCard
			label="Origin TLS Policy"
			value={insecureSkipVerify ? 'Permissive' : 'Strict'}
			sub={insecureSkipVerify ? 'Capturing warnings only' : 'Verifying all HTTPS origins'}
			tone={insecureSkipVerify ? 'warning' : 'success'}
		/>
	</div>

	<!-- Observed Untrusted / Rejected Origin Issuers -->
	<div class="space-y-3">
		<div>
			<h2 class="text-sm font-semibold">
				Observed Untrusted &amp; Rejected Origin Issuers ({rejectedCAs.length})
			</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Certificates encountered when connecting to HTTPS origins that are not signed by a system root or trusted private CA.
			</p>
		</div>

		<DataTable
			rows={rejectedCAs}
			columns={rejectedColumns}
			facets={rejectedFacets}
			rowKey={(r) => r._rowKey}
			defaultSort="hit_count"
			defaultDir="desc"
			searchPlaceholder="Filter observed issuers by origin, SNI, subject, fingerprint, or node…"
			searchText={(r) =>
				[
					r.origin_host,
					r.sni ?? '',
					r.subject,
					r.issuer,
					r.sha256_fingerprint,
					r.error_reason ?? '',
					...(r.node_ids ?? [])
				].join(' ')}
			{loading}
			emptyTitle="No untrusted origin issuers observed"
			emptyDescription="All recent HTTPS origin handshakes matched either the system root pool or your Trusted Origin CAs below."
		>
			{#snippet rowSnippet(row)}
				<td class="px-4 py-3">
					<div class="font-mono text-xs font-semibold">{row.origin_host || '—'}</div>
					{#if row.sni && row.sni !== row.origin_host}
						<div class="font-mono text-[11px]" style="color: var(--text-muted);">
							SNI: {row.sni}
						</div>
					{/if}
					{#if row.error_reason}
						<div class="mt-0.5 max-w-xs truncate text-[11px]" style="color: var(--text-muted);" title={row.error_reason}>
							{row.error_reason}
						</div>
					{/if}
				</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap items-center gap-1.5">
						<span class="max-w-xs truncate text-xs font-medium" title={row.subject}>
							{row.subject || 'Unknown Subject'}
						</span>
						<Badge variant="neutral">{row.is_ca ? 'CA' : 'Leaf'}</Badge>
					</div>
					<div class="mt-0.5 max-w-xs truncate text-[11px]" style="color: var(--text-muted);" title={row.issuer}>
						Issuer: {row.issuer || '—'}
					</div>
					<div class="font-mono text-[11px]" style="color: var(--text-muted);">
						{row.sha256_fingerprint.slice(0, 20)}…
					</div>
				</td>
				<td class="px-4 py-3">
					{#if row.mode === 'permissive_warning'}
						<Badge variant="warning" dot>Permissive Warning</Badge>
					{:else}
						<Badge variant="danger" dot>Rejected</Badge>
					{/if}
				</td>
				<td class="px-4 py-3 text-xs">
					<div class="font-mono font-semibold">{row.hit_count.toLocaleString()} hit(s)</div>
					<div style="color: var(--text-muted);">{formatRelativeTime(row.last_seen)}</div>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					<div class="flex flex-wrap gap-1">
						{#each row.node_ids ?? [] as nid, idx (`${nid}-${idx}`)}
							<Badge variant="neutral" mono>{nid}</Badge>
						{/each}
					</div>
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							onclick={() => {
								inspectedTrusted = null;
								inspectedRejected = row;
							}}
						>
							<Eye class="h-3.5 w-3.5" />
							PEM
						</button>
						{#if authStore.isAdmin}
							<button
								type="button"
								class="btn btn-sm btn-primary"
								disabled={trustingFp === row.sha256_fingerprint}
								onclick={() => handleTrustObserved(row)}
							>
								<CheckCircle2 class="h-3.5 w-3.5" />
								{trustingFp === row.sha256_fingerprint ? 'Trusting…' : 'Trust Issuer'}
							</button>
						{/if}
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>

	<!-- Trusted Private Origin CAs -->
	<div class="space-y-3">
		<div>
			<h2 class="text-sm font-semibold">
				Trusted Private Origin CAs ({trustedCAs.length})
			</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Appended to every edge node's system root pool when verifying upstream HTTPS origin certificates.
			</p>
		</div>

		<DataTable
			rows={trustedCAs}
			columns={trustedColumns}
			rowKey={(r) => r._rowKey}
			defaultSort="name"
			searchPlaceholder="Filter trusted CAs by name, subject, issuer, fingerprint, or author…"
			searchText={(r) =>
				[r.name, r.subject, r.issuer, r.sha256_fingerprint, r.added_by ?? ''].join(' ')}
			{loading}
			emptyTitle="No private origin CAs configured"
			emptyDescription="Edge nodes currently verify HTTPS origins using only the system root CA store. Add a private CA PEM or trust an observed issuer above."
		>
			{#snippet emptyAction()}
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-primary" onclick={openAddModal}>
						<Plus class="h-4 w-4" />
						Add Private CA PEM
					</button>
				{/if}
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const days = daysUntil(row.not_after)}
				<td class="px-4 py-3">
					<div class="font-semibold">{row.name || 'Unnamed CA'}</div>
					<div class="max-w-xs truncate text-xs" style="color: var(--text-muted);" title={row.subject}>
						{row.subject || '—'}
					</div>
				</td>
				<td class="hidden max-w-xs truncate px-4 py-3 text-xs md:table-cell" style="color: var(--text-secondary);" title={row.issuer}>
					{row.issuer || '—'}
				</td>
				<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-muted);">
					{row.sha256_fingerprint ? `${row.sha256_fingerprint.slice(0, 20)}…` : '—'}
				</td>
				<td class="px-4 py-3 text-xs">
					<div>{formatDateTime(row.not_after)}</div>
					{#if days !== null && days <= 0}
						<Badge variant="danger" dot>Expired</Badge>
					{:else if days !== null && days < 30}
						<Badge variant="warning" dot>{days}d left</Badge>
					{/if}
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
					<div class="font-mono">{row.added_by || '—'}</div>
					<div>{formatRelativeTime(row.added_at)}</div>
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							onclick={() => {
								inspectedRejected = null;
								inspectedTrusted = row;
							}}
						>
							<Eye class="h-3.5 w-3.5" />
							PEM
						</button>
						{#if authStore.isAdmin}
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								aria-label="Remove trusted CA {row.name}"
								onclick={() => handleDeleteTrusted(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						{/if}
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>
</div>

<!-- Add Private CA Modal -->
<Modal
	open={addOpen}
	title="Add Private Origin CA"
	subtitle="Paste or upload an X.509 PEM certificate (private root CA, intermediate CA, or self-signed origin cert) to trust across all edge nodes."
	size="lg"
	onClose={() => (addOpen = false)}
>
	<form id="add-origin-ca-form" class="space-y-4" onsubmit={handleAddSubmit}>
		{#if addError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{addError}
			</div>
		{/if}

		<div class="flex flex-wrap items-end justify-between gap-3">
			<div class="min-w-0 flex-1">
				<label class="label" for="ca-name">Friendly Name (optional)</label>
				<input
					id="ca-name"
					class="input"
					placeholder="Internal Homelab Root CA"
					bind:value={addName}
				/>
			</div>
			<label class="btn btn-secondary cursor-pointer">
				<Upload class="h-4 w-4" />
				Load .pem / .crt
				<input
					type="file"
					accept=".pem,.crt,.cer,application/x-pem-file,application/x-x509-ca-cert"
					class="sr-only"
					onchange={handlePemFileUpload}
				/>
			</label>
		</div>

		<CodeEditor
			id="ca-pem-editor"
			label="X.509 Certificate (PEM)"
			language="pem"
			rows={10}
			placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
			bind:value={addPem}
		/>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (addOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="add-origin-ca-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Adding…' : 'Trust CA Cluster-Wide'}
		</button>
	{/snippet}
</Modal>

<!-- Inspect PEM SlideOver -->
<SlideOver
	open={Boolean(activeInspect)}
	title={inspectedTrusted ? inspectedTrusted.name || 'Trusted Origin CA' : 'Observed Untrusted Certificate'}
	subtitle={activeInspect?.subject ?? ''}
	wide
	onClose={() => {
		inspectedTrusted = null;
		inspectedRejected = null;
	}}
>
	{#if activeInspect}
		<div class="space-y-4 text-xs">
			<dl class="space-y-2.5">
				{#if inspectedRejected}
					<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
						<dt style="color: var(--text-muted);">Mode</dt>
						<dd>
							{#if inspectedRejected.mode === 'permissive_warning'}
								<Badge variant="warning" dot>Permissive Warning</Badge>
							{:else}
								<Badge variant="danger" dot>Rejected</Badge>
							{/if}
						</dd>
					</div>
					<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
						<dt style="color: var(--text-muted);">Origin Host / SNI</dt>
						<dd class="font-mono font-semibold">
							{inspectedRejected.origin_host}{inspectedRejected.sni ? ` (SNI: ${inspectedRejected.sni})` : ''}
						</dd>
					</div>
					{#if inspectedRejected.error_reason}
						<div class="border-b pb-2" style="border-color: var(--border);">
							<dt class="mb-1" style="color: var(--text-muted);">Verification Error</dt>
							<dd class="font-mono" style="color: var(--danger-text);">
								{inspectedRejected.error_reason}
							</dd>
						</div>
					{/if}
					<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
						<dt style="color: var(--text-muted);">Observed Hits / Nodes</dt>
						<dd class="font-mono">
							{inspectedRejected.hit_count.toLocaleString()} hit(s) ·
							{(inspectedRejected.node_ids ?? []).join(', ') || '—'}
						</dd>
					</div>
				{/if}

				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Subject</dt>
					<dd class="break-all text-right font-mono">{activeInspect.subject || '—'}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Issuer</dt>
					<dd class="break-all text-right font-mono">{activeInspect.issuer || '—'}</dd>
				</div>
				<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
					<dt style="color: var(--text-muted);">Validity</dt>
					<dd>
						{formatDateTime(activeInspect.not_before)} → {formatDateTime(activeInspect.not_after)}
					</dd>
				</div>
				<div class="border-b pb-2" style="border-color: var(--border);">
					<div class="mb-1 flex items-center justify-between">
						<dt style="color: var(--text-muted);">SHA-256 Fingerprint</dt>
						<button
							type="button"
							class="btn btn-sm btn-ghost !py-0.5"
							onclick={() => copyText('fp', activeInspect?.sha256_fingerprint ?? '')}
						>
							{#if copiedField === 'fp'}<Check class="h-3 w-3" />{:else}<Copy class="h-3 w-3" />{/if}
							{copiedField === 'fp' ? 'Copied' : 'Copy'}
						</button>
					</div>
					<dd class="break-all font-mono">{activeInspect.sha256_fingerprint}</dd>
				</div>
			</dl>

			<div>
				<div class="mb-1.5 flex items-center justify-between">
					<span class="label !mb-0">PEM Certificate</span>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => copyText('pem', activeInspect?.pem ?? '')}
					>
						{#if copiedField === 'pem'}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
						{copiedField === 'pem' ? 'Copied PEM' : 'Copy PEM'}
					</button>
				</div>
				<pre
					class="max-h-72 overflow-auto rounded-lg border p-3 font-mono text-[11px]"
					style="background: var(--bg-inset); border-color: var(--border);"
				>{activeInspect.pem || '(PEM unavailable)'}</pre>
			</div>
		</div>
	{/if}

	{#snippet footer()}
		{#if inspectedRejected && authStore.isAdmin}
			<button
				type="button"
				class="btn btn-primary"
				disabled={trustingFp === inspectedRejected.sha256_fingerprint}
				onclick={() => inspectedRejected && handleTrustObserved(inspectedRejected)}
			>
				<CheckCircle2 class="h-4 w-4" />
				Trust This Issuer
			</button>
		{:else if inspectedTrusted && authStore.isAdmin}
			<button
				type="button"
				class="btn btn-danger"
				onclick={() => inspectedTrusted && handleDeleteTrusted(inspectedTrusted)}
			>
				<Trash2 class="h-4 w-4" />
				Remove Trusted CA
			</button>
		{/if}
		<button
			type="button"
			class="btn btn-secondary"
			onclick={() => {
				inspectedTrusted = null;
				inspectedRejected = null;
			}}
		>
			Close
		</button>
	{/snippet}
</SlideOver>
