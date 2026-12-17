<script lang="ts">
	import { onMount } from 'svelte';
	import {
		ShieldCheck,
		Upload,
		RefreshCw,
		Lock,
		Unlock,
		Trash2,
		AlertTriangle,
		ExternalLink
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { daysUntil, formatDateTime, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CodeEditor,
		DataTable,
		Modal,
		PageHeader,
		SectionTabs,
		StatCard
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SectionTabItem } from '$lib/components';
	import type { CertKeyResidency } from '$lib/types';

	interface CertRow extends Record<string, unknown> {
		domain: string;
		sans?: string[];
		not_before?: string;
		not_after?: string;
		fingerprint?: string;
		issuer?: string;
		locked?: boolean;
		locked_by_node?: string;
		lock_expires_at?: string;
		key_residency?: CertKeyResidency | null;
	}

	interface RenewalLockItem {
		domain: string;
		locked_by_node?: string;
		node_id?: string;
		locked_at?: string;
		acquired_at?: string;
		expires_at?: string;
	}

	let certs = $state<CertRow[]>([]);
	let locks = $state<RenewalLockItem[]>([]);
	let rejectedOriginCACount = $state(0);
	let selectedDomains = $state<string[]>([]);
	let loading = $state(true);
	let busy = $state(false);

	let certTabs = $derived<SectionTabItem[]>([
		{ id: 'certs', label: 'Site Certificates', href: '/certs' },
		...(authStore.isAdmin
			? [
					{
						id: 'origin-cas',
						label: 'Trusted Origin CAs',
						href: '/certs/origin-cas',
						badge: rejectedOriginCACount > 0 ? rejectedOriginCACount : undefined
					}
				]
			: [])
	]);

	// Upload PEM modal
	let uploadOpen = $state(false);
	let uploadDomain = $state('');
	let uploadCertPem = $state('');
	let uploadKeyPem = $state('');
	let uploadError = $state('');

	// Renew with optional SANs modal
	let renewOpen = $state(false);
	let renewDomain = $state('');
	let renewSansText = $state('');
	let renewError = $state('');

	let lockMap = $derived.by(() => {
		const m = new Map<string, RenewalLockItem>();
		for (const l of locks) m.set(l.domain, l);
		return m;
	});

	function certStatus(c: CertRow): 'expired' | 'expiring' | 'valid' | 'unknown' {
		const days = daysUntil(c.not_after);
		if (days === null) return 'unknown';
		if (days <= 0) return 'expired';
		if (days < 14) return 'expiring';
		return 'valid';
	}

	function isLocked(c: CertRow): boolean {
		return Boolean(c.locked || lockMap.has(c.domain));
	}

	async function loadAll() {
		loading = true;
		try {
			const [certList, lockList, rejectedResp] = await Promise.all([
				api.get<CertRow[]>('/api/v1/certs'),
				api.get<RenewalLockItem[]>('/api/v1/certs/locks').catch(() => [] as RenewalLockItem[]),
				authStore.isAdmin
					? api
							.get<{ rejected?: unknown[] }>('/api/v1/origin-cas/rejected')
							.catch(() => ({ rejected: [] }))
					: Promise.resolve({ rejected: [] })
			]);
			certs = certList ?? [];
			locks = lockList ?? [];
			rejectedOriginCACount = rejectedResp?.rejected?.length ?? 0;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load certificates');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function openRenewModal(c: CertRow) {
		renewDomain = c.domain;
		renewSansText = (c.sans ?? []).join('\n');
		renewError = '';
		renewOpen = true;
	}

	async function handleRenewSubmit(e: SubmitEvent) {
		e.preventDefault();
		renewError = '';
		busy = true;
		try {
			const sans = splitLinesOrCommas(renewSansText);
			await api.post(`/api/v1/certs/${enc(renewDomain)}/renew`, sans.length > 0 ? { sans } : {});
			toastStore.success(`Certificate renewal requested for ${renewDomain}.`);
			renewOpen = false;
			await loadAll();
		} catch (err) {
			renewError = err instanceof ApiError ? err.message : 'Renewal request failed';
		} finally {
			busy = false;
		}
	}

	async function handleBulkRenew(domains: string[], clear: () => void) {
		const ok = await confirmStore.ask({
			title: `Renew ${domains.length} certificate(s)?`,
			message: `Trigger automatic ACME renewal for: ${domains.join(', ')}`,
			confirmLabel: 'Renew Selected'
		});
		if (!ok) return;

		busy = true;
		try {
			const res = await api.post<{ initiated?: string[]; errors?: Record<string, string> }>(
				'/api/v1/certs/bulk-renew',
				{ domains }
			);
			const okCount = res?.initiated?.length ?? domains.length;
			const errCount = res?.errors ? Object.keys(res.errors).length : 0;
			if (errCount > 0) {
				toastStore.warning(`Initiated ${okCount} renewals; ${errCount} failed.`);
			} else {
				toastStore.success(`Initiated renewal for ${okCount} certificate(s).`);
			}
			clear();
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Bulk renewal failed');
		} finally {
			busy = false;
		}
	}

	async function handleUploadSubmit(e: SubmitEvent) {
		e.preventDefault();
		uploadError = '';
		const domain = uploadDomain.trim().toLowerCase();
		if (!domain || !uploadCertPem.trim() || !uploadKeyPem.trim()) {
			uploadError = 'Domain, certificate PEM, and private key PEM are all required.';
			return;
		}
		busy = true;
		try {
			await api.post('/api/v1/certs', {
				domain,
				cert_pem: uploadCertPem,
				key_pem: uploadKeyPem
			});
			toastStore.success(`Imported TLS certificate for ${domain}.`);
			uploadOpen = false;
			uploadDomain = '';
			uploadCertPem = '';
			uploadKeyPem = '';
			await loadAll();
		} catch (err) {
			uploadError = err instanceof ApiError ? err.message : 'PEM import failed';
		} finally {
			busy = false;
		}
	}

	async function handleDeleteCert(domain: string) {
		const ok = await confirmStore.ask({
			title: `Delete certificate for "${domain}"?`,
			message:
				'This removes the TLS certificate and private key from the cluster. HTTPS traffic for this site will fail until a replacement certificate is issued or imported.',
			confirmLabel: 'Delete Certificate',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/certs/${enc(domain)}`);
			toastStore.success(`Deleted certificate for ${domain}.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete certificate');
		}
	}

	async function handleForceUnlock(domain: string) {
		const ok = await confirmStore.ask({
			title: `Force release renewal lock for "${domain}"?`,
			message:
				'Only unlock if the node holding this renewal lock crashed or is unreachable. Concurrent ACME renewals for the same domain can hit rate limits.',
			confirmLabel: 'Force Unlock',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/certs/${enc(domain)}/lock`);
			toastStore.success(`Released renewal lock for ${domain}.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to release lock');
		}
	}

	const columns: ColumnDef<CertRow>[] = [
		{ key: 'domain', label: 'Domain', sortable: true },
		{
			key: 'status',
			label: 'Status',
			sortable: true,
			sortValue: (r) => daysUntil(r.not_after) ?? -99999
		},
		{ key: 'issuer', label: 'Issuer', sortable: true, hideOnMobile: true },
		{
			key: 'not_after',
			label: 'Expires',
			sortable: true,
			sortValue: (r) => (r.not_after ? Date.parse(r.not_after) : 0)
		},
		{ key: 'sans', label: 'SANs', hideOnMobile: true, sortValue: (r) => r.sans?.length ?? 0 },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<CertRow>[] = [
		{ id: 'valid', label: 'Valid', predicate: (r) => certStatus(r) === 'valid' },
		{ id: 'expiring', label: 'Expiring <14d', predicate: (r) => certStatus(r) === 'expiring' },
		{ id: 'expired', label: 'Expired', predicate: (r) => certStatus(r) === 'expired' },
		{ id: 'locked', label: 'Locked', predicate: (r) => isLocked(r) },
		{ id: 'residency', label: 'Strict Residency', predicate: (r) => Boolean(r.key_residency?.strict) }
	];

	let validCount = $derived(certs.filter((c) => certStatus(c) === 'valid').length);
	let expiringCerts = $derived(certs.filter((c) => certStatus(c) === 'expiring'));
	let expiredCerts = $derived(certs.filter((c) => certStatus(c) === 'expired'));
</script>

<svelte:head>
	<title>TLS Certificates · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="TLS Certificates"
		subtitle="Automatic HTTPS certificates issued via ACME, custom PEM imports, and renewal locks."
	>
		{#snippet actions()}
			{#if authStore.isAdmin}
				<button
					type="button"
					class="btn btn-primary"
					onclick={() => {
						uploadError = '';
						uploadOpen = true;
					}}
				>
					<Upload class="h-4 w-4" />
					Import PEM
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	{#if certTabs.length > 1}
		<SectionTabs tabs={certTabs} activeId="certs" ariaLabel="Certificate sections" />
	{/if}

	{#if !loading && (expiredCerts.length > 0 || expiringCerts.length > 0)}
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-sm"
			style={expiredCerts.length > 0
				? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
				: 'background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);'}
			role="alert"
		>
			<div class="flex items-center gap-2 font-medium">
				<AlertTriangle class="h-4 w-4 shrink-0" />
				<span>
					{#if expiredCerts.length > 0}
						{expiredCerts.length} certificate(s) have expired
						{#if expiringCerts.length > 0}and {expiringCerts.length} expire within 14 days{/if}.
					{:else}
						{expiringCerts.length} certificate(s) expire within 14 days.
					{/if}
				</span>
			</div>
			{#if authStore.isAdmin}
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					disabled={busy}
					onclick={() =>
						handleBulkRenew(
							[...expiredCerts, ...expiringCerts].map((c) => c.domain),
							() => {}
						)}
				>
					<RefreshCw class="h-3.5 w-3.5" />
					Renew At-Risk Certs
				</button>
			{/if}
		</div>
	{/if}

	<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
		<StatCard label="Valid Certs" value={validCount} tone="success">
			{#snippet icon()}<ShieldCheck class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Expiring <14d"
			value={expiringCerts.length}
			tone={expiringCerts.length > 0 ? 'warning' : 'default'}
		>
			{#snippet icon()}<AlertTriangle class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Expired"
			value={expiredCerts.length}
			tone={expiredCerts.length > 0 ? 'danger' : 'default'}
		/>
		<StatCard
			label="Active Renewal Locks"
			value={locks.length}
			tone={locks.length > 0 ? 'warning' : 'default'}
		>
			{#snippet icon()}<Lock class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	{#if locks.length > 0}
		<div class="card">
			<div class="card-header">
				<div class="flex items-center gap-2">
					<Lock class="h-4 w-4" style="color: var(--warning-text);" />
					<h2 class="text-sm font-semibold">Active Renewal Locks ({locks.length})</h2>
				</div>
				<button type="button" class="btn btn-sm btn-secondary" onclick={loadAll}>
					<RefreshCw class="h-3.5 w-3.5" />
					Refresh
				</button>
			</div>
			<div class="overflow-x-auto">
				<table class="w-full border-collapse text-left text-sm">
					<thead>
						<tr
							class="border-b text-xs uppercase tracking-wider"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
						>
							<th class="px-4 py-2">Domain</th>
							<th class="px-4 py-2">Held By Node</th>
							<th class="px-4 py-2">Acquired</th>
							<th class="px-4 py-2">Expires</th>
							<th class="px-4 py-2 text-right">Action</th>
						</tr>
					</thead>
					<tbody class="divide-y" style="border-color: var(--border);">
						{#each locks as lock, idx (`${lock.domain}-${idx}`)}
							<tr>
								<td class="px-4 py-2.5 font-mono text-xs font-semibold">{lock.domain}</td>
								<td class="px-4 py-2.5 font-mono text-xs">
									{lock.locked_by_node || lock.node_id || '—'}
								</td>
								<td class="px-4 py-2.5 text-xs" style="color: var(--text-secondary);">
									{formatDateTime(lock.locked_at || lock.acquired_at)}
								</td>
								<td class="px-4 py-2.5 text-xs" style="color: var(--text-secondary);">
									{formatDateTime(lock.expires_at)}
								</td>
								<td class="px-4 py-2.5 text-right">
									{#if authStore.isAdmin}
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost"
											onclick={() => handleForceUnlock(lock.domain)}
										>
											<Unlock class="h-3.5 w-3.5" />
											Force Unlock
										</button>
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</div>
	{/if}

	<DataTable
		rows={certs}
		{columns}
		{facets}
		rowKey={(r) => r.domain}
		defaultSort="not_after"
		selectable={authStore.isAdmin}
		bind:selectedKeys={selectedDomains}
		searchPlaceholder="Filter certificates by domain, SAN, issuer, or fingerprint…"
		searchText={(r) =>
			[r.domain, r.issuer ?? '', r.fingerprint ?? '', ...(r.sans ?? [])].join(' ')}
		{loading}
		emptyTitle="No TLS certificates yet"
		emptyDescription="Certificates are issued automatically once a site's DNS points to Flaron, or you can import an existing PEM certificate."
	>
		{#snippet emptyAction()}
			{#if authStore.isAdmin}
				<button
					type="button"
					class="btn btn-primary"
					onclick={() => {
						uploadError = '';
						uploadOpen = true;
					}}
				>
					<Upload class="h-4 w-4" />
					Import PEM Certificate
				</button>
			{/if}
		{/snippet}

		{#snippet bulkActions(keys, clear)}
			<button
				type="button"
				class="btn btn-sm btn-primary"
				disabled={busy}
				onclick={() => handleBulkRenew(keys, clear)}
			>
				<RefreshCw class="h-3.5 w-3.5" />
				Renew Selected ({keys.length})
			</button>
		{/snippet}

		{#snippet rowSnippet(row)}
			{@const st = certStatus(row)}
			{@const days = daysUntil(row.not_after)}
			{@const locked = isLocked(row)}
			<td class="px-4 py-3">
				<a
					href="/certs/{enc(row.domain)}"
					class="font-mono text-sm font-semibold hover:underline"
					style="color: var(--accent-text);"
				>
					{row.domain}
				</a>
			</td>
			<td class="px-4 py-3">
				<div class="flex flex-wrap items-center gap-1.5">
					{#if st === 'valid'}
						<Badge variant="success" dot>Valid ({days}d)</Badge>
					{:else if st === 'expiring'}
						<Badge variant="warning" dot>Expiring ({days}d)</Badge>
					{:else if st === 'expired'}
						<Badge variant="danger" dot>Expired</Badge>
					{:else}
						<Badge variant="neutral">Unknown</Badge>
					{/if}
					{#if locked}
						<Badge variant="warning">
							<Lock class="h-3 w-3" />
							Locked
						</Badge>
					{/if}
					{#if row.key_residency?.strict}
						<span
							title="Strict TLS Private Key Residency ({row.key_residency.source}): {row.key_residency.compliant_count} compliant, {row.key_residency.excluded_count} excluded PoP(s)"
						>
							<Badge variant="primary" mono>
								<ShieldCheck class="h-3 w-3" />
								Key Residency: {row.key_residency.compliant_count}/{row.key_residency.total_nodes} PoPs
							</Badge>
						</span>
					{/if}
					{#if row.key_residency?.wildcard_overlap_warning}
						<span title={row.key_residency.wildcard_overlap_warning}>
							<Badge variant="warning">
								<AlertTriangle class="h-3 w-3" />
								Wildcard Overlap
							</Badge>
						</span>
					{/if}
				</div>
			</td>
			<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-secondary);">
				{row.issuer || '—'}
			</td>
			<td class="px-4 py-3 text-xs" style="color: var(--text-secondary);">
				{formatDateTime(row.not_after)}
			</td>
			<td class="hidden px-4 py-3 md:table-cell">
				<Badge variant="neutral" mono>{row.sans?.length ?? 0}</Badge>
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					<a href="/certs/{enc(row.domain)}" class="btn btn-sm btn-ghost">
						<ExternalLink class="h-3.5 w-3.5" />
						Inspect
					</a>
					{#if authStore.isAdmin}
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => openRenewModal(row)}
						>
							<RefreshCw class="h-3.5 w-3.5" />
							Renew
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete certificate {row.domain}"
							onclick={() => handleDeleteCert(row.domain)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					{/if}
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<Modal
	open={uploadOpen}
	title="Import PEM Certificate"
	subtitle="Upload a PEM-encoded certificate chain and matching private key to replicate across edge nodes."
	size="lg"
	onClose={() => (uploadOpen = false)}
>
	<form id="upload-cert-form" class="space-y-4" onsubmit={handleUploadSubmit}>
		{#if uploadError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{uploadError}
			</div>
		{/if}

		<div>
			<label class="label" for="upload-cert-domain">Primary Domain</label>
			<input
				id="upload-cert-domain"
				class="input font-mono"
				placeholder="app.example.com"
				required
				bind:value={uploadDomain}
			/>
		</div>

		<CodeEditor
			id="upload-cert-pem"
			label="Certificate Chain (PEM)"
			language="pem"
			rows={7}
			placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
			bind:value={uploadCertPem}
		/>

		<CodeEditor
			id="upload-key-pem"
			label="Private Key (PEM)"
			language="pem"
			rows={7}
			placeholder="-----BEGIN PRIVATE KEY-----&#10;...&#10;-----END PRIVATE KEY-----"
			bind:value={uploadKeyPem}
		/>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (uploadOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="upload-cert-form" class="btn btn-primary" disabled={busy}>
			{busy ? 'Importing…' : 'Import Certificate'}
		</button>
	{/snippet}
</Modal>

<Modal
	open={renewOpen}
	title="Renew Certificate"
	subtitle="Trigger an ACME renewal for {renewDomain} with optional Subject Alternative Names."
	size="md"
	onClose={() => (renewOpen = false)}
>
	<form id="renew-cert-form" class="space-y-4" onsubmit={handleRenewSubmit}>
		{#if renewError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{renewError}
			</div>
		{/if}

		<div>
			<label class="label" for="renew-sans">Subject Alternative Names (optional)</label>
			<textarea
				id="renew-sans"
				rows="4"
				class="textarea font-mono text-xs"
				placeholder="example.com&#10;www.example.com"
				bind:value={renewSansText}
			></textarea>
			<p class="field-hint">
				Leave blank to renew with existing SANs, or list one hostname per line.
			</p>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (renewOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="renew-cert-form" class="btn btn-primary" disabled={busy}>
			{busy ? 'Requesting…' : 'Trigger Renewal'}
		</button>
	{/snippet}
</Modal>
