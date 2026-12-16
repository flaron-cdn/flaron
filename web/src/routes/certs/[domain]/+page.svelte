<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { ArrowLeft, RefreshCw, Trash2, Lock, Unlock, Copy, Check } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { daysUntil, formatDateTime, splitLinesOrCommas } from '$lib/format';
	import { Badge, Modal } from '$lib/components';

	interface CertDetail {
		domain: string;
		sans?: string[];
		not_before?: string;
		not_after?: string;
		fingerprint?: string;
		issuer?: string;
		locked?: boolean;
		locked_by_node?: string;
		lock_expires_at?: string;
	}

	let domain = $derived(decodeURIComponent(page.params.domain ?? ''));
	let cert = $state<CertDetail | null>(null);
	let loading = $state(true);
	let notFound = $state(false);
	let copied = $state(false);
	let busy = $state(false);

	let renewOpen = $state(false);
	let renewSansText = $state('');

	async function loadCert() {
		loading = true;
		notFound = false;
		try {
			cert = await api.get<CertDetail>(`/api/v1/certs/${enc(domain)}`);
			renewSansText = (cert.sans ?? []).join('\n');
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				notFound = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load certificate');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadCert();
	});

	async function copyFingerprint() {
		if (!cert?.fingerprint) return;
		await navigator.clipboard.writeText(cert.fingerprint);
		copied = true;
		setTimeout(() => (copied = false), 1500);
	}

	async function handleRenew(e: SubmitEvent) {
		e.preventDefault();
		busy = true;
		try {
			const sans = splitLinesOrCommas(renewSansText);
			await api.post(`/api/v1/certs/${enc(domain)}/renew`, sans.length ? { sans } : {});
			toastStore.success(`Renewal started for ${domain}.`);
			renewOpen = false;
			await loadCert();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Renewal failed');
		} finally {
			busy = false;
		}
	}

	async function handleForceUnlock() {
		const ok = await confirmStore.ask({
			title: `Force unlock "${domain}"?`,
			message: 'Release the active ACME renewal lock held by another node.',
			confirmLabel: 'Force unlock',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/certs/${enc(domain)}/lock`);
			toastStore.success(`Released renewal lock for ${domain}.`);
			await loadCert();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to unlock');
		}
	}

	async function handleDelete() {
		const ok = await confirmStore.ask({
			title: `Delete certificate for "${domain}"?`,
			message: 'This permanently removes the stored certificate and private key from the cluster.',
			confirmLabel: 'Delete certificate',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/certs/${enc(domain)}`);
			toastStore.success(`Deleted certificate for ${domain}.`);
			await goto('/certs');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Delete failed');
		}
	}

	let daysLeft = $derived(daysUntil(cert?.not_after));
</script>

<svelte:head>
	<title>{domain} · Certificates · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-center gap-3">
			<a href="/certs" class="btn btn-sm btn-secondary" aria-label="Back to certificates">
				<ArrowLeft class="h-4 w-4" />
			</a>
			<div>
				<div class="flex flex-wrap items-center gap-2">
					<h1 class="font-mono text-2xl font-bold tracking-tight">{domain}</h1>
					{#if cert && daysLeft !== null}
						{#if daysLeft <= 0}
							<Badge variant="danger" dot>Expired</Badge>
						{:else if daysLeft < 14}
							<Badge variant="warning" dot>Expiring in {daysLeft}d</Badge>
						{:else}
							<Badge variant="success" dot>Valid ({daysLeft}d remaining)</Badge>
						{/if}
					{/if}
					{#if cert?.locked}
						<Badge variant="warning">
							<Lock class="h-3 w-3" />
							Renewal Locked
						</Badge>
					{/if}
				</div>
				<p class="mt-0.5 text-xs" style="color: var(--text-muted);">TLS Certificate Details</p>
			</div>
		</div>

		{#if authStore.isAdmin && cert}
			<div class="flex flex-wrap items-center gap-2">
				{#if cert.locked}
					<button type="button" class="btn btn-secondary" onclick={handleForceUnlock}>
						<Unlock class="h-4 w-4" />
						Force Unlock
					</button>
				{/if}
				<button type="button" class="btn btn-primary" onclick={() => (renewOpen = true)}>
					<RefreshCw class="h-4 w-4" />
					Renew Certificate
				</button>
				<button type="button" class="btn btn-danger-ghost" onclick={handleDelete}>
					<Trash2 class="h-4 w-4" />
					Delete
				</button>
			</div>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-36 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound || !cert}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">Certificate for "{domain}" was not found.</p>
			<a href="/certs" class="btn btn-secondary mt-4">Back to Certificates</a>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold">X.509 Metadata</h2>
				</div>
				<div class="card-body space-y-3 text-sm">
					<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
						<span style="color: var(--text-muted);">Issuer</span>
						<span class="font-medium">{cert.issuer || '—'}</span>
					</div>
					<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
						<span style="color: var(--text-muted);">Not Before</span>
						<span>{formatDateTime(cert.not_before)}</span>
					</div>
					<div class="flex justify-between gap-4 border-b pb-2" style="border-color: var(--border);">
						<span style="color: var(--text-muted);">Not After</span>
						<span class="font-medium">{formatDateTime(cert.not_after)}</span>
					</div>
					<div>
						<div class="mb-1 flex items-center justify-between">
							<span style="color: var(--text-muted);">SHA-256 Fingerprint</span>
							{#if cert.fingerprint}
								<button type="button" class="btn btn-sm btn-ghost" onclick={copyFingerprint}>
									{#if copied}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
									{copied ? 'Copied' : 'Copy'}
								</button>
							{/if}
						</div>
						<code
							class="block break-all rounded-lg border p-2.5 text-xs"
							style="background: var(--bg-inset); border-color: var(--border);"
						>
							{cert.fingerprint || '—'}
						</code>
					</div>
				</div>
			</div>

			<div class="space-y-6">
				<div class="card">
					<div class="card-header">
						<h2 class="text-sm font-semibold">
							Subject Alternative Names ({cert.sans?.length ?? 0})
						</h2>
					</div>
					<div class="card-body">
						{#if !cert.sans?.length}
							<p class="text-sm" style="color: var(--text-muted);">No additional SANs listed.</p>
						{:else}
							<div class="flex flex-wrap gap-2">
								{#each cert.sans as san (san)}
									<Badge variant="primary" mono>{san}</Badge>
								{/each}
							</div>
						{/if}
					</div>
				</div>

				{#if cert.locked}
					<div class="card" style="border-color: var(--warning-text);">
						<div class="card-header">
							<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--warning-text);">
								<Lock class="h-4 w-4" />
								Active Renewal Lock
							</h2>
						</div>
						<div class="card-body space-y-2 text-sm">
							<div class="flex justify-between">
								<span style="color: var(--text-muted);">Held By Node</span>
								<span class="font-mono font-semibold">{cert.locked_by_node || '—'}</span>
							</div>
							<div class="flex justify-between">
								<span style="color: var(--text-muted);">Lock Expires</span>
								<span>{formatDateTime(cert.lock_expires_at)}</span>
							</div>
						</div>
					</div>
				{/if}
			</div>
		</div>
	{/if}
</div>

<Modal
	open={renewOpen}
	title="Renew Certificate for {domain}"
	size="md"
	onClose={() => (renewOpen = false)}
>
	<form id="detail-renew-form" class="space-y-4" onsubmit={handleRenew}>
		<div>
			<label class="label" for="detail-renew-sans">SANs (one per line, optional)</label>
			<textarea
				id="detail-renew-sans"
				rows="4"
				class="textarea font-mono text-xs"
				bind:value={renewSansText}
			></textarea>
		</div>
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (renewOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="detail-renew-form" class="btn btn-primary" disabled={busy}>
			{busy ? 'Renewing…' : 'Trigger Renewal'}
		</button>
	{/snippet}
</Modal>
