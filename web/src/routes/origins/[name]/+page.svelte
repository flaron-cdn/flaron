<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { ArrowLeft, Save, Trash2, Globe, Lock } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DirtyGuard } from '$lib/components';
	import type { OriginServer } from '$lib/types';

	let originName = $derived(decodeURIComponent(page.params.name ?? ''));

	let loading = $state(true);
	let saving = $state(false);
	let notFound = $state(false);
	let original = $state<OriginServer | null>(null);
	let referencingDomains = $state<string[]>([]);

	// Editable fields (all 7 OriginServer fields)
	let address = $state('');
	let port = $state(443);
	let tls = $state(true);
	let sniHostname = $state('');
	let ipv4Text = $state('');
	let ipv6Text = $state('');

	function snapshotPayload() {
		return JSON.stringify({
			address: address.trim(),
			port: Number(port) || 0,
			tls,
			sni_hostname: sniHostname.trim(),
			ipv4_addresses: splitLinesOrCommas(ipv4Text),
			ipv6_addresses: splitLinesOrCommas(ipv6Text)
		});
	}

	let initialSnapshot = $state('');
	let dirty = $derived(initialSnapshot !== '' && snapshotPayload() !== initialSnapshot);

	function applyFromOrigin(o: OriginServer) {
		original = o;
		address = o.address ?? '';
		port = o.port ?? (o.tls ? 443 : 80);
		tls = Boolean(o.tls);
		sniHostname = o.sni_hostname ?? '';
		ipv4Text = joinLines(o.ipv4_addresses);
		ipv6Text = joinLines(o.ipv6_addresses);
		referencingDomains = o.domains ?? [];
		initialSnapshot = snapshotPayload();
	}

	async function loadOrigin() {
		loading = true;
		notFound = false;
		try {
			const data = await api.get<OriginServer>(`/api/v1/origins/${enc(originName)}`);
			applyFromOrigin(data);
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

	async function handleSave() {
		if (!address.trim()) {
			toastStore.error('Origin address is required.');
			return;
		}
		if (port < 1 || port > 65535) {
			toastStore.error('Port must be between 1 and 65535.');
			return;
		}

		saving = true;
		try {
			const updated = await api.put<OriginServer>(`/api/v1/origins/${enc(originName)}`, {
				name: originName,
				address: address.trim(),
				port: Number(port),
				tls,
				sni_hostname: sniHostname.trim(),
				ipv4_addresses: splitLinesOrCommas(ipv4Text),
				ipv6_addresses: splitLinesOrCommas(ipv6Text)
			});
			applyFromOrigin({ ...updated, domains: updated.domains ?? referencingDomains });
			toastStore.success(`Origin "${originName}" updated.`);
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
			title: `Delete origin "${originName}"?`,
			message:
				referencingDomains.length > 0
					? `This origin is currently referenced by ${referencingDomains.length} domain(s). Reassign them before deleting.`
					: 'This origin server configuration will be permanently removed.',
			confirmLabel: 'Delete origin',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/origins/${enc(originName)}`);
			initialSnapshot = '';
			toastStore.success(`Deleted origin "${originName}".`);
			await goto('/origins');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete origin');
		}
	}
</script>

<svelte:head>
	<title>{originName} · Origins · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-center gap-3">
			<a href="/origins" class="btn btn-sm btn-secondary" aria-label="Back to origins">
				<ArrowLeft class="h-4 w-4" />
			</a>
			<div>
				<div class="flex items-center gap-2">
					<h1 class="font-mono text-2xl font-bold tracking-tight" style="color: var(--text-primary);">
						{originName}
					</h1>
					{#if !loading && !notFound}
						<Badge variant={tls ? 'success' : 'neutral'}>
							{#if tls}<Lock class="h-3 w-3" />{/if}
							{tls ? 'TLS' : 'Plain HTTP'}
						</Badge>
					{/if}
				</div>
				<p class="mt-0.5 text-xs" style="color: var(--text-muted);">Origin server configuration</p>
			</div>
		</div>

		{#if authStore.isAdmin && !loading && !notFound}
			<div class="flex items-center gap-2">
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
			</div>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-32 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">Origin "{originName}" was not found.</p>
			<a href="/origins" class="btn btn-secondary mt-4">Back to Origins</a>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-3">
			<div class="card lg:col-span-2">
				<div class="card-header">
					<h2 class="text-sm font-semibold">Upstream Connection Settings</h2>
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
							<p class="field-hint">Origin name is immutable after creation.</p>
						</div>
						<div>
							<label class="label" for="detail-address">Upstream Address</label>
							<input
								id="detail-address"
								class="input font-mono"
								disabled={!authStore.isAdmin}
								required
								bind:value={address}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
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
						<div class="flex items-end pb-2">
							<label class="inline-flex cursor-pointer items-center gap-2 text-sm font-medium">
								<input
									id="detail-tls"
									type="checkbox"
									disabled={!authStore.isAdmin}
									bind:checked={tls}
								/>
								Enable TLS (HTTPS)
							</label>
						</div>
						<div>
							<label class="label" for="detail-sni">SNI Hostname</label>
							<input
								id="detail-sni"
								class="input font-mono"
								placeholder="Optional TLS SNI override"
								disabled={!authStore.isAdmin || !tls}
								bind:value={sniHostname}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="detail-ipv4">IPv4 Address Pool</label>
							<textarea
								id="detail-ipv4"
								rows="4"
								class="textarea font-mono text-xs"
								placeholder="192.0.2.10&#10;192.0.2.11"
								disabled={!authStore.isAdmin}
								bind:value={ipv4Text}
							></textarea>
							<p class="field-hint">
								Optional pinned IPv4 addresses (one per line or comma-separated).
							</p>
						</div>
						<div>
							<label class="label" for="detail-ipv6">IPv6 Address Pool</label>
							<textarea
								id="detail-ipv6"
								rows="4"
								class="textarea font-mono text-xs"
								placeholder="2001:db8::10&#10;2001:db8::11"
								disabled={!authStore.isAdmin}
								bind:value={ipv6Text}
							></textarea>
							<p class="field-hint">
								Optional pinned IPv6 addresses (one per line or comma-separated).
							</p>
						</div>
					</div>
				</form>
			</div>

			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Globe class="h-4 w-4" />
						Referencing Domains ({referencingDomains.length})
					</h2>
				</div>
				<div class="card-body">
					{#if referencingDomains.length === 0}
						<p class="text-sm" style="color: var(--text-muted);">
							No proxy domains currently reference this origin.
						</p>
					{:else}
						<ul class="space-y-2">
							{#each referencingDomains as dom (dom)}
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
									<Badge variant="neutral">Proxy</Badge>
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
