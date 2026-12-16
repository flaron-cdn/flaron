<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Save, Trash2, Globe, Lock } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DirtyGuard,
		PageHeader,
		ToggleSwitch
	} from '$lib/components';
	import type { OriginServer } from '$lib/types';

	let originName = $derived(decodeURIComponent(page.params.name ?? ''));

	let loading = $state(true);
	let saving = $state(false);
	let notFound = $state(false);
	let original = $state<OriginServer | null>(null);
	let referencingDomains = $state<string[]>([]);
	let advancedOpen = $state(false);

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

	let advancedSummary = $derived.by(() => {
		const parts: string[] = [];
		if (sniHostname.trim()) parts.push(`SNI: ${sniHostname.trim()}`);
		const v4 = splitLinesOrCommas(ipv4Text).length;
		const v6 = splitLinesOrCommas(ipv6Text).length;
		if (v4) parts.push(`${v4} IPv4`);
		if (v6) parts.push(`${v6} IPv6`);
		return parts.length > 0 ? parts.join(' · ') : 'DNS resolved';
	});

	function applyFromOrigin(o: OriginServer) {
		original = o;
		address = o.address ?? '';
		port = o.port ?? (o.tls ? 443 : 80);
		tls = Boolean(o.tls);
		sniHostname = o.sni_hostname ?? '';
		ipv4Text = joinLines(o.ipv4_addresses);
		ipv6Text = joinLines(o.ipv6_addresses);
		referencingDomains = o.domains ?? [];
		advancedOpen = Boolean(
			o.sni_hostname || (o.ipv4_addresses?.length ?? 0) > 0 || (o.ipv6_addresses?.length ?? 0) > 0
		);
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
			toastStore.success(`Backend origin "${originName}" updated.`);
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
		subtitle="Upstream server connection settings and referencing sites."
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
					</form>
				</div>

				<CollapsibleSection
					title="Advanced Networking (SNI & Static IP Pools)"
					subtitle="Override TLS SNI verification or pin static IPv4/IPv6 addresses."
					summary={advancedSummary}
					bind:open={advancedOpen}
				>
					<div class="space-y-4">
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
