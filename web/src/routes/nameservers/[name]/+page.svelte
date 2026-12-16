<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { ArrowLeft, Save, Trash2, Globe } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DirtyGuard } from '$lib/components';
	import type { NameserverGroup } from '$lib/types';

	let groupName = $derived(decodeURIComponent(page.params.name ?? ''));
	let group = $state<NameserverGroup | null>(null);
	let loading = $state(true);
	let notFound = $state(false);
	let saving = $state(false);

	let nameserversText = $state('');
	let initialSnapshot = $state('');

	let currentList = $derived(splitLinesOrCommas(nameserversText));
	let dirty = $derived(initialSnapshot !== '' && JSON.stringify(currentList) !== initialSnapshot);

	function applyGroup(g: NameserverGroup) {
		group = g;
		nameserversText = joinLines(g.nameservers);
		initialSnapshot = JSON.stringify(splitLinesOrCommas(nameserversText));
	}

	async function loadGroup() {
		loading = true;
		notFound = false;
		try {
			const data = await api.get<NameserverGroup>(`/api/v1/nameservers/${enc(groupName)}`);
			applyGroup(data);
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				notFound = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load group');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadGroup();
	});

	async function handleSave() {
		const list = splitLinesOrCommas(nameserversText);
		if (list.length === 0) {
			toastStore.error('At least one nameserver hostname is required.');
			return;
		}
		saving = true;
		try {
			const updated = await api.put<NameserverGroup>(`/api/v1/nameservers/${enc(groupName)}`, {
				name: groupName,
				nameservers: list
			});
			applyGroup({ ...updated, zones: updated.zones ?? group?.zones ?? [] });
			toastStore.success(`Nameserver group "${groupName}" updated.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update group');
		} finally {
			saving = false;
		}
	}

	async function handleDelete() {
		const zoneCount = group?.zones?.length ?? 0;
		const ok = await confirmStore.ask({
			title: `Delete nameserver group "${groupName}"?`,
			message:
				zoneCount > 0
					? `Warning: ${zoneCount} DNS zone(s) reference this group. Reassign them before deleting.`
					: 'This nameserver group will be permanently removed.',
			confirmLabel: 'Delete group',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/nameservers/${enc(groupName)}`);
			initialSnapshot = '';
			toastStore.success(`Deleted nameserver group "${groupName}".`);
			await goto('/nameservers');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete group');
		}
	}
</script>

<svelte:head>
	<title>{groupName} · Nameservers · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-center gap-3">
			<a href="/nameservers" class="btn btn-sm btn-secondary" aria-label="Back to nameserver groups">
				<ArrowLeft class="h-4 w-4" />
			</a>
			<div>
				<h1 class="font-mono text-2xl font-bold tracking-tight">{groupName}</h1>
				<p class="mt-0.5 text-xs" style="color: var(--text-muted);">Nameserver Group Details</p>
			</div>
		</div>

		{#if authStore.isAdmin && !loading && !notFound}
			<div class="flex items-center gap-2">
				<button type="button" class="btn btn-danger-ghost" onclick={handleDelete}>
					<Trash2 class="h-4 w-4" />
					Delete Group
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
			<p class="text-base font-semibold">Nameserver group "{groupName}" was not found.</p>
			<a href="/nameservers" class="btn btn-secondary mt-4">Back to Nameservers</a>
		</div>
	{:else}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-3">
			<div class="card lg:col-span-2">
				<div class="card-header">
					<h2 class="text-sm font-semibold">Authoritative Nameservers ({currentList.length})</h2>
				</div>
				<div class="card-body space-y-3">
					<div>
						<label class="label" for="ns-detail-list">Nameserver Hostnames</label>
						<textarea
							id="ns-detail-list"
							rows="6"
							class="textarea font-mono text-xs"
							disabled={!authStore.isAdmin}
							placeholder="ns1.example.com&#10;ns2.example.com"
							bind:value={nameserversText}
						></textarea>
						<p class="field-hint">One authoritative NS hostname per line.</p>
					</div>
				</div>
			</div>

			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Globe class="h-4 w-4" />
						Member Zones ({group?.zones?.length ?? 0})
					</h2>
				</div>
				<div class="card-body">
					{#if !group?.zones?.length}
						<p class="text-sm" style="color: var(--text-muted);">
							No DNS zones currently belong to this nameserver group.
						</p>
					{:else}
						<ul class="space-y-2">
							{#each group.zones as z (z)}
								<li
									class="flex items-center justify-between rounded-lg border px-3 py-2"
									style="border-color: var(--border); background: var(--bg-raised);"
								>
									<a
										href="/dns/{enc(z)}"
										class="font-mono text-xs font-medium hover:underline"
										style="color: var(--accent-text);"
									>
										{z}
									</a>
									<Badge variant="neutral">Zone</Badge>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			</div>
		</div>

		<DirtyGuard
			{dirty}
			{saving}
			onSave={handleSave}
			onReset={() => group && applyGroup(group)}
		/>
	{/if}
</div>
