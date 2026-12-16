<script lang="ts">
	import { onMount } from 'svelte';
	import { Plus, Trash2, RefreshCw, KeyRound, RotateCw, Copy } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { EmptyState, Modal } from '$lib/components';
	import type { SecretKey } from '$lib/types';

	interface Props {
		domainName: string;
	}

	let { domainName }: Props = $props();

	let keys = $state<SecretKey[]>([]);
	let loading = $state(true);

	let newKey = $state('');
	let newValue = $state('');
	let creating = $state(false);

	let rotateTarget = $state('');
	let rotateValue = $state('');
	let rotating = $state(false);

	async function load() {
		loading = true;
		try {
			const res = await api.get<SecretKey[] | { secrets?: SecretKey[] }>(
				`/api/v1/domains/${enc(domainName)}/secrets`
			);
			keys = Array.isArray(res) ? res : (res?.secrets ?? []);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load secrets.');
			keys = [];
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		load();
	});

	async function copyRef(key: string) {
		try {
			await navigator.clipboard.writeText(`{{secret.${key}}}`);
			toastStore.success(`Copied {{secret.${key}}} reference.`);
		} catch {
			toastStore.info(`Reference: {{secret.${key}}}`);
		}
	}

	async function createSecret(e: SubmitEvent) {
		e.preventDefault();
		const k = newKey.trim();
		if (!k || !newValue) return;
		creating = true;
		try {
			await api.post(`/api/v1/domains/${enc(domainName)}/secrets`, { key: k, value: newValue });
			newKey = '';
			newValue = '';
			toastStore.success(`Stored encrypted secret "${k}".`);
			await load();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to create secret.');
		} finally {
			creating = false;
		}
	}

	async function rotateSecret(e: SubmitEvent) {
		e.preventDefault();
		if (!rotateTarget || !rotateValue) return;
		rotating = true;
		try {
			await api.put(`/api/v1/domains/${enc(domainName)}/secrets/${enc(rotateTarget)}`, {
				value: rotateValue
			});
			toastStore.success(`Rotated secret "${rotateTarget}".`);
			rotateTarget = '';
			rotateValue = '';
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rotate secret.');
		} finally {
			rotating = false;
		}
	}

	async function deleteSecret(key: string) {
		const ok = await confirmStore.ask({
			title: 'Delete Site Secret',
			message: `Permanently delete secret "${key}" from ${domainName}? Edge Functions or Edge Rules referencing it will stop receiving a value.`,
			confirmLabel: 'Delete Secret',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/secrets/${enc(key)}`);
			toastStore.success(`Deleted secret "${key}".`);
			await load();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete secret.');
		}
	}
</script>

<div class="space-y-5">
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<KeyRound class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Encrypted Site Secrets ({keys.length})</span>
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Write-only AES-GCM encrypted secrets for Edge Functions (Flares) and Edge Rules (reference as
					<code class="font-mono">&#123;&#123;secret.&lt;KEY&gt;&#125;&#125;</code>). Plaintext values are never shown again after saving.
				</p>
			</div>
			<button type="button" class="btn btn-sm btn-secondary" onclick={load} disabled={loading}>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
			</button>
		</div>

		<div class="card-body space-y-5">
			<form class="grid grid-cols-1 items-end gap-3 sm:grid-cols-3" onsubmit={createSecret}>
				<div>
					<label class="label" for="sec-key">Secret Name</label>
					<input
						id="sec-key"
						type="text"
						class="input font-mono"
						placeholder="ORIGIN_HMAC_KEY"
						bind:value={newKey}
						required
					/>
				</div>
				<div>
					<label class="label" for="sec-val">Secret Value</label>
					<input
						id="sec-val"
						type="password"
						class="input font-mono"
						placeholder="••••••••••••"
						bind:value={newValue}
						required
					/>
				</div>
				<div>
					<button type="submit" class="btn btn-primary w-full" disabled={creating}>
						<Plus class="h-4 w-4" />
						<span>{creating ? 'Encrypting…' : 'Store Secret'}</span>
					</button>
				</div>
			</form>

			{#if !loading && keys.length === 0}
				<EmptyState
					title="No secrets stored yet"
					description="Store API tokens, webhook signing keys, or backend credentials encrypted at rest for this site."
				>
					{#snippet icon()}<KeyRound class="h-5 w-5" />{/snippet}
				</EmptyState>
			{:else}
				<div class="divide-y rounded-lg border" style="border-color: var(--border);">
					{#each keys as s, idx (`${s.key}-${idx}`)}
						<div class="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-mono text-sm font-medium" style="color: var(--text-primary);">
									{s.key}
								</span>
								<code
									class="rounded px-1.5 py-0.5 font-mono text-[11px]"
									style="background: var(--bg-raised); color: var(--text-muted);"
								>
									&#123;&#123;secret.{s.key}&#125;&#125;
								</code>
							</div>
							<div class="flex items-center gap-1.5">
								<button
									type="button"
									class="btn btn-sm btn-ghost"
									title="Copy template reference"
									onclick={() => copyRef(s.key)}
								>
									<Copy class="h-3.5 w-3.5" />
								</button>
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => {
										rotateTarget = s.key;
										rotateValue = '';
									}}
								>
									<RotateCw class="h-3.5 w-3.5" /> Rotate
								</button>
								<button
									type="button"
									class="btn btn-sm btn-danger-ghost"
									aria-label="Delete secret {s.key}"
									onclick={() => deleteSecret(s.key)}
								>
									<Trash2 class="h-3.5 w-3.5" />
								</button>
							</div>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</div>
</div>

<Modal
	open={rotateTarget !== ''}
	title="Rotate Secret"
	subtitle="Replace the encrypted value of {rotateTarget}"
	size="sm"
	onClose={() => (rotateTarget = '')}
>
	<form id="rotate-secret-form" class="space-y-3" onsubmit={rotateSecret}>
		<div>
			<label class="label" for="rot-sec-val">New Secret Value</label>
			<input id="rot-sec-val" type="password" class="input font-mono" bind:value={rotateValue} required />
		</div>
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (rotateTarget = '')}>Cancel</button>
		<button type="submit" form="rotate-secret-form" class="btn btn-primary" disabled={rotating}>
			{rotating ? 'Rotating…' : 'Rotate Secret'}
		</button>
	{/snippet}
</Modal>
