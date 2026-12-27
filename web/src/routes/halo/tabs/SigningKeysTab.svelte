<script lang="ts">
	import { KeyRound, RefreshCw, Copy, Check } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		EmptyState,
		FilterableSelect
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import type { HaloRealmDTO } from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		boundDomainsByRealm: Record<string, string[]>;
		rotateSignal: number;
		onSelectRealm: (id: string) => void;
		onRefresh: () => Promise<void>;
	}

	let {
		realms,
		selectedRealmId,
		boundDomainsByRealm,
		rotateSignal,
		onSelectRealm,
		onRefresh
	}: Props = $props();

	let realm = $derived(realms.find((r) => r.id === selectedRealmId) ?? null);
	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	);

	let jwksJson = $state('');
	let jwksLoading = $state(false);
	let jwksOpen = $state(false);
	let rotating = $state(false);
	let copiedUrl = $state(false);
	let copiedJwks = $state(false);

	let sampleHost = $derived.by(() => {
		const sites = realm ? (boundDomainsByRealm[realm.id] ?? realm.bound_domains ?? []) : [];
		return sites[0] || 'example.com';
	});

	let jwksUrl = $derived(`https://${sampleHost}/.well-known/jwks.json`);

	let lastRotateSignal = 0;
	$effect(() => {
		if (rotateSignal > lastRotateSignal) {
			lastRotateSignal = rotateSignal;
			if (realm) handleRotate();
		}
	});

	let jwksSeq = 0;
	async function loadJwks(realmId: string) {
		if (!realmId) {
			jwksJson = '';
			return;
		}
		const seq = ++jwksSeq;
		jwksLoading = true;
		try {
			const res = await api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/jwks`);
			if (seq !== jwksSeq) return;
			jwksJson = JSON.stringify(res, null, 2);
		} catch {
			if (seq !== jwksSeq) return;
			jwksJson = '';
		} finally {
			if (seq === jwksSeq) jwksLoading = false;
		}
	}

	$effect(() => {
		loadJwks(selectedRealmId);
	});

	async function copyText(text: string, which: 'url' | 'jwks') {
		try {
			await navigator.clipboard.writeText(text);
			if (which === 'url') {
				copiedUrl = true;
				setTimeout(() => (copiedUrl = false), 1500);
			} else {
				copiedJwks = true;
				setTimeout(() => (copiedJwks = false), 1500);
			}
		} catch {
			toastStore.error('Failed to copy to clipboard.');
		}
	}

	async function handleRotate() {
		if (!realm) return;
		const ok = await confirmStore.ask({
			title: `Rotate Signing Key for "${realm.display_name}"?`,
			message:
				'Generates a new primary JWT signing key immediately. The previous key stays published in /.well-known/jwks.json as Retiring for 48 hours so backends verify in-flight tokens with zero downtime.',
			confirmLabel: 'Rotate Signing Key',
			danger: true
		});
		if (!ok) return;

		rotating = true;
		try {
			await api.post(`/api/v1/halo/realms/${enc(realm.id)}/keys/rotate`, { grace_hours: 48 });
			toastStore.success(`Rotated signing key for "${realm.display_name}".`);
			await onRefresh();
			await loadJwks(realm.id);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rotate signing key');
		} finally {
			rotating = false;
		}
	}
</script>

{#if realms.length === 0}
	<EmptyState
		title="Create a realm first"
		description="Each realm automatically generates an ES256, RS256, or EdDSA signing keypair for X-Halo-JWT verification."
	/>
{:else}
	<div class="space-y-4">
		<!-- Toolbar -->
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="w-64">
				<FilterableSelect
					size="sm"
					ariaLabel="Select realm"
					value={selectedRealmId}
					options={realmOptions}
					onchange={(v) => onSelectRealm(v)}
				/>
			</div>
			<div class="flex items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary rounded-[3px]!"
					disabled={jwksLoading}
					onclick={() => loadJwks(selectedRealmId)}
				>
					<RefreshCw class="h-3.5 w-3.5 {jwksLoading ? 'animate-spin' : ''}" />
					Refresh
				</button>
			</div>
		</div>

		<!-- Copyable JWKS Endpoint Bar -->
		<div
			class="flex flex-wrap items-center justify-between gap-3 rounded-[5px] border px-4 py-3"
			style="background: var(--bg-surface); border-color: var(--border);"
		>
			<div class="min-w-0">
				<div class="text-xs font-semibold" style="color: var(--text-primary);">
					Public JWKS Verification Endpoint
				</div>
				<div class="mt-0.5 truncate font-mono text-xs" style="color: var(--accent-text);">
					{jwksUrl}
				</div>
				<div class="mt-0.5 text-[11px]" style="color: var(--text-muted);">
					Backends can also fetch <code class="font-mono">/.edge/jwks.json</code> directly on any site bound to this realm.
				</div>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-secondary rounded-[3px]! shrink-0"
				onclick={() => copyText(jwksUrl, 'url')}
			>
				{#if copiedUrl}
					<Check class="h-3.5 w-3.5" />
					Copied
				{:else}
					<Copy class="h-3.5 w-3.5" />
					Copy URL
				{/if}
			</button>
		</div>

		<!-- Signing Keys Table -->
		<div class="card rounded-[5px]! overflow-hidden">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<KeyRound class="h-4 w-4" />
					Signing Keys ({realm?.signing_keys?.length ?? 0})
				</h2>
				<div class="flex items-center gap-2 text-xs" style="color: var(--text-muted);">
					<span>Default algorithm:</span>
					<Badge variant="primary" mono>{realm?.jwt_algorithm || 'ES256'}</Badge>
				</div>
			</div>
			{#if !realm?.signing_keys?.length}
				<div class="p-6 text-center text-sm" style="color: var(--text-muted);">
					No signing keys found for this realm yet.
				</div>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-sm">
						<thead>
							<tr
								class="border-b text-[11px] font-semibold uppercase tracking-wider"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2.5">Key ID (kid)</th>
								<th class="px-4 py-2.5">Algorithm</th>
								<th class="px-4 py-2.5">Status</th>
								<th class="px-4 py-2.5">Created</th>
								<th class="px-4 py-2.5">Retires</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each realm.signing_keys as key (key.kid)}
								<tr class="transition-colors hover:bg-[var(--bg-raised)]/60">
									<td class="whitespace-nowrap px-4 py-3 font-mono text-xs font-medium">
										{key.kid}
									</td>
									<td class="whitespace-nowrap px-4 py-3">
										<Badge variant="neutral" mono>{key.algorithm}</Badge>
									</td>
									<td class="whitespace-nowrap px-4 py-3">
										{#if key.primary}
											<Badge variant="success" dot>Primary</Badge>
										{:else}
											<Badge variant="warning" dot>Retiring</Badge>
										{/if}
									</td>
									<td class="whitespace-nowrap px-4 py-3 text-xs" style="color: var(--text-muted);">
										{key.created_at_unix ? formatDateTime(key.created_at_unix) : '—'}
									</td>
									<td class="whitespace-nowrap px-4 py-3 text-xs" style="color: var(--text-muted);">
										{key.retire_at_unix ? formatDateTime(key.retire_at_unix) : 'Active'}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</div>

		<!-- Collapsible Raw Public JWKS Viewer -->
		<CollapsibleSection
			title="Raw Public JWKS Document"
			subtitle="Public keys published to /.well-known/jwks.json (private keys never leave the cluster)."
			summary={jwksJson ? 'Ready' : 'Empty'}
			bind:open={jwksOpen}
		>
			<div class="relative">
				<pre
					class="max-h-80 overflow-auto rounded-[3px] border p-3 font-mono text-xs"
					style="background: var(--bg-surface); border-color: var(--border); color: var(--text-primary);">{jwksJson ||
						'{ "keys": [] }'}</pre>
				{#if jwksJson}
					<button
						type="button"
						class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! text-xs absolute right-2 top-2"
						onclick={() => copyText(jwksJson, 'jwks')}
					>
						{#if copiedJwks}
							<Check class="h-3.5 w-3.5" />
							Copied
						{:else}
							<Copy class="h-3.5 w-3.5" />
							Copy JSON
						{/if}
					</button>
				{/if}
			</div>
		</CollapsibleSection>
	</div>
{/if}
