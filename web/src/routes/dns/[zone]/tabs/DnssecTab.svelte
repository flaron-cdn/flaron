<script lang="ts">
	import { onMount } from 'svelte';
	import { ShieldCheck, Copy, Check, RefreshCw, Save, KeyRound, AlertTriangle } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		FilterableSelect,
		ToggleSwitch
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';

	interface Props {
		zoneName: string;
		onDnssecChanged?: (enabled: boolean) => void;
	}

	let { zoneName, onDnssecChanged }: Props = $props();

	interface DSRecordWire {
		key_tag: number;
		algorithm: number;
		digest_type: number;
		digest: string;
		rr: string;
	}

	interface ZoneDNSSECWire {
		zone: string;
		enabled: boolean;
		algorithm: 'ECDSAP256SHA256' | 'ED25519' | string;
		nsec3_enabled: boolean;
		ksk_key_tag?: number;
		zsk_key_tag?: number;
		ksk_dnskey?: string;
		zsk_dnskey?: string;
		ds_records?: DSRecordWire[];
		rotated_at?: string;
	}

	const ALGO_OPTIONS: SelectOption[] = [
		{
			value: 'ECDSAP256SHA256',
			label: 'ECDSAP256SHA256 (Recommended)',
			description: 'Algorithm 13 — universally supported by registrars and resolvers.'
		},
		{
			value: 'ED25519',
			label: 'ED25519 (Modern & Compact)',
			description: 'Algorithm 15 — fastest signing and smallest signatures (verify registrar support).'
		}
	];

	let loading = $state(true);
	let saving = $state(false);
	let rolling = $state(false);
	let keysOpen = $state(false);
	let copiedKey = $state('');

	let data = $state<ZoneDNSSECWire | null>(null);
	let enabled = $state(false);
	let algorithm = $state<string>('ECDSAP256SHA256');
	let nsec3Enabled = $state(true);

	let dirty = $derived(
		data !== null &&
			(enabled !== Boolean(data.enabled) ||
				algorithm !== (data.algorithm || 'ECDSAP256SHA256') ||
				nsec3Enabled !== Boolean(data.nsec3_enabled))
	);

	function applyData(resp: ZoneDNSSECWire) {
		data = resp;
		enabled = Boolean(resp.enabled);
		algorithm = resp.algorithm || 'ECDSAP256SHA256';
		nsec3Enabled = resp.nsec3_enabled !== undefined ? Boolean(resp.nsec3_enabled) : true;
	}

	async function loadDnssec() {
		loading = true;
		try {
			const resp = await api.get<ZoneDNSSECWire>(`/api/v1/dns/zones/${enc(zoneName)}/dnssec`);
			applyData(resp);
			onDnssecChanged?.(Boolean(resp.enabled));
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load DNSSEC status');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadDnssec();
	});

	async function handleSave() {
		if (data?.enabled && !enabled) {
			const ok = await confirmStore.ask({
				title: `Disable DNSSEC for "${zoneName}"?`,
				message:
					'Make sure you have already removed the DS record from your domain registrar first — disabling DNSSEC while a DS record is still published at the parent zone will cause DNS resolution failures!',
				confirmLabel: 'Disable DNSSEC',
				danger: true
			});
			if (!ok) return;
		}

		saving = true;
		try {
			const resp = await api.put<ZoneDNSSECWire>(`/api/v1/dns/zones/${enc(zoneName)}/dnssec`, {
				enabled,
				algorithm,
				nsec3_enabled: nsec3Enabled
			});
			applyData(resp);
			onDnssecChanged?.(Boolean(resp.enabled));
			toastStore.success(
				resp.enabled
					? `Online DNSSEC signing enabled for "${zoneName}". Publish the DS record below at your registrar.`
					: `DNSSEC signing disabled for "${zoneName}".`
			);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update DNSSEC settings');
		} finally {
			saving = false;
		}
	}

	async function handleRollover(keyType: 'zsk' | 'ksk' | 'both') {
		const isKsk = keyType === 'ksk' || keyType === 'both';
		const ok = await confirmStore.ask({
			title: `Roll Over ${keyType.toUpperCase()} for "${zoneName}"?`,
			message: isKsk
				? 'Rolling over the Key Signing Key (KSK) generates a brand-new DS record. You MUST update the DS record at your domain registrar immediately after rollover to prevent DNSSEC validation failures!'
				: 'Generates a fresh Zone Signing Key (ZSK) across all edge nodes. Your registrar DS record does not change for a ZSK-only rollover.',
			confirmLabel: `Roll Over ${keyType.toUpperCase()}`,
			danger: isKsk,
			requireText: isKsk ? zoneName : undefined
		});
		if (!ok) return;

		rolling = true;
		try {
			const resp = await api.post<ZoneDNSSECWire>(
				`/api/v1/dns/zones/${enc(zoneName)}/dnssec/rollover`,
				{ key_type: keyType, algorithm }
			);
			applyData(resp);
			toastStore.success(
				isKsk
					? `Rolled over ${keyType.toUpperCase()} for "${zoneName}". Update the new DS record at your registrar now.`
					: `Rolled over ZSK for "${zoneName}" across the cluster.`
			);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'DNSSEC key rollover failed');
		} finally {
			rolling = false;
		}
	}

	async function copyText(id: string, value: string) {
		await navigator.clipboard.writeText(value);
		copiedKey = id;
		setTimeout(() => {
			if (copiedKey === id) copiedKey = '';
		}, 1500);
	}
</script>

<div class="space-y-6">
	{#if loading}
		<div class="card p-6">
			<div class="h-44 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else}
		<!-- Step 1: Enable Online DNSSEC Signing -->
		<div class="card">
			<div class="card-header">
				<div class="flex items-center gap-2.5">
					<span
						class="inline-flex h-5 w-5 items-center justify-center rounded-full text-xs font-bold"
						style="background: var(--accent); color: var(--on-accent);"
					>
						1
					</span>
					<div>
						<h2 class="text-sm font-semibold">Online DNSSEC Signing</h2>
						<p class="text-xs" style="color: var(--text-muted);">
							Automatically signs all authoritative answers (including dynamic DYNA, ALIAS, and POOL records) on the fly when resolvers send <code class="font-mono">DO=1</code>.
						</p>
					</div>
				</div>
				<Badge variant={data?.enabled ? 'success' : 'neutral'} dot>
					{data?.enabled ? 'Signed' : 'Unsigned'}
				</Badge>
			</div>

			<div class="card-body space-y-4">
				<ToggleSwitch
					id="dnssec-enabled"
					label="Enable Online DNSSEC Signing"
					description="Auto-generates ZSK & KSK keys in Raft on first enable. Private keys are never exposed via the API."
					disabled={!authStore.isAdmin}
					bind:checked={enabled}
				/>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="dnssec-algo">Signing Algorithm</label>
						<FilterableSelect
							id="dnssec-algo"
							options={ALGO_OPTIONS}
							disabled={!authStore.isAdmin}
							bind:value={algorithm}
						/>
					</div>
					<div class="pt-4">
						<ToggleSwitch
							id="dnssec-nsec3"
							label="Compact NSEC3 (White Lies)"
							description="Prove non-existence dynamically without exposing zone records to zone walking."
							disabled={!authStore.isAdmin}
							bind:checked={nsec3Enabled}
						/>
					</div>
				</div>

				{#if authStore.isAdmin}
					<div class="flex justify-end border-t pt-3" style="border-color: var(--border);">
						<button
							type="button"
							class="btn btn-primary"
							disabled={saving || !dirty}
							onclick={handleSave}
						>
							<Save class="h-4 w-4" />
							{saving ? 'Saving…' : 'Save DNSSEC Settings'}
						</button>
					</div>
				{/if}
			</div>
		</div>

		<!-- Step 2: Publish DS Record at Registrar -->
		{#if data?.enabled && data.ds_records && data.ds_records.length > 0}
			<div class="card">
				<div class="card-header">
					<div class="flex items-center gap-2.5">
						<span
							class="inline-flex h-5 w-5 items-center justify-center rounded-full text-xs font-bold"
							style="background: var(--accent); color: var(--on-accent);"
						>
							2
						</span>
						<div>
							<h2 class="text-sm font-semibold">Publish DS Record at Your Registrar</h2>
							<p class="text-xs" style="color: var(--text-muted);">
								Copy either the full DS record or individual fields into your domain registrar's DNSSEC settings to complete the chain of trust.
							</p>
						</div>
					</div>
					<ShieldCheck class="h-5 w-5" style="color: var(--success-text);" />
				</div>

				<div class="card-body space-y-4">
					{#each data.ds_records as ds, idx (`ds-${ds.key_tag}-${ds.digest_type}-${idx}`)}
						<div
							class="space-y-3 rounded-lg border p-3.5"
							style="border-color: var(--border); background: var(--bg-raised);"
						>
							<div class="flex flex-wrap items-center justify-between gap-2">
								<div class="flex items-center gap-2">
									<Badge variant="primary" mono>Key Tag {ds.key_tag}</Badge>
									<Badge variant="neutral" mono>
										Digest Type {ds.digest_type} ({ds.digest_type === 2 ? 'SHA-256' : ds.digest_type === 4 ? 'SHA-384' : 'Hash'})
									</Badge>
								</div>
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									onclick={() => copyText(`rr-${idx}`, ds.rr)}
								>
									{#if copiedKey === `rr-${idx}`}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
									{copiedKey === `rr-${idx}` ? 'Copied DS Record' : 'Copy Full DS Record'}
								</button>
							</div>

							<pre
								class="overflow-x-auto rounded border p-2.5 font-mono text-xs"
								style="background: var(--bg-inset); border-color: var(--border);"
							>{ds.rr}</pre>

							<!-- Individual Copyable Registrar Fields -->
							<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
								{#each [
									{ k: `tag-${idx}`, label: 'Key Tag', val: String(ds.key_tag) },
									{ k: `alg-${idx}`, label: 'Algorithm', val: String(ds.algorithm) },
									{ k: `dt-${idx}`, label: 'Digest Type', val: String(ds.digest_type) },
									{ k: `dig-${idx}`, label: 'Digest', val: ds.digest }
								] as item (item.k)}
									<div
										class="rounded border px-2.5 py-2"
										style="border-color: var(--border); background: var(--bg-surface);"
									>
										<div class="flex items-center justify-between gap-1">
											<span class="text-[11px] font-medium" style="color: var(--text-muted);">{item.label}</span>
											<button
												type="button"
												class="text-[11px] font-medium hover:underline"
												style="color: var(--accent-text);"
												onclick={() => copyText(item.k, item.val)}
											>
												{copiedKey === item.k ? 'Copied' : 'Copy'}
											</button>
										</div>
										<div class="mt-0.5 truncate font-mono text-xs font-semibold" title={item.val}>
											{item.val}
										</div>
									</div>
								{/each}
							</div>
						</div>
					{/each}

					{#if data.ksk_dnskey}
						<div class="space-y-1.5 border-t pt-3" style="border-color: var(--border);">
							<div class="flex items-center justify-between">
								<span class="text-xs font-semibold">KSK Public DNSKEY</span>
								<button
									type="button"
									class="btn btn-sm btn-ghost"
									onclick={() => copyText('ksk-dnskey', data?.ksk_dnskey ?? '')}
								>
									{#if copiedKey === 'ksk-dnskey'}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
									{copiedKey === 'ksk-dnskey' ? 'Copied' : 'Copy DNSKEY'}
								</button>
							</div>
							<pre
								class="overflow-x-auto rounded border p-2.5 font-mono text-[11px]"
								style="background: var(--bg-inset); border-color: var(--border);"
							>{data.ksk_dnskey}</pre>
						</div>
					{/if}
				</div>
			</div>
		{/if}

		<!-- Step 3 (Collapsed): Key Metadata & Rollover -->
		{#if data?.enabled}
			<CollapsibleSection
				title="Key Metadata & Key Rollover"
				subtitle="Inspect active ZSK/KSK tags and rotate signing keys across the cluster."
				summary="KSK #{data.ksk_key_tag ?? '—'} · ZSK #{data.zsk_key_tag ?? '—'}"
				bind:open={keysOpen}
			>
				<div class="space-y-4">
					<dl class="grid grid-cols-1 gap-3 text-xs sm:grid-cols-3">
						<div class="rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
							<dt style="color: var(--text-muted);">KSK Key Tag</dt>
							<dd class="mt-0.5 font-mono text-sm font-semibold">{data.ksk_key_tag ?? '—'}</dd>
						</div>
						<div class="rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
							<dt style="color: var(--text-muted);">ZSK Key Tag</dt>
							<dd class="mt-0.5 font-mono text-sm font-semibold">{data.zsk_key_tag ?? '—'}</dd>
						</div>
						<div class="rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
							<dt style="color: var(--text-muted);">Last Key Rotation</dt>
							<dd class="mt-0.5 font-medium">{data.rotated_at ? formatDateTime(data.rotated_at) : 'Initial generation'}</dd>
						</div>
					</dl>

					{#if data.zsk_dnskey}
						<div>
							<div class="mb-1 flex items-center justify-between">
								<span class="text-xs font-semibold">ZSK Public DNSKEY</span>
								<button
									type="button"
									class="btn btn-sm btn-ghost"
									onclick={() => copyText('zsk-dnskey', data?.zsk_dnskey ?? '')}
								>
									{#if copiedKey === 'zsk-dnskey'}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
									{copiedKey === 'zsk-dnskey' ? 'Copied' : 'Copy'}
								</button>
							</div>
							<pre
								class="overflow-x-auto rounded border p-2.5 font-mono text-[11px]"
								style="background: var(--bg-inset); border-color: var(--border);"
							>{data.zsk_dnskey}</pre>
						</div>
					{/if}

					{#if authStore.isAdmin}
						<div
							class="flex flex-wrap items-center justify-between gap-3 rounded-lg border p-3.5"
							style="border-color: var(--warning-text); background: var(--warning-bg); color: var(--warning-text);"
						>
							<div class="flex items-start gap-2 text-xs">
								<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
								<div>
									<div class="font-semibold">Key Rollover</div>
									<p class="mt-0.5 opacity-90">
										ZSK rollover is seamless. Rolling the KSK changes your DS record — update it at your registrar immediately after rolling.
									</p>
								</div>
							</div>
							<div class="flex flex-wrap items-center gap-2">
								<button
									type="button"
									class="btn btn-sm btn-secondary"
									disabled={rolling}
									onclick={() => handleRollover('zsk')}
								>
									<RefreshCw class="h-3.5 w-3.5 {rolling ? 'animate-spin' : ''}" />
									Roll ZSK
								</button>
								<button
									type="button"
									class="btn btn-sm btn-danger"
									disabled={rolling}
									onclick={() => handleRollover('ksk')}
								>
									<KeyRound class="h-3.5 w-3.5" />
									Roll KSK
								</button>
							</div>
						</div>
					{/if}
				</div>
			</CollapsibleSection>
		{/if}
	{/if}
</div>
