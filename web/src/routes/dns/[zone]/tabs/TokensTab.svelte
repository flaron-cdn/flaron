<script lang="ts">
	import { onMount } from 'svelte';
	import {
		KeyRound,
		Plus,
		Trash2,
		Copy,
		Check,
		Power,
		PowerOff,
		Terminal
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatRelativeTime, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		DataTable,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, SelectOption } from '$lib/components';

	interface Props {
		zoneName: string;
		onCountChange?: (activeCount: number) => void;
	}

	let { zoneName, onCountChange }: Props = $props();

	interface DNSTokenWire {
		id: string;
		name: string;
		zone: string;
		allowed_names: string[];
		allowed_types: string[];
		has_tsig: boolean;
		tsig_key_name?: string;
		tsig_algorithm?: string;
		enabled: boolean;
		created_at?: string;
		last_used_at?: string;
		last_ip?: string;
		plaintext_token?: string;
		plaintext_tsig_secret?: string;
	}

	type TokenRow = DNSTokenWire & Record<string, unknown>;

	const TOKEN_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'A', label: 'A (IPv4)' },
		{ value: 'AAAA', label: 'AAAA (IPv6)' },
		{ value: 'TXT', label: 'TXT (ACME DNS-01 / Verification)' },
		{ value: 'CNAME', label: 'CNAME' },
		{ value: 'MX', label: 'MX' },
		{ value: 'SRV', label: 'SRV' },
		{ value: 'CAA', label: 'CAA' },
		{ value: 'HTTPS', label: 'HTTPS' },
		{ value: 'TLSA', label: 'TLSA' },
		{ value: 'SSHFP', label: 'SSHFP' }
	];

	const TSIG_ALGO_OPTIONS: SelectOption[] = [
		{ value: 'hmac-sha256', label: 'HMAC-SHA256 (Recommended)' },
		{ value: 'hmac-sha512', label: 'HMAC-SHA512' },
		{ value: 'hmac-sha384', label: 'HMAC-SHA384' },
		{ value: 'hmac-sha1', label: 'HMAC-SHA1 (Legacy)' }
	];

	let tokens = $state<TokenRow[]>([]);
	let loading = $state(true);

	// Create Token Modal
	let createOpen = $state(false);
	let saving = $state(false);
	let formError = $state('');
	let activePreset = $state<'ddns' | 'acme' | ''>('ddns');
	let fName = $state('');
	let fAllowedNamesText = $state('');
	let fAllowedTypes = $state<string[]>(['A', 'AAAA']);
	let fEnableTsig = $state(false);
	let fTsigAlgorithm = $state('hmac-sha256');

	// One-Time Reveal Modal
	let revealed = $state<DNSTokenWire | null>(null);
	let snippetTab = $state<'ddns' | 'acme' | 'nsupdate'>('ddns');
	let copiedKey = $state('');

	let baseOrigin = $derived(
		typeof window !== 'undefined' && window.location?.origin
			? window.location.origin
			: 'https://admin.example.com'
	);

	async function loadTokens() {
		loading = true;
		try {
			const data = await api.get<DNSTokenWire[]>(`/api/v1/dns/zones/${enc(zoneName)}/tokens`);
			tokens = (Array.isArray(data) ? data : []).map((t) => ({ ...t }));
			onCountChange?.(tokens.filter((t) => t.enabled).length);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load DNS update tokens');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadTokens();
	});

	function applyPreset(preset: 'ddns' | 'acme') {
		activePreset = preset;
		if (preset === 'ddns') {
			if (!fName.trim()) fName = 'Home Router DDNS';
			fAllowedNamesText = 'home';
			fAllowedTypes = ['A', 'AAAA'];
		} else {
			if (!fName.trim()) fName = 'ACME DNS-01 Issuer';
			fAllowedNamesText = '_acme-challenge';
			fAllowedTypes = ['TXT'];
		}
	}

	function openCreateModal() {
		formError = '';
		fName = '';
		fAllowedNamesText = 'home';
		fAllowedTypes = ['A', 'AAAA'];
		fEnableTsig = false;
		fTsigAlgorithm = 'hmac-sha256';
		activePreset = 'ddns';
		createOpen = true;
	}

	async function handleCreateToken(e: SubmitEvent) {
		e.preventDefault();
		formError = '';
		const name = fName.trim();
		const allowedNames = splitLinesOrCommas(fAllowedNamesText);
		if (!name) {
			formError = 'Token name is required.';
			return;
		}
		if (allowedNames.length === 0) {
			formError = 'Specify at least one allowed hostname (e.g. home, @, _acme-challenge, or *).';
			return;
		}
		if (fAllowedTypes.length === 0) {
			formError = 'Select at least one allowed DNS record type.';
			return;
		}

		saving = true;
		try {
			const created = await api.post<DNSTokenWire>(`/api/v1/dns/zones/${enc(zoneName)}/tokens`, {
				name,
				allowed_names: allowedNames,
				allowed_types: fAllowedTypes,
				enable_tsig: fEnableTsig,
				tsig_algorithm: fEnableTsig ? fTsigAlgorithm : undefined,
				enabled: true
			});
			createOpen = false;
			revealed = created;
			snippetTab =
				created.allowed_types?.length === 1 && created.allowed_types[0] === 'TXT'
					? 'acme'
					: 'ddns';
			toastStore.success(`Created scoped DNS token "${name}". Copy the secret now.`);
			await loadTokens();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to create DNS token';
		} finally {
			saving = false;
		}
	}

	async function handleToggleEnabled(t: TokenRow) {
		try {
			await api.put(`/api/v1/dns/zones/${enc(zoneName)}/tokens/${enc(t.id)}`, {
				enabled: !t.enabled
			});
			toastStore.success(`Token "${t.name}" ${t.enabled ? 'disabled' : 'enabled'}.`);
			await loadTokens();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update token');
		}
	}

	async function handleDeleteToken(t: TokenRow) {
		const ok = await confirmStore.ask({
			title: `Revoke DNS token "${t.name}"?`,
			message:
				'Any DDNS client, ACME bot, or RFC 2136 nsupdate script using this token or TSIG key will immediately be rejected.',
			confirmLabel: 'Revoke Token',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/dns/zones/${enc(zoneName)}/tokens/${enc(t.id)}`);
			toastStore.success(`Revoked DNS token "${t.name}".`);
			await loadTokens();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke token');
		}
	}

	async function copyText(key: string, val: string) {
		await navigator.clipboard.writeText(val);
		copiedKey = key;
		setTimeout(() => {
			if (copiedKey === key) copiedKey = '';
		}, 1500);
	}

	let sampleHost = $derived.by(() => {
		const first = revealed?.allowed_names?.[0] ?? 'home';
		if (first === '@' || first === '*') return zoneName;
		if (first.endsWith(`.${zoneName}`)) return first;
		return `${first}.${zoneName}`;
	});

	let ddnsSnippet = $derived(
		`curl -fsS -H "Authorization: Bearer ${revealed?.plaintext_token ?? '<TOKEN>'}" \\\n  "${baseOrigin}/api/v1/ddns/update?hostname=${sampleHost}&ip=auto"`
	);

	let acmeFqdn = $derived(
		sampleHost.startsWith('_acme-challenge') ? `${sampleHost}.` : `_acme-challenge.${zoneName}.`
	);

	let acmeSnippet = $derived(
		`# Present TXT challenge (lego / Certbot / Caddy httpreq)\ncurl -fsS -X POST -H "Authorization: Bearer ${revealed?.plaintext_token ?? '<TOKEN>'}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"fqdn":"${acmeFqdn}","value":"<CHALLENGE_TOKEN>"}' \\\n  "${baseOrigin}/api/v1/ddns/acme/present"\n\n# Cleanup TXT challenge\ncurl -fsS -X POST -H "Authorization: Bearer ${revealed?.plaintext_token ?? '<TOKEN>'}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"fqdn":"${acmeFqdn}","value":"<CHALLENGE_TOKEN>"}' \\\n  "${baseOrigin}/api/v1/ddns/acme/cleanup"`
	);

	let nsupdateSnippet = $derived(
		`nsupdate -y "${revealed?.tsig_algorithm || 'hmac-sha256'}:${revealed?.tsig_key_name || 'token-key.'}:${revealed?.plaintext_tsig_secret || '<TSIG_SECRET>'}" <<'EOF'\nserver ns1.${zoneName}\nzone ${zoneName}.\nupdate delete ${sampleHost}. 60 A\nupdate add ${sampleHost}. 60 A 192.0.2.42\nsend\nEOF`
	);

	const columns: ColumnDef<TokenRow>[] = [
		{ key: 'name', label: 'Token', sortable: true },
		{ key: 'scope', label: 'Allowed Scope' },
		{ key: 'last_used', label: 'Last Used / IP', hideOnMobile: true },
		{ key: 'enabled', label: 'Status', sortable: true, sortValue: (r) => (r.enabled ? 1 : 0) },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];
</script>

<div class="space-y-5">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div>
			<h2 class="text-sm font-semibold">Dynamic DNS (DDNS) &amp; ACME DNS-01 Tokens</h2>
			<p class="text-xs" style="color: var(--text-muted);">
				Least-privilege bearer tokens (and optional RFC 2136 TSIG keys) scoped strictly to specific hostnames and record types in <code class="font-mono">{zoneName}</code>.
			</p>
		</div>
		<button type="button" class="btn btn-sm btn-primary" onclick={openCreateModal}>
			<Plus class="h-3.5 w-3.5" />
			New Token
		</button>
	</div>

	<DataTable
		rows={tokens}
		{columns}
		rowKey={(r) => r.id}
		defaultSort="name"
		searchPlaceholder="Filter tokens by name, hostname, record type, or last IP…"
		searchText={(r) =>
			[
				r.name,
				r.id,
				...(r.allowed_names ?? []),
				...(r.allowed_types ?? []),
				r.last_ip ?? ''
			].join(' ')}
		{loading}
		emptyTitle="No DDNS or ACME tokens for this zone"
		emptyDescription="Create a scoped token for home routers (DDNS A/AAAA), Certbot/lego/Caddy ACME DNS-01 renewals, or RFC 2136 nsupdate automation."
	>
		{#snippet emptyAction()}
			<button type="button" class="btn btn-primary" onclick={openCreateModal}>
				<Plus class="h-4 w-4" />
				Create Your First Token
			</button>
		{/snippet}

		{#snippet rowSnippet(row)}
			<td class="px-4 py-3">
				<div class="font-semibold">{row.name}</div>
				<div class="font-mono text-xs" style="color: var(--text-muted);">{row.id}</div>
			</td>
			<td class="px-4 py-3">
				<div class="flex flex-wrap items-center gap-1">
					{#each row.allowed_names ?? [] as host, idx (`${row.id}-n-${host}-${idx}`)}
						<Badge variant="primary" mono>{host}</Badge>
					{/each}
					{#each row.allowed_types ?? [] as typ, idx (`${row.id}-t-${typ}-${idx}`)}
						<Badge variant="neutral" mono>{typ}</Badge>
					{/each}
					{#if row.has_tsig}
						<Badge variant="success" mono>RFC 2136 TSIG</Badge>
					{/if}
				</div>
			</td>
			<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
				<div>{row.last_used_at ? formatRelativeTime(row.last_used_at) : 'Never used'}</div>
				{#if row.last_ip}
					<div class="font-mono text-[11px]">{row.last_ip}</div>
				{/if}
			</td>
			<td class="px-4 py-3">
				<Badge variant={row.enabled ? 'success' : 'neutral'} dot>
					{row.enabled ? 'Active' : 'Paused'}
				</Badge>
			</td>
			<td class="px-4 py-3 text-right">
				<div class="inline-flex items-center gap-1">
					<button
						type="button"
						class="btn btn-sm btn-ghost"
						onclick={() => handleToggleEnabled(row)}
					>
						{#if row.enabled}
							<PowerOff class="h-3.5 w-3.5" />
							Disable
						{:else}
							<Power class="h-3.5 w-3.5" />
							Enable
						{/if}
					</button>
					<button
						type="button"
						class="btn btn-sm btn-danger-ghost"
						aria-label="Revoke token {row.name}"
						onclick={() => handleDeleteToken(row)}
					>
						<Trash2 class="h-3.5 w-3.5" />
						Revoke
					</button>
				</div>
			</td>
		{/snippet}
	</DataTable>
</div>

<!-- Create Token Modal -->
<Modal
	open={createOpen}
	title="Create Scoped DNS Token"
	subtitle="Strictly restricted to the hostnames and record types you select in {zoneName}."
	size="md"
	onClose={() => (createOpen = false)}
>
	<form id="create-dns-token-form" class="space-y-4" onsubmit={handleCreateToken}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Quick Presets -->
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-xs font-medium" style="color: var(--text-muted);">Quick presets:</span>
			<button
				type="button"
				class="btn btn-sm {activePreset === 'ddns' ? 'btn-primary' : 'btn-secondary'}"
				onclick={() => applyPreset('ddns')}
			>
				Dynamic IP / DDNS (A, AAAA)
			</button>
			<button
				type="button"
				class="btn btn-sm {activePreset === 'acme' ? 'btn-primary' : 'btn-secondary'}"
				onclick={() => applyPreset('acme')}
			>
				ACME DNS-01 (_acme-challenge TXT)
			</button>
		</div>

		<div>
			<label class="label" for="tok-name">Token Name</label>
			<input
				id="tok-name"
				class="input"
				placeholder="Home Router DDNS or Certbot DNS-01"
				required
				bind:value={fName}
			/>
		</div>

		<div>
			<label class="label" for="tok-names">Allowed Hostnames (relative to {zoneName})</label>
			<textarea
				id="tok-names"
				rows="2"
				class="textarea font-mono text-xs"
				placeholder="home&#10;_acme-challenge"
				bind:value={fAllowedNamesText}
			></textarea>
			<p class="field-hint">
				One per line or comma-separated. Use <code class="font-mono">@</code> for apex, <code class="font-mono">_acme-challenge</code> for ACME, or <code class="font-mono">*</code> for any name in this zone.
			</p>
		</div>

		<div>
			<label class="label" for="tok-types">Allowed Record Types</label>
			<FilterableMultiSelect
				id="tok-types"
				mono
				placeholder="Select allowed record types…"
				options={TOKEN_TYPE_OPTIONS}
				bind:selected={fAllowedTypes}
			/>
		</div>

		<div class="space-y-3 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
			<ToggleSwitch
				id="tok-tsig"
				label="Also Issue RFC 2136 TSIG Key (nsupdate)"
				description="Allows standard DNS UPDATE packets signed with TSIG directly on port 53."
				compact
				bind:checked={fEnableTsig}
			/>
			{#if fEnableTsig}
				<div>
					<label class="label" for="tok-tsig-alg">TSIG Algorithm</label>
					<FilterableSelect
						id="tok-tsig-alg"
						size="sm"
						options={TSIG_ALGO_OPTIONS}
						bind:value={fTsigAlgorithm}
					/>
				</div>
			{/if}
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (createOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="create-dns-token-form" class="btn btn-primary" disabled={saving}>
			<KeyRound class="h-4 w-4" />
			{saving ? 'Generating…' : 'Generate Token'}
		</button>
	{/snippet}
</Modal>

<!-- One-Time Token Reveal & Copyable Integration Snippets Modal -->
<Modal
	open={Boolean(revealed)}
	title="Copy Your New DNS Token"
	subtitle="Save these credentials now — the raw token and TSIG secret will never be displayed again."
	size="lg"
	onClose={() => (revealed = null)}
>
	{#if revealed}
		<div class="space-y-4">
			<!-- Bearer Token -->
			<div class="space-y-1.5">
				<span class="label !mb-0">Bearer Token (HTTP DDNS &amp; ACME Endpoints)</span>
				<div class="flex items-center gap-2">
					<code
						class="flex-1 break-all rounded-lg border px-3 py-2 font-mono text-xs"
						style="background: var(--bg-inset); border-color: var(--border-strong);"
					>
						{revealed.plaintext_token}
					</code>
					<button
						type="button"
						class="btn btn-primary shrink-0"
						onclick={() => copyText('token', revealed?.plaintext_token ?? '')}
					>
						{#if copiedKey === 'token'}<Check class="h-4 w-4" />{:else}<Copy class="h-4 w-4" />{/if}
						{copiedKey === 'token' ? 'Copied' : 'Copy'}
					</button>
				</div>
			</div>

			<!-- Optional TSIG Secret -->
			{#if revealed.plaintext_tsig_secret}
				<div class="space-y-1.5">
					<span class="label !mb-0">
						RFC 2136 TSIG Secret ({revealed.tsig_algorithm || 'hmac-sha256'} · Key: <code class="font-mono">{revealed.tsig_key_name}</code>)
					</span>
					<div class="flex items-center gap-2">
						<code
							class="flex-1 break-all rounded-lg border px-3 py-2 font-mono text-xs"
							style="background: var(--bg-inset); border-color: var(--border-strong);"
						>
							{revealed.plaintext_tsig_secret}
						</code>
						<button
							type="button"
							class="btn btn-secondary shrink-0"
							onclick={() => copyText('tsig', revealed?.plaintext_tsig_secret ?? '')}
						>
							{#if copiedKey === 'tsig'}<Check class="h-4 w-4" />{:else}<Copy class="h-4 w-4" />{/if}
							{copiedKey === 'tsig' ? 'Copied' : 'Copy'}
						</button>
					</div>
				</div>
			{/if}

			<!-- Tabbed Copyable Snippets -->
			<div class="space-y-2.5 border-t pt-3" style="border-color: var(--border);">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="flex items-center gap-1.5 text-xs font-semibold">
						<Terminal class="h-3.5 w-3.5" />
						Quick Integration Snippets
					</div>
					<div
						class="inline-flex rounded-lg border p-0.5 text-xs"
						style="border-color: var(--border); background: var(--bg-raised);"
						role="tablist"
					>
						<button
							type="button"
							role="tab"
							aria-selected={snippetTab === 'ddns'}
							class="rounded-md px-2.5 py-1 font-medium"
							style={snippetTab === 'ddns'
								? 'background: var(--bg-surface); color: var(--text-primary);'
								: 'color: var(--text-muted);'}
							onclick={() => (snippetTab = 'ddns')}
						>
							curl DDNS
						</button>
						<button
							type="button"
							role="tab"
							aria-selected={snippetTab === 'acme'}
							class="rounded-md px-2.5 py-1 font-medium"
							style={snippetTab === 'acme'
								? 'background: var(--bg-surface); color: var(--text-primary);'
								: 'color: var(--text-muted);'}
							onclick={() => (snippetTab = 'acme')}
						>
							lego / Caddy httpreq
						</button>
						{#if revealed.plaintext_tsig_secret}
							<button
								type="button"
								role="tab"
								aria-selected={snippetTab === 'nsupdate'}
								class="rounded-md px-2.5 py-1 font-medium"
								style={snippetTab === 'nsupdate'
									? 'background: var(--bg-surface); color: var(--text-primary);'
									: 'color: var(--text-muted);'}
								onclick={() => (snippetTab = 'nsupdate')}
							>
								nsupdate RFC 2136
							</button>
						{/if}
					</div>
				</div>

				<div class="relative">
					<pre
						class="overflow-x-auto rounded-lg border p-3 font-mono text-[11px] leading-relaxed"
						style="background: var(--bg-inset); border-color: var(--border);"
					>{snippetTab === 'ddns' ? ddnsSnippet : snippetTab === 'acme' ? acmeSnippet : nsupdateSnippet}</pre>
					<button
						type="button"
						class="btn btn-sm btn-secondary absolute right-2 top-2"
						onclick={() =>
							copyText(
								'snip',
								snippetTab === 'ddns'
									? ddnsSnippet
									: snippetTab === 'acme'
										? acmeSnippet
										: nsupdateSnippet
							)}
					>
						{#if copiedKey === 'snip'}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
						{copiedKey === 'snip' ? 'Copied' : 'Copy'}
					</button>
				</div>
			</div>
		</div>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-primary" onclick={() => (revealed = null)}>Done</button>
	{/snippet}
</Modal>
