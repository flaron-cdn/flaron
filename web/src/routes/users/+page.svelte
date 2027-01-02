<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Users,
		KeyRound,
		Plus,
		Pencil,
		Trash2,
		Lock,
		Unlock,
		Copy,
		Check,
		ShieldOff,
		LogOut
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime, formatRelativeTime, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		DataTable,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		PageHeader,
		PasswordStrengthMeter,
		SectionTabs
	} from '$lib/components';
	import type { ColumnDef, SectionTabItem, SelectOption } from '$lib/components';
	import type { APIKey, DomainConfig } from '$lib/types';
	import { unwrapList, type HaloRealmDTO } from '../halo/haloTypes';

	interface UserRow extends Record<string, unknown> {
		username: string;
		role: string;
		allowed_domains: string[];
		created_at?: string;
		last_login?: string;
		locked?: boolean;
		locked_out?: boolean;
		failed_attempts?: number;
		locked_until?: string;
		mfa_enabled?: boolean;
		totp_enabled?: boolean;
		passkey_count?: number;
	}

	type KeyRow = APIKey & Record<string, unknown>;

	const ROLE_OPTIONS: SelectOption[] = [
		{
			value: 'operator',
			label: 'Operator (Site-Scoped)',
			description: 'Manage only assigned sites, DNS zones, and edge rules'
		},
		{
			value: 'admin',
			label: 'Administrator (Full Cluster)',
			description: 'Full control over cluster settings, nodes, firewall, and users'
		}
	];

	const ALL_SCOPES = [
		{ id: 'read', label: 'read — Read-only API access' },
		{ id: 'write', label: 'write — Update sites, DNS, and edge rules' },
		{ id: 'manage', label: 'manage — Manage origins, certs, Shield, cache, Nebula, DNS ops, and Halo users' },
		{ id: 'admin', label: 'admin — Full cluster & user administration' },
		{ id: 'deploy_sites', label: 'deploy_sites — Upload Nebula static site bundles' },
		{ id: 'halo_read', label: 'halo_read — Read Halo realm users, tokens, OIDC apps, and webhooks' },
		{ id: 'halo_write', label: 'halo_write — Manage Halo realm users, invites, roles, and sessions' }
	];

	let activeTab = $state<'users' | 'keys'>('users');
	let users = $state<UserRow[]>([]);
	let keys = $state<KeyRow[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let haloRealms = $state<HaloRealmDTO[]>([]);
	let loading = $state(true);

	// User create/edit modal
	let userModalOpen = $state(false);
	let editingUser = $state<UserRow | null>(null);
	let savingUser = $state(false);
	let userError = $state('');
	let uUsername = $state('');
	let uPassword = $state('');
	let uRole = $state<string>('operator');
	let uAllowedDomains = $state<string[]>([]);

	// API key create modal
	let keyModalOpen = $state(false);
	let savingKey = $state(false);
	let keyError = $state('');
	let kDesc = $state('');
	let kScopes = $state<string[]>(['read']);
	let kAllowedSites = $state<string[]>([]);
	let kAllowedHaloRealms = $state<string[]>([]);
	let kFetchHostsText = $state('');
	let kFetchMaxBytes = $state(0);
	let kFetchOpen = $state(false);
	let revealedKey = $state<APIKey | null>(null);
	let copied = $state(false);

	let kFetchSummary = $derived.by(() => {
		const parts: string[] = [];
		const hosts = splitLinesOrCommas(kFetchHostsText);
		if (hosts.length > 0) parts.push(`${hosts.length} host(s)`);
		if (kFetchMaxBytes > 0) parts.push(formatBytes(kFetchMaxBytes));
		return parts.length > 0 ? parts.join(' · ') : 'Cluster defaults';
	});

	let adminTabs = $derived<SectionTabItem[]>(
		authStore.isAdmin
			? [
					{ id: 'settings', label: 'Cluster Settings', href: '/settings' },
					{ id: 'users', label: 'Users & API Keys', href: '/users' },
					{ id: 'audit', label: 'Audit Log', href: '/audit' }
				]
			: [{ id: 'users', label: 'API Keys', href: '/users' }]
	);

	let domainOptions = $derived<SelectOption[]>([
		{ value: '*', label: '* (All Sites)', description: 'Grant access to every site in the cluster' },
		...domains.map((d) => ({ value: d.domain, label: d.domain }))
	]);

	let siteOnlyOptions = $derived<SelectOption[]>(
		domains.map((d) => ({ value: d.domain, label: d.domain }))
	);

	let haloRealmOptions = $derived<SelectOption[]>(
		haloRealms.map((r) => ({ value: r.id, label: r.display_name, badge: r.id }))
	);

	let hasHaloScope = $derived(kScopes.includes('halo_read') || kScopes.includes('halo_write'));
	let requiresHaloRealms = $derived(
		hasHaloScope && !kScopes.includes('admin') && !kScopes.includes('manage')
	);

	async function loadAll() {
		loading = true;
		try {
			const [uList, kList, dList, rRes] = await Promise.all([
				authStore.isAdmin ? api.get<UserRow[]>('/api/v1/users').catch(() => []) : Promise.resolve([]),
				api.get<APIKey[]>('/api/v1/keys').catch(() => [] as APIKey[]),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[]),
				api.get<unknown>('/api/v1/halo/realms').catch(() => [])
			]);
			users = uList ?? [];
			keys = (kList ?? []).map((k) => ({ ...k }));
			domains = dList ?? [];
			haloRealms = unwrapList<HaloRealmDTO>(rRes, 'realms');
			if (!authStore.isAdmin) {
				activeTab = 'keys';
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load access data');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	function isUserLocked(u: UserRow): boolean {
		return Boolean(u.locked || u.locked_out);
	}

	function openCreateUser() {
		editingUser = null;
		userError = '';
		uUsername = '';
		uPassword = '';
		uRole = 'operator';
		uAllowedDomains = [];
		userModalOpen = true;
	}

	function openEditUser(u: UserRow) {
		editingUser = u;
		userError = '';
		uUsername = u.username;
		uPassword = '';
		uRole = u.role === 'admin' ? 'admin' : 'operator';
		uAllowedDomains = [...(u.allowed_domains ?? [])];
		userModalOpen = true;
	}

	async function handleSaveUser(e: SubmitEvent) {
		e.preventDefault();
		userError = '';
		if (!editingUser && (!uUsername.trim() || uPassword.length < 12)) {
			userError = 'Username and a password of at least 12 characters are required.';
			return;
		}
		if (editingUser && uPassword && uPassword.length < 12) {
			userError = 'New password must be at least 12 characters.';
			return;
		}

		savingUser = true;
		try {
			const allowed_domains = uRole === 'admin' ? [] : uAllowedDomains;
			if (editingUser) {
				const payload: Record<string, unknown> = {
					role: uRole,
					allowed_domains
				};
				if (uPassword) payload.password = uPassword;
				await api.put(`/api/v1/users/${enc(editingUser.username)}`, payload);
				toastStore.success(`Updated user "${editingUser.username}".`);
			} else {
				await api.post('/api/v1/users', {
					username: uUsername.trim(),
					password: uPassword,
					role: uRole,
					allowed_domains
				});
				toastStore.success(`Created user "${uUsername.trim()}".`);
			}
			userModalOpen = false;
			await loadAll();
		} catch (err) {
			userError = err instanceof ApiError ? err.message : 'Failed to save user';
		} finally {
			savingUser = false;
		}
	}

	async function handleUnlockUser(u: UserRow) {
		try {
			await api.del(`/api/v1/users/${enc(u.username)}/lockout`);
			toastStore.success(`Unlocked user "${u.username}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to unlock user');
		}
	}

	async function handleDeleteUser(u: UserRow) {
		const ok = await confirmStore.ask({
			title: `Delete user "${u.username}"?`,
			message: 'This user will immediately lose admin access to the cluster.',
			confirmLabel: 'Delete User',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/users/${enc(u.username)}`);
			toastStore.success(`Deleted user "${u.username}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete user');
		}
	}

	function toggleScope(scope: string) {
		if (kScopes.includes(scope)) {
			kScopes = kScopes.filter((s) => s !== scope);
		} else {
			kScopes = [...kScopes, scope];
		}
	}

	function openCreateKey() {
		keyError = '';
		kDesc = '';
		kScopes = ['read'];
		kAllowedSites = [];
		kAllowedHaloRealms = [];
		kFetchHostsText = '';
		kFetchMaxBytes = 0;
		kFetchOpen = false;
		keyModalOpen = true;
	}

	async function handleCreateKey(e: SubmitEvent) {
		e.preventDefault();
		keyError = '';
		if (!kDesc.trim() || kScopes.length === 0) {
			keyError = 'Description and at least one scope are required.';
			return;
		}
		if (requiresHaloRealms && kAllowedHaloRealms.length === 0) {
			keyError = 'Select at least one Halo realm for halo_read / halo_write keys without admin or manage scope.';
			return;
		}
		savingKey = true;
		try {
			const fetchHosts = splitLinesOrCommas(kFetchHostsText);
			const created = await api.post<APIKey>('/api/v1/keys', {
				description: kDesc.trim(),
				scopes: kScopes,
				allowed_sites: kScopes.includes('deploy_sites') ? kAllowedSites : [],
				allowed_halo_realms: hasHaloScope ? kAllowedHaloRealms : [],
				fetch_allowed_hosts: fetchHosts.length > 0 ? fetchHosts : undefined,
				fetch_max_response_bytes: kFetchMaxBytes > 0 ? Math.max(0, Number(kFetchMaxBytes) || 0) : undefined
			});
			keyModalOpen = false;
			kDesc = '';
			kScopes = ['read'];
			kAllowedSites = [];
			kAllowedHaloRealms = [];
			kFetchHostsText = '';
			kFetchMaxBytes = 0;
			kFetchOpen = false;
			revealedKey = created;
			toastStore.success('API key generated.');
			await loadAll();
		} catch (err) {
			keyError = err instanceof ApiError ? err.message : 'Failed to generate API key';
		} finally {
			savingKey = false;
		}
	}

	async function handleDeleteKey(k: KeyRow) {
		const ok = await confirmStore.ask({
			title: `Revoke API key "${k.description || k.key_id}"?`,
			message: 'Any script or automation using this bearer key will immediately receive 401 Unauthorized.',
			confirmLabel: 'Revoke Key',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/keys/${enc(k.key_id)}`);
			toastStore.success('API key revoked.');
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke key');
		}
	}

	async function copyKeySecret() {
		if (!revealedKey?.plaintext_key) return;
		await navigator.clipboard.writeText(revealedKey.plaintext_key);
		copied = true;
		setTimeout(() => (copied = false), 1500);
	}

	function userMfaSearchLabel(u: UserRow): string {
		const parts: string[] = [];
		if ((u.passkey_count ?? 0) > 0) parts.push('passkey');
		if (u.totp_enabled) parts.push('totp');
		if (parts.length === 0 && !u.mfa_enabled) parts.push('password only');
		return parts.join(' ');
	}

	async function handleResetMFA(u: UserRow) {
		const ok = await confirmStore.ask({
			title: `Reset MFA for "${u.username}"?`,
			message:
				'Clears all registered passkeys, authenticator app (TOTP), and recovery codes, and immediately signs out all active browser sessions.',
			confirmLabel: 'Reset MFA',
			danger: true
		});
		if (!ok) return;

		try {
			await api.post(`/api/v1/users/${enc(u.username)}/reset-mfa`, {});
			toastStore.success(`Reset MFA and revoked sessions for "${u.username}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to reset MFA');
		}
	}

	async function handleRevokeUserSessions(u: UserRow) {
		const ok = await confirmStore.ask({
			title: `Revoke sessions for "${u.username}"?`,
			message:
				'Immediately signs out all active browser sessions for this user. API keys remain untouched.',
			confirmLabel: 'Revoke Sessions',
			danger: true
		});
		if (!ok) return;

		try {
			await api.post(`/api/v1/users/${enc(u.username)}/revoke-sessions`, {});
			toastStore.success(`Revoked all browser sessions for "${u.username}".`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke sessions');
		}
	}

	const userColumns: ColumnDef<UserRow>[] = [
		{ key: 'username', label: 'Username', sortable: true },
		{ key: 'role', label: 'Role', sortable: true },
		{ key: 'mfa', label: 'MFA' },
		{ key: 'allowed_domains', label: 'Site Scope', hideOnMobile: true },
		{ key: 'last_login', label: 'Last Login', sortable: true, hideOnMobile: true },
		{ key: 'status', label: 'Status' },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const keyColumns: ColumnDef<KeyRow>[] = [
		{ key: 'description', label: 'Description / ID', sortable: true },
		{ key: 'owner', label: 'Owner', sortable: true, hideOnMobile: true },
		{ key: 'scopes', label: 'Scopes & Targets' },
		{ key: 'last_used', label: 'Last Used', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];
</script>

<svelte:head>
	<title>Users & API Keys · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Settings & Access"
		subtitle="Manage operator accounts, MFA status, login lockouts, and scoped API keys. Manage your own password and MFA from Account Security in the top-right menu."
	>
		{#snippet actions()}
			{#if activeTab === 'users' && authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateUser}>
					<Plus class="h-4 w-4" />
					New User
				</button>
			{:else}
				<button type="button" class="btn btn-primary" onclick={openCreateKey}>
					<Plus class="h-4 w-4" />
					Create API Key
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={adminTabs} activeId="users" ariaLabel="Settings and Access sections" />

	<!-- Sub-tab switcher -->
	<div
		class="inline-flex rounded-lg border p-1"
		style="border-color: var(--border); background: var(--bg-raised);"
		role="tablist"
	>
		{#if authStore.isAdmin}
			<button
				type="button"
				role="tab"
				aria-selected={activeTab === 'users'}
				class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors"
				style={activeTab === 'users'
					? 'background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);'
					: 'color: var(--text-muted);'}
				onclick={() => (activeTab = 'users')}
			>
				<Users class="h-3.5 w-3.5" />
				Users ({users.length})
			</button>
		{/if}
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'keys'}
			class="inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors"
			style={activeTab === 'keys'
				? 'background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);'
				: 'color: var(--text-muted);'}
			onclick={() => (activeTab = 'keys')}
		>
			<KeyRound class="h-3.5 w-3.5" />
			API Keys ({keys.length})
		</button>
	</div>

	{#if activeTab === 'users' && authStore.isAdmin}
		<DataTable
			rows={users}
			columns={userColumns}
			rowKey={(r) => r.username}
			defaultSort="username"
			searchPlaceholder="Filter users by username, role, MFA status, or allowed site…"
			searchText={(r) => [r.username, r.role, userMfaSearchLabel(r), ...(r.allowed_domains ?? [])].join(' ')}
			{loading}
			emptyTitle="No users found"
		>
			{#snippet emptyAction()}
				<button type="button" class="btn btn-primary" onclick={openCreateUser}>
					<Plus class="h-4 w-4" />
					Create User
				</button>
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const locked = isUserLocked(row)}
				{@const pkCount = row.passkey_count ?? 0}
				{@const hasTotp = Boolean(row.totp_enabled)}
				{@const hasMfa = Boolean(row.mfa_enabled || pkCount > 0 || hasTotp)}
				<td class="px-4 py-3 font-mono text-sm font-semibold">{row.username}</td>
				<td class="px-4 py-3">
					<Badge variant={row.role === 'admin' ? 'primary' : 'neutral'}>{row.role}</Badge>
				</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap gap-1">
						{#if pkCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
								style="background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);"
							>
								{pkCount > 1 ? `Passkey (${pkCount})` : 'Passkey'}
							</span>
						{/if}
						{#if hasTotp}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
								style="background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);"
							>
								TOTP
							</span>
						{/if}
						{#if !hasMfa}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap"
								style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
							>
								Password only
							</span>
						{/if}
					</div>
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-secondary);">
					{#if row.role === 'admin'}
						All sites
					{:else if row.allowed_domains?.length}
						{row.allowed_domains.join(', ')}
					{:else}
						None assigned
					{/if}
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
					{row.last_login ? formatDateTime(row.last_login) : 'Never'}
				</td>
				<td class="px-4 py-3">
					{#if locked}
						<Badge variant="danger">
							<Lock class="h-3 w-3" />
							Locked ({row.failed_attempts ?? 0})
						</Badge>
					{:else}
						<Badge variant="success" dot>Active</Badge>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex flex-wrap items-center justify-end gap-1">
						{#if locked}
							<button
								type="button"
								class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! text-xs"
								onclick={() => handleUnlockUser(row)}
							>
								<Unlock class="h-3.5 w-3.5" />
								Unlock
							</button>
						{/if}
						{#if hasMfa}
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								aria-label="Reset MFA for {row.username}"
								onclick={() => handleResetMFA(row)}
							>
								<ShieldOff class="h-3.5 w-3.5" />
								Reset MFA
							</button>
						{/if}
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							aria-label="Revoke sessions for {row.username}"
							onclick={() => handleRevokeUserSessions(row)}
						>
							<LogOut class="h-3.5 w-3.5" />
							Revoke Sessions
						</button>
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							onclick={() => openEditUser(row)}
						>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={row.username === authStore.user?.username}
							aria-label="Delete user {row.username}"
							onclick={() => handleDeleteUser(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</td>
			{/snippet}
		</DataTable>
	{:else}
		<DataTable
			rows={keys}
			columns={keyColumns}
			rowKey={(r) => r.key_id}
			defaultSort="created_at"
			defaultDir="desc"
			searchPlaceholder="Filter API keys by description, owner, scope, site, or realm…"
			searchText={(r) =>
				[
					r.key_id,
					r.description ?? '',
					r.owner ?? '',
					...(r.scopes ?? []),
					...(r.allowed_sites ?? []),
					...(r.allowed_halo_realms ?? [])
				].join(' ')}
			{loading}
			emptyTitle="No API keys yet"
			emptyDescription="Create a scoped bearer API key for automation, CLI scripts, or Nebula site deployments."
		>
			{#snippet emptyAction()}
				<button type="button" class="btn btn-primary" onclick={openCreateKey}>
					<Plus class="h-4 w-4" />
					Create Your First API Key
				</button>
			{/snippet}

			{#snippet rowSnippet(row)}
				<td class="px-4 py-3">
					<div class="font-medium">{row.description || 'API Key'}</div>
					<div class="font-mono text-xs" style="color: var(--text-muted);">{row.key_id}</div>
				</td>
				<td class="hidden px-4 py-3 font-mono text-xs md:table-cell">{row.owner}</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap gap-1">
						{#each row.scopes ?? [] as sc, idx (`${sc}-${idx}`)}
							<Badge variant={sc === 'admin' ? 'danger' : 'neutral'} mono>
								{sc}
							</Badge>
						{/each}
						{#each row.allowed_sites ?? [] as site, idx (`${site}-${idx}`)}
							<Badge variant="neutral" mono>site:{site}</Badge>
						{/each}
						{#each row.allowed_halo_realms ?? [] as realmId, idx (`realm-${realmId}-${idx}`)}
							<Badge variant="primary" mono>realm:{realmId}</Badge>
						{/each}
						{#if row.fetch_allowed_hosts?.length}
							<Badge variant="neutral" mono>fetch:{row.fetch_allowed_hosts.length} host(s)</Badge>
						{/if}
						{#if row.fetch_max_response_bytes && row.fetch_max_response_bytes > 0}
							<Badge variant="neutral" mono>fetch≤{formatBytes(row.fetch_max_response_bytes)}</Badge>
						{/if}
					</div>
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
					{formatRelativeTime(row.last_used)}
				</td>
				<td class="px-4 py-3 text-right">
					<button
						type="button"
						class="btn btn-sm btn-danger-ghost"
						onclick={() => handleDeleteKey(row)}
					>
						<Trash2 class="h-3.5 w-3.5" />
						Revoke
					</button>
				</td>
			{/snippet}
		</DataTable>
	{/if}
</div>

<!-- User Modal -->
<Modal
	open={userModalOpen}
	title={editingUser ? `Edit User "${editingUser.username}"` : 'Create User'}
	size="md"
	onClose={() => (userModalOpen = false)}
>
	<form id="user-form" class="space-y-4" onsubmit={handleSaveUser}>
		{#if userError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{userError}
			</div>
		{/if}

		<div>
			<label class="label" for="u-username">Username</label>
			<input
				id="u-username"
				class="input font-mono"
				disabled={Boolean(editingUser)}
				required
				bind:value={uUsername}
			/>
		</div>
		<div>
			<label class="label" for="u-password">
				{editingUser ? 'New Password (optional — leave blank to keep current)' : 'Password (min 12 chars)'}
			</label>
			<input
				id="u-password"
				type="password"
				class="input rounded-[3px]!"
				autocomplete="new-password"
				minlength="12"
				required={!editingUser}
				bind:value={uPassword}
			/>
			<PasswordStrengthMeter password={uPassword} username={uUsername} />
		</div>
		<div>
			<label class="label" for="u-role">Role</label>
			<FilterableSelect id="u-role" options={ROLE_OPTIONS} bind:value={uRole} />
		</div>
		{#if uRole !== 'admin'}
			<div>
				<label class="label" for="u-domains">Allowed Sites</label>
				<FilterableMultiSelect
					id="u-domains"
					mono
					allowCustom
					placeholder="Select sites or * for all sites…"
					options={domainOptions}
					bind:selected={uAllowedDomains}
				/>
			</div>
		{/if}
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (userModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="user-form" class="btn btn-primary" disabled={savingUser}>
			{savingUser ? 'Saving…' : editingUser ? 'Save User' : 'Create User'}
		</button>
	{/snippet}
</Modal>

<!-- Create API Key Modal -->
<Modal
	open={keyModalOpen}
	title="Create API Key"
	subtitle="Scopes are strictly enforced on every Admin API endpoint."
	size="md"
	onClose={() => (keyModalOpen = false)}
>
	<form id="api-key-form" class="space-y-4" onsubmit={handleCreateKey}>
		{#if keyError}
			<div
				class="rounded-[5px] border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{keyError}
			</div>
		{/if}

		<div>
			<label class="label" for="k-desc">Description</label>
			<input id="k-desc" class="input rounded-[3px]!" placeholder="Terraform / CI Pipeline" required bind:value={kDesc} />
		</div>

		<div>
			<span class="label">Scopes</span>
			<div class="space-y-1.5 rounded-[5px] border p-2.5" style="border-color: var(--border); background: var(--bg-raised);">
				{#each ALL_SCOPES as sc (sc.id)}
					<label class="flex cursor-pointer items-center gap-2 text-xs">
						<input
							type="checkbox"
							disabled={sc.id === 'admin' && !authStore.isAdmin}
							checked={kScopes.includes(sc.id)}
							onchange={() => toggleScope(sc.id)}
						/>
						<span>{sc.label}</span>
					</label>
				{/each}
			</div>
		</div>

		{#if kScopes.includes('deploy_sites')}
			<div>
				<label class="label" for="k-sites">Allowed Static Sites (optional)</label>
				<FilterableMultiSelect
					id="k-sites"
					mono
					allowCustom
					placeholder="Select sites (leave empty for all accessible sites)…"
					options={siteOnlyOptions}
					bind:selected={kAllowedSites}
				/>
			</div>
		{/if}

		{#if hasHaloScope}
			<div>
				<label class="label" for="k-halo-realms">
					Allowed Halo Realms {requiresHaloRealms ? '(required)' : '(optional)'}
				</label>
				<FilterableMultiSelect
					id="k-halo-realms"
					mono
					allowCustom
					placeholder={requiresHaloRealms
						? 'Select target Halo realm(s)…'
						: 'Select realms (leave empty for all realms)…'}
					options={haloRealmOptions}
					bind:selected={kAllowedHaloRealms}
				/>
				<p class="field-hint">
					{requiresHaloRealms
						? 'Required for halo_read / halo_write keys without admin or manage scope.'
						: 'Limits Halo access to the selected realm IDs.'}
				</p>
			</div>
		{/if}

		<CollapsibleSection
			title="Fetch Proxy Restrictions (Optional)"
			subtitle="Narrow allowed outbound fetch hosts or response size for this key (bounded by cluster & node ceilings)."
			summary={kFetchSummary}
			bind:open={kFetchOpen}
		>
			<div class="space-y-4">
				<div>
					<label class="label" for="k-fetch-hosts">Allowed Fetch Hosts</label>
					<textarea
						id="k-fetch-hosts"
						rows="3"
						class="textarea font-mono text-xs"
						placeholder="api.example.com&#10;*.cdn.example.com"
						bind:value={kFetchHostsText}
					></textarea>
					<p class="field-hint">One hostname or wildcard per line or comma-separated. Leave empty to inherit cluster policy.</p>
				</div>
				<ByteInput
					id="k-fetch-max"
					label="Max Fetch Response Size"
					defaultUnit="MiB"
					allowZeroDefault
					hint="0 = inherit node & cluster ceiling."
					bind:value={kFetchMaxBytes}
				/>
			</div>
		</CollapsibleSection>
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (keyModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="api-key-form" class="btn btn-primary rounded-[3px]!" disabled={savingKey}>
			{savingKey ? 'Generating…' : 'Generate Key'}
		</button>
	{/snippet}
</Modal>

<!-- One-Time Key Secret Modal -->
<Modal
	open={Boolean(revealedKey)}
	title="Copy Your New API Key"
	subtitle="Store this bearer secret safely now — it will never be displayed again."
	size="md"
	onClose={() => (revealedKey = null)}
>
	{#if revealedKey}
		<div class="flex items-center gap-2">
			<code
				class="flex-1 break-all rounded-lg border px-3 py-2.5 font-mono text-xs"
				style="background: var(--bg-inset); border-color: var(--border-strong);"
			>
				{revealedKey.plaintext_key}
			</code>
			<button type="button" class="btn btn-primary" onclick={copyKeySecret}>
				{#if copied}<Check class="h-4 w-4" />{:else}<Copy class="h-4 w-4" />{/if}
				{copied ? 'Copied' : 'Copy'}
			</button>
		</div>
	{/if}
	{#snippet footer()}
		<button type="button" class="btn btn-primary" onclick={() => (revealedKey = null)}>Done</button>
	{/snippet}
</Modal>
