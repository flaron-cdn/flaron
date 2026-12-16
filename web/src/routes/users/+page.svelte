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
		ShieldCheck
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatRelativeTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal } from '$lib/components';
	import type { ColumnDef } from '$lib/components';
	import type { APIKey, DomainConfig } from '$lib/types';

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
	}

	type KeyRow = APIKey & Record<string, unknown>;

	const ALL_SCOPES = [
		{ id: 'read', label: 'read — Read-only API access' },
		{ id: 'write', label: 'write — Mutate domains/DNS/rules' },
		{ id: 'admin', label: 'admin — Full cluster & user administration' },
		{ id: 'deploy_sites', label: 'deploy_sites — Upload Nebula static bundles' }
	];

	let activeTab = $state<'users' | 'keys' | 'password'>('users');
	let users = $state<UserRow[]>([]);
	let keys = $state<KeyRow[]>([]);
	let domains = $state<DomainConfig[]>([]);
	let loading = $state(true);

	// User create/edit modal
	let userModalOpen = $state(false);
	let editingUser = $state<UserRow | null>(null);
	let savingUser = $state(false);
	let userError = $state('');
	let uUsername = $state('');
	let uPassword = $state('');
	let uRole = $state<'admin' | 'operator'>('operator');
	let uDomainsText = $state('');

	// API key create modal
	let keyModalOpen = $state(false);
	let savingKey = $state(false);
	let keyError = $state('');
	let kDesc = $state('');
	let kScopes = $state<string[]>(['read']);
	let kAllowedSites = $state<string[]>([]);
	let revealedKey = $state<APIKey | null>(null);
	let copied = $state(false);

	// Self-service password change
	let curPass = $state('');
	let newPass = $state('');
	let confirmPass = $state('');
	let changingPass = $state(false);

	async function loadAll() {
		loading = true;
		try {
			const [uList, kList, dList] = await Promise.all([
				authStore.isAdmin ? api.get<UserRow[]>('/api/v1/users').catch(() => []) : Promise.resolve([]),
				api.get<APIKey[]>('/api/v1/keys').catch(() => [] as APIKey[]),
				api.get<DomainConfig[]>('/api/v1/domains').catch(() => [] as DomainConfig[])
			]);
			users = uList ?? [];
			keys = (kList ?? []).map((k) => ({ ...k }));
			domains = dList ?? [];
			if (!authStore.isAdmin && activeTab === 'users') {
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
		uDomainsText = '';
		userModalOpen = true;
	}

	function openEditUser(u: UserRow) {
		editingUser = u;
		userError = '';
		uUsername = u.username;
		uPassword = '';
		uRole = u.role === 'admin' ? 'admin' : 'operator';
		uDomainsText = joinLines(u.allowed_domains);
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
			const allowed_domains = uRole === 'admin' ? [] : splitLinesOrCommas(uDomainsText);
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
			confirmLabel: 'Delete user',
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

	function toggleAllowedSite(domain: string) {
		if (kAllowedSites.includes(domain)) {
			kAllowedSites = kAllowedSites.filter((s) => s !== domain);
		} else {
			kAllowedSites = [...kAllowedSites, domain];
		}
	}

	async function handleCreateKey(e: SubmitEvent) {
		e.preventDefault();
		keyError = '';
		if (!kDesc.trim() || kScopes.length === 0) {
			keyError = 'Description and at least one scope are required.';
			return;
		}
		savingKey = true;
		try {
			const created = await api.post<APIKey>('/api/v1/keys', {
				description: kDesc.trim(),
				scopes: kScopes,
				allowed_sites: kScopes.includes('deploy_sites') ? kAllowedSites : []
			});
			keyModalOpen = false;
			kDesc = '';
			kScopes = ['read'];
			kAllowedSites = [];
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
			message: 'Any script or automation using this key will immediately fail authentication.',
			confirmLabel: 'Revoke key',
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

	async function handleChangeOwnPassword(e: SubmitEvent) {
		e.preventDefault();
		if (newPass.length < 12) {
			toastStore.error('New password must be at least 12 characters.');
			return;
		}
		if (newPass !== confirmPass) {
			toastStore.error('New passwords do not match.');
			return;
		}
		changingPass = true;
		try {
			await api.put('/api/v1/me/password', {
				current_password: curPass,
				new_password: newPass
			});
			curPass = '';
			newPass = '';
			confirmPass = '';
			toastStore.success('Your password has been updated.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Password update failed');
		} finally {
			changingPass = false;
		}
	}

	async function copyKeySecret() {
		if (!revealedKey?.plaintext_key) return;
		await navigator.clipboard.writeText(revealedKey.plaintext_key);
		copied = true;
		setTimeout(() => (copied = false), 1500);
	}

	const userColumns: ColumnDef<UserRow>[] = [
		{ key: 'username', label: 'Username', sortable: true },
		{ key: 'role', label: 'Role', sortable: true },
		{ key: 'allowed_domains', label: 'Scope', hideOnMobile: true },
		{ key: 'last_login', label: 'Last Login', sortable: true, hideOnMobile: true },
		{ key: 'status', label: 'Lockout' },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const keyColumns: ColumnDef<KeyRow>[] = [
		{ key: 'description', label: 'Description / ID', sortable: true },
		{ key: 'owner', label: 'Owner', sortable: true, hideOnMobile: true },
		{ key: 'scopes', label: 'Scopes & Sites' },
		{ key: 'last_used', label: 'Last Used', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];
</script>

<svelte:head>
	<title>Users &amp; API Keys · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Users &amp; API Keys</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Manage admin accounts, login lockout states, scoped bearer API keys, and your own password.
			</p>
		</div>

		<div class="flex items-center gap-2">
			{#if activeTab === 'users' && authStore.isAdmin}
				<button type="button" class="btn btn-primary" onclick={openCreateUser}>
					<Plus class="h-4 w-4" />
					New User
				</button>
			{:else if activeTab === 'keys'}
				<button
					type="button"
					class="btn btn-primary"
					onclick={() => {
						keyError = '';
						kDesc = '';
						kScopes = ['read'];
						kAllowedSites = [];
						keyModalOpen = true;
					}}
				>
					<Plus class="h-4 w-4" />
					Create API Key
				</button>
			{/if}
		</div>
	</div>

	<div class="flex flex-wrap gap-1 border-b" style="border-color: var(--border);" role="tablist">
		{#if authStore.isAdmin}
			<button
				type="button"
				role="tab"
				aria-selected={activeTab === 'users'}
				class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium"
				style={activeTab === 'users'
					? 'border-color: var(--accent); color: var(--accent-text);'
					: 'border-color: transparent; color: var(--text-muted);'}
				onclick={() => (activeTab = 'users')}
			>
				<Users class="h-4 w-4" />
				Users ({users.length})
			</button>
		{/if}
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'keys'}
			class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium"
			style={activeTab === 'keys'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'keys')}
		>
			<KeyRound class="h-4 w-4" />
			API Keys ({keys.length})
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'password'}
			class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium"
			style={activeTab === 'password'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'password')}
		>
			<ShieldCheck class="h-4 w-4" />
			Change My Password
		</button>
	</div>

	{#if activeTab === 'users' && authStore.isAdmin}
		<DataTable
			rows={users}
			columns={userColumns}
			rowKey={(r) => r.username}
			defaultSort="username"
			searchPlaceholder="Search users by username, role, or allowed domain…"
			searchText={(r) => [r.username, r.role, ...(r.allowed_domains ?? [])].join(' ')}
			{loading}
			emptyTitle="No users found"
		>
			{#snippet rowSnippet(row)}
				{@const locked = isUserLocked(row)}
				<td class="px-4 py-3 font-mono text-sm font-semibold">{row.username}</td>
				<td class="px-4 py-3">
					<Badge variant={row.role === 'admin' ? 'primary' : 'neutral'}>{row.role}</Badge>
				</td>
				<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-secondary);">
					{#if row.role === 'admin'}
						All domains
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
					<div class="inline-flex items-center gap-1">
						{#if locked}
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() => handleUnlockUser(row)}
							>
								<Unlock class="h-3.5 w-3.5" />
								Unlock
							</button>
						{/if}
						<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEditUser(row)}>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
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
	{:else if activeTab === 'keys'}
		<DataTable
			rows={keys}
			columns={keyColumns}
			rowKey={(r) => r.key_id}
			defaultSort="created_at"
			defaultDir="desc"
			searchPlaceholder="Search API keys by description, owner, scope, or site…"
			searchText={(r) =>
				[
					r.key_id,
					r.description ?? '',
					r.owner ?? '',
					...(r.scopes ?? []),
					...(r.allowed_sites ?? [])
				].join(' ')}
			{loading}
			emptyTitle="No API keys yet"
			emptyDescription="Create a scoped bearer API key for automation, CLI tooling, or Nebula site deployments."
		>
			{#snippet rowSnippet(row)}
				<td class="px-4 py-3">
					<div class="font-medium">{row.description || 'API Key'}</div>
					<div class="font-mono text-xs" style="color: var(--text-muted);">{row.key_id}</div>
				</td>
				<td class="hidden px-4 py-3 font-mono text-xs md:table-cell">{row.owner}</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap gap-1">
						{#each row.scopes ?? [] as sc (sc)}
							<Badge variant={sc === 'admin' ? 'danger' : sc === 'deploy_sites' ? 'primary' : 'neutral'} mono>
								{sc}
							</Badge>
						{/each}
						{#each row.allowed_sites ?? [] as site (site)}
							<Badge variant="success" mono>site:{site}</Badge>
						{/each}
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
	{:else}
		<div class="card max-w-lg">
			<div class="card-header">
				<h2 class="text-sm font-semibold">
					Update Password for <code class="font-mono">{authStore.user?.username}</code>
				</h2>
			</div>
			<form class="card-body space-y-4" onsubmit={handleChangeOwnPassword}>
				<div>
					<label class="label" for="pw-cur">Current Password</label>
					<input
						id="pw-cur"
						type="password"
						autocomplete="current-password"
						class="input"
						required
						bind:value={curPass}
					/>
				</div>
				<div>
					<label class="label" for="pw-new">New Password (min 12 characters)</label>
					<input
						id="pw-new"
						type="password"
						autocomplete="new-password"
						minlength="12"
						class="input"
						required
						bind:value={newPass}
					/>
				</div>
				<div>
					<label class="label" for="pw-confirm">Confirm New Password</label>
					<input
						id="pw-confirm"
						type="password"
						autocomplete="new-password"
						minlength="12"
						class="input"
						required
						bind:value={confirmPass}
					/>
				</div>
				<button type="submit" class="btn btn-primary" disabled={changingPass}>
					{changingPass ? 'Updating…' : 'Update Password'}
				</button>
			</form>
		</div>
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
				class="input"
				required={!editingUser}
				bind:value={uPassword}
			/>
		</div>
		<div>
			<label class="label" for="u-role">Role</label>
			<select id="u-role" class="select" bind:value={uRole}>
				<option value="operator">Operator (domain-scoped)</option>
				<option value="admin">Admin (full cluster control)</option>
			</select>
		</div>
		{#if uRole !== 'admin'}
			<div>
				<label class="label" for="u-domains">Allowed Domains (one per line, or * for all)</label>
				<textarea
					id="u-domains"
					rows="3"
					class="textarea font-mono text-xs"
					placeholder="app.example.com&#10;docs.example.com"
					bind:value={uDomainsText}
				></textarea>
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
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{keyError}
			</div>
		{/if}

		<div>
			<label class="label" for="k-desc">Description</label>
			<input id="k-desc" class="input" placeholder="Terraform / CI Pipeline" required bind:value={kDesc} />
		</div>

		<div>
			<span class="label">Scopes</span>
			<div class="space-y-1.5 rounded-lg border p-2.5" style="border-color: var(--border); background: var(--bg-raised);">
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
				<span class="label">Allowed Nebula Sites (optional — blank permits all accessible sites)</span>
				<div class="max-h-40 space-y-1 overflow-y-auto rounded-lg border p-2" style="border-color: var(--border); background: var(--bg-inset);">
					{#each domains as d (d.domain)}
						<label class="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-xs hover:bg-[var(--bg-hover)]">
							<input
								type="checkbox"
								checked={kAllowedSites.includes(d.domain)}
								onchange={() => toggleAllowedSite(d.domain)}
							/>
							<span class="font-mono">{d.domain}</span>
						</label>
					{/each}
				</div>
			</div>
		{/if}
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (keyModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="api-key-form" class="btn btn-primary" disabled={savingKey}>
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
