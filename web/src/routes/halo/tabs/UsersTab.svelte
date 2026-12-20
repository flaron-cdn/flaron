<script lang="ts">
	import {
		Pencil,
		Trash2,
		LogOut,
		ShieldOff,
		RefreshCw,
		Mail,
		UserPlus,
		CheckCircle2,
		KeyRound
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatRelativeTime, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		DataTable,
		EmptyState,
		FilterableSelect,
		SlideOver,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, SelectOption } from '$lib/components';
	import {
		unwrapList,
		type HaloRealmDTO,
		type HaloTokenRecordDTO,
		type HaloUserRecordDTO
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		createSignal: number;
		onSelectRealm: (id: string) => void;
	}

	let { realms, selectedRealmId, createSignal, onSelectRealm }: Props = $props();

	type UserRow = HaloUserRecordDTO & Record<string, unknown>;
	type TokenRow = HaloTokenRecordDTO & Record<string, unknown>;

	let viewMode = $state<'users' | 'invites'>('users');
	let loading = $state(false);
	let users = $state<HaloUserRecordDTO[]>([]);
	let tokens = $state<HaloTokenRecordDTO[]>([]);
	let busyId = $state<string | null>(null);

	// Add / Invite SlideOver
	let addOpen = $state(false);
	let addMode = $state<'direct' | 'invite'>('invite');
	let addUsername = $state('');
	let addEmail = $state('');
	let addDisplayName = $state('');
	let addPassword = $state('');
	let addRolesText = $state('');
	let addGroupsText = $state('');
	let addExpireHours = $state(72);
	let addSaving = $state(false);
	let addError = $state('');

	// Edit User SlideOver
	let editUser = $state<HaloUserRecordDTO | null>(null);
	let editDisplayName = $state('');
	let editEmail = $state('');
	let editEmailVerified = $state(false);
	let editRolesText = $state('');
	let editGroupsText = $state('');
	let editDisabled = $state(false);
	let editPasswordDisabled = $state(false);
	let editNewPassword = $state('');
	let editSaving = $state(false);
	let editError = $state('');

	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({
			value: r.id,
			label: r.display_name,
			description: r.id
		}))
	);

	let inviteTokens = $derived(tokens.filter((t) => t.purpose === 'invite' || !t.purpose));
	let userRows = $derived(users as UserRow[]);
	let tokenRows = $derived(inviteTokens as TokenRow[]);

	let lastCreateSignal = 0;
	$effect(() => {
		if (createSignal > lastCreateSignal) {
			lastCreateSignal = createSignal;
			if (selectedRealmId) openAddSlideOver();
		}
	});

	let loadSeq = 0;
	async function loadRealmData(realmId: string) {
		if (!realmId) {
			users = [];
			tokens = [];
			return;
		}
		const seq = ++loadSeq;
		loading = true;
		try {
			const [uRes, tRes] = await Promise.all([
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/users`).catch(() => []),
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/tokens`).catch(() => [])
			]);
			if (seq !== loadSeq) return;
			users = unwrapList<HaloUserRecordDTO>(uRes, 'users');
			tokens = unwrapList<HaloTokenRecordDTO>(tRes, 'tokens');
		} catch (err) {
			if (seq !== loadSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load realm users');
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	$effect(() => {
		loadRealmData(selectedRealmId);
	});

	const userColumns: ColumnDef<UserRow>[] = [
		{
			key: 'username',
			label: 'User',
			sortable: true,
			sortValue: (r) => `${r.username || ''} ${r.email || ''}`.toLowerCase()
		},
		{ key: 'roles', label: 'Roles & Groups', hideOnMobile: true },
		{ key: 'factors', label: 'Auth Factors', hideOnMobile: true },
		{
			key: 'status',
			label: 'Status',
			sortable: true,
			sortValue: (r) => (r.disabled ? 0 : 1)
		},
		{
			key: 'last_login_at_unix',
			label: 'Last Login',
			sortable: true,
			hideOnMobile: true,
			sortValue: (r) => r.last_login_at_unix ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const tokenColumns: ColumnDef<TokenRow>[] = [
		{ key: 'email', label: 'Recipient', sortable: true, sortValue: (r) => r.email || r.user_id || '' },
		{ key: 'roles', label: 'Assigned Roles / Groups', hideOnMobile: true },
		{
			key: 'expires_at_unix',
			label: 'Expires',
			sortable: true,
			sortValue: (r) => r.expires_at_unix ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	function openAddSlideOver() {
		addMode = 'invite';
		addUsername = '';
		addEmail = '';
		addDisplayName = '';
		addPassword = '';
		addRolesText = '';
		addGroupsText = '';
		addExpireHours = 72;
		addError = '';
		addOpen = true;
	}

	function closeAddSlideOver() {
		addOpen = false;
		addPassword = '';
		addError = '';
	}

	function openEditUser(u: HaloUserRecordDTO) {
		editUser = u;
		editDisplayName = u.display_name || '';
		editEmail = u.email || '';
		editEmailVerified = Boolean(u.email_verified);
		editRolesText = (u.roles ?? []).join(', ');
		editGroupsText = (u.groups ?? []).join(', ');
		editDisabled = Boolean(u.disabled);
		editPasswordDisabled = Boolean(u.password_disabled);
		editNewPassword = '';
		editError = '';
	}

	function closeEditUser() {
		editUser = null;
		editNewPassword = '';
		editError = '';
	}

	async function handleAddUser(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedRealmId) return;
		addError = '';

		const roles = splitLinesOrCommas(addRolesText);
		const groups = splitLinesOrCommas(addGroupsText);

		if (addMode === 'invite') {
			if (!addEmail.trim()) {
				addError = 'Email address is required to send an invite.';
				return;
			}
		} else {
			if (!addUsername.trim()) {
				addError = 'Username is required.';
				return;
			}
			if (addPassword && addPassword.length < 12) {
				addError = 'Password must be at least 12 characters.';
				return;
			}
		}

		addSaving = true;
		try {
			if (addMode === 'invite') {
				await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users`, {
					invite: true,
					email: addEmail.trim(),
					roles,
					groups,
					expires_in_hours: Math.max(1, Number(addExpireHours) || 72)
				});
				toastStore.success(`Sent invite to ${addEmail.trim()}.`);
			} else {
				await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users`, {
					invite: false,
					username: addUsername.trim(),
					email: addEmail.trim(),
					display_name: addDisplayName.trim(),
					password: addPassword || undefined,
					roles,
					groups
				});
				toastStore.success(`Created user "${addUsername.trim()}".`);
			}
			closeAddSlideOver();
			await loadRealmData(selectedRealmId);
		} catch (err) {
			addError = err instanceof ApiError ? err.message : 'Failed to create or invite user';
		} finally {
			addSaving = false;
		}
	}

	async function handleEditUser(e: SubmitEvent) {
		e.preventDefault();
		if (!editUser || !selectedRealmId) return;
		editError = '';
		if (editNewPassword && editNewPassword.length < 12) {
			editError = 'Replacement password must be at least 12 characters.';
			return;
		}

		editSaving = true;
		try {
			const payload: Record<string, unknown> = {
				display_name: editDisplayName.trim(),
				email: editEmail.trim(),
				email_verified: editEmailVerified,
				roles: splitLinesOrCommas(editRolesText),
				groups: splitLinesOrCommas(editGroupsText),
				disabled: editDisabled,
				password_disabled: editPasswordDisabled
			};
			if (editNewPassword) {
				payload.password = editNewPassword;
			}
			await api.put(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(editUser.id)}`,
				payload
			);
			toastStore.success(`Updated user "${editUser.username}".`);
			closeEditUser();
			await loadRealmData(selectedRealmId);
		} catch (err) {
			editError = err instanceof ApiError ? err.message : 'Failed to update user';
		} finally {
			editSaving = false;
		}
	}

	async function handleRevokeSessions(u: HaloUserRecordDTO) {
		const ok = await confirmStore.ask({
			title: `Revoke all sessions for "${u.username}"?`,
			message: 'Immediately signs this user out across every device and bound site.',
			confirmLabel: 'Revoke Sessions',
			danger: true
		});
		if (!ok) return;

		busyId = u.id;
		try {
			await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(u.id)}/revoke`);
			toastStore.success(`Revoked active sessions for "${u.username}".`);
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke sessions');
		} finally {
			busyId = null;
		}
	}

	async function handleResetMfa(u: HaloUserRecordDTO) {
		const ok = await confirmStore.ask({
			title: `Reset MFA for "${u.username}"?`,
			message: 'Clears TOTP secret, recovery codes, and registered passkeys so the user can re-enroll.',
			confirmLabel: 'Reset MFA',
			danger: true
		});
		if (!ok) return;

		busyId = u.id;
		try {
			await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(u.id)}/reset-mfa`);
			toastStore.success(`Reset MFA factors for "${u.username}".`);
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to reset MFA');
		} finally {
			busyId = null;
		}
	}

	async function handleDeleteUser(u: HaloUserRecordDTO) {
		const ok = await confirmStore.ask({
			title: `Delete user "${u.username}"?`,
			message: 'Permanently removes this user account, credentials, and sessions from the realm.',
			confirmLabel: 'Delete User',
			danger: true
		});
		if (!ok) return;

		busyId = u.id;
		try {
			await api.del(`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(u.id)}`);
			toastStore.success(`Deleted user "${u.username}".`);
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete user');
		} finally {
			busyId = null;
		}
	}

	async function handleRevokeToken(tok: HaloTokenRecordDTO) {
		const ok = await confirmStore.ask({
			title: 'Revoke Pending Invite?',
			message: `Invalidate the invite sent to ${tok.email || tok.token_hash.slice(0, 12)}?`,
			confirmLabel: 'Revoke Invite',
			danger: true
		});
		if (!ok) return;

		busyId = tok.token_hash;
		try {
			await api.del(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/tokens?token_hash=${enc(tok.token_hash)}`
			);
			toastStore.success('Revoked pending invite.');
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke invite');
		} finally {
			busyId = null;
		}
	}
</script>

{#if realms.length === 0}
	<EmptyState
		title="Create a realm first"
		description="Users and invites belong to an identity realm. Create your first realm on the Realms tab."
	/>
{:else}
	<div class="space-y-4">
		<!-- Toolbar: Realm Picker + Users/Invites Switch -->
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="flex flex-wrap items-center gap-3">
				<div class="w-64">
					<FilterableSelect
						size="sm"
						ariaLabel="Select realm"
						value={selectedRealmId}
						options={realmOptions}
						onchange={(v) => onSelectRealm(v)}
					/>
				</div>
				<div
					class="inline-grid grid-cols-2 gap-1 rounded-lg border p-1"
					style="background: var(--bg-surface); border-color: var(--border);"
					role="group"
					aria-label="Users or pending invites"
				>
					<button
						type="button"
						class="rounded-md px-3 py-1 text-xs font-medium"
						style={viewMode === 'users'
							? 'background: var(--accent); color: #fff;'
							: 'color: var(--text-secondary);'}
						onclick={() => (viewMode = 'users')}
					>
						Users ({users.length})
					</button>
					<button
						type="button"
						class="rounded-md px-3 py-1 text-xs font-medium"
						style={viewMode === 'invites'
							? 'background: var(--accent); color: #fff;'
							: 'color: var(--text-secondary);'}
						onclick={() => (viewMode = 'invites')}
					>
						Pending Invites ({inviteTokens.length})
					</button>
				</div>
			</div>

			<div class="flex items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					disabled={loading}
					onclick={() => loadRealmData(selectedRealmId)}
				>
					<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
					Refresh
				</button>
			</div>
		</div>

		{#if viewMode === 'users'}
			<DataTable
				rows={userRows}
				columns={userColumns}
				rowKey={(r) => r.id}
				searchText={(r) =>
					`${r.username} ${r.email ?? ''} ${r.display_name ?? ''} ${(r.roles ?? []).join(' ')} ${(r.groups ?? []).join(' ')}`}
				searchPlaceholder="Search users by name, email, role, or group…"
				defaultSort="username"
				{loading}
				emptyTitle="No users in this realm yet"
				emptyDescription="Invite users by email or create accounts directly."
			>
				{#snippet emptyAction()}
					<button type="button" class="btn btn-primary" onclick={openAddSlideOver}>
						<UserPlus class="h-4 w-4" />
						Invite / Add User
					</button>
				{/snippet}

				{#snippet rowSnippet(row)}
					{@const pkCount = row.passkey_count ?? row.passkeys?.length ?? 0}
					<td class="px-4 py-3">
						<div class="font-medium" style="color: var(--text-primary);">
							{row.display_name || row.username}
						</div>
						<div class="flex flex-wrap items-center gap-1.5 text-xs" style="color: var(--text-muted);">
							<span class="font-mono">{row.username}</span>
							{#if row.email}
								<span>·</span>
								<span>{row.email}</span>
								{#if row.email_verified}
									<span title="Email verified">
										<CheckCircle2 class="h-3.5 w-3.5" style="color: var(--success-text);" />
									</span>
								{/if}
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#each row.roles ?? [] as role (role)}
								<Badge variant="primary" mono>{role}</Badge>
							{/each}
							{#each row.groups ?? [] as grp (grp)}
								<Badge variant="neutral" mono>@{grp}</Badge>
							{/each}
							{#if !(row.roles?.length || row.groups?.length)}
								<span class="text-xs" style="color: var(--text-muted);">—</span>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#if row.has_password !== false && !row.password_disabled}
								<Badge variant="neutral">Password</Badge>
							{/if}
							{#if pkCount > 0}
								<Badge variant="success">{pkCount} Passkey{pkCount === 1 ? '' : 's'}</Badge>
							{/if}
							{#if row.totp_enabled}
								<Badge variant="success">TOTP</Badge>
							{/if}
						</div>
					</td>
					<td class="px-4 py-3">
						{#if row.disabled}
							<Badge variant="danger" dot>Disabled</Badge>
						{:else}
							<Badge variant="success" dot>Active</Badge>
						{/if}
					</td>
					<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
						{row.last_login_at_unix ? formatRelativeTime(row.last_login_at_unix) : 'Never'}
					</td>
					<td class="px-4 py-3 text-right">
						<div class="inline-flex items-center justify-end gap-1">
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								title="Edit user"
								aria-label="Edit {row.username}"
								onclick={() => openEditUser(row)}
							>
								<Pencil class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								disabled={busyId === row.id}
								title="Revoke all sessions"
								aria-label="Revoke sessions for {row.username}"
								onclick={() => handleRevokeSessions(row)}
							>
								<LogOut class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								disabled={busyId === row.id}
								title="Reset MFA & Passkeys"
								aria-label="Reset MFA for {row.username}"
								onclick={() => handleResetMfa(row)}
							>
								<ShieldOff class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-xs btn-danger-ghost"
								disabled={busyId === row.id}
								title="Delete user"
								aria-label="Delete {row.username}"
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
				rows={tokenRows}
				columns={tokenColumns}
				rowKey={(r) => r.token_hash}
				searchText={(r) => `${r.email ?? ''} ${(r.roles ?? []).join(' ')} ${(r.groups ?? []).join(' ')}`}
				searchPlaceholder="Search pending invites by email or role…"
				{loading}
				emptyTitle="No pending invites"
				emptyDescription="Send an invite to let a new user set up their own password or passkey."
			>
				{#snippet rowSnippet(row)}
					<td class="px-4 py-3">
						<div class="font-medium" style="color: var(--text-primary);">{row.email || '—'}</div>
						<div class="font-mono text-[11px]" style="color: var(--text-muted);">
							{row.token_hash.slice(0, 12)}…
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#each row.roles ?? [] as role (role)}
								<Badge variant="primary" mono>{role}</Badge>
							{/each}
							{#each row.groups ?? [] as grp (grp)}
								<Badge variant="neutral" mono>@{grp}</Badge>
							{/each}
							{#if !(row.roles?.length || row.groups?.length)}
								<span class="text-xs" style="color: var(--text-muted);">Standard member</span>
							{/if}
						</div>
					</td>
					<td class="px-4 py-3 text-xs" style="color: var(--text-muted);">
						{row.expires_at_unix ? formatDateTime(row.expires_at_unix) : '—'}
					</td>
					<td class="px-4 py-3 text-right">
						<button
							type="button"
							class="btn btn-xs btn-danger-ghost"
							disabled={busyId === row.token_hash}
							aria-label="Revoke invite"
							onclick={() => handleRevokeToken(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</td>
				{/snippet}
			</DataTable>
		{/if}
	</div>
{/if}

<!-- Add / Invite User SlideOver -->
<SlideOver
	open={addOpen}
	title="Invite or Add User"
	subtitle="Send an onboarding invite or create an account directly in {selectedRealmId}."
	onClose={closeAddSlideOver}
>
	<form id="halo-add-user-form" class="space-y-4" onsubmit={handleAddUser}>
		{#if addError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{addError}
			</div>
		{/if}

		<div
			class="grid grid-cols-2 gap-1 rounded-lg border p-1"
			style="background: var(--bg-surface); border-color: var(--border);"
			role="group"
			aria-label="Onboarding mode"
		>
			<button
				type="button"
				class="flex items-center justify-center gap-1.5 rounded-md px-3 py-2 text-xs font-medium"
				style={addMode === 'invite'
					? 'background: var(--accent); color: #fff;'
					: 'color: var(--text-secondary);'}
				onclick={() => (addMode = 'invite')}
			>
				<Mail class="h-3.5 w-3.5" />
				Send Email Invite
			</button>
			<button
				type="button"
				class="flex items-center justify-center gap-1.5 rounded-md px-3 py-2 text-xs font-medium"
				style={addMode === 'direct'
					? 'background: var(--accent); color: #fff;'
					: 'color: var(--text-secondary);'}
				onclick={() => (addMode = 'direct')}
			>
				<UserPlus class="h-3.5 w-3.5" />
				Create Directly
			</button>
		</div>

		{#if addMode === 'invite'}
			<div>
				<label class="label" for="u-inv-email">Recipient Email</label>
				<input
					id="u-inv-email"
					type="email"
					class="input"
					placeholder="alice@example.com"
					required
					bind:value={addEmail}
				/>
			</div>
			<div>
				<label class="label" for="u-inv-exp">Invite Expires In (hours)</label>
				<input
					id="u-inv-exp"
					type="number"
					min="1"
					max="720"
					class="input font-mono"
					bind:value={addExpireHours}
				/>
			</div>
		{:else}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-dir-user">Username</label>
					<input
						id="u-dir-user"
						class="input font-mono"
						placeholder="alice"
						required
						bind:value={addUsername}
					/>
				</div>
				<div>
					<label class="label" for="u-dir-name">Display Name</label>
					<input id="u-dir-name" class="input" placeholder="Alice" bind:value={addDisplayName} />
				</div>
			</div>
			<div>
				<label class="label" for="u-dir-email">Email (optional)</label>
				<input
					id="u-dir-email"
					type="email"
					class="input"
					placeholder="alice@example.com"
					bind:value={addEmail}
				/>
			</div>
			<div>
				<label class="label" for="u-dir-pw">Initial Password (min 12 chars)</label>
				<input
					id="u-dir-pw"
					type="password"
					autocomplete="new-password"
					class="input"
					placeholder="Leave blank for passkey / magic link only"
					bind:value={addPassword}
				/>
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="u-add-roles">Roles (comma-separated)</label>
				<input
					id="u-add-roles"
					class="input font-mono text-xs"
					placeholder="admin, editor"
					bind:value={addRolesText}
				/>
			</div>
			<div>
				<label class="label" for="u-add-groups">Groups (comma-separated)</label>
				<input
					id="u-add-groups"
					class="input font-mono text-xs"
					placeholder="engineering, staff"
					bind:value={addGroupsText}
				/>
			</div>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={closeAddSlideOver}>Cancel</button>
		<button type="submit" form="halo-add-user-form" class="btn btn-primary" disabled={addSaving}>
			{addSaving ? 'Saving…' : addMode === 'invite' ? 'Send Invite' : 'Create User'}
		</button>
	{/snippet}
</SlideOver>

<!-- Edit User SlideOver -->
<SlideOver
	open={Boolean(editUser)}
	title={editUser ? `Edit ${editUser.username}` : 'Edit User'}
	subtitle="Update roles, groups, account status, or set a replacement password."
	onClose={closeEditUser}
>
	{#if editUser}
		<form id="halo-edit-user-form" class="space-y-4" onsubmit={handleEditUser}>
			{#if editError}
				<div
					class="rounded-lg border px-3 py-2 text-xs"
					style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
					role="alert"
				>
					{editError}
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-ed-name">Display Name</label>
					<input id="u-ed-name" class="input" bind:value={editDisplayName} />
				</div>
				<div>
					<label class="label" for="u-ed-email">Email</label>
					<input id="u-ed-email" type="email" class="input" bind:value={editEmail} />
				</div>
			</div>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-ed-roles">Roles (comma-separated)</label>
					<input id="u-ed-roles" class="input font-mono text-xs" bind:value={editRolesText} />
				</div>
				<div>
					<label class="label" for="u-ed-groups">Groups (comma-separated)</label>
					<input id="u-ed-groups" class="input font-mono text-xs" bind:value={editGroupsText} />
				</div>
			</div>

			<div class="space-y-2.5 rounded-xl border p-3.5" style="border-color: var(--border);">
				<ToggleSwitch
					id="u-ed-ver"
					compact
					label="Email Verified"
					bind:checked={editEmailVerified}
				/>
				<ToggleSwitch
					id="u-ed-pwdis"
					compact
					label="Passwordless Mode (Disable Password Login)"
					bind:checked={editPasswordDisabled}
				/>
				<ToggleSwitch
					id="u-ed-dis"
					compact
					tone="danger"
					label="Disable Account"
					description="Blocks sign-in and invalidates access immediately."
					bind:checked={editDisabled}
				/>
			</div>

			<div>
				<label class="label" for="u-ed-pw">Set New Password (optional, min 12 chars)</label>
				<input
					id="u-ed-pw"
					type="password"
					autocomplete="new-password"
					class="input"
					placeholder="Leave blank to keep existing password"
					bind:value={editNewPassword}
				/>
			</div>
		</form>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={closeEditUser}>Cancel</button>
		<button type="submit" form="halo-edit-user-form" class="btn btn-primary" disabled={editSaving}>
			<KeyRound class="h-4 w-4" />
			{editSaving ? 'Saving…' : 'Save Changes'}
		</button>
	{/snippet}
</SlideOver>
